//! The connector core driving the Hermes adapter (#73) against the fake
//! Hermes listener: warm-up, completion, the unrequested `CANCELED` of a
//! graceful stop (whose drain leaves the turn to be continued, #214), a
//! restart of both Hermes and the connector, a queued turn a restart left
//! behind, and the conversation Hermes pauses after a turn lost in a crash
//! (#39 S7).
#![allow(clippy::too_many_lines)]

mod common;
#[path = "hermes/fake.rs"]
mod fake;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::Clock;
use batonly_connector::orchestrator::{
    AskRequester, AutoResubmit, Config, Deps, InterruptHook, NoProxy, Orchestrator,
};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::hermes::profile::{
    CONNECTOR_PEER_NAME, GatewayEnv, HermesHome, ModelEndpoint, PeerToken, SharedProfile,
};
use batonly_connector::runtime::hermes::{HermesAdapter, HermesConfig};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, TaskState};
use batonly_core::protocol::TaskReason;
use batonly_core::types::Timestamp;
use fake::{CONNECTOR_TOKEN, FakeHermes, PAUSED_NOTICE};
use serde_json::{Value, json};

/// A backstop for waits on an event (a task state, readiness, a stop): it
/// only fires on a real hang, never on a slow, loaded machine.
const BACKSTOP: Duration = Duration::from_secs(120);

const EXT: &str = "https://batonly.ai/ext/task/v1";

/// The fixtures' date (grants are valid then), moving in real time, so the
/// adapter's start time from Hermes's uptime stays steady.
#[derive(Clone)]
struct TestClock {
    base: i64,
    start: std::time::Instant,
    extra: Arc<std::sync::atomic::AtomicI64>,
}

impl TestClock {
    fn new() -> Self {
        Self {
            base: common::now().unix_millis(),
            start: std::time::Instant::now(),
            extra: Arc::default(),
        }
    }

    fn advance(&self, secs: i64) {
        self.extra
            .fetch_add(secs * 1000, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        let real = i64::try_from(self.start.elapsed().as_millis()).unwrap();
        Timestamp::from_unix_millis(
            self.base + real + self.extra.load(std::sync::atomic::Ordering::SeqCst),
        )
    }
}

struct H {
    orch: Orchestrator,
    hermes: FakeHermes,
    adapter: HermesAdapter,
    clock: TestClock,
    db: std::path::PathBuf,
    dir: tempfile::TempDir,
    /// The connector resubmits interrupted tasks itself.
    auto: bool,
}

fn orchestrator(db: &Path, adapter: &HermesAdapter, clock: &TestClock) -> Orchestrator {
    orchestrator_with(db, adapter, clock, false)
}

fn orchestrator_with(
    db: &Path,
    adapter: &HermesAdapter,
    clock: &TestClock,
    auto: bool,
) -> Orchestrator {
    let hook: Arc<dyn InterruptHook> = if auto {
        Arc::new(AutoResubmit)
    } else {
        Arc::new(AskRequester)
    };
    let mut offers = HashMap::new();
    offers.insert("research".to_owned(), common::offer());
    Orchestrator::new(Deps {
        store: TaskStore::open(db).unwrap(),
        adapter: Arc::new(adapter.clone()),
        outbox: Arc::new(MemoryOutbox::new()),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook,
        clock: Arc::new(clock.clone()),
        offers,
        config: Config {
            // Backstops: no test here expects the runtime to stay unready or
            // a cancel to time out (a stop that does not take is bounded by
            // the adapter's `stop_wait`).
            ready_wait: BACKSTOP,
            ready_poll: Duration::from_millis(10),
            cancel_timeout: BACKSTOP,
            ..Config::default()
        },
        unverified: std::sync::Arc::new(|_: &batonly_core::types::DeviceId| false),
    })
}

fn new_adapter(home: &HermesHome, clock: &TestClock, hermes: &FakeHermes) -> HermesAdapter {
    new_adapter_with(home, clock, hermes, Duration::from_millis(500))
}

fn new_adapter_with(
    home: &HermesHome,
    clock: &TestClock,
    hermes: &FakeHermes,
    stop_wait: Duration,
) -> HermesAdapter {
    let mut c = HermesConfig::from_home(home).unwrap();
    c.peers.insert(
        common::requester(),
        PeerToken {
            name: "peer-alice".into(),
            token: "tok-alice".into(),
        },
    );
    c.probe_retry = Duration::from_millis(20);
    c.poll_interval = Duration::from_millis(20);
    // A backstop, not a test of the idle check: on a loaded machine the
    // fake's keepalives (every 50 ms) can stall for seconds, and a short
    // timeout would end a held stream that is fine. No test here relies on
    // a silent stream (a paused conversation's unanswered turns still get
    // keepalives).
    c.stream_idle_timeout = BACKSTOP;
    c.control = hermes.control();
    c.stop_wait = stop_wait;
    c.stop_poll = Duration::from_millis(20);
    HermesAdapter::new(c, Arc::new(clock.clone())).unwrap()
}

async fn harness() -> H {
    harness_with(false).await
}

/// With `auto`, the grant allows one automatic resubmission and the
/// connector makes it (the daemon's hook).
async fn harness_with(auto: bool) -> H {
    let hermes = FakeHermes::start(&[("peer-alice", "tok-alice")]).await;
    let dir = tempfile::tempdir().unwrap();
    let home = HermesHome::write(
        dir.path(),
        &SharedProfile {
            name: "batonly-shared".into(),
            model: ModelEndpoint {
                provider: "custom".into(),
                model: "fake-model".into(),
                base_url: Some("http://127.0.0.1:18102/v1".into()),
                api_key: Some("fake-key-not-real".into()),
            },
            extra_toolsets: Vec::new(),
            lookup: None,
        },
        &GatewayEnv {
            port: hermes.addr.port(),
            connector: PeerToken {
                name: CONNECTOR_PEER_NAME.into(),
                token: CONNECTOR_TOKEN.into(),
            },
            peers: Vec::new(),
            max_turns: 20,
            reply_timeout_s: 3600,
            drain_timeout_s: 30,
        },
    )
    .unwrap();
    hermes.set_home(home.root());
    let clock = TestClock::new();
    let adapter = new_adapter(&home, &clock, &hermes);
    let db = dir.path().join("tasks.db");
    let orch = orchestrator_with(&db, &adapter, &clock, auto);
    let mut grant = common::grant();
    if auto {
        grant.restart.auto_resubmit_max = 1;
    }
    orch.store().put_grant(&grant).unwrap();
    H {
        orch,
        hermes,
        adapter,
        clock,
        db,
        dir,
        auto,
    }
}

impl H {
    async fn send(&self, text: &str) -> String {
        self.send_with(text, json!({})).await
    }

    /// Send with `extra` fields in the task sidecar (`resubmit_of`).
    async fn send_with(&self, text: &str, extra: Value) -> String {
        self.send_in("019a7a3e-5c00-7000-8000-0000000000c1", text, extra)
            .await
    }

    /// Send in A's context `ctx`.
    async fn send_in(&self, ctx: &str, text: &str, extra: Value) -> String {
        let mut task = json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
                     "agent_id": "research", "skill_id": "summarise", "mode": 1});
        for (k, v) in extra.as_object().unwrap() {
            task[k] = v.clone();
        }
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": batonly_connector::ids::new_id(), "method": "SendMessage",
                    "params": {"message": {"messageId": batonly_connector::ids::new_id(),
                        "contextId": ctx,
                        "role": "ROLE_USER", "parts": [{"text": text}]},
                    "configuration": {"acceptedOutputModes": ["text/plain"]}}},
            "task": task
        }))
        .unwrap();
        let r = self
            .orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await;
        r.result.unwrap()["task"]["id"].as_str().unwrap().to_owned()
    }

    fn task(&self, id: &str) -> TaskRecord {
        self.orch.store().task(id).unwrap().unwrap()
    }

    /// The connector and the Hermes gateway are both killed (`SIGKILL`) mid-turn;
    /// Hermes comes back (pausing the conversation of the lost turn), and a
    /// new connector over the same store reconciles.
    fn crash_both(&mut self) {
        self.orch.abort_drivers();
        self.clock.advance(30);
        self.hermes.kill_restart(1);
        let home = HermesHome::open(self.dir.path(), "batonly-shared").unwrap();
        self.adapter = new_adapter(&home, &self.clock, &self.hermes);
        self.orch = orchestrator_with(&self.db, &self.adapter, &self.clock, self.auto);
    }

    /// The Hermes context the task's runtime task ran in.
    fn hermes_ctx(&self, id: &str) -> String {
        self.task(id).runtime.handle.unwrap().context_id
    }

    /// The task's result text.
    fn result(&self, id: &str) -> String {
        serde_json::to_string(&self.task(id).artifacts).unwrap()
    }

    /// Tick the core (it retries tasks waiting for warm-up) until `pred`.
    async fn until(&self, id: &str, pred: impl Fn(&TaskRecord) -> bool) -> TaskRecord {
        // A time limit, not a count of ticks: each tick takes longer on a
        // loaded machine.
        let deadline = std::time::Instant::now() + BACKSTOP;
        while std::time::Instant::now() < deadline {
            let t = self.task(id);
            if pred(&t) {
                return t;
            }
            self.orch.tick().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("task {id} stuck in {:?}", self.task(id).state);
    }
}

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[tokio::test]
async fn a_task_waits_for_warm_up_then_completes() {
    let h = harness().await;
    // Hermes is up but its first turn comes back empty: the task must wait.
    h.hermes.set_warmup(1);
    h.hermes.set_auto_reply(true);
    let id = h.send("Summarise this").await;
    assert_eq!(h.task(&id).state, TaskState::Submitted);
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    let task = h.orch.store().task(&id).unwrap().unwrap();
    let all = serde_json::to_string(&task.artifacts).unwrap();
    assert!(all.contains("fake-llm ok: "), "{all}");
    // Only the probe saw the warm-up; the task's own turn ran for real.
    let real: Vec<_> = h
        .hermes
        .tasks()
        .into_iter()
        .filter(|t| !t.ctx.starts_with("batonly-probe-"))
        .collect();
    assert_eq!(real.len(), 1);
    assert_eq!(real[0].token, "tok-alice");
}

#[tokio::test]
async fn a_graceful_stop_mid_task_ends_it_interrupted() {
    // As the live run saw it: past the drain the turn is interrupted and
    // the task comes back COMPLETED and empty, from a gateway well past
    // its warm-up.
    let h = harness().await;
    h.hermes.set_age(120);
    h.hermes.set_auto_reply(true);
    let probe = h.send("first").await;
    h.until(&probe, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;
    h.hermes.graceful_restart(0).await;
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Failed, "not an empty success");
    assert_eq!(reason(&t), "interrupted");
    // #214: the drain marked the session resume_pending for its next turn,
    // which the connector cannot rule out.
    assert_eq!(t.meta["runtime_may_continue"], json!(true), "{:?}", t.meta);
}

/// Spike #2's unrequested `CANCELED` on a graceful stop is an
/// interruption; the drain left the turn to be continued by the next
/// gateway process (#214), so A is told it may continue and the connector
/// does not resubmit it, even where the grant allows it.
#[tokio::test]
async fn spike_2s_unrequested_cancel_ends_it_interrupted_too() {
    let h = harness_with(true).await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;
    h.hermes.graceful_restart_canceled(0).await;
    h.hermes.set_auto_reply(true);
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    assert_eq!(t.meta["runtime_may_continue"], json!(true), "{:?}", t.meta);
    assert_eq!(t.meta["resubmittable"], json!(true));
    // The decision is made in the FAILED's commit: no automatic attempt.
    for _ in 0..20 {
        h.orch.tick().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let t = h.task(&id);
    assert!(
        t.resubmitted_as.is_none(),
        "resubmitted while it may continue"
    );
    assert!(!t.auto_resubmit_due);
    assert_eq!(h.hermes.cancels().len(), 0, "a settled turn is not stopped");
}

/// #214: a task whose admission is still queued when the gateway restarts
/// would run in the next process with nobody waiting. The core's lost-task
/// check drops it, and only then is it a plain interruption the connector
/// may resubmit, in a fresh conversation.
#[tokio::test]
async fn a_queued_turn_a_restart_left_behind_is_dropped_and_resubmitted() {
    if !cfg!(unix) {
        return; // the stop needs the gateway's Unix control socket
    }
    let h = harness_with(true).await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;
    let rt = h.task(&id).runtime.handle.unwrap();
    h.hermes.set_admission(
        &rt.task_id,
        batonly_connector::runtime::hermes::control::AdmissionStatus::Queued,
        None,
        false,
    );
    h.hermes.kill_restart(0);
    h.hermes.set_auto_reply(true);
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    assert_eq!(t.meta["runtime_may_continue"], json!(false), "{:?}", t.meta);
    assert_eq!(
        h.hermes.cancels(),
        vec![(
            format!("sess-{}", rt.context_id),
            format!("adm-{}", rt.task_id)
        )]
    );
    let next = h
        .until(&id, |t| t.resubmitted_as.is_some())
        .await
        .resubmitted_as
        .unwrap();
    let n = h.until(&next, |t| t.state.is_terminal()).await;
    assert_eq!(n.state, TaskState::Completed, "{:?}", n.meta);
    assert_ne!(h.hermes_ctx(&next), rt.context_id);
}

/// #214 review: a check that stops a turn may wait `stop_wait`, and the
/// connector serves nothing (cancels included) until reconciliation
/// returns, so the checks run together (up to four at a time), not one
/// after another.
#[tokio::test]
async fn lost_turns_are_checked_together_on_restart() {
    if !cfg!(unix) {
        return; // the stop needs the gateway's Unix control socket
    }
    let mut h = harness().await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    // Two contexts: in one, the second would wait for the first (#449).
    let a = h.send("job a").await;
    let b = h
        .send_in("019a7a3e-5c00-7000-8000-0000000000c2", "job b", json!({}))
        .await;
    for id in [&a, &b] {
        h.until(id, |t| t.runtime.handle.is_some()).await;
        let rt = h.task(id).runtime.handle.unwrap();
        h.hermes.set_admission(
            &rt.task_id,
            batonly_connector::runtime::hermes::control::AdmissionStatus::Queued,
            None,
            false,
        );
    }
    h.orch.abort_drivers();
    // The new process does not take the stop: each check waits it out.
    h.hermes.set_stop_mode(fake::StopMode::Ignores);
    h.hermes.kill_restart(0);
    h.hermes.set_auto_reply(true);
    let home = HermesHome::open(h.dir.path(), "batonly-shared").unwrap();
    // Each check waits out the whole `stop_wait` (the stop does not take),
    // so checks run one after another take at least two waits: the bound
    // below is that, not a guess at overhead, and the wait is long enough
    // that a loaded machine's overhead stays well inside it.
    let wait = Duration::from_secs(6);
    h.adapter = new_adapter_with(&home, &h.clock, &h.hermes, wait);
    h.orch = orchestrator(&h.db, &h.adapter, &h.clock);
    let t0 = std::time::Instant::now();
    let report = h.orch.reconcile_on_start().await.unwrap();
    let took = t0.elapsed();
    assert_eq!(report.interrupted.len(), 2, "{report:?}");
    for id in [&a, &b] {
        let t = h.task(id);
        assert_eq!(t.meta["runtime_may_continue"], json!(true), "{:?}", t.meta);
    }
    assert!(
        took < wait * 2,
        "took {took:?}: the checks ran one after another"
    );
}

/// #214: the gateway stops gracefully (its drain interrupts the turn and
/// marks the session to be continued) while the connector is down. On the
/// connector's start the task is interrupted with `runtime_may_continue`,
/// and not resubmitted.
#[tokio::test]
async fn a_drained_turn_found_on_restart_may_continue_and_is_not_resubmitted() {
    let mut h = harness_with(true).await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;

    h.orch.abort_drivers();
    h.clock.advance(30);
    h.hermes.graceful_restart(1).await;
    h.hermes.set_auto_reply(true);
    let home = HermesHome::open(h.dir.path(), "batonly-shared").unwrap();
    h.adapter = new_adapter(&home, &h.clock, &h.hermes);
    h.orch = orchestrator_with(&h.db, &h.adapter, &h.clock, true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    let t = h.task(&id);
    assert_eq!(reason(&t), "interrupted");
    assert_eq!(t.meta["runtime_may_continue"], json!(true), "{:?}", t.meta);
    assert!(
        t.resubmitted_as.is_none(),
        "resubmitted while it may continue"
    );
    assert_eq!(h.hermes.cancels().len(), 0, "a settled turn is not stopped");
}

#[tokio::test]
async fn a_submit_cut_off_mid_way_is_interrupted_not_resent() {
    let h = harness().await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    // Hermes accepts the message, then the connection drops before the
    // first frame: it may be running the turn.
    h.hermes.set_drop_after_headers(true);
    let id = h.send("job").await;
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    assert_eq!(t.meta["runtime_may_continue"], json!(true), "{:?}", t.meta);
}

#[tokio::test]
async fn hermes_and_the_connector_restart_and_the_task_is_interrupted() {
    let mut h = harness().await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;

    // The connector dies, then Hermes is killed and comes back later.
    h.orch.abort_drivers();
    h.clock.advance(30);
    h.hermes.kill_restart(1);
    h.hermes.set_auto_reply(true);
    let home = HermesHome::open(h.dir.path(), "batonly-shared").unwrap();
    h.adapter = new_adapter(&home, &h.clock, &h.hermes);
    h.orch = orchestrator(&h.db, &h.adapter, &h.clock);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    let t = h.task(&id);
    assert_eq!(reason(&t), "interrupted");
    // The new gateway process fenced the lost turn `unknown`, pausing its
    // conversation: nothing runs it unless B's operator discards it (#214,
    // as with the paused notice).
    assert_eq!(t.meta["runtime_may_continue"], json!(false), "{:?}", t.meta);
}

/// #39 S7, as seen live: a task is WORKING when the connector and the
/// gateway are killed (`SIGKILL`). Hermes pauses that conversation; the connector's
/// own resubmission must run in a fresh one, and complete with a real
/// answer, not Hermes's paused notice.
#[tokio::test]
async fn an_automatic_resubmission_after_a_crash_runs_in_a_fresh_conversation() {
    let mut h = harness_with(true).await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;
    let lost_ctx = h.hermes_ctx(&id);

    h.crash_both();
    h.hermes.set_auto_reply(true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    assert_eq!(h.hermes.paused(), vec![lost_ctx.clone()]);
    let old = h.task(&id);
    assert_eq!(reason(&old), "interrupted");
    assert_eq!(old.meta["runtime_may_continue"], json!(false));
    let next = old
        .resubmitted_as
        .clone()
        .expect("resubmitted by the connector");

    let t = h.until(&next, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_eq!(t.attempt, 2);
    let all = h.result(&next);
    // (After the connector's line naming the skill A chose, #427.)
    assert!(
        all.contains("fake-llm ok:") && all.contains("long job"),
        "{all}"
    );
    assert!(!all.contains("paused"), "{all}");
    // A's context is the same; the runtime context and Hermes's are fresh.
    assert_eq!(t.context_id, old.context_id);
    assert_ne!(t.runtime.context_id, old.runtime.context_id);
    assert_ne!(h.hermes_ctx(&next), lost_ctx);
    assert!(h.hermes.tasks().iter().all(|x| x.ctx != lost_ctx));

    // A's next task in the same context also avoids the paused one.
    let later = h.send("and another thing").await;
    let t = h.until(&later, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_eq!(t.runtime.context_id, h.task(&next).runtime.context_id);
    assert!(
        h.result(&later).contains("fake-llm ok:") && h.result(&later).contains("and another thing")
    );
}

/// The same crash with A's user deciding: A's resubmission, and A's next
/// task in that context, both run for real.
#[tokio::test]
async fn as_resubmission_after_a_crash_runs_in_a_fresh_conversation() {
    let mut h = harness().await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;
    let lost_ctx = h.hermes_ctx(&id);

    h.crash_both();
    h.hermes.set_auto_reply(true);
    h.orch.reconcile_on_start().await.unwrap();
    let old = h.task(&id);
    assert_eq!(
        (old.state, reason(&old)),
        (TaskState::Failed, "interrupted")
    );
    assert_eq!(old.meta["resubmittable"], json!(true));
    assert!(old.resubmitted_as.is_none());
    // The FAILED's commit already moved A's context to a fresh runtime
    // context: nothing is left to do between it and the next message.
    let now = h
        .orch
        .store()
        .runtime_context(&old.grant_id, &old.context_id, || "unused".into())
        .unwrap();
    assert_ne!(now, old.runtime.context_id);
    assert_ne!(now, "unused");

    let next = h.send_with("long job", json!({"resubmit_of": id})).await;
    let t = h.until(&next, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_eq!(t.resubmit_of.as_deref(), Some(id.as_str()));
    assert!(h.result(&next).contains("fake-llm ok:") && h.result(&next).contains("long job"));
    assert_ne!(h.hermes_ctx(&next), lost_ctx);
    assert!(h.hermes.tasks().iter().all(|x| x.ctx != lost_ctx));
}

/// A conversation the connector did not know was paused (its lost turn
/// predates this store, or the store write was lost): the paused notice is
/// an interruption, not a result, and the context moves on, so A's
/// resubmission and the next task complete for real.
#[tokio::test]
async fn hermes_paused_notice_is_an_interruption_and_the_context_moves_on() {
    let h = harness().await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    let ctx = h.hermes_ctx(&first);
    h.hermes.pause_context(&ctx);

    let id = h.send("second").await;
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    assert_eq!(t.meta["resubmittable"], json!(true));
    assert!(
        t.artifacts.is_empty(),
        "the notice came through: {:?}",
        t.artifacts
    );
    assert_eq!(t.meta["runtime_may_continue"], json!(false));
    let detail = t.meta["detail"].as_str().unwrap();
    assert!(detail.contains("paused"), "{detail}");
    let all = serde_json::to_string(&t).unwrap();
    assert!(!all.contains(PAUSED_NOTICE), "{all}");
    assert_eq!(
        h.hermes_ctx(&id),
        ctx,
        "it did reach the paused conversation"
    );

    let next = h.send_with("second", json!({"resubmit_of": id})).await;
    let t = h.until(&next, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert!(h.result(&next).contains("fake-llm ok:") && h.result(&next).contains("second"));
    assert_ne!(h.hermes_ctx(&next), ctx);
    // Hermes answers nothing more in the paused one; nothing goes there.
    let third = h.send("third").await;
    let t = h.until(&third, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_ne!(h.hermes_ctx(&third), ctx);
}

/// Hermes's "saved and will be answered" notice (a gateway restarting, or
/// busy with the conversation): no answer now, but the turn runs later with
/// nobody waiting. Interrupted with `runtime_may_continue: true`, so the
/// connector never resubmits it by itself.
#[tokio::test]
async fn a_deferred_notice_is_an_interruption_that_may_continue() {
    let h = harness_with(true).await;
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("later").await;
    h.until(&id, |t| t.runtime.handle.is_some()).await;
    let rt = h.task(&id).runtime.handle.unwrap().task_id;
    h.hermes.finish(
        &rt,
        "\u{23f3} Hermes is restarting \u{2014} your message is saved and will be answered when it is back.",
    );
    let t = h.until(&id, |t| t.state.is_terminal()).await;
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    assert_eq!(t.meta["runtime_may_continue"], json!(true), "{:?}", t.meta);
    assert_eq!(t.artifacts, []);
    assert!(
        t.resubmitted_as.is_none(),
        "resubmitted although it may still run"
    );
}

/// A long turn running in Hermes, and its Hermes task ID.
async fn long_turn(h: &H) -> (String, String) {
    h.hermes.set_auto_reply(true);
    let first = h.send("first").await;
    h.until(&first, |t| t.state.is_terminal()).await;
    h.hermes.set_auto_reply(false);
    let id = h.send("long job").await;
    let t = h.until(&id, |t| t.runtime.handle.is_some()).await;
    (id, t.runtime.handle.unwrap().task_id)
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn cancel_stops_the_hermes_turn_and_says_so() {
    let h = harness().await;
    let (id, task) = long_turn(&h).await;
    let t = h
        .orch
        .cancel_task(&id, TaskReason::CanceledByRequester)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(t.meta["runtime_stopped"], json!(true), "{:?}", t.meta);
    assert_eq!(t.meta["runtime_may_continue"], json!(false));
    assert!(h.hermes.turn_stopped(&task));
}

#[cfg(unix)] // the stop needs the gateway's Unix control socket
#[tokio::test]
async fn revocation_stops_the_hermes_turn() {
    let h = harness().await;
    let (id, task) = long_turn(&h).await;
    h.orch
        .revoke_grant(&common::grant().grant_id, "stop", &common::key_b())
        .await
        .unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(reason(&t), "grant_revoked");
    assert_eq!(t.meta["runtime_stopped"], json!(true), "{:?}", t.meta);
    assert_eq!(t.meta["runtime_may_continue"], json!(false));
    assert!(h.hermes.turn_stopped(&task));
}

#[tokio::test]
async fn a_refused_hermes_stop_reports_the_turn_may_continue() {
    let h = harness().await;
    h.hermes.set_stop_mode(fake::StopMode::Refuses);
    let (id, task) = long_turn(&h).await;
    let t = h
        .orch
        .cancel_task(&id, TaskReason::CanceledByRequester)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t.meta["runtime_stopped"], json!(false));
    assert_eq!(t.meta["runtime_may_continue"], json!(true));
    assert!(!h.hermes.turn_stopped(&task));
}

/// #449: a second task in a conversation whose turn is still running waits
/// `SUBMITTED` (Hermes would interrupt the running turn, or defer it), then
/// runs once the first ends; both complete with their own reply.
#[tokio::test]
async fn a_second_task_in_a_busy_conversation_waits_for_the_first() {
    let h = harness().await;
    let (first, rt) = long_turn(&h).await;
    let second = h.send("second").await;
    for _ in 0..20 {
        h.orch.tick().await.unwrap();
        let t = h.task(&second);
        assert_eq!(t.state, TaskState::Submitted);
        assert!(t.runtime.handle.is_none());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.hermes.set_auto_reply(true);
    h.hermes.finish(&rt, "first done");
    let t = h.until(&first, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert!(h.result(&first).contains("first done"));
    let t = h.until(&second, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    // (After the connector's line naming the skill A chose, #427.)
    assert!(h.result(&second).contains("fake-llm ok:") && h.result(&second).contains("second"));
    assert_eq!(h.hermes_ctx(&second), h.hermes_ctx(&first));
}

/// #449 H2: a task waiting behind a turn Hermes then loses in a crash does
/// not go to the paused conversation: it follows A's context to the runtime
/// context a new task would get (approval status included), marked
/// `context_restarted`, and completes there.
#[tokio::test]
async fn a_task_waiting_behind_a_lost_turn_follows_to_a_fresh_conversation() {
    let mut h = harness().await;
    let (id, _) = long_turn(&h).await;
    let lost_ctx = h.hermes_ctx(&id);
    let old_runtime_ctx = h.task(&id).runtime.context_id;
    let second = h.send("second").await;
    h.orch.tick().await.unwrap();
    let t = h.task(&second);
    assert_eq!(t.state, TaskState::Submitted);
    assert_eq!(t.runtime.context_id, old_runtime_ctx);

    h.crash_both();
    h.hermes.set_auto_reply(true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    let t = h.until(&second, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_ne!(t.runtime.context_id, old_runtime_ctx);
    assert!(t.context_restarted);
    assert_eq!(t.meta["context_restarted"], json!(true));
    assert_ne!(h.hermes_ctx(&second), lost_ctx);
    // (After the connector's line naming the skill A chose, #427.)
    assert!(h.result(&second).contains("fake-llm ok:") && h.result(&second).contains("second"));
}
