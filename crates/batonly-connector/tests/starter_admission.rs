//! 12q: starter tasks through the orchestrator, over a real store and a
//! fake Mode 2 proxy that can start a starter session: admission, the unit
//! in the insert transaction, the session start (only through
//! `start_starter`), settlement at the live final record, and what A sees.
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]
// Tests open the connector's SQLite files directly; product code goes
// through `sqlite_open` (the crate's `clippy.toml`, #1337).
#![allow(clippy::disallowed_methods)]

mod common;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::ManualClock;
use batonly_connector::orchestrator::{
    AutoResubmit, Config, Deps, Mode2Proxy, Orchestrator, ProxyStart,
};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::policy::ApprovalOutcome;
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::store::{StarterUnit, TaskRecord, TaskStore, UnitState};
use batonly_core::a2a::{A2aRequest, Credential, JsonRpcResponse, TaskState};
use batonly_core::grant::{AgentStarter, Caps};
use batonly_core::types::{Mode, Timestamp};
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";
const DAY: &str = "2026-12-01";
const CAP: u64 = 250_000_000_000;

/// A proxy that can run starter sessions, and records how it was asked.
struct StarterProxy {
    /// Calls to the ordinary `start` (must stay 0 for a starter task).
    starts: Mutex<Vec<String>>,
    starter_starts: Mutex<Vec<String>>,
    /// What `start_starter` answers.
    answer: Mutex<ProxyStart>,
    /// The final cost the live session reports.
    cost: Mutex<String>,
    started: Mutex<HashSet<String>>,
    /// The store, to see what the orchestrator committed before it asked.
    db: PathBuf,
    /// For each `start_starter`: whether the unit already carried the
    /// session marker.
    marker_seen: Mutex<Vec<bool>>,
    /// Whether the proxy holds a session for a task that is not a starter
    /// task (false: a process that did not open it, after a restart).
    alive: AtomicBool,
    /// What a starter session recorded as it ended.
    evidence: Mutex<batonly_connector::orchestrator::SessionEvidence>,
}

impl StarterProxy {
    fn new(db: PathBuf) -> Self {
        Self {
            db,
            marker_seen: Mutex::default(),
            alive: AtomicBool::new(true),
            evidence: Mutex::default(),
            starts: Mutex::default(),
            starter_starts: Mutex::default(),
            answer: Mutex::new(ProxyStart::Created),
            cost: Mutex::new("0.01".to_owned()),
            started: Mutex::default(),
        }
    }

    fn record(&self, task_id: &str) -> Option<Value> {
        if !self.started.lock().unwrap().contains(task_id) {
            return None;
        }
        Some(json!({"v": 1, "seq": 1, "final": true, "turns": 1,
                    "model": {"cost_usd": *self.cost.lock().unwrap(), "cost_source": "provider_reported"}}))
    }
}

#[async_trait]
impl Mode2Proxy for StarterProxy {
    async fn register(&self, _: &str, _: &Credential, _: &Caps) -> Option<String> {
        None
    }
    async fn stop(&self, _: &str) {}
    async fn start(&self, task: &TaskRecord, _: Timestamp) -> ProxyStart {
        self.starts.lock().unwrap().push(task.task_id.clone());
        ProxyStart::Created
    }
    async fn start_starter(&self, task: &TaskRecord, _: Timestamp) -> ProxyStart {
        let marked = TaskStore::open(&self.db)
            .unwrap()
            .starter_unit(&task.task_id)
            .unwrap()
            .is_some_and(|u| u.opened_at.is_some());
        self.marker_seen.lock().unwrap().push(marked);
        self.starter_starts
            .lock()
            .unwrap()
            .push(task.task_id.clone());
        let a = self.answer.lock().unwrap().clone();
        if a == ProxyStart::Created {
            self.started.lock().unwrap().insert(task.task_id.clone());
        }
        a
    }
    fn session_alive(&self, _: &str) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
    fn session_evidence(&self, _: &str) -> batonly_connector::orchestrator::SessionEvidence {
        *self.evidence.lock().unwrap()
    }
    async fn stop_with_record(&self, task_id: &str) -> Option<Value> {
        self.record(task_id)
    }
    async fn complete_with_record(&self, task_id: &str) -> Option<Value> {
        self.record(task_id)
    }
}

struct H {
    orch: Orchestrator,
    outbox: Arc<MemoryOutbox>,
    proxy: Arc<StarterProxy>,
    fake: FakeAdapter,
    clock: ManualClock,
    db: PathBuf,
    cfg: Config,
    unverified: Arc<AtomicBool>,
    /// B's setup lists the agent (false: it was removed from the setup).
    agent_offered: bool,
    _dir: tempfile::TempDir,
}

/// Which agent the test grant shares.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Agent {
    /// A-paid (Mode 2 only) with `starter` 3 tasks of $0.25.
    Starter,
    /// Modes 1 and 2 (the example grant) with a `starter` field that does
    /// not apply (the agent allows Mode 1).
    Mode1WithStarterField,
}

fn build(h: &H, proxy: Arc<dyn Mode2Proxy>, mode1_offered: bool) -> Orchestrator {
    build_with(h, proxy, mode1_offered, Arc::new(MemoryBlobStore::new()))
}

fn build_with(
    h: &H,
    proxy: Arc<dyn Mode2Proxy>,
    mode1_offered: bool,
    blobs: Arc<dyn batonly_connector::blob::BlobStore>,
) -> Orchestrator {
    let mut offer = common::offer();
    offer.loaded.insert("web-research".to_owned());
    if !mode1_offered {
        offer.modes.remove(&Mode::BHosts);
    }
    let mut offers = HashMap::new();
    if h.agent_offered {
        offers.insert("research".to_owned(), offer);
    }
    let flag = Arc::clone(&h.unverified);
    Orchestrator::new(Deps {
        store: TaskStore::open(&h.db).unwrap(),
        adapter: Arc::new(h.fake.clone()),
        outbox: h.outbox.clone(),
        blobs,
        proxy,
        hook: Arc::new(AutoResubmit),
        clock: Arc::new(h.clock.clone()),
        offers,
        config: h.cfg.clone(),
        unverified: Arc::new(move |_: &batonly_core::types::DeviceId| flag.load(Ordering::SeqCst)),
    })
}

fn harness(configured: bool) -> H {
    harness_for(configured, Agent::Starter)
}

fn harness_for(configured: bool, agent: Agent) -> H {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("tasks.db");
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    let cfg = Config {
        ready_wait: Duration::from_secs(2),
        ready_poll: Duration::from_millis(1),
        cancel_timeout: Duration::from_secs(1),
        starter_configured: configured,
        ..Config::default()
    };
    let proxy = Arc::new(StarterProxy::new(db.clone()));
    let mut h = H {
        // Replaced below, once the parts it is built from exist.
        orch: Orchestrator::new(Deps {
            store: TaskStore::open(&db).unwrap(),
            adapter: Arc::new(fake.clone()),
            outbox: Arc::new(MemoryOutbox::new()),
            blobs: Arc::new(MemoryBlobStore::new()),
            proxy: proxy.clone(),
            hook: Arc::new(AutoResubmit),
            clock: Arc::new(clock.clone()),
            offers: HashMap::new(),
            config: cfg.clone(),
            unverified: Arc::new(|_: &batonly_core::types::DeviceId| false),
        }),
        outbox: Arc::new(MemoryOutbox::new()),
        proxy,
        fake,
        clock,
        db,
        cfg,
        unverified: Arc::new(AtomicBool::new(false)),
        agent_offered: true,
        _dir: dir,
    };
    h.orch = build(&h, h.proxy.clone(), true);
    let mut g = common::grant();
    let a = &mut g.agents[0];
    if agent == Agent::Starter {
        a.modes = vec![Mode::APaysTokens];
        a.default_mode = Mode::APaysTokens;
    }
    *a = a.clone().with_starter(Some(AgentStarter {
        tasks: 3,
        spend_usd: "0.25".parse().unwrap(),
    }));
    // The connector restarts its tasks at most once, so an automatic
    // resubmission would be allowed for any other task.
    g.restart.auto_resubmit_max = 1;
    g.concurrent_tasks = 10;
    h.orch.store().put_grant(&g).unwrap();
    h
}

fn uuid() -> String {
    batonly_connector::ids::new_id()
}

fn msg() -> Value {
    json!({"messageId": uuid(), "contextId": "019a7a3e-5c00-7000-8000-0000000000c1",
           "role": "ROLE_USER", "parts": [{"text": "Summarise this"}]})
}

fn starter_task(skill: &str) -> Value {
    json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
           "agent_id": "research", "skill_id": skill, "mode": 1})
}

impl H {
    fn clock_ms(&self) -> i64 {
        batonly_connector::clock::Clock::now(&self.clock).unix_millis()
    }

    /// The connector process dies and starts again over the same store and
    /// runtime, with `proxy` as its Mode 2 proxy.
    fn restart(&mut self, proxy: Arc<dyn Mode2Proxy>, mode1_offered: bool) {
        self.orch.abort_drivers();
        self.orch = build(self, proxy, mode1_offered);
    }

    async fn send(&self, task: Value) -> JsonRpcResponse {
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                    "params": {"message": msg(), "configuration": {"acceptedOutputModes": ["text/plain"]}}},
            "task": task
        }))
        .unwrap();
        self.orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await
    }

    async fn run(&self, skill: &str) -> TaskRecord {
        let r = self.send(starter_task(skill)).await;
        let id = task_id(&r);
        self.wait_for(&id, |t| t.state.is_terminal()).await
    }

    fn task(&self, id: &str) -> TaskRecord {
        self.orch.store().task(id).unwrap().unwrap()
    }

    async fn wait_for(&self, id: &str, pred: impl Fn(&TaskRecord) -> bool) -> TaskRecord {
        for _ in 0..3000 {
            let t = self.task(id);
            if pred(&t) {
                self.orch.join_drivers().await;
                return self.task(id);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("task {id} stuck in {:?}", self.task(id).state);
    }

    fn requester_id(&self) -> Option<batonly_connector::instances::ids::RequesterId> {
        self.orch
            .store()
            .requester_for_device(&common::requester())
            .unwrap()
    }

    fn unit(&self, id: &str) -> StarterUnit {
        self.orch.store().starter_unit(id).unwrap().unwrap()
    }
}

fn task_id(r: &JsonRpcResponse) -> String {
    r.result.as_ref().unwrap()["task"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no task in {r:?}"))
        .to_owned()
}

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[tokio::test]
async fn without_the_starter_key_bound_a_candidate_is_unavailable_and_reserves_nothing() {
    let h = harness(false);
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "starter_unavailable");
    assert!(t.starter.is_none());
    assert!(h.orch.store().starter_unit(&t.task_id).unwrap().is_none());
    // No requester was minted for a sender that was refused.
    assert!(h.requester_id().is_none());
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().reserved_pico, 0);
    assert!(h.proxy.starter_starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_starter_task_runs_on_a_starter_session_and_settles_at_the_live_record() {
    let h = harness(true);
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    // Only the starter start; never the ordinary one (G-a).
    assert!(h.proxy.starts.lock().unwrap().is_empty());
    assert_eq!(
        *h.proxy.starter_starts.lock().unwrap(),
        std::slice::from_ref(&t.task_id)
    );
    // The spend cap is the agent's starter spend, not the grant's $2.00.
    assert_eq!(t.caps.spend_usd.as_ref().unwrap().to_string(), "0.25");
    let s = t.starter.as_ref().expect("a starter block");
    assert_eq!((s.used, s.of), (1, 3));
    // The record is the live session's: the unit settles at its cost (0.01),
    // not at the cap, and the day was charged the same.
    let rq = h.requester_id().expect("minted at the admission");
    let u = h.unit(&t.task_id);
    assert_eq!(
        (u.state, u.spent_pico),
        (UnitState::Settled, Some(10_000_000_000))
    );
    assert_eq!(u.requester_id, rq.to_string());
    assert!(!u.refund_barred);
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert_eq!((l.counted, l.reserved), (1, 0));
    let day = h.orch.store().starter_day(&s.day).unwrap();
    assert_eq!((day.spent_pico, day.reserved_pico), (10_000_000_000, 0));
    // What A sees: `starter {used, of}` from the first event, and nothing of
    // B's budget, key, requester or cap.
    let sent = serde_json::to_string(&h.outbox.sent()).unwrap();
    assert!(sent.contains("\"starter\":{\"of\":3,\"used\":1}"), "{sent}");
    for secret in [
        rq.as_str(),
        "daily_budget",
        "requester_id",
        "cap_usd",
        "live_final_seq",
    ] {
        assert!(!sent.contains(secret), "{secret} reached A");
    }
    assert_eq!(t.meta["starter"], json!({"used": 1, "of": 3}));
}

#[tokio::test]
async fn a_proxy_that_cannot_start_a_starter_session_never_runs_the_task() {
    let h = harness(true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Refused("no key".into());
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "runtime_unavailable");
    // `start` was never the way in, and the runtime never saw the task.
    assert!(h.proxy.starts.lock().unwrap().is_empty());
    assert!(t.runtime.handle.is_none() && !t.runtime.submit_started);
    // No session was opened (no marker), so the unit is given back.
    let u = h.unit(&t.task_id);
    assert_eq!(u.state, UnitState::Released);
    let rq = h.requester_id().unwrap();
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert_eq!((l.counted, l.reserved), (0, 0));
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().reserved_pico, 0);
}

#[tokio::test]
async fn the_default_proxy_refuses_a_starter_session() {
    // A proxy that does not know starter tasks: `start` would say Created.
    struct Plain;
    #[async_trait]
    impl Mode2Proxy for Plain {
        fn session_alive(&self, _: &str) -> bool {
            true
        }
        async fn register(&self, _: &str, _: &Credential, _: &Caps) -> Option<String> {
            None
        }
        async fn stop(&self, _: &str) {}
    }
    let p = Plain;
    let record = {
        let h = harness(true);
        let r = h.send(starter_task("summarise")).await;
        h.task(&task_id(&r))
    };
    assert!(matches!(
        p.start_starter(&record, Timestamp::now()).await,
        ProxyStart::Refused(_)
    ));
    // While the default `start` would have run it with no session.
    assert_eq!(
        p.start(&record, Timestamp::now()).await,
        ProxyStart::Created
    );
}

#[tokio::test]
async fn the_allowance_runs_out_after_its_units_and_a_refusal_reserves_nothing() {
    let h = harness(true);
    for i in 0..3 {
        let t = h.run("summarise").await;
        assert_eq!(t.state, TaskState::Completed, "{i}");
        assert_eq!(t.starter.as_ref().unwrap().used, i + 1);
    }
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "starter_used_up");
    assert!(h.orch.store().starter_unit(&t.task_id).unwrap().is_none());
    let rq = h.requester_id().unwrap();
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert_eq!((l.counted, l.reserved), (3, 0));
    // A rejection is not resubmittable and carries no starter block.
    assert!(t.starter.is_none());
}

#[tokio::test]
async fn a_credential_on_a_starter_candidate_is_invalid_params_and_makes_no_task() {
    let h = harness(true);
    let mut task = starter_task("summarise");
    task["credential"] = json!({"credential_id": "019a7a3e-5c00-7000-8000-0000000000e1",
        "provider": "openrouter", "format": "openai-chat-completions",
        "base_url": "https://openrouter.ai/api/v1", "api_key": "sk-or-v1-TEST-KEY",
        "limit_usd": "0.50", "expires_at": "2026-12-02T00:00:00Z"});
    let r = h.send(task).await;
    let e = r.error.expect("an error");
    assert_eq!(e.code, -32602);
    assert!(
        h.orch
            .store()
            .list_tasks(&common::requester(), None, None, 10)
            .unwrap()
            .is_empty()
    );
    assert!(h.requester_id().is_none());
    assert!(
        !serde_json::to_string(&h.outbox.sent())
            .unwrap()
            .contains("TEST-KEY")
    );
}

#[tokio::test]
async fn an_ask_skill_holds_one_unit_through_the_approval() {
    let h = harness(true);
    let r = h.send(starter_task("send-email")).await;
    let id = task_id(&r);
    assert_eq!(h.task(&id).state, TaskState::AuthRequired);
    // The approval view says who pays (spec § 3.2): one of B's free tasks.
    let view = batonly_connector::daemon::pending_approval(&h.task(&id), &[]);
    let pays = view.starter.expect("the view names who pays");
    assert_eq!((pays.used, pays.of), (1, 3));
    assert_eq!(
        pays.line(Some("Dana")),
        "You pay: free task 1 of 3 for Dana, up to $0.25"
    );
    let rq = h.requester_id().unwrap();
    // Reserved with the task; the approval wait reserves nothing more.
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert_eq!((l.counted, l.reserved), (0, 1));
    assert_eq!(h.unit(&id).state, UnitState::Reserved);
    h.orch
        .approve(&id, ApprovalOutcome::Approved)
        .await
        .unwrap();
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert_eq!((l.counted, l.reserved), (1, 0));
    assert_eq!(
        h.orch
            .store()
            .starter_units_of(&rq, "research")
            .unwrap()
            .len(),
        1
    );
    assert_eq!(h.proxy.starter_starts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn b_declining_releases_the_unit() {
    let h = harness(true);
    let id = task_id(&h.send(starter_task("send-email")).await);
    h.orch.approve(&id, ApprovalOutcome::Denied).await.unwrap();
    let t = h.task(&id);
    assert_eq!(
        (t.state, reason(&t)),
        (TaskState::Rejected, "approval_denied")
    );
    assert_eq!(h.unit(&id).state, UnitState::Released);
    let rq = h.requester_id().unwrap();
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert_eq!((l.counted, l.reserved), (0, 0));
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().reserved_pico, 0);
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().spent_pico, 0);
    let _ = CAP;
}

#[tokio::test]
async fn a_starter_record_whose_grant_dropped_starter_ends_before_working_and_is_released() {
    let h = harness(true);
    let id = task_id(&h.send(starter_task("send-email")).await);
    assert_eq!(h.unit(&id).state, UnitState::Reserved);
    // B re-issues the agent without `starter` while the task waits.
    let mut g = common::grant();
    g.revision = 4;
    let a = &mut g.agents[0];
    a.modes = vec![Mode::APaysTokens];
    a.default_mode = Mode::APaysTokens;
    assert!(h.orch.store().put_grant(&g).unwrap());
    h.orch
        .approve(&id, ApprovalOutcome::Approved)
        .await
        .unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "starter_unavailable");
    // No session was opened (no marker): the unit is given back, and the
    // task never reached a proxy.
    assert_eq!(h.unit(&id).state, UnitState::Released);
    assert!(h.proxy.starter_starts.lock().unwrap().is_empty());
    assert!(h.proxy.starts.lock().unwrap().is_empty());
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().reserved_pico, 0);
}

/// The proxy a connector without Mode 2 has: it answers every start with
/// the trait defaults.
fn no_proxy() -> Arc<dyn Mode2Proxy> {
    Arc::new(batonly_connector::orchestrator::NoProxy)
}

/// Run a starter task to `WORKING` on a runtime that never finishes it.
async fn running_starter_task(h: &H) -> String {
    h.fake.script(Behaviour::Block);
    let id = task_id(&h.send(starter_task("summarise")).await);
    // Not `wait_for`: the driver of a task that never ends is not joined.
    for _ in 0..3000 {
        let t = h.task(&id);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("the task never ran: {:?}", h.task(&id).state)
}

#[tokio::test]
async fn a_proxy_that_answers_created_finds_the_session_marker_already_set() {
    let h = harness(true);
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Completed);
    assert_eq!(*h.proxy.marker_seen.lock().unwrap(), [true]);
    // And it stays: the unit was counted with a session opened.
    assert!(h.unit(&t.task_id).opened_at.is_some());
}

#[tokio::test]
async fn a_start_that_creates_no_session_clears_the_marker_and_the_task_waits() {
    let h = harness(true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let id = task_id(&h.send(starter_task("summarise")).await);
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Submitted);
    let u = h.unit(&id);
    assert_eq!((u.state, u.opened_at), (UnitState::Reserved, None));
    // A later start finds it clean and may mark again.
    *h.proxy.answer.lock().unwrap() = ProxyStart::Created;
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed);
    assert_eq!(*h.proxy.marker_seen.lock().unwrap(), [true, true]);
}

#[tokio::test]
async fn a_unit_already_marked_or_counted_never_gets_a_second_session() {
    let h = harness(true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let id = task_id(&h.send(starter_task("summarise")).await);
    // A session may exist (the marker was left set): the task is not
    // started again, and its unit is counted and barred, never released.
    let _ = h
        .orch
        .store()
        .starter_mark_opened(&id, Timestamp::now())
        .unwrap();
    *h.proxy.answer.lock().unwrap() = ProxyStart::Created;
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "runtime_unavailable");
    let u = h.unit(&id);
    assert!(u.refund_barred, "{u:?}");
    assert_ne!(u.state, UnitState::Released);
    assert_eq!(h.proxy.starter_starts.lock().unwrap().len(), 1);
}

/// A starter task found running at a restart is never resumed through the
/// trait's default `resume` (which is `start`, whose default is `Created`):
/// its runtime task is stopped and it ends `interrupted`, counted and
/// barred; and no automatic resubmission follows.
async fn a_running_starter_task_is_not_reattached(restart_on_no_proxy: bool) {
    let mut h = harness(true);
    let id = running_starter_task(&h).await;
    assert!(!h.unit(&id).refund_barred);
    assert_eq!(h.unit(&id).state, UnitState::Counted);
    let fresh = Arc::new(StarterProxy::new(h.db.clone()));
    let proxy: Arc<dyn Mode2Proxy> = if restart_on_no_proxy {
        no_proxy()
    } else {
        fresh.clone()
    };
    h.restart(proxy, true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    assert!(report.reattached.is_empty());
    // The runtime's task was stopped, not left running.
    assert_eq!(h.fake.cancel_calls().len(), 1);
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "interrupted");
    // Neither `start` nor `resume` (default: `start`) was ever called.
    assert!(fresh.starts.lock().unwrap().is_empty());
    assert!(fresh.starter_starts.lock().unwrap().is_empty());
    // Counted, barred, never released or refunded.
    let u = h.unit(&id);
    assert_eq!(u.state, UnitState::Counted);
    assert!(u.refund_barred);
    // No automatic resubmission of a starter task, though the grant allows
    // one; the old task stays resubmittable for A.
    let all = h
        .orch
        .store()
        .list_tasks(&common::requester(), None, None, 10)
        .unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(t.meta["resubmittable"], true);
    assert!(t.resubmitted_as.is_none());
}

#[tokio::test]
async fn a_running_starter_task_is_not_reattached_on_a_proxy_with_default_resume() {
    a_running_starter_task_is_not_reattached(false).await;
}

#[tokio::test]
async fn a_running_starter_task_is_not_reattached_on_no_proxy() {
    a_running_starter_task_is_not_reattached(true).await;
}

#[tokio::test]
async fn the_start_repairs_the_ledger_before_anything_runs() {
    // A counted unit of a WORKING task, found at start, is barred whatever
    // the runtime then says of the task.
    let mut h = harness(true);
    let id = running_starter_task(&h).await;
    assert!(!h.unit(&id).refund_barred);
    h.restart(h.proxy.clone(), true);
    h.orch.reconcile_on_start().await.unwrap();
    assert!(h.unit(&id).refund_barred);
}

#[tokio::test]
async fn a_plain_mode_1_record_the_connector_no_longer_offers_fails_closed() {
    let mut h = harness_for(true, Agent::Mode1WithStarterField);
    // The runtime warms up, so the Mode 1 task stays SUBMITTED.
    h.fake.restart(1_000);
    let id = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&id).state, TaskState::Submitted);
    assert!(h.task(&id).starter.is_none());
    // The connector now offers Mode 2 only (a record stored before the
    // change): it is not metered, and must not run on the shared profile.
    h.restart(h.proxy.clone(), false);
    h.fake.restart(0);
    h.clock.advance(120);
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "runtime_unavailable");
    assert!(h.fake.submissions().is_empty());
}

/// 12Q-A-15 (decided): a plain Mode 1 task that still runs at a restart
/// the connector no longer offers it in is stopped like the same record at
/// its start, not reattached outside the handover hold.
#[tokio::test]
async fn a_running_plain_mode_1_task_the_connector_no_longer_offers_is_stopped_at_a_restart() {
    let mut h = harness_for(true, Agent::Mode1WithStarterField);
    h.fake.script(Behaviour::Block);
    let id = task_id(&h.send(starter_task("summarise")).await);
    for _ in 0..3000 {
        let t = h.task(&id);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(h.task(&id).state, TaskState::Working);
    h.restart(h.proxy.clone(), false);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    assert!(report.reattached.is_empty());
    assert_eq!(h.fake.cancel_calls().len(), 1);
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    // Still offered: it is reattached as ever.
    let mut h = harness_for(true, Agent::Mode1WithStarterField);
    h.fake.script(Behaviour::Block);
    let id = task_id(&h.send(starter_task("summarise")).await);
    for _ in 0..3000 {
        let t = h.task(&id);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    h.restart(h.proxy.clone(), true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.reattached, std::slice::from_ref(&id));
}

#[tokio::test]
async fn a_real_mode_1_task_on_an_agent_that_allows_mode_1_runs_as_ever() {
    // The agent allows Mode 1 and carries a `starter` field, which does not
    // apply: no unit, no requester, no starter metadata, an ordinary run.
    let h = harness_for(true, Agent::Mode1WithStarterField);
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert!(t.starter.is_none());
    assert!(!t.meta.contains_key("starter"));
    assert!(h.orch.store().starter_unit(&t.task_id).unwrap().is_none());
    assert!(h.requester_id().is_none());
    assert!(h.proxy.starter_starts.lock().unwrap().is_empty());
    assert!(
        !serde_json::to_string(&h.outbox.sent())
            .unwrap()
            .contains("\"starter\"")
    );
}

#[tokio::test]
async fn an_unverified_key_gets_no_requester_and_no_unit() {
    let h = harness(true);
    h.unverified.store(true, Ordering::SeqCst);
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "peer_unverified");
    assert!(t.starter.is_none());
    assert!(h.requester_id().is_none());
    assert!(h.orch.store().starter_unit(&t.task_id).unwrap().is_none());
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().reserved_pico, 0);
}

#[tokio::test]
async fn starter_used_and_of_are_on_get_task_and_absent_on_a_task_without_one() {
    let h = harness(true);
    let t = h.run("summarise").await;
    let got = h
        .orch
        .handle_request(
            &common::requester(),
            Some("env-2"),
            serde_json::from_value(json!({
                "a2a_version": "1.0", "extensions": [EXT],
                "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "GetTask",
                        "params": {"id": t.task_id}}
            }))
            .unwrap(),
        )
        .await;
    let got = got.result.unwrap();
    assert_eq!(got["metadata"][EXT]["starter"], json!({"used": 1, "of": 3}));
    // Nothing else of the block, and none on a task that is not one.
    let dump = got.to_string();
    for secret in ["daily_budget", "requester_id", "cap_usd", "live_final_seq"] {
        assert!(!dump.contains(secret), "{secret}");
    }
    let plain = harness_for(true, Agent::Mode1WithStarterField);
    let p = plain.run("summarise").await;
    let got = plain
        .orch
        .handle_request(
            &common::requester(),
            Some("env-2"),
            serde_json::from_value(json!({
                "a2a_version": "1.0", "extensions": [EXT],
                "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "GetTask",
                        "params": {"id": p.task_id}}
            }))
            .unwrap(),
        )
        .await;
    assert!(
        got.result.unwrap()["metadata"][EXT]
            .get("starter")
            .is_none()
    );
}

#[tokio::test]
async fn parallel_admissions_admit_exactly_the_allowance_and_one_requester() {
    let h = Arc::new(harness(true));
    // Distinct first messages, all at once, with the allowance at 3.
    let mut joins = Vec::new();
    for _ in 0..8 {
        let h = Arc::clone(&h);
        joins.push(tokio::spawn(async move {
            let r = h.send(starter_task("summarise")).await;
            task_id(&r)
        }));
    }
    let mut ids = Vec::new();
    for j in joins {
        ids.push(j.await.unwrap());
    }
    for id in &ids {
        h.wait_for(id, |t| t.state.is_terminal()).await;
    }
    let tasks: Vec<_> = ids.iter().map(|i| h.task(i)).collect();
    let admitted = tasks.iter().filter(|t| t.starter.is_some()).count();
    assert_eq!(
        admitted,
        3,
        "{:?}",
        tasks.iter().map(|t| t.state).collect::<Vec<_>>()
    );
    for t in tasks.iter().filter(|t| t.starter.is_none()) {
        assert_eq!(t.state, TaskState::Rejected);
        assert!(matches!(reason(t), "starter_used_up" | "concurrency_limit"));
    }
    let rq = h.requester_id().unwrap();
    let l = h.orch.store().starter_ledger(&rq, "research").unwrap();
    assert!(l.counted + l.reserved <= 3, "{l:?}");
    // One requester row for the one device, however many raced to make it.
    let n = h.orch.store().requester_devices(&rq).unwrap().len();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn paused_budget_full_and_a_clock_set_back_are_unavailable() {
    // The budget "0" pauses: unavailable, nothing reserved, no requester.
    let mut h = harness(true);
    h.cfg.starter_daily_budget_usd = "0".parse().unwrap();
    h.orch.abort_drivers();
    h.orch = build(&h, h.proxy.clone(), true);
    let t = h.run("summarise").await;
    assert_eq!(
        (t.state, reason(&t)),
        (TaskState::Rejected, "starter_unavailable")
    );
    assert!(h.requester_id().is_none());
    // Room for exactly one task of $0.25: the second is refused by the day.
    h.cfg.starter_daily_budget_usd = "0.25".parse().unwrap();
    h.orch.abort_drivers();
    h.orch = build(&h, h.proxy.clone(), true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let first = task_id(&h.send(starter_task("summarise")).await);
    assert!(h.task(&first).starter.is_some());
    let second = h.run("summarise").await;
    assert_eq!(
        (second.state, reason(&second)),
        (TaskState::Rejected, "starter_unavailable")
    );
    // A clock set back to an earlier day than one already booked.
    h.cfg.starter_daily_budget_usd = "2.00".parse().unwrap();
    h.orch.abort_drivers();
    h.orch = build(&h, h.proxy.clone(), true);
    h.orch.store().starter_note_day("2030-01-01").unwrap();
    let back = h.run("summarise").await;
    assert_eq!(
        (back.state, reason(&back)),
        (TaskState::Rejected, "starter_unavailable")
    );
}

#[tokio::test]
async fn a_cancel_on_arrival_makes_no_unit_and_tells_a_of_none() {
    let h = harness(true);
    let m = msg();
    let mid = m["messageId"].as_str().unwrap().to_owned();
    // A's cancel by messageId arrives before its SendMessage.
    let cancel = h
        .orch
        .handle_request(
            &common::requester(),
            Some("env-0"),
            serde_json::from_value(json!({
                "a2a_version": "1.0", "extensions": [EXT],
                "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "CancelTask",
                        "params": {"id": mid, "byMessageId": true}}
            }))
            .unwrap(),
        )
        .await;
    let _ = cancel;
    let r = h
        .orch
        .handle_request(
            &common::requester(),
            Some("env-1"),
            serde_json::from_value(json!({
                "a2a_version": "1.0", "extensions": [EXT],
                "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                        "params": {"message": m, "configuration": {"acceptedOutputModes": ["text/plain"]}}},
                "task": starter_task("summarise")
            }))
            .unwrap(),
        )
        .await;
    let id = task_id(&r);
    let t = h.task(&id);
    // Whether or not the cancel overtook it, no unit survives a canceled
    // task, and a born-terminal task shows A no `starter`.
    if t.state == TaskState::Canceled && t.runtime.handle.is_none() {
        assert!(t.starter.is_none());
        assert!(h.orch.store().starter_unit(&id).unwrap().is_none());
        assert!(!r.result.unwrap().to_string().contains("\"starter\""));
    }
}

/// A's answer to a question, as a follow-up message to the task.
async fn answer(h: &H, id: &str) -> JsonRpcResponse {
    let mut m = msg();
    m["taskId"] = json!(id);
    let req: A2aRequest = serde_json::from_value(json!({
        "a2a_version": "1.0", "extensions": [EXT],
        "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                "params": {"message": m, "configuration": {"acceptedOutputModes": ["text/plain"]}}}
    }))
    .unwrap();
    h.orch
        .handle_request(&common::requester(), Some("env-3"), req)
        .await
}

/// A starter task that asked A a question (`INPUT_REQUIRED`), with `waiting`
/// B's approval of A's answer when `answer_needs_b`.
async fn waiting_starter_task(h: &H, answer_needs_b: bool) -> String {
    h.fake.script(Behaviour::AskInput {
        after_polls: 0,
        question: "which one?".into(),
    });
    let id = task_id(&h.send(starter_task("summarise")).await);
    for _ in 0..3000 {
        if h.task(&id).state == TaskState::InputRequired {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(h.task(&id).state, TaskState::InputRequired);
    if answer_needs_b {
        // The skill became `ask` since: A's answer waits for B.
        let mut g = common::grant();
        g.revision = 4;
        let a = &mut g.agents[0];
        a.modes = vec![Mode::APaysTokens];
        a.default_mode = Mode::APaysTokens;
        a.skills
            .insert("summarise".into(), batonly_core::grant::SkillPolicy::Ask);
        *a = a.clone().with_starter(Some(AgentStarter {
            tasks: 3,
            spend_usd: "0.25".parse().unwrap(),
        }));
        g.concurrent_tasks = 10;
        assert!(h.orch.store().put_grant(&g).unwrap());
        let r = answer(h, &id).await;
        assert!(r.error.is_none(), "{r:?}");
        let t = h.task(&id);
        assert_eq!(t.state, TaskState::AuthRequired);
        assert!(t.answer_approval);
    }
    id
}

/// A restart proxy: its name, the proxy, and the recording one if any.
type RestartProxy = (&'static str, Arc<dyn Mode2Proxy>, Option<Arc<StarterProxy>>);

fn proxies(h: &H) -> Vec<RestartProxy> {
    let fresh = Arc::new(StarterProxy::new(h.db.clone()));
    vec![
        ("no proxy", no_proxy(), None),
        ("default resume", fresh.clone(), Some(fresh)),
    ]
}

#[tokio::test]
async fn a_starter_task_waiting_for_an_answer_is_interrupted_at_a_restart() {
    for needs_b in [false, true] {
        let h0 = harness(true);
        let fresh_proxies = proxies(&h0);
        drop(h0);
        for (name, proxy, counted) in fresh_proxies {
            let mut h = harness(true);
            let id = waiting_starter_task(&h, needs_b).await;
            let submitted = h.fake.submissions().len();
            assert_eq!(submitted, 1);
            h.restart(proxy, true);
            let report = h.orch.reconcile_on_start().await.unwrap();
            assert_eq!(
                report.interrupted,
                std::slice::from_ref(&id),
                "{name} {needs_b}"
            );
            let t = h.task(&id);
            assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
            // A's answer, or B's approval, reaches nothing.
            if needs_b {
                assert!(
                    h.orch
                        .approve(&id, ApprovalOutcome::Approved)
                        .await
                        .is_err()
                );
            } else {
                assert!(answer(&h, &id).await.error.is_some());
            }
            assert_eq!(h.fake.submissions().len(), submitted, "{name} {needs_b}");
            if let Some(p) = counted {
                assert!(p.starts.lock().unwrap().is_empty());
                assert!(p.starter_starts.lock().unwrap().is_empty());
            }
            let u = h.unit(&id);
            assert_eq!(u.state, UnitState::Counted, "{name} {needs_b}");
            assert!(u.refund_barred, "{name} {needs_b}");
        }
    }
}

/// The second lock: a path that skipped the restart pass (no reconcile) still
/// sends no turn for a starter task this process opened no session for.
#[tokio::test]
async fn an_answer_is_not_sent_for_a_starter_task_with_no_session_in_this_process() {
    for needs_b in [false, true] {
        let mut h = harness(true);
        let id = waiting_starter_task(&h, needs_b).await;
        h.restart(no_proxy(), true);
        if needs_b {
            let _ = h.orch.approve(&id, ApprovalOutcome::Approved).await;
        } else {
            let r = answer(&h, &id).await;
            assert!(r.error.is_none(), "{r:?}");
        }
        let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
        assert_eq!(
            (t.state, reason(&t)),
            (TaskState::Failed, "interrupted"),
            "{needs_b}"
        );
        assert_eq!(h.fake.submissions().len(), 1, "{needs_b}");
        let u = h.unit(&id);
        assert!(u.refund_barred || u.state == UnitState::Counted, "{u:?}");
    }
}

#[tokio::test]
async fn a_plain_mode_1_record_whose_agent_left_the_setup_fails_closed() {
    let mut h = harness_for(true, Agent::Mode1WithStarterField);
    h.fake.restart(1_000);
    let id = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&id).state, TaskState::Submitted);
    h.agent_offered = false;
    h.restart(h.proxy.clone(), true);
    h.fake.restart(0);
    h.clock.advance(120);
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert_eq!(
        (t.state, reason(&t)),
        (TaskState::Failed, "runtime_unavailable")
    );
    assert!(h.fake.submissions().is_empty());
}

#[tokio::test]
async fn the_churn_window_makes_a_candidate_unavailable_until_it_ends() {
    let h = harness(true);
    let first = h.run("summarise").await;
    assert_eq!(first.state, TaskState::Completed);
    // Three refunds in a row, the last just now (set in the store; the
    // refunds themselves are the store's tests).
    let now_ms = h.clock_ms();
    rusqlite::Connection::open(&h.db)
        .unwrap()
        .execute(
            "UPDATE starter_requesters SET refund_streak = 3, last_refund_ended_at = ?1",
            [now_ms],
        )
        .unwrap();
    let blocked = h.run("summarise").await;
    assert_eq!(
        (blocked.state, reason(&blocked)),
        (TaskState::Rejected, "starter_unavailable")
    );
    assert!(blocked.starter.is_none());
    // Ten minutes after the last refunded task ended, it is open again.
    h.clock.advance(601);
    let again = h.run("summarise").await;
    assert_eq!(again.state, TaskState::Completed, "{:?}", again.meta);
}

/// 12Q-A-17 (review): the second lock lets a rightful answer through. A
/// starter task asks, A answers in the same process, and the second turn
/// reaches the runtime; the same for an answer B approves. If the session
/// were never noted, every other test of the lock would still pass.
#[tokio::test]
async fn a_rightful_answer_passes_the_second_lock() {
    for needs_b in [false, true] {
        let h = harness(true);
        let id = waiting_starter_task(&h, needs_b).await;
        assert_eq!(h.fake.submissions().len(), 1);
        h.fake.script(Behaviour::Block);
        if needs_b {
            h.orch
                .approve(&id, ApprovalOutcome::Approved)
                .await
                .unwrap();
        } else {
            let r = answer(&h, &id).await;
            assert!(r.error.is_none(), "{r:?}");
        }
        for _ in 0..3000 {
            if h.fake.submissions().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(h.fake.submissions().len(), 2, "{needs_b}");
        let t = h.task(&id);
        assert_eq!(t.state, TaskState::Working, "{needs_b}");
        // One session, one unit; the ordinary start was never used.
        assert_eq!(h.proxy.starter_starts.lock().unwrap().len(), 1);
        assert!(h.proxy.starts.lock().unwrap().is_empty());
    }
}

/// 12Q-A-16 (review): the ledger is repaired once per process. A second
/// `reconcile_on_start` (the daemon retries a failed start) must not bar a
/// unit whose session this process opened.
#[tokio::test]
async fn the_ledger_is_reconciled_once_per_process() {
    let mut h = harness(true);
    // A first start (nothing to repair) sets the once-per-process mark.
    h.restart(h.proxy.clone(), true);
    h.orch.reconcile_on_start().await.unwrap();
    let id = running_starter_task(&h).await;
    assert!(!h.unit(&id).refund_barred);
    // A repeat of the start: the task is stopped and ends `interrupted`
    // (a starter task is never resumed), but its unit is the one this
    // process opened: not barred by the reconcile, so it settles at the live
    // record's cost, not the cap.
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    let u = h.unit(&id);
    assert!(!u.refund_barred, "{u:?}");
    assert_eq!(u.state, UnitState::Settled, "{u:?}");
    assert_eq!(u.spent_pico, Some(10_000_000_000), "{u:?}");
}

/// 12Q-A-07: the ledger's own recheck refusing at the insert (here an
/// unpair that ended the device's mapping between the admission and the
/// insert) is answered with a REJECTED `starter_unavailable` task, not an
/// internal error that invites a blind retry. Nothing was reserved.
#[tokio::test]
async fn a_ledger_refusal_at_the_insert_is_answered_starter_unavailable() {
    let h = harness(true);
    let c = rusqlite::Connection::open(&h.db).unwrap();
    c.execute_batch(
        "CREATE TRIGGER end_mapping AFTER INSERT ON tasks
         BEGIN UPDATE requester_devices SET until_at = 1 WHERE until_at IS NULL; END;",
    )
    .unwrap();
    let r = h.send(starter_task("summarise")).await;
    assert!(r.error.is_none(), "{r:?}");
    let t = h.task(&task_id(&r));
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "starter_unavailable");
    assert!(t.starter.is_none());
    assert!(h.orch.store().starter_unit(&t.task_id).unwrap().is_none());
    assert_eq!(h.orch.store().starter_day(DAY).unwrap().reserved_pico, 0);
    assert!(h.proxy.starter_starts.lock().unwrap().is_empty());
}

/// A starter task whose runtime fails it with `failure` right away, on a
/// session that cost nothing.
async fn failed_at_zero(h: &H, failure: batonly_connector::runtime::RuntimeFailure) -> TaskRecord {
    "0".clone_into(&mut h.proxy.cost.lock().unwrap());
    h.fake.script(Behaviour::Fail {
        after_polls: 0,
        failure,
    });
    let id = task_id(&h.send(starter_task("summarise")).await);
    h.wait_for(&id, |t| t.state.is_terminal()).await
}

/// 12Q-P-14b: a B-side end at $0 gives the unit back, unless it is traced to
/// the requester's own tasks: another task of theirs ended the same way
/// within `turn_end_grace`, or an earlier attempt of the chain did.
#[tokio::test]
async fn a_rate_limited_end_is_refunded_unless_traced_to_the_requesters_own_tasks() {
    use batonly_connector::runtime::RuntimeFailure;
    let h = harness(true);
    // The first such end: B's runtime, $0, a live final record: refunded.
    let t1 = failed_at_zero(&h, RuntimeFailure::RateLimited).await;
    assert_eq!(
        (t1.state, reason(&t1)),
        (TaskState::Failed, "runtime_rate_limited")
    );
    assert_eq!(h.unit(&t1.task_id).state, UnitState::Refunded);
    // The same end for another task of the requester, in the window: theirs.
    let t2 = failed_at_zero(&h, RuntimeFailure::RateLimited).await;
    assert_eq!(reason(&t2), "runtime_rate_limited");
    let u2 = h.unit(&t2.task_id);
    assert_eq!(u2.state, UnitState::Settled, "{u2:?}");
    assert_eq!(
        u2.fault_class,
        Some(batonly_connector::store::FaultClass::Input)
    );
    // Another reason in the window is not "the same end": refunded again.
    let t3 = failed_at_zero(
        &h,
        RuntimeFailure::Interrupted(batonly_connector::runtime::Interruption::ContextPaused),
    )
    .await;
    assert_eq!(reason(&t3), "interrupted");
    assert_eq!(h.unit(&t3.task_id).state, UnitState::Refunded);
}

#[tokio::test]
async fn a_second_such_end_in_one_resubmission_chain_is_the_requesters() {
    use batonly_connector::runtime::RuntimeFailure;
    let h = harness(true);
    let t1 = failed_at_zero(
        &h,
        RuntimeFailure::Interrupted(batonly_connector::runtime::Interruption::ContextPaused),
    )
    .await;
    assert_eq!(h.unit(&t1.task_id).state, UnitState::Refunded);
    // Long after the window: only the chain can tie the next end to it.
    h.clock.set(common::now().plus_seconds(20 * 60));
    h.fake.script(Behaviour::Fail {
        after_polls: 0,
        failure: RuntimeFailure::Interrupted(
            batonly_connector::runtime::Interruption::ContextPaused,
        ),
    });
    let mut task = starter_task("summarise");
    task["resubmit_of"] = json!(t1.task_id);
    let mut m = msg();
    m["contextId"] = json!(t1.context_id);
    let req: A2aRequest = serde_json::from_value(json!({
        "a2a_version": "1.0", "extensions": [EXT],
        "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                "params": {"message": m, "configuration": {"acceptedOutputModes": ["text/plain"]}}},
        "task": task
    }))
    .unwrap();
    let r = h
        .orch
        .handle_request(&common::requester(), Some("env-9"), req)
        .await;
    assert!(r.error.is_none(), "{r:?}");
    let id = task_id(&r);
    let t2 = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t2.resubmit_of.as_deref(), Some(t1.task_id.as_str()));
    assert_eq!(reason(&t2), "interrupted");
    assert_eq!(h.unit(&id).state, UnitState::Settled, "{:?}", h.unit(&id));
}

/// 12Q-P-14c: a starter task that ended and never got its final usage
/// record settles at the full cap, counted, while the connector runs, once
/// `STARTER_FINAL_WAIT_S` has passed: the tick does it, not only the next
/// start.
#[tokio::test]
async fn the_tick_settles_an_ended_starter_task_with_no_final_record_at_its_cap() {
    let mut h = harness(true);
    let id = running_starter_task(&h).await;
    // A restart on a connector with no Mode 2 proxy: the task is stopped and
    // ends `interrupted`; no session gives a final record.
    h.restart(no_proxy(), true);
    h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(h.task(&id).state, TaskState::Failed);
    assert_eq!(h.unit(&id).state, UnitState::Counted);
    // Not yet overdue.
    h.clock.set(common::now().plus_seconds(60));
    h.orch.tick().await.unwrap();
    assert_eq!(h.unit(&id).state, UnitState::Counted);
    // Overdue: settled at the full cap, no refund.
    let wait = batonly_connector::starter::STARTER_FINAL_WAIT_S;
    h.clock.set(common::now().plus_seconds(wait + 120));
    h.orch.tick().await.unwrap();
    let u = h.unit(&id);
    assert_eq!(u.state, UnitState::Settled, "{u:?}");
    assert_eq!(u.spent_pico, Some(CAP), "{u:?}");
    assert!(u.refund_barred);
}

fn mode2_task() -> Value {
    json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
           "agent_id": "research", "skill_id": "summarise", "mode": 2,
           "caps": {"spend_usd": "0.50", "wall_clock_s": 1800},
           "credential": {"credential_id": "019a7a3e-5c00-7000-8000-0000000000e1",
                          "provider": "openrouter", "format": "openai-chat-completions",
                          "base_url": "https://openrouter.ai/api/v1",
                          "api_key": "sk-or-v1-a-side-key", "limit_usd": "0.50",
                          "expires_at": "2026-12-02T00:00:00Z"}})
}

/// A running starter task canceled on a runtime that cannot be stopped
/// (the stand-in looks like OpenClaw): it ends, but its turn may still run.
async fn ended_but_may_still_run(h: &H) -> String {
    let id = running_starter_task(h).await;
    h.orch
        .cancel_task(&id, batonly_core::protocol::TaskReason::CanceledByRequester)
        .await
        .unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(t.meta["runtime_may_continue"], true);
    id
}

/// G-a (c) and (d): a starter task is held by an earlier task's turn that
/// may still call the model (H1), and holds others the same way, because it
/// is metered whatever the Mode 1 proxy setting is.
#[tokio::test]
async fn a_starter_task_holds_and_is_held_by_a_turn_that_may_still_run() {
    let h = harness(true);
    ended_but_may_still_run(&h).await;
    let starts = h.proxy.starter_starts.lock().unwrap().len();
    // (c) A second starter task stays SUBMITTED.
    let second = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&second).state, TaskState::Submitted);
    // (d) And so does a Mode 2 task: the ended starter task holds it.
    let m2 = task_id(&h.send(mode2_task()).await);
    assert_eq!(h.task(&m2).state, TaskState::Submitted);
    assert_eq!(h.proxy.starter_starts.lock().unwrap().len(), starts);
    assert!(h.proxy.starts.lock().unwrap().is_empty());
    // Past the grace the ended task's context is left, and they go.
    h.clock.set(common::now().plus_seconds(11 * 60));
    h.orch.tick().await.unwrap();
    h.orch.join_drivers().await;
    assert!(h.proxy.starter_starts.lock().unwrap().len() > starts);
}

/// G-a (l), 12Q-P-05: a restart with a running starter task and a
/// `SUBMITTED` task on the same profile deals with the running one first;
/// the queued one then waits for its turn (it may still run) instead of
/// taking the profile first.
#[tokio::test]
async fn a_restart_ends_the_running_starter_task_before_starting_a_queued_one() {
    let mut h = harness(true);
    // The queued task is the older one, so a store-order pass would start it
    // first.
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let queued = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&queued).state, TaskState::Submitted);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Created;
    let running = running_starter_task(&h).await;
    let before = h.proxy.starter_starts.lock().unwrap().len();
    let fresh = Arc::new(StarterProxy::new(h.db.clone()));
    h.restart(fresh.clone(), true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&running));
    let t = h.task(&running);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
    // The queued task was offered its start only after that, and the
    // interrupted turn (it may still run) holds it.
    assert_eq!(report.started, std::slice::from_ref(&queued));
    assert_eq!(h.task(&queued).state, TaskState::Submitted);
    assert!(fresh.starter_starts.lock().unwrap().is_empty());
    assert!(before >= 1);
}

/// H1 counts a starter task still `WORKING` with no session of this
/// process (12Q-P-05): nothing else gets the profile meanwhile.
#[tokio::test]
async fn a_working_starter_task_with_no_session_in_this_process_holds_the_profile() {
    let mut h = harness(true);
    let running = running_starter_task(&h).await;
    // A process that did not open the session: the restart has not ended it
    // yet (the control path is served first).
    let fresh = Arc::new(StarterProxy::new(h.db.clone()));
    h.restart(fresh.clone(), true);
    let second = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&second).state, TaskState::Submitted);
    assert!(fresh.starter_starts.lock().unwrap().is_empty());
    assert_eq!(h.task(&running).state, TaskState::Working);
}

/// 12Q-P-07c, G-c: a typed key-failure event marks B's key failed (in
/// memory, and on the task's own record); a queued starter task then ends
/// `runtime_unavailable` with its unit released and no marker, new
/// candidates are `starter_unavailable`, and `starter_key_resume` clears it.
#[tokio::test]
async fn a_failed_starter_key_stops_queued_starter_tasks_until_b_resumes() {
    let h = harness(true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let queued = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&queued).state, TaskState::Submitted);
    assert!(!h.orch.starter_key_failed());
    h.orch
        .on_proxy_event(
            &queued,
            batonly_connector::orchestrator::ProxyEvent::StarterKeyFailed {
                reason: batonly_core::protocol::TaskReason::KeyRevoked,
                status: 401,
            },
        )
        .await;
    assert!(h.orch.starter_key_failed());
    assert!(h.task(&queued).starter.as_ref().unwrap().key_failed);
    // The start finds the key failed: nothing was charged, so the unit goes.
    let calls = h.proxy.starter_starts.lock().unwrap().len();
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&queued);
    assert_eq!(
        (t.state, reason(&t)),
        (TaskState::Failed, "runtime_unavailable")
    );
    assert_eq!(h.proxy.starter_starts.lock().unwrap().len(), calls);
    let u = h.unit(&queued);
    assert_eq!((u.state, u.opened_at), (UnitState::Released, None), "{u:?}");
    // New candidates are unavailable while it is marked.
    let r = h.send(starter_task("summarise")).await;
    let t = h.task(&task_id(&r));
    assert_eq!(
        (t.state, reason(&t)),
        (TaskState::Rejected, "starter_unavailable")
    );
    // B acts.
    h.orch.starter_key_resume();
    *h.proxy.answer.lock().unwrap() = ProxyStart::Created;
    let t = h.run("summarise").await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    // The audit log has nothing of the response, only typed facts: checked
    // in the end-to-end run.
}

/// A starter task admitted before B paused starter tasks (a daily budget of
/// "0" at the next start) waits in `SUBMITTED`; no session, no marker.
#[tokio::test]
async fn a_paused_budget_leaves_a_queued_starter_task_waiting_without_a_marker() {
    let mut h = harness(true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let queued = task_id(&h.send(starter_task("summarise")).await);
    let calls = h.proxy.starter_starts.lock().unwrap().len();
    h.cfg.starter_daily_budget_usd = "0".parse().unwrap();
    h.restart(h.proxy.clone(), true);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Created;
    h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(h.task(&queued).state, TaskState::Submitted);
    assert_eq!(h.proxy.starter_starts.lock().unwrap().len(), calls);
    let u = h.unit(&queued);
    assert_eq!((u.state, u.opened_at), (UnitState::Reserved, None));
}

/// 12Q-B-04: the session's own record carries the key verdict, so a task end
/// committed before the typed event was handled still settles as B's key
/// failure (here the event never arrives at all).
#[tokio::test]
async fn the_sessions_own_key_verdict_settles_an_end_that_came_before_the_event() {
    use batonly_connector::runtime::RuntimeFailure;
    let h = harness(true);
    *h.proxy.evidence.lock().unwrap() = batonly_connector::orchestrator::SessionEvidence {
        failure: Some(batonly_proxy::upstream::UpstreamFailure {
            status: Some(401),
            class: batonly_proxy::upstream::UpstreamErrorClass::Unauthorized,
            count: 1,
        }),
        key_failed: true,
    };
    let t = failed_at_zero(&h, RuntimeFailure::Error).await;
    assert_eq!(reason(&t), "runtime_error");
    let u = h.unit(&t.task_id);
    assert_eq!(
        u.fault_class,
        Some(batonly_connector::store::FaultClass::BKey)
    );
    assert_eq!(u.state, UnitState::Refunded, "{u:?}");
    // The flag follows, so no one else is admitted on a key that failed.
    assert!(h.orch.starter_key_failed());
    assert!(h.task(&t.task_id).starter.as_ref().unwrap().key_failed);
}

/// A Mode 2 task running at a restart, with no session of this process's
/// (12Q-B-01): a queued starter task does not open a session beside it.
#[tokio::test]
async fn a_mode_2_task_running_across_a_restart_holds_a_queued_starter_task() {
    let mut h = harness(true);
    h.fake.script(Behaviour::Block);
    let m2 = task_id(&h.send(mode2_task()).await);
    for _ in 0..3000 {
        let t = h.task(&m2);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(h.task(&m2).state, TaskState::Working);
    *h.proxy.answer.lock().unwrap() = ProxyStart::Busy;
    let queued = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&queued).state, TaskState::Submitted);
    let fresh = Arc::new(StarterProxy::new(h.db.clone()));
    fresh.alive.store(false, Ordering::SeqCst);
    h.restart(fresh.clone(), true);
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert!(report.reattached.contains(&m2), "{report:?}");
    // Still queued; no starter session was opened beside the turn that may
    // still call the model.
    assert_eq!(h.task(&queued).state, TaskState::Submitted);
    assert!(fresh.starter_starts.lock().unwrap().is_empty());
    // With its session alive (a proxy that knows it), nothing is held.
    fresh.alive.store(true, Ordering::SeqCst);
    h.orch.tick().await.unwrap();
    for _ in 0..3000 {
        if !fresh.starter_starts.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(!fresh.starter_starts.lock().unwrap().is_empty());
}

/// 12Q-B-01: a Mode 2 task that waited for A's answer across a restart has
/// no session either: it ends `interrupted` at the restart, and a path that
/// skipped the restart pass still sends no turn.
#[tokio::test]
async fn a_mode_2_task_waiting_for_an_answer_across_a_restart_is_interrupted() {
    for pass in [true, false] {
        let mut h = harness(true);
        h.fake.script(Behaviour::AskInput {
            after_polls: 0,
            question: "which one?".into(),
        });
        let id = task_id(&h.send(mode2_task()).await);
        for _ in 0..3000 {
            if h.task(&id).state == TaskState::InputRequired {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(h.task(&id).state, TaskState::InputRequired);
        let fresh = Arc::new(StarterProxy::new(h.db.clone()));
        fresh.alive.store(false, Ordering::SeqCst);
        h.restart(fresh, true);
        if pass {
            let report = h.orch.reconcile_on_start().await.unwrap();
            assert_eq!(report.interrupted, std::slice::from_ref(&id));
        } else {
            let r = answer(&h, &id).await;
            assert!(r.error.is_none(), "{r:?}");
        }
        let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
        assert_eq!(
            (t.state, reason(&t)),
            (TaskState::Failed, "interrupted"),
            "{pass}"
        );
        assert_eq!(h.fake.submissions().len(), 1, "{pass}: no second turn");
    }
}

/// 12Q-B-09: a starter task left `WORKING` with its session stopped (its
/// terminal commit failed) is ended by the tick, so it does not hold the
/// shared profile for the rest of its wall clock.
#[tokio::test]
async fn the_tick_ends_a_starter_task_left_working_with_its_session_stopped() {
    let h = harness(true);
    let id = running_starter_task(&h).await;
    let c = rusqlite::Connection::open(&h.db).unwrap();
    c.execute_batch(
        "CREATE TRIGGER no_end BEFORE UPDATE ON tasks WHEN NEW.terminal_at IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .unwrap();
    h.fake.rescript_running(&Behaviour::Fail {
        after_polls: 0,
        failure: batonly_connector::runtime::RuntimeFailure::Error,
    });
    // The driver stops the session and then cannot commit the end.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.task(&id).state, TaskState::Working);
    // The task holds the profile: a queued starter task does not start.
    c.execute_batch("DROP TRIGGER no_end").unwrap();
    let second = task_id(&h.send(starter_task("summarise")).await);
    assert_eq!(h.task(&second).state, TaskState::Submitted);
    // Not yet: the session was stopped a moment ago.
    h.orch.tick().await.unwrap();
    assert_eq!(h.task(&id).state, TaskState::Working);
    // Past the wait the tick ends it.
    h.clock.set(common::now().plus_seconds(60));
    h.orch.tick().await.unwrap();
    assert_eq!(
        h.task(&id).state,
        TaskState::Working,
        "60 s is not past the wait"
    );
    h.clock.set(common::now().plus_seconds(100));
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
}

/// #796 B-11: the orphan pass covers every metered task, not only starter
/// ones: a Mode 2 task left `WORKING` with its session stopped (its terminal
/// commit failed) is ended by the tick after the wait, and one whose session
/// is held again is left alone. Injected commit failure and a manual clock:
/// no wall-clock wait.
#[tokio::test]
async fn the_tick_ends_a_mode_2_task_left_working_with_its_session_stopped() {
    for session_back in [false, true] {
        let h = harness(true);
        h.fake.script(Behaviour::Block);
        let id = task_id(&h.send(mode2_task()).await);
        for _ in 0..3000 {
            let t = h.task(&id);
            if t.state == TaskState::Working && t.runtime.handle.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(h.task(&id).state, TaskState::Working);
        let c = rusqlite::Connection::open(&h.db).unwrap();
        c.execute_batch(
            "CREATE TRIGGER no_end BEFORE UPDATE ON tasks WHEN NEW.terminal_at IS NOT NULL
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
        h.fake.rescript_running(&Behaviour::Fail {
            after_polls: 0,
            failure: batonly_connector::runtime::RuntimeFailure::Error,
        });
        // The driver stops the session and then cannot commit the end.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(h.task(&id).state, TaskState::Working, "{session_back}");
        c.execute_batch("DROP TRIGGER no_end").unwrap();
        h.proxy.alive.store(session_back, Ordering::SeqCst);
        // Not yet: the session was stopped a moment ago.
        h.orch.tick().await.unwrap();
        assert_eq!(h.task(&id).state, TaskState::Working, "{session_back}");
        h.clock.set(common::now().plus_seconds(60));
        h.orch.tick().await.unwrap();
        assert_eq!(
            h.task(&id).state,
            TaskState::Working,
            "{session_back}: 60 s"
        );
        h.clock.set(common::now().plus_seconds(100));
        h.orch.tick().await.unwrap();
        let t = h.task(&id);
        if session_back {
            assert_eq!(t.state, TaskState::Working, "a held session is no orphan");
        } else {
            assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
        }
    }
}

/// #796 B-11: the claim rule holds for a Mode 2 task too: one the connector
/// is ending is left to that end, and is ended by the pass once the claim is
/// gone.
#[tokio::test]
async fn the_tick_leaves_a_mode_2_orphan_that_is_being_ended_to_that_end() {
    let h = harness(true);
    h.fake.script(Behaviour::Block);
    let id = task_id(&h.send(mode2_task()).await);
    for _ in 0..3000 {
        let t = h.task(&id);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(h.task(&id).state, TaskState::Working);
    h.proxy.alive.store(false, Ordering::SeqCst);
    h.orch.test_forget_starter_session(&id);
    // A real orphan's driver has exited.
    h.orch.abort_drivers();
    let claim = h.orch.test_hold_end(&id).expect("the claim is free");
    h.clock.set(common::now().plus_seconds(200));
    h.orch.tick().await.unwrap();
    assert_eq!(h.task(&id).state, TaskState::Working, "ended under a claim");
    drop(claim);
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
}

/// A blob store whose uploads wait for a permit: a result upload that takes
/// longer than the orphan wait.
struct GateBlobs {
    inner: MemoryBlobStore,
    gate: tokio::sync::Semaphore,
    entered: AtomicBool,
    /// The upload panics (the driver dies mid-finish).
    panics: AtomicBool,
}

#[async_trait]
impl batonly_connector::blob::BlobStore for GateBlobs {
    async fn put(
        &self,
        bytes: Vec<u8>,
    ) -> Result<batonly_connector::blob::BlobRef, batonly_connector::blob::BlobError> {
        self.entered.store(true, Ordering::SeqCst);
        assert!(!self.panics.load(Ordering::SeqCst), "injected upload panic");
        let _ = self
            .gate
            .acquire()
            .await
            .map(tokio::sync::SemaphorePermit::forget);
        self.inner.put(bytes).await
    }
    async fn get(
        &self,
        b: &batonly_connector::blob::BlobRef,
    ) -> Result<Vec<u8>, batonly_connector::blob::BlobError> {
        self.inner.get(b).await
    }
    async fn delete(
        &self,
        b: &batonly_connector::blob::BlobRef,
    ) -> Result<(), batonly_connector::blob::BlobError> {
        self.inner.delete(b).await
    }
}

/// #822 R-01: a task whose turn finished stops its session and then uploads
/// the result files, with no end claim; the tick, past the wait, leaves it:
/// its driver is still running. It completes once the upload does.
#[tokio::test]
async fn the_tick_leaves_a_finishing_task_whose_result_upload_is_slow() {
    let mut h = harness(true);
    let gate = Arc::new(GateBlobs {
        inner: MemoryBlobStore::new(),
        gate: tokio::sync::Semaphore::new(0),
        entered: AtomicBool::new(false),
        panics: AtomicBool::new(false),
    });
    h.orch.abort_drivers();
    h.orch = build_with(&h, h.proxy.clone(), true, gate.clone());
    h.fake.script(Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![batonly_core::a2a::Artifact {
            artifact_id: "r".into(),
            name: None,
            description: None,
            parts: vec![batonly_core::a2a::Part {
                raw: Some("eA==".into()),
                filename: Some("result.txt".into()),
                media_type: Some("text/plain".into()),
                ..batonly_core::a2a::Part::default()
            }],
            metadata: None,
            extensions: Vec::new(),
        }],
    });
    let id = task_id(&h.send(mode2_task()).await);
    for _ in 0..3000 {
        if gate.entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        gate.entered.load(Ordering::SeqCst),
        "the upload never began"
    );
    // The session is stopped (the proxy says so), the upload is blocked.
    h.proxy.alive.store(false, Ordering::SeqCst);
    h.clock.set(common::now().plus_seconds(300));
    h.orch.tick().await.unwrap();
    assert_eq!(h.task(&id).state, TaskState::Working, "ended mid-upload");
    gate.gate.add_permits(10);
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed);
}

/// #822 D-01: a driver that panics between the session stop and the commit
/// leaves its map entry, but is finished: the next pass ends the task.
#[tokio::test]
async fn the_tick_ends_a_task_whose_driver_panicked_after_the_session_stop() {
    let mut h = harness(true);
    let gate = Arc::new(GateBlobs {
        inner: MemoryBlobStore::new(),
        gate: tokio::sync::Semaphore::new(0),
        entered: AtomicBool::new(false),
        panics: AtomicBool::new(true),
    });
    h.orch.abort_drivers();
    h.orch = build_with(&h, h.proxy.clone(), true, gate.clone());
    h.fake.script(Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![batonly_core::a2a::Artifact {
            artifact_id: "r".into(),
            name: None,
            description: None,
            parts: vec![batonly_core::a2a::Part {
                raw: Some("eA==".into()),
                filename: Some("result.txt".into()),
                media_type: Some("text/plain".into()),
                ..batonly_core::a2a::Part::default()
            }],
            metadata: None,
            extensions: Vec::new(),
        }],
    });
    let id = task_id(&h.send(mode2_task()).await);
    for _ in 0..3000 {
        if gate.entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        gate.entered.load(Ordering::SeqCst),
        "the upload never began"
    );
    h.proxy.alive.store(false, Ordering::SeqCst);
    // Let the panic land and the driver task finish.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.task(&id).state, TaskState::Working);
    h.clock.set(common::now().plus_seconds(100));
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
}

/// #822 D-03: the runtime completes, the terminal commit is refused, the
/// driver returns by itself (and removes its entry); the next pass past the
/// wait ends the task `interrupted`.
#[tokio::test]
async fn the_tick_ends_a_completed_task_whose_commit_was_refused() {
    let h = harness(true);
    h.fake.script(Behaviour::Block);
    let id = task_id(&h.send(mode2_task()).await);
    for _ in 0..3000 {
        let t = h.task(&id);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let c = rusqlite::Connection::open(&h.db).unwrap();
    c.execute_batch(
        "CREATE TRIGGER no_end BEFORE UPDATE ON tasks WHEN NEW.terminal_at IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .unwrap();
    h.fake.rescript_running(&Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![],
    });
    h.proxy.alive.store(false, Ordering::SeqCst);
    // The driver stops the session, cannot commit, and returns.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.task(&id).state, TaskState::Working);
    c.execute_batch("DROP TRIGGER no_end").unwrap();
    h.clock.set(common::now().plus_seconds(100));
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
}

/// #822 R-07: the pass also covers a metered Mode 1 task, and an end that
/// fails again is tried at the next pass until it takes.
#[tokio::test]
async fn the_tick_ends_a_metered_mode_1_orphan_and_retries_a_failed_end() {
    let mut h = harness_for(true, Agent::Mode1WithStarterField);
    h.cfg.mode1_metered = true;
    h.orch.abort_drivers();
    h.orch = build(&h, h.proxy.clone(), true);
    h.fake.script(Behaviour::Block);
    let id = task_id(
        &h.send(
            json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
                       "agent_id": "research", "skill_id": "summarise", "mode": 1}),
        )
        .await,
    );
    for _ in 0..3000 {
        let t = h.task(&id);
        if t.state == TaskState::Working && t.runtime.handle.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(h.task(&id).state, TaskState::Working);
    assert!(h.task(&id).starter.is_none(), "not a starter task");
    h.proxy.alive.store(false, Ordering::SeqCst);
    h.orch.test_forget_starter_session(&id);
    h.orch.abort_drivers();
    // The end cannot commit, twice.
    let c = rusqlite::Connection::open(&h.db).unwrap();
    c.execute_batch(
        "CREATE TRIGGER no_end BEFORE UPDATE ON tasks WHEN NEW.terminal_at IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .unwrap();
    for at in [100, 200] {
        h.clock.set(common::now().plus_seconds(at));
        h.orch.tick().await.unwrap();
        assert_eq!(h.task(&id).state, TaskState::Working, "{at}");
    }
    c.execute_batch("DROP TRIGGER no_end").unwrap();
    h.clock.set(common::now().plus_seconds(300));
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
}

/// 12Q-B-12: the tick does not end a starter task the connector is already
/// ending (a cap kill still stopping the runtime): that end gives the reason.
#[tokio::test]
async fn the_tick_leaves_an_orphan_that_is_being_ended_to_that_end() {
    let h = harness(true);
    let id = running_starter_task(&h).await;
    h.orch.test_forget_starter_session(&id);
    // A real orphan's driver has exited.
    h.orch.abort_drivers();
    let claim = h.orch.test_hold_end(&id).expect("the claim is free");
    h.clock.set(common::now().plus_seconds(200));
    h.orch.tick().await.unwrap();
    assert_eq!(h.task(&id).state, TaskState::Working, "ended under a claim");
    drop(claim);
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!((t.state, reason(&t)), (TaskState::Failed, "interrupted"));
}

/// 12Q-B-18: the second lock's skip for a task the connector is already
/// ending refuses the turn (nothing is sent to the runtime) and leaves the
/// task open for that end; once the end claim is gone the orphan pass ends it.
#[tokio::test]
async fn a_turn_for_a_task_being_ended_is_refused_not_sent() {
    for needs_b in [false, true] {
        let h = harness(true);
        let id = waiting_starter_task(&h, needs_b).await;
        // The session is stopped and a kill holds the end, not yet committed.
        h.orch.test_forget_starter_session(&id);
        h.orch.abort_drivers();
        let claim = h.orch.test_hold_end(&id).expect("the claim is free");
        if needs_b {
            let _ = h.orch.approve(&id, ApprovalOutcome::Approved).await;
        } else {
            let r = answer(&h, &id).await;
            assert!(r.error.is_none(), "{r:?}");
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(h.fake.submissions().len(), 1, "{needs_b}: a turn was sent");
        let t = h.task(&id);
        assert!(!t.state.is_terminal(), "{needs_b}: {:?}", t.state);
        // The claim is gone and nothing ended the task: the orphan pass does.
        drop(claim);
        h.clock.set(common::now().plus_seconds(200));
        h.orch.tick().await.unwrap();
        let t = h.task(&id);
        assert_eq!(
            (t.state, reason(&t)),
            (TaskState::Failed, "interrupted"),
            "{needs_b}"
        );
        assert_eq!(h.fake.submissions().len(), 1, "{needs_b}");
    }
}
