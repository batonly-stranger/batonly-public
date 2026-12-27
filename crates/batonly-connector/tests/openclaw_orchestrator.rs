//! The connector core driving the OpenClaw adapter against the fake
//! gateway: a task end to end, and the restart contract (#43) with
//! OpenClaw's session recovery, so the core reattaches instead of
//! resubmitting a turn OpenClaw is re-running; and tasks in one context
//! run one at a time, as OpenClaw folds a message sent while a turn runs
//! into that turn (#449).
//!
//! Unix only: the lockdown's workspace template is an absolute Unix path
//! (Phase 1 B runs on macOS).
#![cfg(unix)]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

mod common;
mod openclaw_fake;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::SystemClock;
use batonly_connector::orchestrator::{AskRequester, Config, Deps, NoProxy, Orchestrator};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::openclaw::{
    OpenClawAdapter, OpenClawConfig, peer_name, session_key,
};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, TaskState};
use batonly_core::protocol::TaskReason;
use openclaw_fake::{FakeControl, FakeOpenClaw};
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";

struct H {
    oc: FakeOpenClaw,
    control: Arc<FakeControl>,
    cfg: OpenClawConfig,
    orch: Orchestrator,
    db: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn base(dir: &Path) -> std::path::PathBuf {
    std::fs::create_dir_all(dir.join("ws-main")).unwrap();
    // `heartbeat.agentId`: what OpenClaw's write pins when the shared entry
    // makes the roster multi-agent (#183); the fake does not pin it.
    let cfg = json!({
        "agents": {"ownership":"explicit",
                   "defaults":{"systemAgent":{"agentId":"main"},"heartbeat":{"agentId":"main"}},
                   "entries":{"main":{"workspace": dir.join("ws-main").to_str().unwrap()}}},
    });
    let p = dir.join("openclaw.json");
    std::fs::write(&p, cfg.to_string()).unwrap();
    p
}

async fn orchestrator(cfg: &OpenClawConfig, control: &Arc<FakeControl>, db: &Path) -> Orchestrator {
    let adapter = OpenClawAdapter::start(cfg.clone(), control.clone())
        .await
        .unwrap();
    let mut offers = HashMap::new();
    offers.insert("research".to_owned(), common::offer());
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(db).unwrap(),
        adapter: Arc::new(adapter),
        outbox: Arc::new(MemoryOutbox::new()),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(SystemClock),
        offers,
        config: Config {
            ready_wait: Duration::from_secs(5),
            ready_poll: Duration::from_millis(5),
            ..Config::default()
        },
        unverified: std::sync::Arc::new(|_: &batonly_core::types::DeviceId| false),
    });
    // The orchestrator runs on the real clock, so the fixture grant's
    // 2027-02-12 expiry would refuse tasks after that date: no expiry here.
    let mut grant = common::grant();
    grant.expires_at = None;
    orch.store().put_grant(&grant).unwrap();
    orch
}

async fn harness() -> H {
    let dir = tempfile::tempdir().unwrap();
    let oc = FakeOpenClaw::start("research").await;
    let config_path = base(dir.path());
    let control = FakeControl::new(&oc, &config_path);
    let mut cfg = openclaw_fake::adapter_config(
        &oc.url,
        "research",
        config_path,
        dir.path(),
        dir.path().join("journal.json"),
    );
    cfg.poll_initial = Duration::from_millis(5);
    cfg.poll_max = Duration::from_millis(20);
    cfg.follow_poll = Duration::from_millis(5);
    cfg.settle = Duration::ZERO;
    cfg.stop_wait = Duration::from_millis(300);
    cfg.stop_poll = Duration::from_millis(5);
    let db = dir.path().join("tasks.db");
    let orch = orchestrator(&cfg, &control, &db).await;
    H {
        oc,
        control,
        cfg,
        orch,
        db,
        _dir: dir,
    }
}

const CTX: &str = "019a7a3e-5c00-7000-8000-0000000000c1";

impl H {
    async fn send_text(&self, text: &str) -> String {
        let body = json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": "1", "method": "SendMessage",
                    "params": {"message": {"messageId": batonly_connector::ids::new_id(),
                                           "contextId": CTX, "role": "ROLE_USER",
                                           "parts": [{"text": text}]},
                               "configuration": {"acceptedOutputModes": ["text/plain"]}}},
            "task": {"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
                     "agent_id": "research", "skill_id": "summarise", "mode": 1}
        });
        let req: A2aRequest = serde_json::from_value(body).unwrap();
        let r = self
            .orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await;
        r.result.unwrap()["task"]["id"].as_str().unwrap().to_owned()
    }

    fn task(&self, id: &str) -> TaskRecord {
        self.orch.store().task(id).unwrap().unwrap()
    }

    async fn wait_for(&self, id: &str, pred: impl Fn(&TaskRecord) -> bool) -> TaskRecord {
        for _ in 0..1000 {
            let t = self.task(id);
            if pred(&t) {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "task {id} stuck in {:?} {:?}",
            self.task(id).state,
            self.task(id).meta
        );
    }

    /// The connector process dies and starts again over the same database
    /// and journal.
    async fn restart_connector(&mut self) {
        self.orch.abort_drivers();
        self.orch = orchestrator(&self.cfg, &self.control, &self.db).await;
    }

    fn key(t: &TaskRecord) -> String {
        session_key(
            "research",
            &peer_name(&common::requester()),
            &t.runtime.context_id,
        )
    }
}

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[tokio::test]
async fn task_runs_end_to_end() {
    let h = harness().await;
    let id = h.send_text("SLOW 2 Summarise this").await;
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_eq!(
        t.artifacts[0].parts[0].text.as_deref(),
        Some("ok: [Batonly] The requester chose skill summarise.\nSLOW 2 Summarise this")
    );
    // The checkpoint has OpenClaw's session key.
    assert_eq!(t.runtime.session_key.as_deref(), Some(H::key(&t).as_str()));
}

/// #141: every message A sends in a context, the first and the ones after
/// it, reaches OpenClaw framed, with no `/` that could start a directive.
#[tokio::test]
async fn directives_in_as_text_reach_openclaw_neutralised() {
    let h = harness().await;
    let g = batonly_connector::passthrough::DIRECTIVE_GUARD;
    let header = batonly_connector::passthrough::PEER_TEXT_HEADER;
    // The connector's line naming the skill A chose (#427).
    let skill = "[Batonly] The requester chose skill summarise.";
    for text in ["/model fake/x\nplease /think high", "then /elevated full"] {
        let id = h.send_text(text).await;
        let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
        assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    }
    let mut wire: Vec<String> =
        h.oc.lock()
            .tasks
            .values()
            .map(|t| t.wire_text.clone())
            .collect();
    wire.sort();
    assert_eq!(
        wire,
        [
            format!("{skill}\n{header}\nthen {g}/elevated full"),
            format!("{skill}\n{header}\n{g}/model fake/x\nplease {g}/think high"),
        ]
    );
}

#[tokio::test]
async fn restart_reattaches_to_openclaws_rerun_instead_of_resubmitting() {
    let mut h = harness().await;
    let id = h.send_text("SLOW 999999 resume me").await;
    let t = h
        .wait_for(&id, |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await;
    let key = H::key(&t);

    // B's machine restarts: OpenClaw forgets the task and re-runs the turn.
    h.oc.restart(true);
    h.restart_connector().await;
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.reattached, std::slice::from_ref(&id));
    assert!(report.interrupted.is_empty());
    // Nothing was resubmitted to OpenClaw (the restart emptied its tasks).
    assert!(h.oc.lock().tasks.is_empty());
    h.oc.finish_recovered(&key, "finished after restart");
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_eq!(
        t.artifacts[0].parts[0].text.as_deref(),
        Some("finished after restart")
    );
}

/// C22: a reply that starts with Hermes's marker is a question on OpenClaw
/// too. The task waits for A's answer, and the answer goes on in the same
/// OpenClaw conversation as a new turn of the same A task.
#[tokio::test]
async fn a_marked_question_comes_back_as_a_question_and_the_answer_goes_on() {
    let h = harness().await;
    let id = h.send_text("MARKED-QUESTION plan a trip").await;
    let t = h
        .wait_for(&id, |t| t.state == TaskState::InputRequired)
        .await;
    let asked = t.status_message.clone().expect("the question");
    assert_eq!(
        asked.parts[0].text.as_deref(),
        Some("Which year do you mean?")
    );
    assert!(t.artifacts.is_empty(), "no piece: {:?}", t.artifacts);
    assert_eq!(reason(&t), "awaiting_requester_input");

    let body = json!({
        "a2a_version": "1.0",
        "extensions": [EXT],
        "rpc": {"jsonrpc": "2.0", "id": "2", "method": "SendMessage",
                "params": {"message": {"messageId": batonly_connector::ids::new_id(),
                                       "contextId": CTX, "taskId": id, "role": "ROLE_USER",
                                       "parts": [{"text": "2027"}]}}},
    });
    let req: A2aRequest = serde_json::from_value(body).unwrap();
    let r = h
        .orch
        .handle_request(&common::requester(), Some("env-2"), req)
        .await;
    assert!(r.error.is_none(), "{:?}", r.error);
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    let piece = t.artifacts[0].parts[0].text.clone().unwrap_or_default();
    assert!(
        piece.starts_with("ok: ") && piece.ends_with("2027"),
        "{piece}"
    );
    // Two OpenClaw turns, both in the task's one conversation.
    let s = h.oc.lock();
    assert_eq!(s.tasks.len(), 2);
    assert!(s.tasks.values().all(|o| o.context == t.runtime.context_id));
}

/// C22, N23: without the marker a question is a finished reply. Nothing
/// guesses by question mark on OpenClaw.
#[tokio::test]
async fn a_question_without_the_marker_comes_back_done() {
    let h = harness().await;
    let id = h.send_text("UNMARKED-QUESTION plan a trip").await;
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    assert_eq!(
        t.artifacts[0].parts[0].text.as_deref(),
        Some("Which year do you mean?")
    );
}

/// C22: a question in a turn the connector follows after OpenClaw
/// restarted is read the same way.
#[tokio::test]
async fn a_marked_question_in_a_followed_turn_is_a_question() {
    let h = harness().await;
    let id = h.send_text("SLOW 999999 keep going").await;
    let t = h
        .wait_for(&id, |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await;
    let key = H::key(&t);
    h.oc.restart(true);
    h.wait_for(&id, |t| {
        t.runtime
            .handle
            .as_ref()
            .is_some_and(|h| h.task_id.starts_with("batonly-follow:"))
    })
    .await;
    h.oc.finish_recovered(&key, "[INPUT_REQUIRED] Which year?");
    let t = h
        .wait_for(&id, |t| t.state == TaskState::InputRequired)
        .await;
    assert_eq!(
        t.status_message.unwrap().parts[0].text.as_deref(),
        Some("Which year?")
    );
}

#[tokio::test]
async fn restart_without_rerun_is_interrupted_and_may_continue() {
    let mut h = harness().await;
    let id = h.send_text("SLOW 999999 lost").await;
    h.wait_for(&id, |t| {
        t.state == TaskState::Working && t.runtime.handle.is_some()
    })
    .await;
    h.oc.restart(false);
    h.restart_connector().await;
    let report = h.orch.reconcile_on_start().await.unwrap();
    assert_eq!(report.interrupted, std::slice::from_ref(&id));
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "interrupted");
    // The turn stopped without a reply; it may still be recovered later.
    assert_eq!(t.meta["runtime_may_continue"], true);
    assert_eq!(t.meta["resubmittable"], true);
}

#[tokio::test]
async fn gateway_restart_while_connector_runs_is_followed() {
    let h = harness().await;
    let id = h.send_text("SLOW 999999 keep going").await;
    let t = h
        .wait_for(&id, |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await;
    let key = H::key(&t);
    // Only OpenClaw restarts; the driver sees the task vanish and follows
    // the re-run in the transcript.
    h.oc.restart(true);
    h.wait_for(&id, |t| {
        t.runtime
            .handle
            .as_ref()
            .is_some_and(|h| h.task_id.starts_with("batonly-follow:"))
    })
    .await;
    h.oc.finish_recovered(&key, "done after gateway restart");
    let t = h.wait_for(&id, |t| t.state.is_terminal()).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
}

#[tokio::test]
async fn cancel_stops_the_openclaw_turn_and_says_so() {
    let h = harness().await;
    let id = h.send_text("SLOW 999999 cancel me").await;
    let t = h
        .wait_for(&id, |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await;
    let key = H::key(&t);
    let t = h
        .orch
        .cancel_task(&id, TaskReason::CanceledByRequester)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(t.meta["runtime_stopped"], true, "{:?}", t.meta);
    assert_eq!(t.meta["runtime_may_continue"], false);
    assert_eq!(*h.control.aborts.lock().unwrap(), vec![key.clone()]);
    assert!(!h.oc.lock().sessions[&key].active);
}

#[tokio::test]
async fn revocation_stops_the_openclaw_turn() {
    let h = harness().await;
    let id = h.send_text("SLOW 999999 revoke me").await;
    let t = h
        .wait_for(&id, |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await;
    let key = H::key(&t);
    h.orch
        .revoke_grant(&common::grant().grant_id, "stop", &common::key_b())
        .await
        .unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(reason(&t), "grant_revoked");
    assert_eq!(t.meta["runtime_stopped"], true, "{:?}", t.meta);
    assert_eq!(t.meta["runtime_may_continue"], false);
    assert!(!h.oc.lock().sessions[&key].active);
}

#[tokio::test]
async fn a_refused_abort_reports_the_turn_may_continue() {
    let h = harness().await;
    *h.control.abort_error.lock().unwrap() =
        Some(batonly_connector::runtime::AdapterError::Unavailable(
            "openclaw sessions.abort failed: INVALID_REQUEST".into(),
        ));
    let id = h.send_text("SLOW 999999 cannot stop").await;
    h.wait_for(&id, |t| {
        t.state == TaskState::Working && t.runtime.handle.is_some()
    })
    .await;
    let t = h
        .orch
        .cancel_task(&id, TaskReason::CanceledByRequester)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t.meta["runtime_stopped"], false);
    assert_eq!(t.meta["runtime_may_continue"], true);
}

/// #449: tasks A sends in one context while the first still runs wait
/// `SUBMITTED` and run one after the other, in order; each ends with its
/// own reply, and OpenClaw never gets a message while a turn runs in the
/// session (the fake folds one, like `steer`, and its task never ends).
#[tokio::test]
async fn tasks_in_one_context_run_one_at_a_time_in_order() {
    let h = harness().await;
    // Three open at once (the test grant allows two).
    let mut g = common::grant();
    g.revision = 4;
    g.concurrent_tasks = 3;
    g.expires_at = None;
    g.signatures.clear();
    let g = g.sign(&common::key_b()).unwrap();
    assert!(h.orch.issue_grant(g).await.unwrap());
    let first = h.send_text("SLOW 8 first").await;
    h.wait_for(&first, |t| {
        t.state == TaskState::Working && t.runtime.handle.is_some()
    })
    .await;
    let second = h.send_text("second").await;
    let third = h.send_text("SLOW 2 third").await;
    for id in [&second, &third] {
        let t = h.task(id);
        assert_eq!(t.state, TaskState::Submitted);
        assert!(t.runtime.handle.is_none());
        // Its wall clock starts when it runs.
        assert!(t.started_at.is_none());
        assert!(t.waiting_since.is_some());
    }
    assert_eq!(h.oc.lock().tasks.len(), 1);
    let mut ended = Vec::new();
    for (id, text) in [
        (&first, "SLOW 8 first"),
        (&second, "second"),
        (&third, "SLOW 2 third"),
    ] {
        let t = h.wait_for(id, |t| t.state.is_terminal()).await;
        assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
        // After the connector's line naming the skill A chose (#427).
        assert_eq!(
            t.artifacts[0].parts[0].text.as_deref(),
            Some(format!("ok: [Batonly] The requester chose skill summarise.\n{text}").as_str())
        );
        ended.push(t);
    }
    // In order, none folded: OpenClaw got each message once the turn
    // before it had ended.
    let s = h.oc.lock();
    let mut tasks: Vec<_> = s.tasks.iter().collect();
    tasks.sort_by_key(|(id, _)| (*id).clone());
    // Each after the connector's chosen-skill line (#427).
    let texts: Vec<&str> = tasks
        .iter()
        .map(|(_, t)| {
            t.text
                .strip_prefix("[Batonly] The requester chose skill summarise.\n")
                .unwrap_or(&t.text)
        })
        .collect();
    assert_eq!(texts, ["SLOW 8 first", "second", "SLOW 2 third"]);
    assert!(tasks.iter().all(|(_, t)| !t.folded));
}

/// #449: a task waiting behind another in its context can be canceled; it
/// never reached OpenClaw, so nothing is aborted, and the first runs on.
#[tokio::test]
async fn a_task_waiting_in_its_context_is_canceled_without_reaching_openclaw() {
    let h = harness().await;
    let first = h.send_text("SLOW 999999 first").await;
    h.wait_for(&first, |t| {
        t.state == TaskState::Working && t.runtime.handle.is_some()
    })
    .await;
    let second = h.send_text("second").await;
    assert_eq!(h.task(&second).state, TaskState::Submitted);
    let t = h
        .orch
        .cancel_task(&second, TaskReason::CanceledByRequester)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(t.meta["runtime_stopped"], true, "{:?}", t.meta);
    assert_eq!(t.meta["runtime_may_continue"], false);
    assert!(h.control.aborts.lock().unwrap().is_empty());
    assert_eq!(h.oc.lock().tasks.len(), 1);
    assert_eq!(h.task(&first).state, TaskState::Working);
    h.orch.tick().await.unwrap();
    assert_eq!(h.oc.lock().tasks.len(), 1);
    // The first still ends normally.
    h.orch
        .cancel_task(&first, TaskReason::CanceledByRequester)
        .await
        .unwrap();
}
