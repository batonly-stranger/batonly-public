//! Automatic resubmission of interrupted tasks (#43, task-lifecycle.md §
//! Resubmission): the orchestrator with the [`AutoResubmit`] hook against
//! the fake runtime, over a real SQLite file.
#![allow(clippy::assert_is_empty, clippy::too_many_lines)]

mod common;

use std::collections::{HashMap, HashSet};
use std::future::Future as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::ManualClock;
use batonly_connector::orchestrator::{
    AutoResubmit, Config, Deps, InterruptHook, Mode2Proxy, Orchestrator, ProxyStart,
};
use batonly_connector::outbox::{MemoryOutbox, Outbound};
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, RestartBehaviour, openclaw_like};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, Credential, JsonRpcResponse, StreamResponse, TaskState};
use batonly_core::grant::{Caps, Grant, GrantStatus};
use batonly_core::types::Timestamp;
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";
const API_KEY: &str = "sk-or-v1-TEST-KEY-MUST-NOT-BE-STORED";
const CONTEXT: &str = "019a7a3e-5c00-7000-8000-0000000000c1";

/// A proxy that holds keys in memory, as the real one does: a task with no
/// key cannot start its session.
#[derive(Default)]
struct KeyProxy {
    keys: Mutex<HashSet<String>>,
    /// Every task a key was registered for, in order.
    registered: Mutex<Vec<String>>,
    /// A model call still uses a key from before the latest renewal.
    replaced_in_use: std::sync::atomic::AtomicBool,
    /// `(task, credential)` of each `revert_renewal`.
    reverted: Mutex<Vec<(String, String)>>,
    /// Tasks whose session alone was stopped (`stop_session`).
    session_stops: Mutex<Vec<String>>,
    /// Run inside the named call (`"start"`, `"renew"`), once.
    hook: Mutex<Option<(&'static str, Hook)>>,
}

type Hook = Box<dyn FnOnce() + Send>;

impl KeyProxy {
    fn run_hook(&self, call: &str) {
        let mut h = self.hook.lock().unwrap();
        if h.as_ref().is_some_and(|(c, _)| *c == call) {
            let (_, f) = h.take().unwrap();
            drop(h);
            f();
        }
    }
}

#[async_trait]
impl Mode2Proxy for KeyProxy {
    fn session_alive(&self, _: &str) -> bool {
        true
    }
    async fn register(&self, task_id: &str, c: &Credential, _: &Caps) -> Option<String> {
        assert_eq!(c.api_key, API_KEY);
        self.keys.lock().unwrap().insert(task_id.into());
        self.registered.lock().unwrap().push(task_id.into());
        None
    }
    async fn stop(&self, task_id: &str) {
        self.keys.lock().unwrap().remove(task_id);
    }
    async fn start(&self, task: &TaskRecord, _: Timestamp) -> ProxyStart {
        self.run_hook("start");
        if self.keys.lock().unwrap().contains(&task.task_id) {
            ProxyStart::Created
        } else {
            ProxyStart::NoCredential
        }
    }
    async fn renew(&self, task_id: &str, _: &Credential) -> bool {
        self.keys.lock().unwrap().insert(task_id.into());
        self.run_hook("renew");
        true
    }
    fn revert_renewal(&self, task_id: &str, credential_id: &str) {
        self.reverted
            .lock()
            .unwrap()
            .push((task_id.into(), credential_id.into()));
    }
    async fn stop_session(&self, task_id: &str) {
        self.session_stops.lock().unwrap().push(task_id.into());
    }
    fn has_credential(&self, task_id: &str) -> bool {
        self.keys.lock().unwrap().contains(task_id)
    }
    fn replaced_key_in_use(&self, _: &str) -> bool {
        self.replaced_in_use
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct Harness {
    orch: Orchestrator,
    fake: FakeAdapter,
    outbox: Arc<MemoryOutbox>,
    blobs: Arc<MemoryBlobStore>,
    proxy: Arc<KeyProxy>,
    clock: ManualClock,
    db: PathBuf,
    hook: Arc<dyn InterruptHook>,
    /// The connector's wall-clock ceiling for the next [`build`].
    ceiling: Option<u64>,
    /// The audit log directory for the next [`build`].
    audit: Option<PathBuf>,
    _dir: tempfile::TempDir,
}

/// [`AutoResubmit`] that waits for a permit first, to hold the gap between
/// the `FAILED` commit and the hook open.
struct GatedHook(Arc<tokio::sync::Semaphore>);

#[async_trait]
impl InterruptHook for GatedHook {
    async fn interrupted(&self, orchestrator: &Orchestrator, task: &TaskRecord) {
        let _p = self.0.acquire().await.unwrap();
        AutoResubmit.interrupted(orchestrator, task).await;
    }
}

fn config() -> Config {
    Config {
        ready_wait: Duration::from_secs(2),
        ready_poll: Duration::from_millis(1),
        cancel_timeout: Duration::from_secs(1),
        ..Config::default()
    }
}

/// The example grant with `restart.auto_resubmit_max` = `auto`.
fn grant(auto: u64) -> Grant {
    let mut g = common::grant();
    g.restart.auto_resubmit_max = auto;
    g
}

fn build(h: &Harness) -> Orchestrator {
    build_parts(
        &h.db,
        &h.fake,
        &h.outbox,
        &h.blobs,
        &h.proxy,
        &h.clock,
        h.hook.clone(),
        Config {
            default_wall_clock_s: h.ceiling,
            audit_dir: h.audit.clone(),
            ..config()
        },
    )
}

#[allow(clippy::too_many_arguments)] // the harness parts, one by one
fn build_parts(
    db: &Path,
    fake: &FakeAdapter,
    outbox: &Arc<MemoryOutbox>,
    blobs: &Arc<MemoryBlobStore>,
    proxy: &Arc<KeyProxy>,
    clock: &ManualClock,
    hook: Arc<dyn InterruptHook>,
    config: Config,
) -> Orchestrator {
    let mut offers = HashMap::new();
    offers.insert("research".to_owned(), common::offer());
    Orchestrator::new(Deps {
        store: TaskStore::open(db).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: outbox.clone(),
        blobs: blobs.clone(),
        proxy: proxy.clone(),
        hook,
        clock: Arc::new(clock.clone()),
        offers,
        config,
        unverified: std::sync::Arc::new(|_: &batonly_core::types::DeviceId| false),
    })
}

fn harness(auto: u64) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("tasks.db");
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    let outbox = Arc::new(MemoryOutbox::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let proxy = Arc::new(KeyProxy::default());
    let hook: Arc<dyn InterruptHook> = Arc::new(AutoResubmit);
    let orch = build_parts(
        &db,
        &fake,
        &outbox,
        &blobs,
        &proxy,
        &clock,
        hook.clone(),
        config(),
    );
    orch.store().put_grant(&grant(auto)).unwrap();
    Harness {
        orch,
        fake,
        outbox,
        blobs,
        proxy,
        clock,
        db,
        hook,
        ceiling: None,
        audit: None,
        _dir: dir,
    }
}

impl Harness {
    /// The connector process dies and the runtime restarts, forgetting its
    /// tasks; a new orchestrator over the same database reconciles.
    async fn restart(&mut self) {
        self.orch.abort_drivers();
        self.fake.set_restart_behaviour(RestartBehaviour::Vanish);
        self.fake.restart(0);
        // The proxy keeps keys in memory only.
        self.proxy.keys.lock().unwrap().clear();
        self.orch = build(self);
        self.orch.reconcile_on_start().await.unwrap();
    }

    async fn request(&self, body: Value) -> JsonRpcResponse {
        let req: A2aRequest = serde_json::from_value(body).unwrap();
        self.orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await
    }

    async fn send(&self, text: &str, task: Value) -> String {
        let r = self
            .request(json!({
                "a2a_version": "1.0",
                "extensions": [EXT],
                "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                        "params": {"message": msg(text), "configuration": {"acceptedOutputModes": ["text/plain"]}}},
                "task": task
            }))
            .await;
        r.result.as_ref().unwrap()["task"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("no task in {r:?}"))
            .to_owned()
    }

    /// A's own resubmission of `old` (task-lifecycle.md § Resubmission, by
    /// A), with a Mode 2 key if given. Returns the task in the response.
    async fn resubmit(&self, old: &str, key: Option<Value>) -> Value {
        let mut sidecar = json!({ "resubmit_of": old });
        if let Some(k) = key {
            sidecar["credential"] = k;
        }
        let r = self
            .request(json!({
                "a2a_version": "1.0", "extensions": [EXT],
                "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                        "params": {"message": msg("long job")}},
                "task": sidecar
            }))
            .await;
        let Some(v) = r.result.clone() else {
            panic!("an error: {r:?}")
        };
        v["task"].clone()
    }

    fn task(&self, id: &str) -> TaskRecord {
        self.orch.store().task(id).unwrap().unwrap()
    }

    async fn wait_for(&self, id: &str, pred: impl Fn(&TaskRecord) -> bool) -> TaskRecord {
        for _ in 0..2000 {
            let t = self.task(id);
            if pred(&t) {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!(
            "task {id} never reached the expected state: {:?}",
            self.task(id).state
        );
    }

    async fn wait_running(&self, id: &str) -> TaskRecord {
        self.wait_for(id, |t| {
            t.state == TaskState::Working && t.runtime.handle.is_some()
        })
        .await
    }

    /// Every task that resubmits `id`.
    fn attempts_of(&self, id: &str) -> Vec<TaskRecord> {
        self.orch
            .store()
            .tasks_in_states(&[
                TaskState::Submitted,
                TaskState::Working,
                TaskState::InputRequired,
                TaskState::AuthRequired,
                TaskState::Completed,
                TaskState::Failed,
                TaskState::Canceled,
                TaskState::Rejected,
            ])
            .unwrap()
            .into_iter()
            .filter(|t| t.resubmit_of.as_deref() == Some(id))
            .collect()
    }

    /// `(task, kind, batonly metadata)` of every payload sent, in order.
    fn sent(&self) -> Vec<(String, String, Value)> {
        self.outbox
            .sent()
            .into_iter()
            .filter_map(|m| match m.payload {
                Outbound::Event {
                    event: StreamResponse::StatusUpdate(s),
                } => Some((
                    s.task_id,
                    format!("status:{}", s.status.state.as_str()),
                    s.metadata.map_or(Value::Null, |m| m[EXT].clone()),
                )),
                Outbound::Event {
                    event: StreamResponse::Task(t),
                } => Some((
                    t.id,
                    format!("task:{}", t.status.state.as_str()),
                    t.metadata.map_or(Value::Null, |m| m[EXT].clone()),
                )),
                Outbound::CredentialRequest {
                    task_id,
                    credential_id,
                    reason,
                    ..
                } => Some((
                    task_id,
                    "credential.request".into(),
                    json!({"reason": reason, "credential_id": credential_id}),
                )),
                Outbound::CredentialRelease {
                    task_id,
                    credential_id,
                    reason,
                } => Some((
                    task_id,
                    "credential.release".into(),
                    json!({ "credential_id": credential_id, "reason": reason }),
                )),
                _ => None,
            })
            .collect()
    }
}

fn uuid() -> String {
    batonly_connector::ids::new_id()
}

fn msg(text: &str) -> Value {
    json!({"messageId": uuid(), "contextId": CONTEXT,
           "role": "ROLE_USER", "parts": [{"text": text}]})
}

fn mode1() -> Value {
    json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
           "agent_id": "research", "skill_id": "summarise", "mode": 1})
}

fn credential(id: &str) -> Value {
    json!({"credential_id": id,
           "provider": "openrouter", "format": "openai-chat-completions",
           "base_url": "https://openrouter.ai/api/v1", "api_key": API_KEY,
           "limit_usd": "0.50", "expires_at": "2026-12-02T00:00:00Z"})
}

fn mode2() -> Value {
    json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
           "agent_id": "research", "skill_id": "summarise", "mode": 2,
           "caps": {"spend_usd": "0.50", "wall_clock_s": 1800},
           "credential": credential("019a7a3e-5c00-7000-8000-0000000000e1")})
}

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn text(t: &TaskRecord) -> String {
    t.messages[0].parts[0].text.clone().unwrap_or_default()
}

#[tokio::test]
async fn an_interrupted_task_is_resubmitted_once_with_the_links_a_follows() {
    let mut h = harness(2);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    let first = h.wait_running(&id).await;

    h.fake.script(Behaviour::complete_text("done on attempt 2"));
    h.restart().await;

    let old = h.task(&id);
    assert_eq!(old.state, TaskState::Failed);
    assert_eq!(reason(&old), "interrupted");
    assert!(!old.auto_resubmit_due);
    let new_id = old.resubmitted_as.clone().expect("resubmitted");
    assert_eq!(old.meta["resubmitted_as"], new_id.as_str());
    let new = h.wait_for(&new_id, |t| t.state.is_terminal()).await;
    assert_eq!(new.state, TaskState::Completed);
    assert_eq!(new.attempt, 2);
    assert_eq!(new.resubmit_of.as_deref(), Some(id.as_str()));
    assert_eq!(new.context_id, CONTEXT);
    assert_eq!(new.runtime.context_id, first.runtime.context_id);
    assert_eq!(
        new.started_at, first.started_at,
        "wall-clock from the first start"
    );
    assert_eq!(text(&new), "long job");
    assert_ne!(new.message_id, first.message_id);
    assert_eq!(new.grant_revision, 3);
    assert_eq!(h.fake.submissions().len(), 2);
    assert_eq!(h.attempts_of(&id).len(), 1);

    // What A receives, in order: the FAILED, the FAILED again with
    // `resubmitted_as`, the new task with `resubmit_of` and `attempt`, then
    // its own events.
    let sent: Vec<_> = h
        .sent()
        .into_iter()
        .filter(|(t, _, _)| *t == id || *t == new_id)
        .collect();
    let kinds: Vec<(&str, &str)> = sent
        .iter()
        .map(|(t, k, _)| (if *t == id { "old" } else { "new" }, k.as_str()))
        .collect();
    let failed = kinds
        .iter()
        .position(|k| *k == ("old", "status:TASK_STATE_FAILED"))
        .unwrap();
    assert_eq!(
        &kinds[failed..failed + 4],
        &[
            ("old", "status:TASK_STATE_FAILED"),
            ("old", "status:TASK_STATE_FAILED"),
            ("new", "task:TASK_STATE_SUBMITTED"),
            ("new", "status:TASK_STATE_WORKING"),
        ]
    );
    let (first_failed, linked, task) = (&sent[failed].2, &sent[failed + 1].2, &sent[failed + 2].2);
    assert_eq!(first_failed["resubmittable"], true);
    assert!(first_failed.get("resubmitted_as").is_none());
    assert_eq!(linked["resubmitted_as"], new_id.as_str());
    assert_eq!(linked["reason"], "interrupted");
    assert_eq!(linked["resubmittable"], true);
    assert_eq!(task["resubmit_of"], id.as_str());
    assert_eq!(task["attempt"], 2);
    assert_eq!(task["grant_id"], "019a7a3e-4000-7000-8000-000000000001");
    assert_eq!(task["caps"]["wall_clock_s"], 3600);
    assert_eq!(sent[failed + 3].2["resubmit_of"], id.as_str());
    assert_eq!(sent[failed + 3].2["attempt"], 2);

    // Another restart changes nothing.
    h.restart().await;
    assert_eq!(h.attempts_of(&id).len(), 1);
    assert_eq!(h.fake.submissions().len(), 2);

    // A's own resubmission of the old task gets the connector's attempt,
    // not a second one.
    let t = h.resubmit(&id, None).await;
    assert_eq!(t["id"], new_id.as_str());
    assert_eq!(h.attempts_of(&id).len(), 1);
    // A resubmission of a task whose attempt was A's own is still refused.
    let again = h.resubmit(&new_id, None).await;
    assert_eq!(again["metadata"][EXT]["reason"], "not_resubmittable");
}

/// The connector's own resubmission of a task admitted with no wall-clock
/// cap (before the ceiling existed) gets the ceiling at its admission.
#[tokio::test]
async fn an_automatic_resubmission_gets_the_wall_clock_ceiling() {
    let mut h = harness(2);
    let mut g = grant(2);
    g.revision = 4;
    g.caps.wall_clock_s = None;
    for a in &mut g.agents {
        a.caps = None;
    }
    assert!(h.orch.store().put_grant(&g).unwrap());
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    assert_eq!(h.wait_running(&id).await.caps.wall_clock_s, None);
    h.ceiling = Some(600);
    h.restart().await;
    let new_id = h.task(&id).resubmitted_as.expect("resubmitted");
    assert_eq!(h.task(&new_id).caps.wall_clock_s, Some(600));
    h.orch.abort_drivers();
}

/// #231: a task interrupted under the old ceiling (the connector died
/// before deciding on its resubmission) keeps its old cap in its record;
/// after B lowers the ceiling, the connector's own resubmission of it is
/// lowered to the new ceiling (never refused for it), A sees the lowered
/// cap in the caps metadata, and B's audit log records the clamp.
#[tokio::test]
async fn an_automatic_resubmission_is_clamped_to_a_lowered_ceiling() {
    let mut h = harness(2);
    let audit = tempfile::tempdir().unwrap();
    h.audit = Some(audit.path().to_path_buf());
    h.ceiling = Some(14_400);
    h.orch = build(&h);
    let mut g = grant(2);
    g.revision = 4;
    g.caps.wall_clock_s = None;
    for a in &mut g.agents {
        a.caps = None;
    }
    assert!(h.orch.store().put_grant(&g).unwrap());
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    assert_eq!(h.wait_running(&id).await.caps.wall_clock_s, Some(14_400));
    // The process dies right after the FAILED commit, before the hook's.
    h.orch.abort_drivers();
    h.fake.set_restart_behaviour(RestartBehaviour::Vanish);
    h.fake.restart(0);
    h.orch.release_audit_log(&g.grant_id);
    h.orch = build(&h);
    h.orch.store().crash_after_state(TaskState::Failed);
    h.orch.reconcile_on_start().await.unwrap();
    assert!(h.task(&id).auto_resubmit_due);
    // B lowers the ceiling; the connector restarts with it (the old
    // process's log handle is gone with it) and decides.
    h.ceiling = Some(600);
    h.orch.abort_drivers();
    h.orch.release_audit_log(&g.grant_id);
    h.orch = build(&h);
    h.orch.reconcile_on_start().await.unwrap();
    let new_id = h
        .task(&id)
        .resubmitted_as
        .expect("resubmitted, not refused");
    let new = h.wait_running(&new_id).await;
    assert_eq!(new.caps.wall_clock_s, Some(600));
    assert_eq!(
        h.task(&id).caps.wall_clock_s,
        Some(14_400),
        "the old record"
    );
    let metas: Vec<_> = h
        .sent()
        .into_iter()
        .filter(|(t, _, _)| *t == new_id)
        .map(|(_, _, m)| m)
        .collect();
    assert!(!metas.is_empty());
    for m in &metas {
        assert_eq!(m["caps"]["wall_clock_s"], 600, "A is told the clamped cap");
    }
    let clamps: Vec<_> = batonly_connector::audit::verify(
        &batonly_connector::audit::log_path(audit.path(), &g.grant_id),
        &g.grant_id,
        None,
    )
    .unwrap()
    .into_iter()
    .filter_map(|r| match r.event {
        batonly_connector::audit::AuditEvent::Admission {
            task_id,
            wall_clock_clamped,
            ..
        } => Some((task_id, wall_clock_clamped)),
        _ => None,
    })
    .collect();
    assert_eq!(
        clamps,
        [
            (Some(id.clone()), None),
            (
                Some(new_id.clone()),
                Some(batonly_connector::policy::WallClockClamp {
                    from_s: 14_400,
                    to_s: 600
                })
            ),
        ]
    );
    h.orch.abort_drivers();
}

/// #231 review: no automatic resubmission when the lowered ceiling has
/// already run out (counted from the first start): the task ends not
/// resubmittable, and no turn starts.
#[tokio::test]
async fn no_automatic_resubmission_once_a_lowered_ceiling_has_run_out() {
    let mut h = harness(2);
    h.ceiling = Some(14_400);
    h.orch = build(&h);
    let mut g = grant(2);
    g.revision = 4;
    g.caps.wall_clock_s = None;
    for a in &mut g.agents {
        a.caps = None;
    }
    assert!(h.orch.store().put_grant(&g).unwrap());
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    h.clock.set(common::now().plus_seconds(1000));
    h.ceiling = Some(600);
    h.restart().await;
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(t.meta["resubmittable"], false);
    assert!(t.resubmitted_as.is_none());
    assert!(h.attempts_of(&id).is_empty());
    assert_eq!(h.fake.submissions().len(), 1);
}

#[tokio::test]
async fn resubmission_stops_at_the_grant_limit() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    h.restart().await;
    let second = h.task(&id).resubmitted_as.expect("attempt 2");
    h.wait_running(&second).await;
    assert_eq!(h.task(&second).attempt, 2);

    // Attempt 3 would be a second automatic resubmission: A is asked.
    h.restart().await;
    let t = h.task(&second);
    assert_eq!(reason(&t), "interrupted");
    assert_eq!(t.meta["resubmittable"], true);
    assert!(t.resubmitted_as.is_none());
    assert!(!t.auto_resubmit_due);
    assert!(h.attempts_of(&second).is_empty());
    assert_eq!(h.fake.submissions().len(), 2);
}

#[tokio::test]
async fn the_attempt_limit_holds_whatever_the_grant_says() {
    let mut h = harness(3);
    h.fake.set_default(Behaviour::Block);
    let mut id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    for attempt in 2..=4 {
        h.restart().await;
        id = h.task(&id).resubmitted_as.expect("resubmitted");
        h.wait_running(&id).await;
        assert_eq!(h.task(&id).attempt, attempt);
    }
    // The fourth attempt is the last: not resubmittable at all.
    h.restart().await;
    let t = h.task(&id);
    assert_eq!(t.meta["resubmittable"], false);
    assert!(t.resubmitted_as.is_none());
    assert_eq!(h.fake.submissions().len(), 4);
}

#[tokio::test]
async fn without_auto_resubmit_a_is_asked() {
    let mut h = harness(0);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    h.restart().await;
    let t = h.task(&id);
    assert_eq!(t.meta["resubmittable"], true);
    assert!(t.resubmitted_as.is_none());
    assert!(!t.auto_resubmit_due);
    assert!(h.attempts_of(&id).is_empty());
}

/// #139: A's resubmission that admission rejects (concurrency full) does
/// not link the old task, so once a slot is free A can resubmit it again.
#[tokio::test]
async fn a_rejected_resubmission_leaves_the_old_task_resubmittable() {
    let mut h = harness(0);
    let mut g = grant(0);
    g.concurrent_tasks = 1;
    g.revision += 1;
    assert!(h.orch.store().put_grant(&g).unwrap());
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    h.restart().await;
    assert_eq!(h.task(&id).meta["resubmittable"], true);

    // Another task takes the only slot.
    let busy = h.send("other job", mode1()).await;
    h.wait_running(&busy).await;
    let t = h.resubmit(&id, None).await;
    assert_eq!(t["status"]["state"], "TASK_STATE_REJECTED", "{t}");
    // A still learns which task the rejected attempt was of (for display).
    assert_eq!(t["metadata"][EXT]["resubmit_of"], id.as_str(), "{t}");
    assert_eq!(t["metadata"][EXT]["attempt"], 2, "{t}");
    let old = h.task(&id);
    assert!(
        old.resubmitted_as.is_none(),
        "a rejected attempt does not link the old task"
    );
    assert!(old.meta.get("resubmitted_as").is_none());
    assert_eq!(old.state, TaskState::Failed);
    assert_eq!(old.meta["resubmittable"], true);

    // The slot frees; A resubmits again and it is taken.
    h.fake
        .release_blocked(&Behaviour::complete_text("other done"));
    h.wait_for(&busy, |t| t.state == TaskState::Completed).await;
    let t = h.resubmit(&id, None).await;
    assert_ne!(t["status"]["state"], "TASK_STATE_REJECTED", "{t}");
    assert_eq!(t["metadata"][EXT]["resubmit_of"], id.as_str(), "{t}");
    // The rejected attempt never ran, so this one keeps its number.
    assert_eq!(t["metadata"][EXT]["attempt"], 2, "{t}");
    let new_id = t["id"].as_str().unwrap().to_owned();
    assert_eq!(h.task(&id).resubmitted_as.as_deref(), Some(new_id.as_str()));
    assert_eq!(h.attempts_of(&id).len(), 2, "the rejected one and this one");
    // Nothing told A the old task was linked to the rejected attempt.
    let rejected_id = h
        .attempts_of(&id)
        .into_iter()
        .find(|a| a.state == TaskState::Rejected)
        .unwrap()
        .task_id;
    assert!(
        h.sent()
            .iter()
            .all(|(_, _, m)| m["resubmitted_as"] != rejected_id.as_str()),
        "no event links the old task to the rejected attempt"
    );
}

#[tokio::test]
async fn a_revoked_or_expired_grant_is_not_resubmitted() {
    for expire in [false, true] {
        let mut h = harness(3);
        h.fake.set_default(Behaviour::Block);
        let id = h.send("long job", mode1()).await;
        h.wait_running(&id).await;
        // Changed while the connector was down.
        h.orch.abort_drivers();
        let mut g = grant(3);
        g.revision = 4;
        if expire {
            h.clock.set(g.expires_at.unwrap().plus_seconds(1));
        } else {
            g.status = GrantStatus::Revoked;
        }
        h.orch.store().put_grant(&g).unwrap();
        h.restart().await;
        let t = h.task(&id);
        assert_eq!(reason(&t), "interrupted", "expire: {expire}");
        assert_eq!(t.meta["resubmittable"], false);
        assert!(h.attempts_of(&id).is_empty());
        assert_eq!(h.fake.submissions().len(), 1);
    }
}

/// An interrupted task of a requester whose pinned encryption key can't be
/// used (nothing can be sent to it) is not resubmitted automatically; it
/// stays resubmittable, so A may send it again once the two can talk.
#[tokio::test]
async fn a_requester_whose_key_cant_be_used_gets_no_automatic_resubmission() {
    let mut h = harness(3);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    // As `restart`, with the key flagged before the reconciliation.
    h.orch.abort_drivers();
    h.fake.set_restart_behaviour(RestartBehaviour::Vanish);
    h.fake.restart(0);
    h.proxy.keys.lock().unwrap().clear();
    h.orch = build(&h);
    h.orch
        .set_key_unusable_check(Arc::new(|_: &batonly_core::types::DeviceId| true));
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "interrupted");
    assert_eq!(t.meta["resubmittable"], true);
    assert!(!t.auto_resubmit_due, "decided: not resubmitted");
    assert!(t.resubmitted_as.is_none());
    assert!(h.attempts_of(&id).is_empty());
    assert_eq!(h.fake.submissions().len(), 1);
}

#[tokio::test]
async fn a_turn_the_runtime_may_still_run_is_not_resubmitted() {
    let mut h = harness(3);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("maybe resumed", mode1()).await;
    h.wait_running(&id).await;
    h.orch.abort_drivers();
    h.fake
        .set_restart_behaviour(RestartBehaviour::RerunUnfollowable);
    h.fake.restart(0);
    h.orch = build(&h);
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert_eq!(t.meta["runtime_may_continue"], true);
    assert_eq!(t.meta["resubmittable"], true);
    assert!(t.resubmitted_as.is_none());
    assert!(!t.auto_resubmit_due);
    assert!(h.attempts_of(&id).is_empty());
}

#[tokio::test]
async fn runtime_not_ready_is_retried_once_after_the_warm_up() {
    let h = harness(3);
    // The runtime has only just started: an empty COMPLETED is the
    // warm-up race.
    h.fake.restart(0);
    h.orch.reconcile_on_start().await.unwrap();
    h.fake.script(Behaviour::EmptyCompleted);
    let id = h.send("quick one", mode1()).await;
    let t = h.wait_for(&id, |t| t.resubmitted_as.is_some()).await;
    assert_eq!(reason(&t), "runtime_not_ready");
    let second = t.resubmitted_as.unwrap();
    // It waits out the warm-up window before it starts.
    let s = h.task(&second);
    assert_eq!(s.state, TaskState::Submitted);
    assert!(s.start_after.is_some());
    h.orch.tick().await.unwrap();
    assert_eq!(h.task(&second).state, TaskState::Submitted);
    assert_eq!(h.fake.submissions().len(), 1);

    // Past the window the runtime restarts again, so attempt 2 is the
    // warm-up race too: no second automatic retry in this chain.
    h.clock.set(common::now().plus_seconds(61));
    h.fake.restart(0);
    h.fake.script(Behaviour::EmptyCompleted);
    h.orch.tick().await.unwrap();
    let s = h.wait_for(&second, |t| t.state.is_terminal()).await;
    assert_eq!(reason(&s), "runtime_not_ready");
    assert_eq!(s.meta["resubmittable"], true);
    assert!(s.resubmitted_as.is_none());
    assert!(!s.auto_resubmit_due);
    assert_eq!(h.fake.submissions().len(), 2);

    // A's user can still resubmit it by hand.
    h.fake.script(Behaviour::complete_text("third time"));
    let third = h.resubmit(&second, None).await;
    assert_ne!(third["status"]["state"], "TASK_STATE_REJECTED");
    let third = third["id"].as_str().unwrap().to_owned();
    assert_eq!(h.task(&third).attempt, 3);
}

#[tokio::test]
async fn a_crash_before_the_hook_resubmits_once_on_restart() {
    let mut h = harness(2);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;

    // The process dies right after the FAILED commit, before the hook's
    // own commit.
    h.orch.abort_drivers();
    h.fake.set_restart_behaviour(RestartBehaviour::Vanish);
    h.fake.restart(0);
    h.orch = build(&h);
    h.orch.store().crash_after_state(TaskState::Failed);
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Failed);
    assert!(t.auto_resubmit_due, "the decision was not made");
    assert!(t.resubmitted_as.is_none());
    assert!(h.attempts_of(&id).is_empty());

    // On restart the decision is made, once.
    h.fake.script(Behaviour::complete_text("done"));
    h.orch.abort_drivers();
    h.orch = build(&h);
    h.orch.reconcile_on_start().await.unwrap();
    let t = h.task(&id);
    assert!(!t.auto_resubmit_due);
    let new_id = t.resubmitted_as.expect("resubmitted on restart");
    h.wait_for(&new_id, |t| t.state == TaskState::Completed)
        .await;
    for _ in 0..2 {
        h.orch.abort_drivers();
        h.orch = build(&h);
        h.orch.reconcile_on_start().await.unwrap();
    }
    assert_eq!(h.attempts_of(&id).len(), 1);
    assert_eq!(h.fake.submissions().len(), 2);
}

#[tokio::test]
async fn a_task_with_files_is_left_to_a() {
    let mut h = harness(3);
    h.fake.set_default(Behaviour::Block);
    h.fake
        .set_file_limits(Some(batonly_connector::runtime::FileLimits {
            max_file_bytes: 1 << 20,
            media_types: vec!["text/*".into()],
            max_total_bytes: None,
            turn_bytes: None,
        }));
    let blob = h.blobs.insert(b"some notes");
    let mut m = msg("read this");
    let part = blob.to_part(Some("notes.txt".into()), Some("text/plain".into()));
    m["parts"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(part).unwrap());
    let r = h
        .request(json!({
            "a2a_version": "1.0", "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": uuid(), "method": "SendMessage",
                    "params": {"message": m, "configuration": {"acceptedOutputModes": ["text/plain"]}}},
            "task": mode1()
        }))
        .await;
    let id = r.result.unwrap()["task"]["id"].as_str().unwrap().to_owned();
    let t = h.wait_running(&id).await;
    assert_eq!(t.attachments.len(), 1);
    h.restart().await;
    let t = h.task(&id);
    assert_eq!(t.meta["resubmittable"], true);
    assert!(t.resubmitted_as.is_none());
    assert!(h.attempts_of(&id).is_empty());
}

#[tokio::test]
async fn a_mode_2_resubmission_asks_a_for_a_key_before_it_starts() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode2()).await;
    h.wait_running(&id).await;
    h.fake
        .script(Behaviour::complete_text("done with the new key"));
    h.restart().await;

    let old = h.task(&id);
    let new_id = old.resubmitted_as.clone().expect("resubmitted");
    let new = h.task(&new_id);
    assert_eq!(new.state, TaskState::Submitted);
    assert!(new.credential.is_none());
    assert_eq!(new.caps.spend_usd.as_ref().unwrap().as_str(), "0.50");
    // The old key is released; the new task asks for one, naming none.
    let sent: Vec<_> = h
        .sent()
        .into_iter()
        .filter(|(t, _, _)| *t == id || *t == new_id)
        .map(|(t, k, v)| (if t == id { "old" } else { "new" }, k, v))
        .collect();
    let at = |who: &str, kind: &str| {
        sent.iter()
            .position(|(w, k, _)| *w == who && k == kind)
            .unwrap_or_else(|| panic!("no {kind} for {who} in {sent:?}"))
    };
    assert!(at("old", "credential.release") < at("new", "task:TASK_STATE_SUBMITTED"));
    let req = at("new", "credential.request");
    assert!(at("new", "task:TASK_STATE_SUBMITTED") < req);
    assert_eq!(
        sent[req].2,
        json!({"reason": "missing", "credential_id": null})
    );

    // It waits for the key, asking again once a minute.
    let requests = |h: &Harness| {
        h.sent()
            .iter()
            .filter(|(t, k, _)| *t == new_id && k == "credential.request")
            .count()
    };
    h.orch.tick().await.unwrap();
    assert_eq!(h.task(&new_id).state, TaskState::Submitted);
    assert_eq!(requests(&h), 1);
    h.clock.set(common::now().plus_seconds(61));
    h.orch.tick().await.unwrap();
    assert_eq!(requests(&h), 2);
    h.orch.tick().await.unwrap();
    assert_eq!(requests(&h), 2);
    // Every request (the re-send too) names no key and comes after the new
    // task's first event, which A needs to know the task.
    let sent = h.sent();
    let task_at = sent
        .iter()
        .position(|(t, k, _)| *t == new_id && k.starts_with("task:"))
        .unwrap();
    for (i, (t, k, v)) in sent.iter().enumerate() {
        if *t == new_id && k == "credential.request" {
            assert!(i > task_at);
            assert_eq!(*v, json!({"reason": "missing", "credential_id": null}));
        }
    }

    // A's key arrives: the task starts with it.
    let cid = "019a7a3e-5c00-7000-8000-0000000000e2";
    let cred: Credential = serde_json::from_value(credential(cid)).unwrap();
    h.orch
        .credential_provide(&common::requester(), Some(&new_id), None, cred, None)
        .await
        .unwrap();
    let done = h
        .wait_for(&new_id, |t| t.state == TaskState::Completed)
        .await;
    assert_eq!(done.credential.unwrap().credential_id, cid);
    assert_eq!(done.attempt, 2);
    assert_eq!(h.fake.submissions().len(), 2);
}

#[tokio::test]
async fn a_replaced_key_is_released_once_no_call_uses_it_or_with_the_task_end() {
    // #195: a renewal while a model call still uses the old key. B takes
    // the new key at once but releases the old one only once no call uses
    // it, so A doesn't disable it under that call; the task's end releases
    // whatever is left.
    let h = harness(0);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode2()).await;
    h.wait_running(&id).await;
    let releases = |h: &Harness| -> Vec<(String, String)> {
        h.sent()
            .into_iter()
            .filter(|(t, k, _)| *t == id && k == "credential.release")
            .map(|(_, _, v)| {
                (
                    v["credential_id"].as_str().unwrap().to_owned(),
                    v["reason"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let provide = |cid: &'static str| {
        let cred: Credential = serde_json::from_value(credential(cid)).unwrap();
        let orch = h.orch.clone();
        let id = id.clone();
        async move {
            orch.credential_provide(&common::requester(), Some(&id), None, cred, None)
                .await
                .unwrap();
        }
    };
    let in_use = |v: bool| {
        h.proxy
            .replaced_in_use
            .store(v, std::sync::atomic::Ordering::SeqCst);
    };
    let first = "019a7a3e-5c00-7000-8000-0000000000e1";
    let second = "019a7a3e-5c00-7000-8000-0000000000e4";
    let third = "019a7a3e-5c00-7000-8000-0000000000e5";

    in_use(true);
    provide(second).await;
    let c = h.task(&id).credential.unwrap();
    assert_eq!(c.credential_id, second);
    assert_eq!(c.replaced, vec![first.to_owned()]);
    assert!(releases(&h).is_empty(), "held back while a call uses it");
    h.orch.tick().await.unwrap();
    assert!(releases(&h).is_empty(), "still in use");
    // The call is done (and costed): the next tick releases the old key.
    in_use(false);
    h.orch.tick().await.unwrap();
    assert_eq!(
        releases(&h),
        vec![(first.to_owned(), "replaced".to_owned())]
    );
    assert!(h.task(&id).credential.unwrap().replaced.is_empty());
    h.orch.tick().await.unwrap();
    assert_eq!(releases(&h).len(), 1, "released once");

    // Again, but the task ends while the call is still running: its end
    // releases both keys.
    in_use(true);
    provide(third).await;
    assert_eq!(releases(&h).len(), 1);
    h.orch.cancel_by_provider(&id).await.unwrap();
    let mut r = releases(&h);
    r.sort();
    assert_eq!(r.len(), 3, "{r:?}");
    assert_eq!(r[0], (first.to_owned(), "replaced".to_owned()));
    assert_eq!(r[1], (second.to_owned(), "replaced".to_owned()));
    assert_eq!(r[2].0, third);
    h.orch.tick().await.unwrap();
    assert_eq!(releases(&h).len(), 3, "nothing released twice");
}

#[tokio::test]
async fn a_renewal_the_store_cannot_record_is_undone_in_the_proxy() {
    // #195 review L2: the proxy took the new key, then the store failed to
    // record it. The proxy goes back to the old key, which the task still
    // names, and the call fails.
    let h = harness(0);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode2()).await;
    h.wait_running(&id).await;
    let orch = h.orch.clone();
    *h.proxy.hook.lock().unwrap() = Some(("renew", Box::new(move || orch.store().crash_now())));
    let second = "019a7a3e-5c00-7000-8000-0000000000e6";
    let cred: Credential = serde_json::from_value(credential(second)).unwrap();
    let r = h
        .orch
        .credential_provide(&common::requester(), Some(&id), None, cred, None)
        .await;
    assert!(r.is_err(), "the store failed");
    assert_eq!(
        *h.proxy.reverted.lock().unwrap(),
        vec![(id.clone(), second.to_owned())]
    );
    let c = h.task(&id).credential.unwrap();
    assert_eq!(c.credential_id, "019a7a3e-5c00-7000-8000-0000000000e1");
    assert_eq!(c.replaced, Vec::<String>::new());
}

#[tokio::test]
async fn a_start_the_store_cannot_record_leaves_the_task_open_to_keys() {
    // #195 review L4: the session started, then the WORKING commit failed.
    // Only the session is stopped: the task is still queued, keeps its key
    // and is not closed to keys (no full `stop`).
    let h = harness(0);
    let orch = h.orch.clone();
    *h.proxy.hook.lock().unwrap() = Some(("start", Box::new(move || orch.store().crash_now())));
    let id = h.send("long job", mode2()).await;
    for _ in 0..2000 {
        if !h.proxy.session_stops.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(*h.proxy.session_stops.lock().unwrap(), vec![id.clone()]);
    assert_eq!(h.task(&id).state, TaskState::Submitted);
    assert!(
        h.proxy.keys.lock().unwrap().contains(&id),
        "not stopped in full"
    );
}

#[tokio::test]
async fn a_mode_2_resubmission_with_no_key_from_a_fails_and_frees_its_slot() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode2()).await;
    h.wait_running(&id).await;
    h.restart().await;
    let new_id = h.task(&id).resubmitted_as.expect("resubmitted");
    let w = h.task(&new_id).key_wait.expect("waiting for a key");
    assert_eq!(w.deadline, common::now().plus_seconds(600));

    h.clock.set(common::now().plus_seconds(601));
    h.orch.tick().await.unwrap();
    let t = h.task(&new_id);
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "credential_missing");
    assert_eq!(t.meta["resubmittable"], true);
    assert!(!t.auto_resubmit_due);
    let open = h
        .orch
        .store()
        .open_tasks_for_grant(&common::grant().grant_id)
        .unwrap();
    assert!(open.is_empty(), "the concurrency slot is free");
    assert_eq!(h.fake.submissions().len(), 1);

    // A key that arrives late is released.
    let cid = "019a7a3e-5c00-7000-8000-0000000000e3";
    let cred: Credential = serde_json::from_value(credential(cid)).unwrap();
    h.orch
        .credential_provide(&common::requester(), Some(&new_id), None, cred, None)
        .await
        .unwrap();
    assert!(
        h.sent().iter().any(|(t, k, v)| *t == new_id
            && k == "credential.release"
            && v["credential_id"] == cid)
    );
}

#[tokio::test]
async fn a_resubmission_by_a_after_the_connector_s_gets_that_attempt() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    h.restart().await;
    let auto = h.task(&id).resubmitted_as.expect("resubmitted");

    // A's user pressed resubmit before A heard of the new attempt.
    let t = h.resubmit(&id, None).await;
    assert_eq!(t["id"], auto.as_str());
    assert_ne!(t["status"]["state"], "TASK_STATE_REJECTED");
    assert_eq!(h.attempts_of(&id).len(), 1);
    // The same again (a retry) gets the same answer.
    assert_eq!(h.resubmit(&id, None).await["id"], auto.as_str());
}

#[tokio::test]
async fn a_mode_2_resubmission_by_a_gives_the_connector_s_attempt_its_key() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode2()).await;
    h.wait_running(&id).await;
    h.fake.script(Behaviour::complete_text("done with A's key"));
    h.restart().await;
    let auto = h.task(&id).resubmitted_as.expect("resubmitted");
    assert!(h.task(&auto).credential.is_none());

    let cid = "019a7a3e-5c00-7000-8000-0000000000e4";
    let t = h.resubmit(&id, Some(credential(cid))).await;
    assert_eq!(t["id"], auto.as_str());
    let done = h.wait_for(&auto, |t| t.state == TaskState::Completed).await;
    assert_eq!(done.credential.unwrap().credential_id, cid);
    assert_eq!(h.attempts_of(&id).len(), 1);
}

impl Harness {
    /// The connector dies with `id` running and restarts; reconciliation
    /// runs in the background with the hook held by `gate`. Returns once
    /// `id` is FAILED (committed, its hook not run yet).
    async fn restart_holding_the_hook(
        &mut self,
        id: &str,
    ) -> (
        Arc<tokio::sync::Semaphore>,
        tokio::task::JoinHandle<batonly_connector::orchestrator::ReconcileReport>,
    ) {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        self.hook = Arc::new(GatedHook(gate.clone()));
        self.orch.abort_drivers();
        self.fake.set_restart_behaviour(RestartBehaviour::Vanish);
        self.fake.restart(0);
        self.orch = build(self);
        let orch = self.orch.clone();
        let reconcile = tokio::spawn(async move { orch.reconcile_on_start().await.unwrap() });
        self.wait_for(id, |t| t.state == TaskState::Failed).await;
        (gate, reconcile)
    }

    /// The one attempt of `id` that is not a refusal.
    fn only_attempt(&self, id: &str) -> TaskRecord {
        let mut a: Vec<_> = self
            .attempts_of(id)
            .into_iter()
            .filter(|t| t.state != TaskState::Rejected)
            .collect();
        assert_eq!(a.len(), 1, "{a:?}");
        let t = a.remove(0);
        let old = self.task(id);
        assert_eq!(old.resubmitted_as.as_deref(), Some(t.task_id.as_str()));
        assert!(!old.auto_resubmit_due);
        t
    }
}

/// A's resubmission is committed before the hook runs: A's attempt is the
/// one, and the hook decides not to make another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn race_a_s_resubmission_first() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    let (gate, reconcile) = h.restart_holding_the_hook(&id).await;
    let t = h.resubmit(&id, None).await;
    gate.add_permits(1);
    reconcile.await.unwrap();
    let only = h.only_attempt(&id);
    assert_eq!(t["id"], only.task_id.as_str());
    assert!(!only.connector_resubmission, "A's own attempt");
    h.orch.abort_drivers();
}

/// A's resubmission is rejected (concurrency full) while the hook is held;
/// a slot frees before the hook runs. The hook must not start an attempt
/// of its own: A decided, and would never show it. Exactly one outcome
/// (A's rejected attempt), no orphan, and the old task is not linked
/// (#139, #37 review S1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn race_a_s_rejected_resubmission_first_keeps_the_hook_out() {
    let mut h = harness(1);
    let mut g = grant(1);
    g.concurrent_tasks = 1;
    g.revision += 1;
    assert!(h.orch.store().put_grant(&g).unwrap());
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    let (gate, reconcile) = h.restart_holding_the_hook(&id).await;
    assert!(h.task(&id).auto_resubmit_due);
    let busy = h.send("other job", mode1()).await;
    h.wait_running(&busy).await;
    let t = h.resubmit(&id, None).await;
    assert_eq!(t["status"]["state"], "TASK_STATE_REJECTED", "{t}");
    let old = h.task(&id);
    assert!(old.resubmitted_as.is_none());
    assert!(
        !old.auto_resubmit_due,
        "A's decision clears the hook's mark"
    );
    // The slot frees, then the hook runs.
    h.fake
        .release_blocked(&Behaviour::complete_text("other done"));
    h.wait_for(&busy, |t| t.state == TaskState::Completed).await;
    gate.add_permits(1);
    reconcile.await.unwrap();
    let attempts = h.attempts_of(&id);
    assert_eq!(attempts.len(), 1, "{attempts:?}");
    assert_eq!(attempts[0].state, TaskState::Rejected);
    assert_eq!(attempts[0].task_id, t["id"].as_str().unwrap());
    assert!(h.task(&id).resubmitted_as.is_none());
    h.orch.abort_drivers();
}

/// The hook commits first: A's resubmission is answered with the
/// connector's attempt (the early check in `resubmission`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn race_the_hook_first() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    let (gate, reconcile) = h.restart_holding_the_hook(&id).await;
    gate.add_permits(1);
    reconcile.await.unwrap();
    let t = h.resubmit(&id, None).await;
    let only = h.only_attempt(&id);
    assert!(only.connector_resubmission);
    assert_eq!(t["id"], only.task_id.as_str());
    assert_ne!(t["status"]["state"], "TASK_STATE_REJECTED");
    h.orch.abort_drivers();
}

/// A's resubmission passes the early check while the hook holds the
/// admission lock, then its insert is declined (the hook linked the old
/// task meanwhile) and it falls back to the connector's attempt. In Mode
/// 2 that is visible: A's key was registered for a task that was never
/// stored, then the connector's attempt took it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn race_declined_at_insert_falls_back_to_the_connector_s_attempt() {
    let mut h = harness(1);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode2()).await;
    h.wait_running(&id).await;
    let (gate, reconcile) = h.restart_holding_the_hook(&id).await;
    let reached = Arc::new(tokio::sync::Notify::new());
    let go = Arc::new(tokio::sync::Semaphore::new(0));
    h.orch.pause_auto_resubmit(reached.clone(), go.clone());
    gate.add_permits(1);
    // The hook holds the admission lock and has not decided yet.
    reached.notified().await;
    let cid = "019a7a3e-5c00-7000-8000-0000000000e5";
    let a = h.resubmit(&id, Some(credential(cid)));
    tokio::pin!(a);
    // One poll runs A's request through the early check to the admission
    // lock the hook holds, where it must be left waiting (no sleep).
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(a.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "A's request waits for the lock");
    assert!(h.task(&id).resubmitted_as.is_none(), "not linked yet");
    go.add_permits(1);
    let t = a.await;
    reconcile.await.unwrap();

    let only = h.only_attempt(&id);
    assert!(only.connector_resubmission);
    assert_eq!(t["id"], only.task_id.as_str());
    let registered = h.proxy.registered.lock().unwrap().clone();
    let declined: Vec<_> = registered
        .iter()
        .filter(|t| h.orch.store().task(t).unwrap().is_none())
        .collect();
    assert_eq!(declined.len(), 1, "A's declined insert: {registered:?}");
    assert_eq!(registered.last(), Some(&only.task_id));
    let done = h.wait_for(&only.task_id, |t| t.credential.is_some()).await;
    assert_eq!(done.credential.unwrap().credential_id, cid);
    h.orch.abort_drivers();
}

/// A crash between the FAILED commit and the hook, with a runtime that
/// keeps running what it gets: on restart the hook's new attempt is
/// started once, not taken for a task to reattach.
#[tokio::test]
async fn a_crash_before_the_hook_starts_the_new_attempt_once() {
    let mut h = harness(2);
    h.fake.set_default(Behaviour::Block);
    let id = h.send("long job", mode1()).await;
    h.wait_running(&id).await;
    h.orch.abort_drivers();
    h.fake.set_restart_behaviour(RestartBehaviour::Vanish);
    h.fake.restart(0);
    h.orch = build(&h);
    h.orch.store().crash_after_state(TaskState::Failed);
    h.orch.reconcile_on_start().await.unwrap();
    assert!(h.task(&id).auto_resubmit_due);

    h.orch.abort_drivers();
    h.fake.set_restart_behaviour(RestartBehaviour::Keep);
    h.orch = build(&h);
    let report = h.orch.reconcile_on_start().await.unwrap();
    let new_id = h.task(&id).resubmitted_as.expect("resubmitted");
    assert!(!report.reattached.contains(&new_id), "{report:?}");
    assert!(!report.interrupted.contains(&new_id), "{report:?}");
    assert!(report.started.contains(&new_id), "{report:?}");
    let t = h.wait_running(&new_id).await;
    assert_eq!(t.state, TaskState::Working);
    let working = h
        .sent()
        .iter()
        .filter(|(t, k, _)| *t == new_id && k == "status:TASK_STATE_WORKING")
        .count();
    assert_eq!(working, 1);
    assert_eq!(h.fake.submissions().len(), 2);
    h.orch.abort_drivers();
}

/// #449: the connector's own resubmission keeps its original's place in its
/// runtime context: a task sent after the original waits for it too, and
/// the resubmission, waiting nowhere, keeps its first attempt's wall clock.
#[tokio::test]
async fn an_automatic_resubmission_keeps_its_place_in_its_context() {
    let mut h = harness(1);
    h.fake.set_one_turn_per_context(true);
    h.fake.set_default(Behaviour::Block);
    let first = h.send("long job", mode1()).await;
    h.wait_running(&first).await;
    let second = h.send("second", mode1()).await;
    h.orch.tick().await.unwrap();
    let t = h.task(&second);
    assert_eq!(t.state, TaskState::Submitted);
    assert_eq!(t.waiting_behind.as_deref(), Some(first.as_str()));

    h.restart().await;
    let old = h.task(&first);
    assert_eq!(reason(&old), "interrupted");
    let again = old.resubmitted_as.clone().expect("resubmitted");
    h.orch.tick().await.unwrap();
    let t = h.wait_running(&again).await;
    assert_eq!(t.admission_seq, old.admission_seq);
    assert_eq!(t.started_at, old.started_at, "it did not wait");
    let t = h.task(&second);
    assert!(t.admission_seq > old.admission_seq);
    assert_eq!(t.state, TaskState::Submitted);
    assert_eq!(t.waiting_behind.as_deref(), Some(again.as_str()));
}

/// #449 review: the resubmission of a task from before admission numbers
/// (0, ahead of every numbered task) keeps its place with the lowest
/// number: a task sent after its original still waits for it.
#[tokio::test]
async fn the_resubmission_of_a_task_from_before_the_numbers_keeps_its_place() {
    let mut h = harness(1);
    h.fake.set_one_turn_per_context(true);
    h.fake.set_default(Behaviour::Block);
    let first = h.send("long job", mode1()).await;
    h.wait_running(&first).await;
    h.orch
        .store()
        .update_task(&first, |r| {
            r.admission_seq = 0;
            Some(Vec::new())
        })
        .unwrap();
    assert_eq!(h.task(&first).admission_seq, 0);
    let second = h.send("second", mode1()).await;
    h.orch.tick().await.unwrap();
    assert!(h.task(&second).admission_seq > 1);
    assert_eq!(
        h.task(&second).waiting_behind.as_deref(),
        Some(first.as_str())
    );

    h.restart().await;
    let old = h.task(&first);
    assert_eq!(reason(&old), "interrupted");
    let again = old.resubmitted_as.clone().expect("resubmitted");
    h.orch.tick().await.unwrap();
    let t = h.wait_running(&again).await;
    assert_eq!(t.admission_seq, 1);
    let t = h.task(&second);
    assert_eq!(t.state, TaskState::Submitted);
    assert_eq!(t.waiting_behind.as_deref(), Some(again.as_str()));
}

/// #449 M-b: a resubmission that waits behind another task in its context
/// keeps its first attempt's wall-clock start while it waits (the cap
/// bounds the wait), and A is told it waits.
#[tokio::test]
async fn a_waiting_resubmission_keeps_its_first_attempt_s_wall_clock() {
    let mut h = harness(0);
    h.fake.set_one_turn_per_context(true);
    h.fake.set_default(Behaviour::Block);
    let first = h.send("long job", mode1()).await;
    let started = h.wait_running(&first).await.started_at;
    assert!(started.is_some());
    let second = h.send("second", mode1()).await;
    h.restart().await;
    assert_eq!(reason(&h.task(&first)), "interrupted");
    h.orch.tick().await.unwrap();
    h.wait_running(&second).await;

    let again = h.resubmit(&first, None).await;
    let id = again["id"].as_str().unwrap().to_owned();
    h.orch.tick().await.unwrap();
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Submitted);
    assert_eq!(t.waiting_behind.as_deref(), Some(second.as_str()));
    assert_eq!(t.started_at, started, "the first attempt's start");
    assert_eq!(t.meta["waiting_on"], "earlier_task");
}
