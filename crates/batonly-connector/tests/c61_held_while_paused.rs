//! C61 (#1462): a card that meets a runtime the shared agent's lockdown
//! refuses (a setting turned on by hand) never started. After the start
//! tries it ends `CANCELED` with `sharing_paused`, with no start time and
//! nothing of the lockdown's text, so the friend is told "off right now",
//! not "stopped before it finished". A runtime that is merely down still
//! fails `runtime_unavailable`, and a card that started and is then paused
//! carries its start time (the friend page keeps the stopped slip for it).
#![allow(clippy::disallowed_methods)]

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::ManualClock;
use batonly_connector::orchestrator::{AskRequester, Config, Deps, NoProxy, Orchestrator};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, JsonRpcResponse, TaskState};
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";

struct Harness {
    orch: Orchestrator,
    fake: FakeAdapter,
    outbox: Arc<MemoryOutbox>,
    _dir: tempfile::TempDir,
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    let mut offers = HashMap::new();
    offers.insert("research".to_owned(), common::offer());
    let outbox = Arc::new(MemoryOutbox::new());
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: outbox.clone(),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock),
        offers,
        config: Config {
            ready_wait: Duration::from_secs(2),
            ready_poll: Duration::from_millis(1),
            cancel_timeout: Duration::from_secs(1),
            ..Config::default()
        },
        unverified: Arc::new(|_: &batonly_core::types::DeviceId| false),
    });
    orch.store().put_grant(&common::grant()).unwrap();
    Harness {
        orch,
        fake,
        outbox,
        _dir: dir,
    }
}

impl Harness {
    async fn send(&self) -> JsonRpcResponse {
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": batonly_connector::ids::new_id(), "method": "SendMessage",
                    "params": {"message": {"messageId": batonly_connector::ids::new_id(),
                        "contextId": "019a7a3e-5c00-7000-8000-0000000000c1",
                        "role": "ROLE_USER", "parts": [{"text": "Summarise this"}]},
                        "configuration": {"acceptedOutputModes": ["text/plain"]}}},
            "task": {"grant_id": "019a7a3e-4000-7000-8000-000000000001", "grant_revision": 3,
                     "agent_id": "research", "skill_id": "summarise", "mode": 1}
        }))
        .unwrap();
        self.orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await
    }

    async fn pass(&self) -> String {
        let r = self.send().await;
        r.result.as_ref().unwrap()["task"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("no task in {r:?}"))
            .to_owned()
    }

    fn task(&self, id: &str) -> TaskRecord {
        self.orch.store().task(id).unwrap().unwrap()
    }

    /// The Batonly metadata of the task as `GetTask` answers it: what the
    /// friend's page reads.
    async fn wire_meta(&self, id: &str) -> Value {
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": batonly_connector::ids::new_id(),
                    "method": "GetTask", "params": {"id": id}}
        }))
        .unwrap();
        let r = self
            .orch
            .handle_request(&common::requester(), Some("env-2"), req)
            .await;
        r.result.expect("a task")["metadata"][EXT].clone()
    }

    async fn ended(&self, id: &str) -> TaskRecord {
        for _ in 0..3000 {
            let t = self.task(id);
            if t.state.is_terminal() {
                return t;
            }
            // The start tries go one to a tick.
            self.orch.tick().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("task {id} never ended: {:?}", self.task(id).state);
    }

    /// The ending `statusUpdate` event's Batonly metadata for `id`: the
    /// delta the friend's page merges into what it already held.
    fn ending_status_meta(&self, id: &str) -> Value {
        let sent = self.outbox.sent();
        for m in sent.iter().rev() {
            if let batonly_connector::outbox::Outbound::Event {
                event: batonly_core::a2a::StreamResponse::StatusUpdate(e),
            } = &m.payload
                && e.task_id == id
            {
                return e.metadata.as_ref().unwrap()[EXT].clone();
            }
        }
        panic!("no ending status update for {id}");
    }
}

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

#[tokio::test]
async fn a_card_held_by_the_lockdown_ends_as_never_started_and_paused() {
    let h = harness();
    h.fake.set_refused(Some("(live) dreaming is switched on"));
    let id = h.pass().await;
    let t = h.ended(&id).await;
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(reason(&t), "sharing_paused");
    assert!(t.started_at.is_none(), "the card never started");
    let wire = h.wire_meta(&id).await;
    assert_eq!(wire["reason"], "sharing_paused");
    assert!(wire.get("wall_clock_started_at").is_none(), "{wire}");
    assert!(
        wire.get("received_at").is_some(),
        "the friend can tell it never started: {wire}"
    );
    let ending = h.ending_status_meta(&id);
    assert_eq!(ending["reason"], "sharing_paused");
    assert!(
        ending.get("received_at").is_some(),
        "the ending event carries when it was received: {ending}"
    );
    assert!(
        h.fake.submissions().is_empty(),
        "nothing reached the runtime"
    );
    // Nothing of the lockdown's own text goes to the friend.
    let wire = serde_json::to_string(&h.wire_meta(&id).await).unwrap();
    for leak in ["dreaming", "lockdown", "switched on", "live"] {
        assert!(!wire.contains(leak), "{leak} in {wire}");
    }
}

#[tokio::test]
async fn a_card_passed_while_sharing_is_already_paused_is_refused_with_received_at() {
    let h = harness();
    h.orch.pause_sharing(common::now()).await.unwrap();
    let id = h.pass().await;
    let t = h.task(&id);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "sharing_paused");
    assert!(t.started_at.is_none(), "the card never started");
    let wire = h.wire_meta(&id).await;
    assert_eq!(wire["reason"], "sharing_paused");
    assert!(wire.get("wall_clock_started_at").is_none(), "{wire}");
    assert!(
        wire.get("received_at").is_some(),
        "the friend can tell it never started: {wire}"
    );
}

#[tokio::test]
async fn a_runtime_that_is_down_still_fails_runtime_unavailable() {
    let h = harness();
    h.fake.set_unavailable(true);
    let id = h.pass().await;
    let t = h.ended(&id).await;
    assert_eq!(t.state, TaskState::Failed);
    assert_eq!(reason(&t), "runtime_unavailable");
    assert_eq!(t.meta["resubmittable"], true);
}

#[tokio::test]
async fn a_card_that_started_and_is_then_paused_carries_its_start_time() {
    let h = harness();
    h.fake.script(Behaviour::Block);
    let id = h.pass().await;
    for _ in 0..3000 {
        if h.task(&id).state == TaskState::Working {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    h.orch.pause_sharing(common::now()).await.unwrap();
    let t = h.ended(&id).await;
    assert_eq!(t.state, TaskState::Canceled);
    assert_eq!(reason(&t), "sharing_paused");
    assert!(t.started_at.is_some(), "it did start");
    let wire = h.wire_meta(&id).await;
    assert_eq!(wire["reason"], "sharing_paused");
    assert!(
        wire.get("wall_clock_started_at").is_some(),
        "the friend page can tell it started: {wire}"
    );
}
