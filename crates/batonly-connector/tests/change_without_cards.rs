//! "Ask for a change" to an agent that is not offered as cards (C53
//! follow-up, #1454; docs/protocol/card.md § Passing a card): the plain
//! first pass is Version 1 and a change of it is admitted, runs and takes
//! the next version. Any other card to such an agent is still refused.
#![allow(clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::clock::ManualClock;
use batonly_connector::orchestrator::{AskRequester, Config, Deps, NoProxy, Orchestrator};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, JsonRpcResponse, TaskState};
use batonly_core::types::DeviceId;
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";
const GRANT: &str = "019a7a3e-4000-7000-8000-000000000001";
const CONTEXT: &str = "019a7a3e-5c00-7000-8000-0000000000c1";

struct H {
    orch: Orchestrator,
    #[allow(dead_code)]
    dir: tempfile::TempDir,
}

/// The agent has no owner record, so its Agent Card carries no `cards`.
fn harness() -> H {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake),
        outbox: Arc::new(MemoryOutbox::new()),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock),
        offers: [("research".to_owned(), common::offer())].into(),
        config: Config {
            ready_wait: Duration::from_secs(2),
            ready_poll: Duration::from_millis(1),
            cancel_timeout: Duration::from_secs(1),
            ..Config::default()
        },
        unverified: Arc::new(|_: &DeviceId| false),
    });
    // The grant shares plain chat, as a friend's first "Something else" needs.
    let mut grant = common::grant();
    grant.agents[0].plain_chat = Some(batonly_core::grant::SkillPolicy::Auto);
    orch.store().put_grant(&grant).unwrap();
    H { orch, dir }
}

fn new_id() -> String {
    batonly_connector::ids::new_id()
}

fn message(text: &str, refs: Option<&str>) -> Value {
    let mut m = json!({"messageId": new_id(), "contextId": CONTEXT, "role": "ROLE_USER",
                       "parts": [{"text": text}]});
    if let Some(r) = refs {
        m["referenceTaskIds"] = json!([r]);
    }
    m
}

fn sidecar(skill: Option<&str>, card: Option<Value>) -> Value {
    let mut v = json!({"grant_id": GRANT, "grant_revision": 3, "agent_id": "research", "mode": 1});
    if let Some(s) = skill {
        v["skill_id"] = json!(s);
    }
    if let Some(c) = card {
        v["card"] = c;
    }
    v
}

impl H {
    async fn send(&self, message: Value, task: Value) -> JsonRpcResponse {
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": new_id(), "method": "SendMessage",
                    "params": {"message": message}},
            "task": task
        }))
        .unwrap();
        self.orch
            .handle_request(&common::requester(), Some("env-1"), req)
            .await
    }

    fn task(&self, r: &JsonRpcResponse) -> TaskRecord {
        let id = r.result.as_ref().unwrap_or_else(|| panic!("{r:?}"))["task"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        self.orch.store().task(&id).unwrap().unwrap()
    }

    async fn finished(&self, id: &str) -> TaskRecord {
        for _ in 0..2000 {
            let t = self.orch.store().task(id).unwrap().unwrap();
            if t.state.is_terminal() {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("task {id} never ended");
    }

    /// A plain first pass (no card), finished.
    async fn first(&self) -> TaskRecord {
        let r = self.send(message("Hello", None), sidecar(None, None)).await;
        let t = self.task(&r);
        assert_eq!(t.card_id, None);
        self.finished(&t.task_id).await
    }

    async fn change(&self, of: &str, note: &str) -> JsonRpcResponse {
        self.send(
            message(note, Some(of)),
            sidecar(None, Some(json!({"change_of": of}))),
        )
        .await
    }
}

fn code(r: &JsonRpcResponse) -> i64 {
    r.error
        .as_ref()
        .unwrap_or_else(|| panic!("no error in {r:?}"))
        .code
}

#[tokio::test]
async fn a_change_of_the_first_pass_is_admitted_and_runs_as_version_2_then_3() {
    let h = harness();
    let first = h.first().await;
    assert_eq!(first.state, TaskState::Completed);
    let r = h.change(&first.task_id, "Shorter please.").await;
    let v2 = h.task(&r);
    assert_ne!(v2.state, TaskState::Rejected, "{:?}", v2.meta);
    assert_eq!(v2.card_id.as_deref(), Some(first.task_id.as_str()));
    assert_eq!(v2.version, Some(2));
    let v2 = h.finished(&v2.task_id).await;
    assert_eq!(v2.state, TaskState::Completed, "{:?}", v2.meta);
    // The next change names the same card, whatever the version before.
    let r = h.change(&first.task_id, "Shorter still.").await;
    let v3 = h.task(&r);
    assert_eq!(v3.card_id.as_deref(), Some(first.task_id.as_str()));
    assert_eq!(v3.version, Some(3));
    assert_eq!(h.finished(&v3.task_id).await.state, TaskState::Completed);
}

#[tokio::test]
async fn a_change_of_a_task_that_is_not_in_the_conversation_is_card_gone() {
    let h = harness();
    let _ = h.first().await;
    let gone = new_id();
    let r = h.change(&gone, "Shorter please.").await;
    let t = h.task(&r);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(
        t.meta.get("reason").and_then(Value::as_str),
        Some("card_gone")
    );
    assert_eq!(t.card_id, None);
}

#[tokio::test]
async fn a_change_that_names_a_skill_the_first_pass_did_not_is_malformed() {
    let h = harness();
    let first = h.first().await;
    let r = h
        .send(
            message("Shorter please.", Some(&first.task_id)),
            sidecar(Some("summarise"), Some(json!({"change_of": first.task_id}))),
        )
        .await;
    assert_eq!(code(&r), -32602, "{r:?}");
}

#[tokio::test]
async fn any_other_card_to_such_an_agent_is_still_refused() {
    let h = harness();
    // A first pass with gaps.
    let r = h
        .send(
            message("x", None),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["a", "b"], "card_revision": 1})),
            ),
        )
        .await;
    assert_eq!(code(&r), -32602, "{r:?}");
    // An empty card.
    let r = h
        .send(message("x", None), sidecar(None, Some(json!({}))))
        .await;
    assert_eq!(code(&r), -32602, "{r:?}");
    // A change that is not shaped as one: no referenceTaskIds, a file, no note.
    let first = h.first().await;
    let r = h
        .send(
            message("x", None),
            sidecar(None, Some(json!({"change_of": first.task_id}))),
        )
        .await;
    assert_eq!(code(&r), -32602, "{r:?}");
    let r = h
        .send(
            json!({"messageId": new_id(), "contextId": CONTEXT, "role": "ROLE_USER",
                   "parts": [], "referenceTaskIds": [first.task_id]}),
            sidecar(None, Some(json!({"change_of": first.task_id}))),
        )
        .await;
    assert_eq!(code(&r), -32602, "{r:?}");
}

#[tokio::test]
async fn a_change_note_with_hidden_text_is_refused() {
    let h = harness();
    let first = h.first().await;
    let r = h.change(&first.task_id, "Shorter\u{E0041}").await;
    let t = h.task(&r);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(
        t.meta.get("reason").and_then(Value::as_str),
        Some("input_hidden_text")
    );
}

#[tokio::test]
async fn a_change_of_a_refused_first_pass_is_card_gone() {
    let h = harness();
    // Hidden text: refused at admission, so no piece to change.
    let r = h
        .send(message("Hi\u{E0041}", None), sidecar(None, None))
        .await;
    let refused = h.task(&r);
    assert_eq!(refused.state, TaskState::Rejected);
    let r = h.change(&refused.task_id, "Shorter please.").await;
    let t = h.task(&r);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(
        t.meta.get("reason").and_then(Value::as_str),
        Some("card_gone")
    );
}
