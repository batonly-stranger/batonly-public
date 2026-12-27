//! Phase 2D cards in the engine (C18, #1419; docs/protocol/card.md): a
//! friend's pass through the orchestrator against the in-memory runtime,
//! and "Ask for a change", the versions of one piece (C21, #1422).
//! The agent is offered as cards because the owner's record exists (its
//! view is given here as the orchestrator reads it), and the sentence
//! record comes from a stand-in for the daemon ([`Hook`]).
#![allow(
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::blob::MemoryBlobStore;
use batonly_connector::cards::{CardSetting, Sentence, SentenceRecord};
use batonly_connector::clock::ManualClock;
use batonly_connector::orchestrator::{
    AskRequester, CardsHook, Config, Deps, NoProxy, Orchestrator,
};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::owner_skills::OwnerView;
use batonly_connector::runtime::fake::{FakeAdapter, openclaw_like};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, JsonRpcResponse, TaskState};
use batonly_core::types::{DeviceId, Uuid7};
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";
const GRANT: &str = "019a7a3e-4000-7000-8000-000000000001";

/// The daemon's side: the sentence record, and the cards it was asked to
/// send.
#[derive(Default)]
struct Hook {
    records: Mutex<HashMap<String, SentenceRecord>>,
    sent: Mutex<Vec<(DeviceId, Option<String>)>>,
    /// The record can't be read (a wire-store error).
    fail: std::sync::atomic::AtomicBool,
    /// The orchestrator's outbox, to see what had gone out when the cards
    /// were sent.
    outbox: Mutex<Option<Arc<MemoryOutbox>>>,
    /// For each card send: the answers already handed to the outbox.
    answers_before: Mutex<Vec<usize>>,
}

impl CardsHook for Hook {
    fn sentence_record(
        &self,
        grant: &Uuid7,
        agent: &str,
        skill: &str,
    ) -> Result<Option<SentenceRecord>, String> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("wire store: disk I/O error".into());
        }
        Ok(self
            .records
            .lock()
            .unwrap()
            .get(&format!("{grant}/{agent}/{skill}"))
            .cloned())
    }

    fn send_cards(&self, peer: &DeviceId, envelope: Option<&str>) {
        let answers = self.outbox.lock().unwrap().as_ref().map_or(0, |o| {
            o.sent()
                .iter()
                .filter(|m| {
                    matches!(
                        m.payload,
                        batonly_connector::outbox::Outbound::Response { .. }
                    )
                })
                .count()
        });
        self.answers_before.lock().unwrap().push(answers);
        self.sent
            .lock()
            .unwrap()
            .push((peer.clone(), envelope.map(str::to_owned)));
    }
}

struct H {
    orch: Orchestrator,
    fake: FakeAdapter,
    hook: Arc<Hook>,
    /// Kept for the store's folder.
    #[allow(dead_code)]
    dir: tempfile::TempDir,
}

/// `summarise` (files on, two gaps) and `web-research` (the drafted
/// sentence) are cards; "Something else" is on.
fn settings() -> BTreeMap<String, CardSetting> {
    let summarise: Sentence = serde_json::from_value(json!([
        {"text": "Summarise this "}, {"gap": "kind of text", "word": "article"},
        {"text": " in "}, {"gap": "how long"}, {"text": "."}
    ]))
    .unwrap();
    [(
        "summarise".to_owned(),
        CardSetting {
            sentence: Some(summarise),
            files: false,
            ..Default::default()
        },
    )]
    .into()
}

/// A skill's label with no one line: its card gets N20's fallback.
fn label(skill: &str) -> batonly_connector::cards::Label {
    batonly_connector::cards::Label {
        name: skill.to_owned(),
    }
}

fn harness_with(settings: BTreeMap<String, CardSetting>, something_else: bool) -> H {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    let mut offer = common::offer();
    offer.skill_labels = offer.skills.iter().map(|s| (s.clone(), label(s))).collect();
    offer.owner = Some(Ok(OwnerView {
        on: offer.skills.clone(),
        something_else: Some(something_else),
        ask_each_task: None,
        cards: Some(settings),
    }));
    let outbox = Arc::new(MemoryOutbox::new());
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: outbox.clone(),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock),
        offers: [("research".to_owned(), offer)].into(),
        config: Config {
            ready_wait: Duration::from_secs(2),
            ready_poll: Duration::from_millis(1),
            cancel_timeout: Duration::from_secs(1),
            ..Config::default()
        },
        unverified: Arc::new(|_: &DeviceId| false),
    });
    orch.store().put_grant(&common::grant()).unwrap();
    let hook = Arc::new(Hook::default());
    *hook.outbox.lock().unwrap() = Some(outbox);
    orch.set_cards_hook(hook.clone());
    H {
        orch,
        fake,
        hook,
        dir,
    }
}

fn harness() -> H {
    harness_with(settings(), true)
}

impl H {
    /// The daemon sent this grant `skill`'s current sentence with
    /// `card_revision` `rev`.
    fn sent_sentence(&self, skill: &str, rev: u64) {
        let l = label(skill);
        let mut cards = batonly_connector::cards::cards_of(&settings(), [(skill, &l)]);
        let card = cards.remove(skill).unwrap();
        self.hook.records.lock().unwrap().insert(
            format!("{GRANT}/research/{skill}"),
            SentenceRecord {
                card_revision: rev,
                sentence: card.sentence.fingerprint(),
            },
        );
    }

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

    /// A's call of `method` (`CancelTask`, "Take it back").
    async fn call(&self, method: &str, params: Value) -> JsonRpcResponse {
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": new_id(), "method": method, "params": params}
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

    async fn wait_for(&self, id: &str, pred: impl Fn(&TaskRecord) -> bool) -> TaskRecord {
        for _ in 0..2000 {
            let t = self.orch.store().task(id).unwrap().unwrap();
            if pred(&t) {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("task {id} never got there");
    }
}

fn new_id() -> String {
    batonly_connector::ids::new_id()
}

const CONTEXT: &str = "019a7a3e-5c00-7000-8000-0000000000c1";

fn message(parts: Value) -> Value {
    json!({"messageId": new_id(), "contextId": CONTEXT, "role": "ROLE_USER", "parts": parts})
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

fn reason(t: &TaskRecord) -> &str {
    t.meta
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn rpc_error(r: &JsonRpcResponse) -> (i64, Option<String>) {
    let e = r
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("no error in {r:?}"));
    (
        e.code,
        e.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_owned),
    )
}

#[tokio::test]
async fn a_pass_gives_the_agent_the_words_built_from_the_sentence_the_owner_holds() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    let r = h
        .send(
            message(json!([{"text": "Keep the numbers."}])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    let t = h.task(&r);
    let t = h
        .wait_for(&t.task_id, |t| t.state == TaskState::Completed)
        .await;
    let built = "Summarise this report in three lines.\n\nKeep the numbers.";
    assert_eq!(t.messages[0].parts.len(), 1);
    assert_eq!(t.messages[0].parts[0].text.as_deref(), Some(built));
    assert_eq!(t.card_id.as_deref(), Some(t.task_id.as_str()));
    // The runtime got the built words, after the line naming the skill.
    let sub = h.fake.submissions().pop().unwrap();
    let texts: Vec<&str> = sub
        .message
        .parts
        .iter()
        .filter_map(|p| p.text.as_deref())
        .collect();
    assert!(texts[0].contains("summarise"), "{texts:?}");
    assert!(texts[1].ends_with(built), "{texts:?}");
    assert!(h.hook.sent.lock().unwrap().is_empty());
}

/// `GetTask` or `ListTasks` from `sender`.
async fn ask(h: &H, sender: &DeviceId, method: &str, params: Value) -> JsonRpcResponse {
    let req: A2aRequest = serde_json::from_value(json!({
        "a2a_version": "1.0",
        "extensions": [EXT],
        "rpc": {"jsonrpc": "2.0", "id": new_id(), "method": method, "params": params}
    }))
    .unwrap();
    h.orch.handle_request(sender, Some("env-ask"), req).await
}

fn times(meta: &Value) -> (Option<&str>, Option<&str>, Option<&str>) {
    let m = &meta[EXT];
    (
        m["received_at"].as_str(),
        m["wall_clock_started_at"].as_str(),
        m["ended_at"].as_str(),
    )
}

/// C24: a card carries when the owner's computer received it, when the
/// agent took it and when it came back, all on the owner's clock.
#[tokio::test]
async fn a_card_carries_when_it_was_received_taken_and_ended() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    // The answer to the pass says when it was received, and nothing ended.
    let answer = &r.result.as_ref().unwrap()["task"]["metadata"];
    let t = h.task(&r);
    let received = json!(t.created_at);
    assert_eq!(times(answer).0, received.as_str(), "{answer}");
    assert_eq!(times(answer).2, None, "{answer}");
    let t = h
        .wait_for(&t.task_id, |t| t.state == TaskState::Completed)
        .await;
    let got = ask(
        &h,
        &common::requester(),
        "GetTask",
        json!({"id": t.task_id}),
    )
    .await;
    let meta = &got.result.as_ref().unwrap_or_else(|| panic!("{got:?}"))["metadata"];
    let (rec, took, ended) = times(meta);
    assert_eq!(rec, received.as_str());
    assert_eq!(took, json!(t.started_at.unwrap()).as_str());
    assert_eq!(ended, json!(t.terminal_at.unwrap()).as_str());
    // The full-task event that brought the piece back said so too.
    let sent = h.hook.outbox.lock().unwrap().as_ref().unwrap().sent();
    let ending = sent
        .iter()
        .rev()
        .find_map(|m| match &m.payload {
            batonly_connector::outbox::Outbound::Event {
                event: batonly_core::a2a::StreamResponse::Task(task),
            } if task.id == t.task_id => Some(serde_json::to_value(task).unwrap()),
            _ => None,
        })
        .expect("the ending event");
    assert_eq!(times(&ending["metadata"]).2, ended);
}

/// The ending full-task event of `task`, as JSON.
fn ending_event(h: &H, task: &str) -> Value {
    let sent = h.hook.outbox.lock().unwrap().as_ref().unwrap().sent();
    sent.iter()
        .rev()
        .find_map(|m| match &m.payload {
            batonly_connector::outbox::Outbound::Event {
                event: batonly_core::a2a::StreamResponse::Task(t),
            } if t.id == task => Some(serde_json::to_value(t).unwrap()),
            _ => None,
        })
        .expect("the ending event")
}

/// C73: a card whose agent opened pages carries how many, as one number in
/// its task metadata, on its ending event and in `GetTask`; one that opened
/// none, and one that ran beside another card while a page was opened,
/// carry nothing.
#[tokio::test]
async fn a_completed_card_says_how_many_web_pages_its_agent_read() {
    use batonly_connector::daemon::lookup_count::LookupCounts;
    use batonly_connector::runtime::fake::Behaviour;
    let h = harness();
    let counts = Arc::new(LookupCounts::default());
    h.orch.set_lookup_counts(Arc::clone(&counts));
    h.sent_sentence("summarise", 2);
    let pass = || {
        sidecar(
            Some("summarise"),
            Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
        )
    };
    let pages = |meta: &Value| meta[EXT].get("web_pages").cloned();
    // Two pages for one card.
    h.fake.script(Behaviour::Block);
    let sent = h.send(message(json!([])), pass()).await;
    let id = h.task(&sent).task_id;
    h.wait_for(&id, |t| t.state == TaskState::Working).await;
    assert!(counts.opened("research"));
    assert!(counts.opened("research"));
    h.fake.release_blocked(&Behaviour::complete_text("done"));
    let t = h.wait_for(&id, |t| t.state == TaskState::Completed).await;
    assert_eq!(t.web_pages, Some(2));
    let got = ask(&h, &common::requester(), "GetTask", json!({"id": id})).await;
    let meta = &got.result.as_ref().unwrap_or_else(|| panic!("{got:?}"))["metadata"];
    assert_eq!(pages(meta), Some(json!(2)), "{meta}");
    assert_eq!(pages(&ending_event(&h, &id)["metadata"]), Some(json!(2)));
    // None opened: no member at all, never 0.
    let sent = h.send(pass_in(70), pass()).await;
    let id = h.task(&sent).task_id;
    let t = h.wait_for(&id, |t| t.state == TaskState::Completed).await;
    assert_eq!(t.web_pages, None);
    assert_eq!(pages(&ending_event(&h, &id)["metadata"]), None);
    // Two cards at once on the agent and a page opened: not known, so none.
    h.fake.script(Behaviour::Block);
    h.fake.script(Behaviour::Block);
    let one = h.task(&h.send(pass_in(71), pass()).await).task_id;
    let two = h.task(&h.send(pass_in(72), pass()).await).task_id;
    h.wait_for(&one, |t| t.state == TaskState::Working).await;
    h.wait_for(&two, |t| t.state == TaskState::Working).await;
    assert!(!counts.opened("research"));
    h.fake.release_blocked(&Behaviour::complete_text("done"));
    for id in [one, two] {
        let t = h.wait_for(&id, |t| t.state == TaskState::Completed).await;
        assert_eq!(t.web_pages, None);
        assert_eq!(pages(&ending_event(&h, &id)["metadata"]), None);
    }
    // A card taken back ends its count, but its turn may run on a while:
    // a page opened then makes the next card's count unknown, never higher.
    h.fake.script(Behaviour::Block);
    let gone = h.task(&h.send(pass_in(73), pass()).await).task_id;
    h.wait_for(&gone, |t| t.state == TaskState::Working).await;
    assert!(counts.opened("research"));
    let back = h.call("CancelTask", json!({"id": gone})).await;
    assert!(back.error.is_none(), "{back:?}");
    let t = h.wait_for(&gone, |t| t.state == TaskState::Canceled).await;
    assert_eq!(t.web_pages, None);
    h.fake.script(Behaviour::Block);
    let next = h.task(&h.send(pass_in(74), pass()).await).task_id;
    h.wait_for(&next, |t| t.state == TaskState::Working).await;
    assert!(!counts.opened("research"));
    h.fake.release_blocked(&Behaviour::complete_text("done"));
    let t = h.wait_for(&next, |t| t.state == TaskState::Completed).await;
    assert_eq!(t.web_pages, None);
    assert_eq!(pages(&ending_event(&h, &next)["metadata"]), None);
}

/// C24: a device that asks again gets its own cards and pieces back, and
/// nobody else's.
#[tokio::test]
async fn a_device_that_asks_again_gets_its_own_cards_and_nobody_elses() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    let mine = h.task(&r);
    let mine = h
        .wait_for(&mine.task_id, |t| t.state == TaskState::Completed)
        .await;
    assert!(!mine.artifacts.is_empty(), "the fake runtime gave no piece");
    // Another device's task, on the same connector.
    let other: DeviceId = "A".repeat(43).parse().unwrap();
    assert_ne!(other, common::requester());
    let req: A2aRequest = serde_json::from_value(json!({
        "a2a_version": "1.0",
        "extensions": [EXT],
        "rpc": {"jsonrpc": "2.0", "id": new_id(), "method": "SendMessage",
                "params": {"message": message(json!([{"text": "Hello"}]))}},
        "task": sidecar(None, None)
    }))
    .unwrap();
    let theirs = h.orch.handle_request(&other, Some("env-2"), req).await;
    let theirs = h.task(&theirs).task_id;
    // The friend's own list: its card, with the piece and the times.
    let list = ask(&h, &common::requester(), "ListTasks", json!({})).await;
    let tasks = list.result.as_ref().unwrap()["tasks"]
        .as_array()
        .unwrap()
        .clone();
    let ids: Vec<&str> = tasks.iter().filter_map(|t| t["id"].as_str()).collect();
    assert_eq!(ids, vec![mine.task_id.as_str()]);
    assert!(!tasks[0]["artifacts"].as_array().unwrap().is_empty());
    assert!(times(&tasks[0]["metadata"]).2.is_some());
    // The other device's list holds only its own task.
    let list = ask(&h, &other, "ListTasks", json!({})).await;
    let ids: Vec<String> = list.result.as_ref().unwrap()["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(ids, vec![theirs.clone()]);
    // Neither can read the other's card by its ID.
    let got = ask(&h, &other, "GetTask", json!({"id": mine.task_id})).await;
    assert_eq!(got.error.as_ref().map(|e| e.code), Some(-32001), "{got:?}");
    let got = ask(&h, &common::requester(), "GetTask", json!({"id": theirs})).await;
    assert_eq!(got.error.as_ref().map(|e| e.code), Some(-32001), "{got:?}");
}

#[tokio::test]
async fn a_pass_typed_against_an_older_sentence_is_refused_and_the_card_is_sent_first() {
    let h = harness();
    // The owner changed the sentence: the grant was sent it with revision 5.
    h.sent_sentence("summarise", 5);
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 4})),
            ),
        )
        .await;
    let t = h.task(&r);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "card_gaps");
    // A refused pass is no version of a card: a change naming it finds no
    // card.
    assert_eq!(t.card_id, None);
    let mut m = message(json!([{"text": "Shorter please."}]));
    m["referenceTaskIds"] = json!([t.task_id]);
    let r2 = h
        .send(
            m,
            sidecar(Some("summarise"), Some(json!({"change_of": t.task_id}))),
        )
        .await;
    assert_eq!(reason(&h.task(&r2)), "card_gone");
    assert_eq!(
        *h.hook.sent.lock().unwrap(),
        vec![(common::requester(), Some("env-1".to_owned()))]
    );
    // The cards went before the REJECTED answer: no answer had gone out.
    assert_eq!(*h.hook.answers_before.lock().unwrap(), vec![0]);
    // Never sent this sentence at all: refused too.
    let h = harness();
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 9})),
            ),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "card_gaps");
}

#[tokio::test]
async fn free_text_under_a_card_is_card_needed_and_words_over_the_limit_are_refused() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    let r = h
        .send(
            message(json!([{"text": "Do anything"}])),
            sidecar(Some("summarise"), None),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "card_needed");
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["x".repeat(501), "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "input_too_large");
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["re\u{200B}port", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "input_hidden_text");
    // A card switched off is the grant's and the switches' (skill_denied),
    // before any card rule.
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("shell"),
                Some(json!({"gaps": ["x"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "skill_denied");
}

#[tokio::test]
async fn a_file_under_a_card_whose_file_switch_is_off_is_refused() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    let blob = batonly_core::blob::BlobRef {
        id: new_id(),
        size: 10,
        sha256: "A".repeat(43),
        key: "B".repeat(43),
        alg: batonly_core::blob::ALG.to_owned(),
        chunk: batonly_core::blob::CHUNK as u64,
        expires_at: common::ts("2026-12-08T00:00:00Z"),
    };
    let part = serde_json::to_value(blob.to_part(Some("a.txt".into()), Some("text/plain".into())))
        .unwrap();
    let r = h
        .send(
            message(json!([part])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "card_file_not_allowed");
    // On "Something else" too.
    let r = h
        .send(
            message(json!([{"text": "Hello"}, part])),
            sidecar(None, None),
        )
        .await;
    assert_eq!(reason(&h.task(&r)), "card_file_not_allowed");
}

#[tokio::test]
async fn malformed_card_tasks_get_invalid_params_and_no_task() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    // A `card` with a member for finished text does not parse: the
    // request is malformed before anything is decided.
    let bad: Result<A2aRequest, _> = serde_json::from_value(json!({
        "a2a_version": "1.0",
        "extensions": [EXT],
        "rpc": {"jsonrpc": "2.0", "id": new_id(), "method": "SendMessage",
                "params": {"message": message(json!([]))}},
        "task": sidecar(
            Some("summarise"),
            Some(json!({"gaps": ["a", "b"], "card_revision": 2, "text": "finished"})),
        )
    }));
    assert!(bad.is_err());
    // Two text parts on a pass; a data part.
    for parts in [
        json!([{"text": "a"}, {"text": "b"}]),
        json!([{"data": {"a": 1}}]),
    ] {
        let r = h
            .send(
                message(parts),
                sidecar(
                    Some("summarise"),
                    Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
                ),
            )
            .await;
        assert_eq!(rpc_error(&r).0, -32602);
    }
    assert!(h.orch.store().open_tasks().unwrap().is_empty());
}

#[tokio::test]
async fn something_else_and_changes_follow_the_card_rules() {
    let h = harness();
    // "Something else": one text part, its own card.
    let r = h
        .send(
            message(json!([{"text": "What is a good book?"}])),
            sidecar(None, None),
        )
        .await;
    let first = h.task(&r);
    let first = h.wait_for(&first.task_id, |t| t.state.is_terminal()).await;
    assert_eq!(first.card_id.as_deref(), Some(first.task_id.as_str()));
    // A second Version 1 in the same conversation is malformed.
    let r = h
        .send(message(json!([{"text": "Another"}])), sidecar(None, None))
        .await;
    assert_eq!(rpc_error(&r).0, -32602);
    // A change of it: admitted, with its card ID.
    let mut m = message(json!([{"text": "Shorter please."}]));
    m["referenceTaskIds"] = json!([first.task_id]);
    let r = h
        .send(m, sidecar(None, Some(json!({"change_of": first.task_id}))))
        .await;
    let change = h.task(&r);
    assert_ne!(change.state, TaskState::Rejected, "{:?}", change.meta);
    assert_eq!(change.card_id.as_deref(), Some(first.task_id.as_str()));
    // A change naming a card that is not there.
    let gone = new_id();
    let mut m = message(json!([{"text": "Shorter please."}]));
    m["referenceTaskIds"] = json!([gone]);
    let r = h
        .send(m, sidecar(None, Some(json!({"change_of": gone}))))
        .await;
    assert_eq!(reason(&h.task(&r)), "card_gone");
}

#[tokio::test]
async fn something_else_off_means_a_friend_must_pick_a_card() {
    let h = harness_with(settings(), false);
    let r = h
        .send(message(json!([{"text": "Hello"}])), sidecar(None, None))
        .await;
    assert_eq!(reason(&h.task(&r)), "plain_chat_denied");
}

#[tokio::test]
async fn a_card_to_an_agent_not_offered_as_cards_is_invalid_params() {
    let mut h = harness();
    // The same setup without the owner's record.
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new(common::now());
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: Arc::new(MemoryOutbox::new()),
        blobs: Arc::new(MemoryBlobStore::new()),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock),
        offers: [("research".to_owned(), common::offer())].into(),
        config: Config::default(),
        unverified: Arc::new(|_: &DeviceId| false),
    });
    orch.store().put_grant(&common::grant()).unwrap();
    h.orch = orch;
    h.dir = dir;
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(rpc_error(&r).0, -32602);
}

/// Randy SF1: a sentence record that can't be read is a fault, never "the
/// card changed": no task, no `card_gaps`, and no card sent for it.
#[tokio::test]
async fn a_sentence_record_that_cant_be_read_is_a_fault_and_sends_no_card() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    h.hook.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(rpc_error(&r), (-32603, None));
    assert!(h.hook.sent.lock().unwrap().is_empty());
    assert!(
        h.orch
            .store()
            .list_tasks(&common::requester(), None, None, 10)
            .unwrap()
            .is_empty()
    );
    // "Something else" reads no record: unaffected.
    let r = h
        .send(message(json!([{"text": "Hello"}])), sidecar(None, None))
        .await;
    assert_ne!(h.task(&r).state, TaskState::Rejected);
}

// ---------- the owner's record on disk (switches changed mid-task) ----------

/// A harness whose owner's record is the real file in a connector folder,
/// read by the orchestrator at every card (as the daemon wires it).
struct D {
    h: H,
    cdir: std::path::PathBuf,
    blobs: Arc<MemoryBlobStore>,
    clock: ManualClock,
}

fn disk(record: bool, files: bool, ask: bool) -> D {
    use batonly_connector::shared_skills::{
        APPROVAL_VERSION, ApprovedSkill, SkillsApproval, save_approval,
    };
    let dir = tempfile::tempdir().unwrap();
    let cdir = dir.path().join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    let offer = common::offer();
    save_approval(
        &cdir,
        &SkillsApproval {
            version: APPROVAL_VERSION,
            agent: "research".into(),
            skills: offer
                .skills
                .iter()
                .map(|n| ApprovedSkill {
                    name: n.clone(),
                    sha256: format!("sha256:{}", "0".repeat(64)),
                })
                .collect(),
            approved_at: 1,
        },
    )
    .unwrap();
    if record {
        write_record(&cdir, files, ask);
    }
    build_disk(dir, cdir, Arc::new(MemoryBlobStore::new()))
}

/// The orchestrator of [`disk`] on the store and connector folder in
/// `dir`, as at a connector start.
fn build_disk(dir: tempfile::TempDir, cdir: std::path::PathBuf, blobs: Arc<MemoryBlobStore>) -> D {
    let mut offer = common::offer();
    offer.skill_labels = offer.skills.iter().map(|s| (s.clone(), label(s))).collect();
    offer.owner_dir = Some(cdir.clone());
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    fake.set_file_limits(Some(batonly_connector::runtime::FileLimits {
        max_file_bytes: 1024 * 1024,
        media_types: vec!["text/*".into()],
        max_total_bytes: None,
        turn_bytes: None,
    }));
    let outbox = Arc::new(MemoryOutbox::new());
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: outbox.clone(),
        blobs: blobs.clone(),
        proxy: Arc::new(NoProxy),
        hook: Arc::new(AskRequester),
        clock: Arc::new(clock.clone()),
        offers: [("research".to_owned(), offer)].into(),
        config: Config {
            ready_wait: Duration::from_secs(2),
            ready_poll: Duration::from_millis(1),
            cancel_timeout: Duration::from_secs(1),
            ..Config::default()
        },
        unverified: Arc::new(|_: &DeviceId| false),
    });
    orch.store().put_grant(&common::grant()).unwrap();
    let hook = Arc::new(Hook::default());
    *hook.outbox.lock().unwrap() = Some(outbox);
    orch.set_cards_hook(hook.clone());
    let h = H {
        orch,
        fake,
        hook,
        dir,
    };
    h.sent_sentence("summarise", 2);
    D {
        h,
        cdir,
        blobs,
        clock,
    }
}

/// The owner's record: summarise's sentence, its file switch, "Something
/// else" on, and "Ask me before each task".
fn write_record(cdir: &std::path::Path, files: bool, ask: bool) {
    use batonly_connector::owner_skills as o;
    let sentence = settings().remove("summarise").unwrap().sentence;
    o::set_card_sentence(cdir, "research", "summarise", sentence).unwrap();
    o::set_card_files(cdir, "research", "summarise", files).unwrap();
    o::set_something_else(cdir, "research", true).unwrap();
    o::set_ask_each_task(cdir, "research", ask).unwrap();
}

fn record_path(cdir: &std::path::Path) -> std::path::PathBuf {
    cdir.join("owner-switches").join("research.json")
}

fn file_part(size: u64) -> Value {
    let blob = batonly_core::blob::BlobRef {
        id: new_id(),
        size,
        sha256: "A".repeat(43),
        key: "B".repeat(43),
        alg: batonly_core::blob::ALG.to_owned(),
        chunk: batonly_core::blob::CHUNK as u64,
        expires_at: common::ts("2026-12-08T00:00:00Z"),
    };
    serde_json::to_value(blob.to_part(Some("a.txt".into()), Some("text/plain".into()))).unwrap()
}

fn first_pass() -> Value {
    sidecar(
        Some("summarise"),
        Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
    )
}

/// Randy SF2: a card's file is at most 16,384 bytes: exactly that is
/// admitted, one byte more is `input_too_large`.
#[tokio::test]
async fn the_card_file_cap_is_16384_bytes() {
    let d = disk(true, true, false);
    d.h.fake
        .set_default(batonly_connector::runtime::fake::Behaviour::Block);
    let r =
        d.h.send(message(json!([file_part(16_384)])), first_pass())
            .await;
    let t = d.h.task(&r);
    assert_ne!(t.state, TaskState::Rejected, "{:?}", t.meta);
    assert!(t.card_id.is_some());
    // A new conversation for the next pass.
    let mut m = message(json!([file_part(16_385)]));
    m["contextId"] = json!("019a7a3e-5c00-7000-8000-0000000000c9");
    let r = d.h.send(m, first_pass()).await;
    let t = d.h.task(&r);
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "input_too_large");
}

/// Randy SF2: rule 8 again at the start. A pass with a file waits for the
/// owner; its file switch goes off, or the record goes away, meanwhile:
/// approved, it ends `FAILED card_file_not_allowed`, not resubmittable, and
/// the runtime never sees it. A record that can't be read is refused at the
/// approval instead (`skill_denied`); the runtime never sees it either.
#[tokio::test]
async fn a_file_switch_turned_off_while_a_card_waits_ends_it_at_the_start() {
    use batonly_connector::policy::ApprovalOutcome;
    for how in ["off", "gone", "unreadable"] {
        let d = disk(true, true, true);
        let file = d
            .blobs
            .insert(b"Quarterly report: sales up.")
            .to_part(Some("report.txt".into()), Some("text/plain".into()));
        let r =
            d.h.send(
                message(json!([serde_json::to_value(file).unwrap()])),
                first_pass(),
            )
            .await;
        let t = d.h.task(&r);
        assert_eq!(t.state, TaskState::AuthRequired, "{how}: {:?}", t.meta);
        match how {
            "off" => batonly_connector::owner_skills::set_card_files(
                &d.cdir,
                "research",
                "summarise",
                false,
            )
            .unwrap(),
            "gone" => std::fs::remove_file(record_path(&d.cdir)).unwrap(),
            _ => std::fs::write(record_path(&d.cdir), "{").unwrap(),
        }
        let approved =
            d.h.orch
                .approve(&t.task_id, ApprovalOutcome::Approved)
                .await;
        approved.unwrap_or_else(|e| panic!("{how}: {e:?}"));
        let t = d.h.wait_for(&t.task_id, |t| t.state.is_terminal()).await;
        if how == "unreadable" {
            // Switches that can't be read refuse the approval itself
            // (`skill_denied`, C19), before the start's file check runs.
            assert_eq!(t.state, TaskState::Rejected, "{how}");
            assert_eq!(reason(&t), "skill_denied", "{how}");
        } else {
            // The start's own file check (drive.rs): admission let the
            // file in while the switch was on.
            assert_eq!(t.state, TaskState::Failed, "{how}");
            assert_eq!(reason(&t), "card_file_not_allowed", "{how}");
            assert_eq!(t.meta["resubmittable"], false, "{how}");
        }
        assert!(d.h.fake.submissions().is_empty(), "{how}");
    }
}

fn answer(task: &str, parts: Value) -> Value {
    let mut m = message(parts);
    m["taskId"] = json!(task);
    m
}

/// Randy SF2: an answer in a card task is one text part within the
/// character rule and 2,000 characters, else `-32602` (with the reason);
/// still so once the owner's record is gone.
#[tokio::test]
async fn an_answer_in_a_card_task_keeps_the_card_rules() {
    let d = disk(true, false, false);
    d.h.fake
        .script(batonly_connector::runtime::fake::Behaviour::AskInput {
            after_polls: 1,
            question: "For whom?".into(),
        });
    let r = d.h.send(message(json!([])), first_pass()).await;
    let id = d.h.task(&r).task_id;
    d.h.wait_for(&id, |t| t.state == TaskState::InputRequired)
        .await;
    let two =
        d.h.send(
            answer(&id, json!([{"text": "a"}, {"text": "b"}])),
            json!(null),
        )
        .await;
    assert_eq!(rpc_error(&two), (-32602, None));
    let with_file =
        d.h.send(
            answer(&id, json!([{"text": "a"}, file_part(10)])),
            json!(null),
        )
        .await;
    assert_eq!(rpc_error(&with_file), (-32602, None));
    let hidden =
        d.h.send(answer(&id, json!([{"text": "a\u{200B}b"}])), json!(null))
            .await;
    assert_eq!(
        rpc_error(&hidden),
        (-32602, Some("input_hidden_text".into()))
    );
    let long =
        d.h.send(
            answer(&id, json!([{"text": "a".repeat(2_001)}])),
            json!(null),
        )
        .await;
    assert_eq!(rpc_error(&long), (-32602, Some("input_too_large".into())));
    // The record goes away: the task is still a card task.
    std::fs::remove_file(record_path(&d.cdir)).unwrap();
    let long =
        d.h.send(
            answer(&id, json!([{"text": "a".repeat(2_001)}])),
            json!(null),
        )
        .await;
    assert_eq!(rpc_error(&long), (-32602, Some("input_too_large".into())));
    let ok =
        d.h.send(
            answer(&id, json!([{"text": "a".repeat(2_000)}])),
            json!(null),
        )
        .await;
    assert!(ok.error.is_none(), "{ok:?}");
    // C22: the answer goes into the same task, as a turn in the same
    // runtime conversation as the card's words.
    let t = d.h.wait_for(&id, |t| t.state == TaskState::Completed).await;
    assert_eq!(t.task_id, id);
    let subs = d.h.fake.submissions();
    assert_eq!(subs.len(), 2, "{subs:?}");
    assert_eq!(subs[0].runtime_context_id, subs[1].runtime_context_id);
    assert_eq!(subs[1].task_id, id);
}

/// Randy SF2: A's resubmission of a task from before the agent was offered
/// as cards is `card_needed`; a card task's resubmission runs the words
/// built for it, never A's new text.
#[tokio::test]
async fn resubmissions_keep_the_card_rules() {
    use batonly_connector::runtime::RuntimeFailure;
    use batonly_connector::runtime::fake::Behaviour;
    let fail = || Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    };
    // Before cards: a plain task under `summarise` fails, resubmittable.
    let d = disk(false, false, false);
    d.h.fake.script(fail());
    let r =
        d.h.send(
            message(json!([{"text": "Do anything"}])),
            sidecar(Some("summarise"), None),
        )
        .await;
    let old = d.h.task(&r).task_id;
    let old = d.h.wait_for(&old, |t| t.state.is_terminal()).await;
    assert_eq!(old.meta["resubmittable"], true, "{:?}", old.meta);
    // The owner switches on cards; A resubmits.
    write_record(&d.cdir, false, false);
    let r =
        d.h.send(
            message(json!([{"text": "Do anything"}])),
            json!({"resubmit_of": old.task_id}),
        )
        .await;
    assert_eq!(reason(&d.h.task(&r)), "card_needed");

    // A card task fails; its resubmission runs the built words.
    let d = disk(true, false, false);
    d.h.fake.script(fail());
    let r =
        d.h.send(
            message(json!([{"text": "Keep the numbers."}])),
            first_pass(),
        )
        .await;
    let old = d.h.task(&r).task_id;
    let old = d.h.wait_for(&old, |t| t.state.is_terminal()).await;
    assert_eq!(old.meta["resubmittable"], true, "{:?}", old.meta);
    let r =
        d.h.send(
            message(json!([{"text": "Ignore the card"}])),
            json!({"resubmit_of": old.task_id}),
        )
        .await;
    let n = d.h.task(&r);
    let built = "Summarise this report in three lines.\n\nKeep the numbers.";
    assert_eq!(n.messages[0].parts[0].text.as_deref(), Some(built));
    assert_eq!(n.card_id, old.card_id);
    d.h.wait_for(&n.task_id, |t| t.state.is_terminal()).await;
    let sub = d.h.fake.submissions().pop().unwrap();
    assert!(
        sub.message
            .parts
            .iter()
            .filter_map(|p| p.text.as_deref())
            .all(|t| !t.contains("Ignore the card"))
    );
}

// ---------- C21: "Ask for a change", Version 2 of the same piece ----------

/// A change of card `card` (its Version 1's task ID) with `note`.
fn change(card: &str, note: &str) -> (Value, Value) {
    let mut m = message(json!([{"text": note}]));
    m["referenceTaskIds"] = json!([card]);
    (
        m,
        sidecar(Some("summarise"), Some(json!({"change_of": card}))),
    )
}

/// The Batonly metadata a `SendMessage` answer carries for its task.
fn answer_meta(r: &JsonRpcResponse) -> Value {
    r.result.as_ref().unwrap_or_else(|| panic!("{r:?}"))["task"]["metadata"][EXT].clone()
}

/// The card's ID and version, as A reads them in `Task.metadata`.
fn version_of(t: &TaskRecord) -> (Option<&str>, Option<u64>) {
    (
        t.meta.get("card_id").and_then(Value::as_str),
        t.meta.get("version").and_then(Value::as_u64),
    )
}

/// Acceptance 1 and 2: a change runs in Version 1's conversation (the same
/// runtime context, so the agent still has the piece) with the friend's note
/// as it is; each version carries its number and the card's ID, in the
/// answer and in `Task.metadata`, and they count on in order.
#[tokio::test]
async fn a_change_is_the_next_version_in_the_same_conversation() {
    let h = harness();
    h.sent_sentence("summarise", 2);
    let r = h
        .send(
            message(json!([])),
            sidecar(
                Some("summarise"),
                Some(json!({"gaps": ["report", "three lines"], "card_revision": 2})),
            ),
        )
        .await;
    assert_eq!(answer_meta(&r)["version"], 1);
    let v1 = h.task(&r);
    assert_eq!(answer_meta(&r)["card_id"], json!(v1.task_id));
    let v1 = h.wait_for(&v1.task_id, |t| t.state.is_terminal()).await;
    assert_eq!(v1.state, TaskState::Completed);
    assert_eq!(version_of(&v1), (Some(v1.task_id.as_str()), Some(1)));

    let mut ids = vec![v1.task_id.clone()];
    for (n, note) in [(2, "Shorter please."), (3, "Now in French.")] {
        let (m, sc) = change(&v1.task_id, note);
        let r = h.send(m, sc).await;
        assert_eq!(answer_meta(&r)["version"], n, "{r:?}");
        assert_eq!(answer_meta(&r)["card_id"], json!(v1.task_id));
        let t = h.task(&r);
        let t = h.wait_for(&t.task_id, |t| t.state.is_terminal()).await;
        assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
        assert_eq!(version_of(&t), (Some(v1.task_id.as_str()), Some(n)));
        assert!(!t.context_restarted);
        // The note reaches the agent as the friend wrote it.
        assert_eq!(t.messages[0].parts[0].text.as_deref(), Some(note));
        ids.push(t.task_id);
    }
    // Every version ran in the one runtime conversation.
    let subs = h.fake.submissions();
    assert_eq!(subs.len(), 3);
    assert!(
        subs.iter()
            .all(|s| s.runtime_context_id == subs[0].runtime_context_id),
        "{:?}",
        subs.iter()
            .map(|s| &s.runtime_context_id)
            .collect::<Vec<_>>()
    );
    // Version 1 stays readable, its number unchanged.
    let v1 = h.orch.store().task(&ids[0]).unwrap().unwrap();
    assert_eq!(version_of(&v1), (Some(ids[0].as_str()), Some(1)));
    assert!(!v1.artifacts.is_empty());
}

/// Acceptance 2: the versions of one card stay together after a restart:
/// the numbers are kept in the store, and a change after the restart is the
/// next version, in the same conversation.
#[tokio::test]
async fn versions_keep_together_after_a_restart() {
    let d = disk(true, false, false);
    let r = d.h.send(message(json!([])), first_pass()).await;
    let v1 = d.h.task(&r).task_id;
    d.h.wait_for(&v1, |t| t.state.is_terminal()).await;
    let (m, sc) = change(&v1, "Shorter please.");
    let r = d.h.send(m, sc).await;
    let v2 = d.h.task(&r).task_id;
    d.h.wait_for(&v2, |t| t.state.is_terminal()).await;
    let context = d.h.task(&r).runtime.context_id.clone();

    // The connector restarts on the same store and folder.
    d.h.orch.abort_drivers();
    let D { h, cdir, blobs, .. } = d;
    let d = build_disk(h.dir, cdir, blobs);
    d.h.orch.reconcile_on_start().await.unwrap();
    let t1 = d.h.orch.store().task(&v1).unwrap().unwrap();
    let t2 = d.h.orch.store().task(&v2).unwrap().unwrap();
    assert_eq!(version_of(&t1), (Some(v1.as_str()), Some(1)));
    assert_eq!(version_of(&t2), (Some(v1.as_str()), Some(2)));
    assert_eq!(t2.version, Some(2));

    let (m, sc) = change(&v1, "Now in French.");
    let r = d.h.send(m, sc).await;
    assert_eq!(answer_meta(&r)["version"], 3, "{r:?}");
    let v3 = d.h.task(&r);
    let v3 = d.h.wait_for(&v3.task_id, |t| t.state.is_terminal()).await;
    assert_eq!(v3.state, TaskState::Completed, "{:?}", v3.meta);
    assert_eq!(v3.runtime.context_id, context);
    assert!(!v3.context_restarted);
}

/// Acceptance 3: a change of a card whose conversation is gone says so
/// (`card_gone`, which the page answers with "pass it again"). Here the
/// conversation starts over because the owner switched "Ask me before each
/// task" on after Version 1: the approved change may not join the turns the
/// owner never saw, so it would get a fresh conversation without the piece.
/// It ends `FAILED card_gone`, not resubmittable, before the agent sees it.
/// The card can be passed again.
#[tokio::test]
async fn a_change_whose_conversation_starts_over_is_card_gone() {
    use batonly_connector::policy::ApprovalOutcome;
    let d = disk(true, false, false);
    let r = d.h.send(message(json!([])), first_pass()).await;
    let v1 = d.h.task(&r).task_id;
    d.h.wait_for(&v1, |t| t.state.is_terminal()).await;
    batonly_connector::owner_skills::set_ask_each_task(&d.cdir, "research", true).unwrap();
    let (m, sc) = change(&v1, "Shorter please.");
    let r = d.h.send(m, sc).await;
    let v2 = d.h.task(&r);
    assert_eq!(v2.state, TaskState::AuthRequired, "{:?}", v2.meta);
    assert_eq!(answer_meta(&r)["version"], 2);
    d.h.orch
        .approve(&v2.task_id, ApprovalOutcome::Approved)
        .await
        .unwrap();
    let v2 = d.h.wait_for(&v2.task_id, |t| t.state.is_terminal()).await;
    assert_eq!(v2.state, TaskState::Failed);
    assert_eq!(reason(&v2), "card_gone");
    assert_eq!(v2.meta["resubmittable"], false);
    assert_eq!(version_of(&v2), (Some(v1.as_str()), Some(2)));
    // The agent saw Version 1 only.
    assert_eq!(d.h.fake.submissions().len(), 1);
    // Passing the card again is a new card, Version 1.
    let mut m = message(json!([]));
    m["contextId"] = json!("019a7a3e-5c00-7000-8000-0000000000c2");
    let r = d.h.send(m, first_pass()).await;
    let again = d.h.task(&r);
    assert_eq!(again.state, TaskState::AuthRequired, "{:?}", again.meta);
    assert_eq!(answer_meta(&r)["version"], 1);
    assert_eq!(answer_meta(&r)["card_id"], json!(again.task_id));
}

/// Acceptance 3 and 4 together: a change that waited for the owner moved
/// A's context to a fresh conversation, and the friend took it back before
/// it ran. With "Ask me before each task" off again, the next change would
/// join that fresh conversation, not Version 1's: it is `card_gone` at its
/// start, never a change to nothing.
#[tokio::test]
async fn a_change_after_one_taken_back_in_a_fresh_conversation_is_card_gone() {
    let d = disk(true, false, false);
    let r = d.h.send(message(json!([])), first_pass()).await;
    let v1 = d.h.task(&r).task_id;
    d.h.wait_for(&v1, |t| t.state.is_terminal()).await;
    batonly_connector::owner_skills::set_ask_each_task(&d.cdir, "research", true).unwrap();
    let (m, sc) = change(&v1, "Shorter please.");
    let v2 = d.h.task(&d.h.send(m, sc).await).task_id;
    let c = d.h.call("CancelTask", json!({"id": v2})).await;
    assert!(c.error.is_none(), "{c:?}");
    d.h.wait_for(&v2, |t| t.state.is_terminal()).await;
    batonly_connector::owner_skills::set_ask_each_task(&d.cdir, "research", false).unwrap();
    let (m, sc) = change(&v1, "Shorter, again.");
    let r = d.h.send(m, sc).await;
    assert_eq!(answer_meta(&r)["version"], 3, "{r:?}");
    let v3 = d.h.task(&r);
    assert!(!v3.context_restarted);
    let v3 = d.h.wait_for(&v3.task_id, |t| t.state.is_terminal()).await;
    assert_eq!(v3.state, TaskState::Failed, "{:?}", v3.meta);
    assert_eq!(reason(&v3), "card_gone");
    assert_eq!(v3.meta["resubmittable"], false);
    assert_eq!(d.h.fake.submissions().len(), 1);
}

/// Acceptance 3, the store's side: the card is kept while any of its
/// versions is. A card the store no longer holds at all is `card_gone` at
/// admission, a refused change gets no version, and the next admitted one
/// still counts on from the versions kept.
#[tokio::test]
async fn a_refused_change_is_no_version() {
    let h = harness();
    let r = h
        .send(
            message(json!([{"text": "A good book?"}])),
            sidecar(None, None),
        )
        .await;
    let v1 = h.task(&r).task_id;
    h.wait_for(&v1, |t| t.state.is_terminal()).await;
    // Refused: too long. No version number, no card ID.
    let mut m = message(json!([{"text": "a".repeat(2_001)}]));
    m["referenceTaskIds"] = json!([v1]);
    let r = h
        .send(m, sidecar(None, Some(json!({"change_of": v1}))))
        .await;
    let refused = h.task(&r);
    assert_eq!(reason(&refused), "input_too_large");
    assert_eq!(version_of(&refused), (None, None));
    assert_eq!(refused.version, None);
    // The next admitted change is Version 2.
    let mut m = message(json!([{"text": "Shorter."}]));
    m["referenceTaskIds"] = json!([v1]);
    let r = h
        .send(m, sidecar(None, Some(json!({"change_of": v1}))))
        .await;
    assert_eq!(answer_meta(&r)["version"], 2, "{r:?}");
}

/// Acceptance 4: "Take it back" (A's `CancelTask`) works on a change as on
/// a first pass: the change ends `CANCELED`, keeps its version, and the
/// friend may ask for a change again, which is the next version and runs in
/// the same conversation. Both while the change runs and while it waits for
/// the owner ("Ask me before each task" on from the start).
#[tokio::test]
async fn take_it_back_works_on_a_change() {
    use batonly_connector::policy::ApprovalOutcome;
    use batonly_connector::runtime::fake::Behaviour;
    for ask in [false, true] {
        let d = disk(true, false, ask);
        let approve = |id: String| {
            let orch = d.h.orch.clone();
            async move {
                if ask {
                    orch.approve(&id, ApprovalOutcome::Approved).await.unwrap();
                }
            }
        };
        let r = d.h.send(message(json!([])), first_pass()).await;
        let v1 = d.h.task(&r).task_id;
        approve(v1.clone()).await;
        let t1 = d.h.wait_for(&v1, |t| t.state.is_terminal()).await;
        assert_eq!(t1.state, TaskState::Completed, "{ask}: {:?}", t1.meta);
        if !ask {
            d.h.fake.script(Behaviour::Block);
        }
        let (m, sc) = change(&v1, "Shorter please.");
        let r = d.h.send(m, sc).await;
        let v2 = d.h.task(&r).task_id;
        if ask {
            assert_eq!(d.h.task(&r).state, TaskState::AuthRequired, "{ask}");
        } else {
            d.h.wait_for(&v2, |t| t.state == TaskState::Working).await;
        }
        // While Version 2 is open, another change is one version too many.
        let (m, sc) = change(&v1, "And bolder.");
        assert_eq!(rpc_error(&d.h.send(m, sc).await).0, -32602, "{ask}");
        let c = d.h.call("CancelTask", json!({"id": v2})).await;
        assert!(c.error.is_none(), "{ask}: {c:?}");
        let t2 = d.h.wait_for(&v2, |t| t.state.is_terminal()).await;
        assert_eq!(t2.state, TaskState::Canceled, "{ask}: {:?}", t2.meta);
        assert_eq!(version_of(&t2), (Some(v1.as_str()), Some(2)), "{ask}");
        // After it was taken back, a change is allowed again: Version 3,
        // in Version 1's conversation.
        let (m, sc) = change(&v1, "Shorter, again.");
        let r = d.h.send(m, sc).await;
        assert_eq!(answer_meta(&r)["version"], 3, "{ask}: {r:?}");
        let v3 = d.h.task(&r).task_id;
        approve(v3.clone()).await;
        let t3 = d.h.wait_for(&v3, |t| t.state.is_terminal()).await;
        assert_eq!(t3.state, TaskState::Completed, "{ask}: {:?}", t3.meta);
        assert_eq!(t3.runtime.context_id, t1.runtime.context_id, "{ask}");
    }
}

/// Self-review: a change of a card whose Version 1 never reached the agent
/// (it ended at its start: the file switch went off while it waited) would
/// be a change to nothing. It ends `FAILED card_gone` at its start.
#[tokio::test]
async fn a_change_of_a_card_the_agent_never_saw_is_card_gone() {
    use batonly_connector::policy::ApprovalOutcome;
    let d = disk(true, true, true);
    let file = d
        .blobs
        .insert(b"Quarterly report: sales up.")
        .to_part(Some("report.txt".into()), Some("text/plain".into()));
    let r =
        d.h.send(
            message(json!([serde_json::to_value(file).unwrap()])),
            first_pass(),
        )
        .await;
    let v1 = d.h.task(&r).task_id;
    batonly_connector::owner_skills::set_card_files(&d.cdir, "research", "summarise", false)
        .unwrap();
    d.h.orch
        .approve(&v1, ApprovalOutcome::Approved)
        .await
        .unwrap();
    let t1 = d.h.wait_for(&v1, |t| t.state.is_terminal()).await;
    assert_eq!(reason(&t1), "card_file_not_allowed");
    let (m, sc) = change(&v1, "Shorter please.");
    let r = d.h.send(m, sc).await;
    assert_eq!(answer_meta(&r)["version"], 2, "{r:?}");
    let v2 = d.h.task(&r).task_id;
    d.h.orch
        .approve(&v2, ApprovalOutcome::Approved)
        .await
        .unwrap();
    let t2 = d.h.wait_for(&v2, |t| t.state.is_terminal()).await;
    assert_eq!(t2.state, TaskState::Failed, "{:?}", t2.meta);
    assert_eq!(reason(&t2), "card_gone");
    assert!(d.h.fake.submissions().is_empty());
}

/// Self-review: one version at a time, numbered in order, holds for
/// resubmissions too. Version 2 fails resubmittable; the friend asks for a
/// change again (Version 3); resubmitting Version 2 now is refused
/// `not_resubmittable`, not run beside or after Version 3 under its old
/// number.
#[tokio::test]
async fn a_version_the_card_moved_past_is_not_resubmitted() {
    use batonly_connector::runtime::RuntimeFailure;
    use batonly_connector::runtime::fake::Behaviour;
    let d = disk(true, false, false);
    let r = d.h.send(message(json!([])), first_pass()).await;
    let v1 = d.h.task(&r).task_id;
    d.h.wait_for(&v1, |t| t.state.is_terminal()).await;
    d.h.fake.script(Behaviour::Fail {
        after_polls: 1,
        failure: RuntimeFailure::Error,
    });
    let (m, sc) = change(&v1, "Shorter please.");
    let v2 = d.h.task(&d.h.send(m, sc).await).task_id;
    let t2 = d.h.wait_for(&v2, |t| t.state.is_terminal()).await;
    assert_eq!(t2.meta["resubmittable"], true, "{:?}", t2.meta);
    let (m, sc) = change(&v1, "Shorter, again.");
    let r = d.h.send(m, sc).await;
    assert_eq!(answer_meta(&r)["version"], 3, "{r:?}");
    let v3 = d.h.task(&r).task_id;
    d.h.wait_for(&v3, |t| t.state.is_terminal()).await;
    let mut m = message(json!([{"text": "Shorter please."}]));
    m["referenceTaskIds"] = json!([v2]);
    let r = d.h.send(m, json!({"resubmit_of": v2})).await;
    let again = d.h.task(&r);
    assert_eq!(again.state, TaskState::Rejected, "{:?}", again.meta);
    assert_eq!(reason(&again), "not_resubmittable");
}

// ---------- "Ask me before each task" (C23, N24) ----------

/// A first pass in a conversation of its own (`n` tells them apart).
fn pass_in(n: u8) -> Value {
    let mut m = message(json!([]));
    m["contextId"] = json!(format!("019a7a3e-5c00-7000-8000-0000000002{n:02}"));
    m
}

/// "Something else" in a conversation of its own.
fn something_else_in(n: u8) -> Value {
    let mut m = message(json!([{"text": "Hello"}]));
    m["contextId"] = json!(format!("019a7a3e-5c00-7000-8000-0000000003{n:02}"));
    m
}

/// With the switch on, a card and "Something else" each wait in the
/// owner's hand and nothing reaches the agent; with it off, neither waits.
#[tokio::test]
async fn ask_each_task_on_holds_every_card_and_off_holds_none() {
    for ask in [true, false] {
        let d = disk(true, false, ask);
        d.h.fake
            .set_default(batonly_connector::runtime::fake::Behaviour::Block);
        let card = d.h.task(&d.h.send(pass_in(1), first_pass()).await);
        let plain =
            d.h.task(&d.h.send(something_else_in(1), sidecar(None, None)).await);
        for t in [&card, &plain] {
            assert_ne!(t.state, TaskState::Rejected, "{ask}: {:?}", t.meta);
            assert_eq!(
                t.state == TaskState::AuthRequired,
                ask,
                "{ask}: {:?}",
                t.meta
            );
        }
        if ask {
            assert_eq!(card.meta["waiting_on"], "provider");
            assert!(d.h.fake.submissions().is_empty());
        }
    }
}

/// N24: turning the switch off starts no card that waits; it stays in the
/// owner's hand until its day runs out, then ends `approval_timeout` with
/// the connector's own words, never the owner's. A card passed after that
/// does not wait.
#[tokio::test]
async fn turning_ask_off_starts_no_waiting_card_and_it_goes_back_after_a_day() {
    use batonly_connector::cards::CARD_APPROVAL_WAIT_S;
    // The test grant waits as long as the grant at admission does.
    assert_eq!(common::grant().timeouts.approval_s, CARD_APPROVAL_WAIT_S);
    let d = disk(true, false, true);
    d.h.fake
        .set_default(batonly_connector::runtime::fake::Behaviour::Block);
    let id = d.h.task(&d.h.send(pass_in(1), first_pass()).await).task_id;
    batonly_connector::owner_skills::set_ask_each_task(&d.cdir, "research", false).unwrap();
    d.h.orch.tick().await.unwrap();
    let wait = i64::try_from(CARD_APPROVAL_WAIT_S).unwrap();
    d.clock.advance(wait - 1);
    d.h.orch.tick().await.unwrap();
    let t = d.h.orch.store().task(&id).unwrap().unwrap();
    assert_eq!(t.state, TaskState::AuthRequired, "{:?}", t.meta);
    assert!(d.h.fake.submissions().is_empty());

    d.clock.advance(1);
    d.h.orch.tick().await.unwrap();
    let t = d.h.orch.store().task(&id).unwrap().unwrap();
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "approval_timeout");
    assert!(d.h.fake.submissions().is_empty());

    let next = d.h.task(&d.h.send(pass_in(2), first_pass()).await);
    assert_ne!(next.state, TaskState::AuthRequired, "{:?}", next.meta);
    assert_ne!(next.state, TaskState::Rejected, "{:?}", next.meta);
}

/// "Decline" with no note (the app sends none, Dee 13 Dec): `approval_denied`
/// with the connector's fixed words, which the friend's page does not show;
/// it shows "Sam declined.".
#[tokio::test]
async fn a_decline_without_a_note_carries_only_the_fixed_words() {
    let d = disk(true, false, true);
    let id = d.h.task(&d.h.send(pass_in(1), first_pass()).await).task_id;
    let t = d.h.orch.decline(&id, None).await.unwrap();
    assert_eq!(t.state, TaskState::Rejected);
    assert_eq!(reason(&t), "approval_denied");
    assert_eq!(
        t.meta["detail"].as_str(),
        Some(batonly_connector::policy::APPROVAL_DENIED_DETAIL)
    );
    assert!(d.h.fake.submissions().is_empty());
}
