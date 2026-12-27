//! C25 (#1426, N22): a friend's file, used for one card. Through the
//! orchestrator against the in-memory runtime: the file reaches only the
//! conversation of the card it was added to, never another card's and
//! never another friend's; a piece that is a file comes back as a file the
//! friend can save. Against the fake OpenClaw gateway (Unix): nothing of
//! the friend's is written under `batonly-shared/` (C3's precondition,
//! docs/spikes/1404-friend-files.md).
#![allow(
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty,
    clippy::many_single_char_names
)]

mod common;
#[cfg(unix)]
mod openclaw_fake;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use batonly_connector::blob::{BlobError, BlobStore, MemoryBlobStore};
use batonly_connector::cards::SentenceRecord;
use batonly_connector::clock::ManualClock;
use batonly_connector::orchestrator::{
    AskRequester, CardsHook, Config, Deps, NoProxy, Orchestrator,
};
use batonly_connector::outbox::MemoryOutbox;
use batonly_connector::runtime::fake::{Behaviour, FakeAdapter, openclaw_like};
use batonly_connector::store::{TaskRecord, TaskStore};
use batonly_core::a2a::{A2aRequest, Artifact, JsonRpcResponse, Part, TaskState};
use batonly_core::blob::BlobRef;
use batonly_core::types::{DeviceId, Uuid7};
use serde_json::{Value, json};

const EXT: &str = "https://batonly.ai/ext/task/v1";
const GRANT: &str = "019a7a3e-4000-7000-8000-000000000001";
const FILE_TEXT: &str = "FRIEND-FILE-c25: quarterly report, sales up.";

/// The daemon's side: the sentence record the first pass is checked
/// against.
#[derive(Default)]
struct Hook {
    records: Mutex<HashMap<String, SentenceRecord>>,
}

impl CardsHook for Hook {
    fn sentence_record(
        &self,
        grant: &Uuid7,
        agent: &str,
        skill: &str,
    ) -> Result<Option<SentenceRecord>, String> {
        Ok(self
            .records
            .lock()
            .unwrap()
            .get(&format!("{grant}/{agent}/{skill}"))
            .cloned())
    }

    fn send_cards(&self, _peer: &DeviceId, _envelope: Option<&str>) {}
}

/// The in-memory blob store, counting the downloads the connector makes.
struct CountingBlobs {
    inner: Arc<MemoryBlobStore>,
    gets: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl BlobStore for CountingBlobs {
    async fn put(&self, bytes: Vec<u8>) -> Result<BlobRef, BlobError> {
        self.inner.put(bytes).await
    }

    async fn get(&self, blob: &BlobRef) -> Result<Vec<u8>, BlobError> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(blob).await
    }

    async fn delete(&self, blob: &BlobRef) -> Result<(), BlobError> {
        self.inner.delete(blob).await
    }
}

struct H {
    orch: Orchestrator,
    fake: FakeAdapter,
    blobs: Arc<MemoryBlobStore>,
    counted: Arc<CountingBlobs>,
    #[allow(dead_code)]
    dir: tempfile::TempDir,
}

/// The owner offers `summarise` as a card with "Friends can add a file" on,
/// and "Something else"; the record is the real file in a connector folder,
/// read at every card.
fn harness() -> H {
    harness_with(false)
}

/// [`harness`], with "Ask me before each task" as `ask`.
fn harness_with(ask: bool) -> H {
    use batonly_connector::owner_skills as o;
    use batonly_connector::shared_skills::{
        APPROVAL_VERSION, ApprovedSkill, SkillsApproval, save_approval,
    };
    let dir = tempfile::tempdir().unwrap();
    let cdir = dir.path().join("connector");
    std::fs::create_dir_all(&cdir).unwrap();
    let mut offer = common::offer();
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
    o::set_card_files(&cdir, "research", "summarise", true).unwrap();
    o::set_something_else(&cdir, "research", true).unwrap();
    o::set_ask_each_task(&cdir, "research", ask).unwrap();
    offer.skill_labels = offer
        .skills
        .iter()
        .map(|s| {
            (
                s.clone(),
                batonly_connector::cards::Label { name: s.clone() },
            )
        })
        .collect();
    offer.owner_dir = Some(cdir.clone());
    let clock = ManualClock::new(common::now().plus_seconds(-3600));
    let fake = FakeAdapter::new(openclaw_like(), Arc::new(clock.clone()));
    clock.set(common::now());
    fake.set_file_limits(Some(batonly_connector::runtime::files::limits(
        false,
        0,
        63 * 1024,
    )));
    let blobs = Arc::new(MemoryBlobStore::new());
    let counted = Arc::new(CountingBlobs {
        inner: blobs.clone(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let orch = Orchestrator::new(Deps {
        store: TaskStore::open(&dir.path().join("tasks.db")).unwrap(),
        adapter: Arc::new(fake.clone()),
        outbox: Arc::new(MemoryOutbox::new()),
        blobs: counted.clone(),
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
    // The sentence the friend's page was sent (the drafted one, N20).
    let label = batonly_connector::cards::Label {
        name: "summarise".into(),
    };
    let settings = batonly_connector::owner_skills::view(&cdir, "research")
        .unwrap()
        .cards
        .unwrap();
    let card = batonly_connector::cards::cards_of(&settings, [("summarise", &label)])
        .remove("summarise")
        .unwrap();
    hook.records.lock().unwrap().insert(
        format!("{GRANT}/research/summarise"),
        SentenceRecord {
            card_revision: 2,
            sentence: card.sentence.fingerprint(),
        },
    );
    orch.set_cards_hook(hook);
    H {
        orch,
        fake,
        blobs,
        counted,
        dir,
    }
}

impl H {
    async fn send_as(&self, from: &DeviceId, message: Value, task: Value) -> JsonRpcResponse {
        let req: A2aRequest = serde_json::from_value(json!({
            "a2a_version": "1.0",
            "extensions": [EXT],
            "rpc": {"jsonrpc": "2.0", "id": new_id(), "method": "SendMessage",
                    "params": {"message": message}},
            "task": task
        }))
        .unwrap();
        self.orch.handle_request(from, Some("env-1"), req).await
    }

    async fn send(&self, message: Value, task: Value) -> JsonRpcResponse {
        self.send_as(&common::requester(), message, task).await
    }

    async fn done(&self, r: &JsonRpcResponse) -> TaskRecord {
        let id = r.result.as_ref().unwrap_or_else(|| panic!("{r:?}"))["task"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        for _ in 0..2000 {
            let t = self.orch.store().task(&id).unwrap().unwrap();
            if t.state.is_terminal() {
                return t;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("task {id} never ended");
    }

    /// A text file holding [`FILE_TEXT`], as the friend's page uploads it.
    fn file(&self) -> Value {
        let r = self.blobs.insert(FILE_TEXT.as_bytes());
        serde_json::to_value(r.to_part(Some("report.txt".into()), Some("text/plain".into())))
            .unwrap()
    }
}

fn new_id() -> String {
    batonly_connector::ids::new_id()
}

fn message(context: &str, parts: Value) -> Value {
    json!({"messageId": new_id(), "contextId": context, "role": "ROLE_USER", "parts": parts})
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

fn first_pass() -> Value {
    sidecar(
        Some("summarise"),
        Some(json!({"gaps": ["what you need"], "card_revision": 2})),
    )
}

/// Whether the runtime got the file's text in this submission: as a file
/// (the adapter puts it in the message) or written in the message itself.
fn carries_the_file(s: &batonly_connector::runtime::RuntimeSubmission) -> bool {
    s.files.iter().any(|f| {
        f.bytes
            .windows(FILE_TEXT.len())
            .any(|w| w == FILE_TEXT.as_bytes())
    }) || s
        .message
        .parts
        .iter()
        .any(|p| p.text.as_deref().is_some_and(|t| t.contains(FILE_TEXT)))
}

/// Acceptance 2: the file goes into the conversation of the card it was
/// added to, once. "Ask for a change" runs in that conversation, so the
/// agent still has it, and the change does not carry it again. The same
/// friend's next card, "Something else", and another device's task run
/// elsewhere and never get it; another device can't name the card.
#[tokio::test]
async fn a_friends_file_reaches_only_the_card_it_was_added_to() {
    let h = harness();
    // Version 1, with the file.
    let r = h
        .send(
            message("019a7a3e-5c00-7000-8000-0000000000c1", json!([h.file()])),
            first_pass(),
        )
        .await;
    let card = h.done(&r).await;
    assert_eq!(card.state, TaskState::Completed, "{:?}", card.meta);
    // "Ask for a change": the same conversation, no file of its own.
    let mut m = message(
        "019a7a3e-5c00-7000-8000-0000000000c1",
        json!([{"text": "Shorter please."}]),
    );
    m["referenceTaskIds"] = json!([card.task_id]);
    let r = h
        .send(
            m,
            sidecar(Some("summarise"), Some(json!({"change_of": card.task_id}))),
        )
        .await;
    let v2 = h.done(&r).await;
    assert_eq!(v2.state, TaskState::Completed, "{:?}", v2.meta);
    // The same card passed again, and "Something else": each a new
    // conversation.
    let r = h
        .send(
            message("019a7a3e-5c00-7000-8000-0000000000c2", json!([])),
            first_pass(),
        )
        .await;
    assert_eq!(h.done(&r).await.state, TaskState::Completed);
    let r = h
        .send(
            message(
                "019a7a3e-5c00-7000-8000-0000000000c3",
                json!([{"text": "What did my report say?"}]),
            ),
            sidecar(None, None),
        )
        .await;
    assert_eq!(h.done(&r).await.state, TaskState::Completed);

    let subs = h.fake.submissions();
    assert_eq!(subs.len(), 4);
    let with_file: Vec<_> = subs.iter().filter(|s| carries_the_file(s)).collect();
    assert_eq!(with_file.len(), 1, "the file goes to the runtime once");
    let ctx = &with_file[0].runtime_context_id;
    assert_eq!(
        &subs[1].runtime_context_id, ctx,
        "the change is in the card's conversation"
    );
    for s in &subs[2..] {
        assert_ne!(&s.runtime_context_id, ctx, "another card's conversation");
        assert!(s.files.is_empty());
    }

    // Another device: it can't name the card, and its own task never runs
    // in the card's conversation.
    let other: DeviceId = "A".repeat(43).parse().unwrap();
    assert_ne!(other, common::requester());
    let mut m = message(
        "019a7a3e-5c00-7000-8000-0000000000c1",
        json!([{"text": "Show me the file."}]),
    );
    m["referenceTaskIds"] = json!([card.task_id]);
    let r = h
        .send_as(
            &other,
            m,
            sidecar(Some("summarise"), Some(json!({"change_of": card.task_id}))),
        )
        .await;
    if let Some(res) = r.result.as_ref() {
        let id = res["task"]["id"].as_str().unwrap();
        let t = h.orch.store().task(id).unwrap().unwrap();
        assert_eq!(t.state, TaskState::Rejected, "{:?}", t.meta);
    }
    let r = h
        .send_as(
            &other,
            message(
                "019a7a3e-5c00-7000-8000-0000000000c1",
                json!([{"text": "What did the report say?"}]),
            ),
            sidecar(None, None),
        )
        .await;
    if let Some(res) = r.result.as_ref() {
        let id = res["task"]["id"].as_str().unwrap();
        let t = h.orch.store().task(id).unwrap().unwrap();
        assert!(
            t.state == TaskState::Rejected || t.runtime.context_id != *ctx,
            "{:?}",
            t.meta
        );
    }
    assert_eq!(
        h.fake.submissions().len(),
        4,
        "nothing more reached the agent"
    );
}

/// Randy on 1653: the start's own check of a card's file (`drive.rs`,
/// `start_file_limits`). A card that waited for the owner holds, by the
/// time it starts, a file over the card's 16,384 bytes but under the
/// runtime's 63 KiB, or two files over it together (a record admitted
/// under other limits). Approved, it ends at its start, not
/// resubmittable, before the file is fetched and before the runtime gets
/// anything.
#[tokio::test]
async fn a_card_file_over_the_limit_at_the_start_never_reaches_the_agent() {
    use batonly_connector::policy::ApprovalOutcome;
    for how in ["one file", "two files"] {
        let h = harness_with(true);
        let r = h
            .send(
                message("019a7a3e-5c00-7000-8000-0000000000e1", json!([h.file()])),
                first_pass(),
            )
            .await;
        let id = r.result.as_ref().unwrap()["task"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let t = h.orch.store().task(&id).unwrap().unwrap();
        assert_eq!(t.state, TaskState::AuthRequired, "{how}: {:?}", t.meta);
        h.orch
            .store()
            .update_task(&id, |t| {
                let parts = &mut t.messages[0].parts;
                let i = parts
                    .iter()
                    .position(|p| BlobRef::from_part(p).is_some())
                    .unwrap();
                let mut b = BlobRef::from_part(&parts[i]).unwrap();
                let named =
                    |b: &BlobRef| b.to_part(Some("report.txt".into()), Some("text/plain".into()));
                if how == "one file" {
                    b.size = 20_000;
                    parts[i] = named(&b);
                } else {
                    b.size = 10_000;
                    parts[i] = named(&b);
                    b.id = format!("{}-2", b.id);
                    parts.push(named(&b));
                }
                Some(vec![])
            })
            .unwrap();
        // The owner was shown every file (an approval needs it).
        let t = h.orch.store().task(&id).unwrap().unwrap();
        let shown: Vec<_> = t.messages[0]
            .parts
            .iter()
            .filter_map(BlobRef::from_part)
            .map(|b| batonly_connector::store::FilePreview::of(&b, FILE_TEXT.as_bytes(), 1 << 20))
            .collect();
        assert!(
            h.orch
                .store()
                .put_file_previews(&id, &t.messages[0].message_id, &shown)
                .unwrap()
        );
        let gets = h.counted.gets.load(std::sync::atomic::Ordering::SeqCst);
        h.orch
            .approve(&id, ApprovalOutcome::Approved)
            .await
            .unwrap_or_else(|e| panic!("{how}: {e:?}"));
        let mut t = h.orch.store().task(&id).unwrap().unwrap();
        for _ in 0..2000 {
            if t.state.is_terminal() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            t = h.orch.store().task(&id).unwrap().unwrap();
        }
        assert_eq!(t.state, TaskState::Failed, "{how}: {:?}", t.meta);
        assert_eq!(t.meta["reason"], "runtime_error", "{how}");
        assert_eq!(t.meta["resubmittable"], false, "{how}");
        assert_eq!(
            h.counted.gets.load(std::sync::atomic::Ordering::SeqCst),
            gets,
            "{how}: the file was fetched"
        );
        assert!(h.fake.submissions().is_empty(), "{how}");
    }
}

/// Acceptance 6: a piece that is a file comes back to the friend as a
/// file: a sealed file part with its name and kind, whose contents are the
/// agent's bytes.
#[tokio::test]
async fn a_piece_that_is_a_file_comes_back_as_a_file() {
    use base64::Engine as _;
    let h = harness();
    let bytes = b"Summary\n- sales up\n".to_vec();
    h.fake.set_default(Behaviour::Complete {
        after_polls: 0,
        artifacts: vec![Artifact {
            artifact_id: "piece".into(),
            name: Some("summary".into()),
            description: None,
            parts: vec![Part {
                raw: Some(base64::engine::general_purpose::STANDARD.encode(&bytes)),
                filename: Some("summary.md".into()),
                media_type: Some("text/markdown".into()),
                ..Part::default()
            }],
            metadata: None,
            extensions: Vec::new(),
        }],
    });
    let r = h
        .send(
            message("019a7a3e-5c00-7000-8000-0000000000d1", json!([h.file()])),
            first_pass(),
        )
        .await;
    let t = h.done(&r).await;
    assert_eq!(t.state, TaskState::Completed, "{:?}", t.meta);
    let parts: Vec<&Part> = t.artifacts.iter().flat_map(|a| a.parts.iter()).collect();
    let [p] = parts[..] else { panic!("{parts:?}") };
    assert!(p.raw.is_none(), "never raw bytes across the relay");
    let blob = BlobRef::from_part(p).expect("a file part");
    assert_eq!(p.filename.as_deref(), Some("summary.md"));
    assert_eq!(p.media_type.as_deref(), Some("text/markdown"));
    assert_eq!(h.blobs.contents(&blob.id), Some(bytes));
    assert!(t.result_blobs.contains(&blob), "deleted with the card");
}

/// C3's precondition (docs/spikes/1404-friend-files.md, "The workspace
/// part is ours"): a friend's file travels in the message, so nothing of
/// it is written under `batonly-shared/`, where a later friend's message
/// could name it and OpenClaw would load it.
#[cfg(unix)]
#[tokio::test]
async fn nothing_of_a_friends_file_is_written_under_batonly_shared() {
    use batonly_connector::runtime::openclaw::{OpenClawAdapter, peer_name};
    use batonly_connector::runtime::{RuntimeAdapter, RuntimeFile, RuntimeSubmission};
    use batonly_core::a2a::{Message, Role};
    use batonly_core::types::Mode;

    let dir = tempfile::tempdir().unwrap();
    let oc = openclaw_fake::FakeOpenClaw::start("shared").await;
    let ws_main = dir.path().join("ws-main");
    std::fs::create_dir_all(&ws_main).unwrap();
    let base = json!({
        "gateway": {"mode":"local","port":oc.port(),"bind":"loopback",
                    "auth":{"mode":"token","token":"gw-test-token"},"tailscale":{"mode":"off"}},
        "discovery": {"mdns":{"mode":"off"}},
        "agents": {"ownership":"explicit",
                   "defaults":{"systemAgent":{"agentId":"main"},"heartbeat":{"agentId":"main"}},
                   "entries":{"main":{"workspace": ws_main.to_str().unwrap()}}},
        "talk": {"agentId":"main"},
    });
    let config_path = dir.path().join("openclaw.json");
    std::fs::write(&config_path, serde_json::to_string_pretty(&base).unwrap()).unwrap();
    let control = openclaw_fake::FakeControl::new(&oc, &config_path);
    let mut cfg = openclaw_fake::adapter_config(
        &oc.url,
        "shared",
        config_path,
        dir.path(),
        dir.path().join("journal.json"),
    );
    cfg.settle = Duration::ZERO;
    cfg.peer_ready_wait = Duration::from_secs(5);
    let a = OpenClawAdapter::start(cfg, control).await.unwrap();
    let shared = dir
        .path()
        .join(batonly_connector::lockdown::OPENCLAW_SHARED_WORKSPACE_DIR);
    assert!(shared.is_dir(), "the shared agent's workspace is made");

    let peer = common::requester();
    let sub = RuntimeSubmission {
        task_id: new_id(),
        agent_id: "shared".into(),
        peer: peer.clone(),
        mode: Mode::BHosts,
        runtime_context_id: "c25".into(),
        message: Message {
            message_id: new_id(),
            context_id: Some("c25".into()),
            task_id: None,
            role: Role::User,
            parts: vec![Part::text("Summarise this report")],
            metadata: None,
            extensions: Vec::new(),
            reference_task_ids: Vec::new(),
        },
        files: vec![RuntimeFile {
            filename: Some("photo.png.txt".into()),
            media_type: Some("text/plain".into()),
            bytes: Arc::from(FILE_TEXT.as_bytes()),
        }],
        accepted_output_modes: vec!["text/plain".into()],
        still_live: batonly_connector::runtime::LiveCheck::default(),
        continues: None,
    };
    let h = a.submit(sub).await.unwrap();
    // The file's text went in the message.
    let text = oc.lock().tasks[&h.task_id].text.clone();
    assert!(text.contains(FILE_TEXT), "{text}");
    assert!(oc.requests(&peer_name(&peer)) > 0);
    // And nowhere under `batonly-shared/`: no file named after it, none
    // holding its text.
    let mut stack = vec![shared];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            assert!(
                !p.to_string_lossy().contains("photo.png"),
                "{}",
                p.display()
            );
            let bytes = std::fs::read(&p).unwrap();
            assert!(
                !bytes
                    .windows(FILE_TEXT.len())
                    .any(|w| w == FILE_TEXT.as_bytes()),
                "{}",
                p.display()
            );
        }
    }
}
