//! Mode 2 leftovers: A's cancel stops the task's keys (audit M2-04), and what a
//! key request makes A store is bounded (audit M2-08).

#![allow(clippy::missing_panics_doc, clippy::many_single_char_names)]

use std::sync::Arc;

use batonly_client::credentials::OpenRouterProvider;
use batonly_client::credentials::mock::{MGMT_KEY, MockOpenRouter};
use batonly_client::model::Caps;
use batonly_client::requester::{Received, Requester, SendTask};
use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
use batonly_core::jws::{self, DocumentType};
use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
use batonly_core::types::{DeviceId, Timestamp};
use batonly_proxy::Secret;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use serde_json::{Value, json};

/// A, paired with B, with a model key provider; B issues grants.
#[allow(dead_code)] // `dir` keeps the data folder alive
struct World {
    a: Requester,
    a_enc_pk: [u8; 32],
    b: DeviceKey,
    b_id: DeviceId,
    seq: u64,
    mock: MockOpenRouter,
    dir: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let mock = MockOpenRouter::start().await;
        let dir = tempfile::tempdir().unwrap();
        let now = Timestamp::now();
        let dd = DataDir::new(dir.path());
        let (me, _) = dd.identity(now).unwrap();
        let a_enc_pk = me.enc_keys.current().secret.public_key();
        let b = DeviceKey::generate().unwrap();
        let b_secret = EncryptionSecret::generate().unwrap();
        let b_id = b.device_id();
        dd.save_peer(&StoredPeer {
            record: PeerRecord {
                device_id: b_id.clone(),
                name: Some("Sam".into()),
                enc_key: EncKeyStatement::sign(&b, &b_secret.public_key(), now),
                relay: "ws://127.0.0.1:4100/v1/ws".into(),
                versions: vec![1],
                features: Vec::new(),
                paired_at: now,
                safety_code: SafetyCode::from_hash(&[0; 64]),
                safety_code_verified: true,
                safety_code_version: 2,
                safety_code_verified_at: None,
                role: Role::Joiner,
                own_device: false,
                joined_by_link: false,
            },
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        })
        .unwrap();
        drop(me);
        let mut a = Requester::open(dir.path()).unwrap();
        a.set_credential_provider(Arc::new(
            OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
        ));
        renewals_at_once(&mut a);
        Self {
            a,
            a_enc_pk,
            b,
            b_id,
            seq: 0,
            mock,
            dir,
        }
    }

    /// B issues revision `revision` of its grant: one agent, `research`,
    /// in `modes`, with grant-level `caps`.
    fn issue(&mut self, revision: u64, modes: &Value, default_mode: u8, caps: &Value) {
        self.issue_agents(
            revision,
            &json!([agent("research", modes, default_mode)]),
            caps,
        );
    }

    /// B issues revision `revision` of its grant with `agents`.
    fn issue_agents(&mut self, revision: u64, agents: &Value, caps: &Value) {
        let mut g = json!({
            "v": 1,
            "grant_id": "019a7a3e-4000-7000-8000-000000000001",
            "revision": revision,
            "status": "active",
            "provider": self.b_id.as_str(),
            "requester": self.a.device_id().as_str(),
            "issued_at": "2026-11-12T14:05:00Z",
            "expires_at": null,
            "agents": agents,
            "caps": caps,
            "concurrent_tasks": 2,
            "timeouts": {"approval_s": 86400, "input_s": 86400},
            "restart": {"auto_resubmit_max": 1},
            "mode2": {"providers": ["openrouter"], "formats": ["openai-chat-completions"]},
            "signatures": [],
        });
        let sig = jws::sign(&g, self.b.signing_key(), DocumentType::Grant).unwrap();
        g["signatures"] = json!([sig]);
        self.deliver("grant.issue", &json!({ "grant": g }));
    }

    /// A receives a `kind` payload from B.
    fn deliver(&mut self, kind: &str, body: &Value) {
        self.seq += 1;
        let now = Timestamp::now();
        let Value::Object(body) = body.clone() else {
            unreachable!()
        };
        let env = seal_payload(
            &SealParams {
                sender: &self.b,
                to: &self.a.device_id(),
                recipient_enc_pk: &self.a_enc_pk,
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(self.seq, kind, body),
        )
        .unwrap()
        .to_value();
        let got = self.a.receive(&env).unwrap();
        assert!(matches!(got, Received::Accepted { .. }), "{got:?}");
    }

    async fn send(&mut self, mode: Option<u8>, spend: Option<&str>) -> Result<u8, String> {
        self.send_shown(mode, spend, None).await
    }

    /// A send after A was shown the grant notices at `shown_ms`.
    async fn send_shown(
        &mut self,
        mode: Option<u8>,
        spend: Option<&str>,
        shown_ms: Option<u64>,
    ) -> Result<u8, String> {
        let req = SendTask {
            text: "Summarise this".into(),
            agent_id: Some("research".into()),
            mode,
            caps: Caps {
                spend_usd: spend.map(|s| s.parse().unwrap()),
                ..Caps::default()
            },
            notices_shown_ms: shown_ms,
            mode3: None,
            ..SendTask::default()
        };
        let b = self.b_id.clone();
        self.a
            .send_task_minting(&b, &req)
            .await
            .map(|v| v.mode)
            .map_err(|e| e.to_string())
    }

    fn minted(&self) -> usize {
        self.mock.state.all().len()
    }
}

/// A renewal is sized from its first read of the provider's figure.
fn renewals_at_once(a: &mut Requester) {
    a.set_renewal_settle(
        std::time::Duration::ZERO,
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(3600),
    );
}

fn agent(id: &str, modes: &Value, default_mode: u8) -> Value {
    json!({
        "agent_id": id,
        "skills": {"summarise": "auto"},
        "default_skill_policy": "never",
        "modes": modes,
        "default_mode": default_mode,
    })
}

fn newest_key(w: &World, local: &str) -> batonly_client::requester::LedgerEntry {
    w.a.ledger()
        .unwrap()
        .into_iter()
        .filter(|e| e.local_id == local)
        .max_by_key(|e| e.created_ms)
        .expect("a key")
}

/// A running Mode 2 task of B's (`b-task-1`) with a spend cap of $1.
async fn working_task(w: &mut World) -> batonly_client::model::TaskView {
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    t
}

fn off(w: &World, name: &str) -> bool {
    let keys = w.mock.state.all();
    let k = keys.iter().find(|k| k.name == name).expect("minted");
    k.disabled || k.deleted
}

fn marks(w: &World) -> usize {
    w.a.store()
        .meta_prefixed("requester/cancel_asked/")
        .unwrap()
        .len()
}

/// B asks for a renewal of the task's newest key, which is near its end.
fn ask_expiring(w: &World, task_id: &str, asked: &batonly_client::requester::LedgerEntry) {
    let mut row = asked.clone();
    row.deadline_ms = u64::try_from(Timestamp::now().unix_millis()).unwrap() + 5 * 60 * 1000;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    let body = json!({
        "task_id": task_id,
        "reason": "expiring",
        "peer": w.b_id,
        "credential_id": row.credential_id,
    });
    w.a.store()
        .set_meta(
            &format!("requester/credreq/{}/{task_id}", w.b_id),
            &body.to_string(),
        )
        .unwrap();
}

/// Audit M2-04: A's cancel switches the task's keys off at the next key
/// pass, with no answer from B, and B's later request for a renewal of the
/// key gets nothing.
#[tokio::test]
async fn a_cancel_by_a_switches_off_the_tasks_keys_without_b_answering() {
    let mut w = World::new().await;
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    w.a.service_credentials().await.unwrap();
    assert!(!off(&w, &key.name), "a running task keeps its key");

    w.a.cancel_task(&t.local_id).unwrap();
    assert_eq!(marks(&w), 1);
    w.a.service_credentials().await.unwrap();
    assert!(off(&w, &key.name), "A's cancel stops the spending");

    // B, not having answered, asks for a renewal of that key: none is
    // minted (the request names the task's newest key, so only the mark
    // keeps it from being renewed).
    let key = newest_key(&w, &t.local_id);
    ask_expiring(&w, "b-task-1", &key);
    let before = w.minted();
    w.a.service_credentials().await.unwrap();
    assert_eq!(w.minted(), before);
}

/// #612: a task B started stops holding its key once the wall clock B
/// reported and a grace (15 minutes) are over, though B has not ended it
/// and the key's own deadline (the delivery allowance plus the cap) is far
/// off. Within the grace, or with no start reported, the key stays.
#[tokio::test]
async fn a_first_key_ends_at_the_tasks_wall_clock_plus_a_grace() {
    // (the start B reported, minutes before the wall clock's end; or none, key off)
    for (past_end_min, none, key_off) in [
        (Some(10_i64), false, false),
        (Some(20), false, true),
        (None, true, false),
    ] {
        let mut w = World::new().await;
        let mut t = working_task(&mut w).await;
        let key = newest_key(&w, &t.local_id);
        let wall_clock_s = i64::try_from(t.caps.wall_clock_s.unwrap()).unwrap();
        t.wall_clock_started_at = past_end_min.filter(|_| !none).map(|m| {
            batonly_client::clock::rfc3339(
                u64::try_from(
                    i64::try_from(fifth_now_ms()).unwrap() - (wall_clock_s + m * 60) * 1000,
                )
                .unwrap(),
            )
        });
        t.touch();
        w.a.store().put_task(&t).unwrap();
        assert!(
            key.deadline_ms > fifth_now_ms() + 3600 * 1000,
            "the key's own deadline is not what ends it"
        );
        w.a.service_credentials().await.unwrap();
        assert_eq!(off(&w, &key.name), key_off, "{past_end_min:?} {none}");
    }
}

/// #612: an attempt B started by itself follows the end of its chain: its
/// own wall clock may run on, the first attempt's is over.
#[tokio::test]
async fn an_attempt_bs_connector_started_ends_with_its_chains_wall_clock() {
    for (x_past_end_min, key_off) in [(20_i64, true), (-60, false)] {
        let (mut w, x, y) = tree_b_started(3).await;
        let ykey = newest_key(&w, &y);
        let wall_clock_s = i64::try_from(x.caps.wall_clock_s.unwrap()).unwrap();
        let at = |m: i64| {
            batonly_client::clock::rfc3339(
                u64::try_from(
                    i64::try_from(fifth_now_ms()).unwrap() - (wall_clock_s + m * 60) * 1000,
                )
                .unwrap(),
            )
        };
        let mut xt = w.a.store().task(&x.local_id).unwrap().unwrap();
        xt.wall_clock_started_at = Some(at(x_past_end_min));
        xt.touch();
        w.a.store().put_task(&xt).unwrap();
        let mut yt = w.a.store().task(&y).unwrap().unwrap();
        yt.state = Some(batonly_client::model::TaskState::Working);
        yt.wall_clock_started_at = Some(at(-30));
        yt.touch();
        w.a.store().put_task(&yt).unwrap();
        assert!(ykey.deadline_ms > fifth_now_ms() + 3600 * 1000);
        w.a.service_credentials().await.unwrap();
        assert_eq!(
            off(&w, &ykey.name),
            key_off,
            "first attempt {x_past_end_min} min past"
        );
    }
}

const EXT: &str = "https://batonly.ai/ext/task/v1";

/// B's `a2a.event` to A.
fn ev(w: &mut World, e: &Value) {
    w.deliver("a2a.event", &json!({"a2a_version": "1.0", "event": e}));
}

/// A cancels; B answers `FAILED` (resubmittable); a key pass runs in the
/// window before B's new attempt arrives (the normal flow); B then starts
/// the attempt by itself and asks for its first key.
async fn cancel_then_auto_attempt(passes_in_window: usize) -> (usize, usize) {
    let mut w = World::new().await;
    w.a.set_usage_settle(std::time::Duration::ZERO);
    w.a.set_usage_settle_min(std::time::Duration::ZERO);
    w.a.set_usage_settle_max(std::time::Duration::ZERO);
    let old = working_task(&mut w).await;
    w.a.cancel_task(&old.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 1);
    ev(
        &mut w,
        &json!({"statusUpdate": {"taskId": "b-task-1", "contextId": old.context_id,
            "status": {"state": "TASK_STATE_FAILED"},
            "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}),
    );
    let o = w.a.store().task(&old.local_id).unwrap().unwrap();
    assert_eq!(o.resubmittable, Some(true));
    assert!(!o.resubmitted, "not yet resubmitted: the window");
    for _ in 0..passes_in_window {
        w.a.service_credentials().await.unwrap();
    }
    let marks_in_window = marks(&w);
    ev(
        &mut w,
        &json!({"statusUpdate": {"taskId": "b-task-2", "contextId": old.context_id,
            "status": {"state": "TASK_STATE_WORKING"},
            "metadata": {EXT: {"resubmit_of": "b-task-1", "attempt": 2}}}}),
    );
    let seeded =
        w.a.store()
            .tasks()
            .unwrap()
            .into_iter()
            .find(|t| t.task_id.as_deref() == Some("b-task-2"));
    assert_eq!(
        seeded.expect("seeded").resubmit_of.as_deref(),
        Some(old.local_id.as_str())
    );
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-2", "reason": "missing"}),
    );
    let before = w.minted();
    for _ in 0..4 {
        w.a.service_credentials().await.unwrap();
    }
    (marks_in_window, w.minted() - before)
}

/// An attempt B starts by itself after A's cancel gets no key, also when a
/// key pass runs between B's answer to the cancel and the new attempt.
#[tokio::test]
async fn an_attempt_b_starts_after_as_cancel_gets_no_key() {
    for passes in [0, 1, 3] {
        let (marks_in_window, minted) = cancel_then_auto_attempt(passes).await;
        assert_eq!(marks_in_window, 1, "{passes} passes: the mark is kept");
        assert_eq!(minted, 0, "{passes} passes: no key for the attempt");
    }
}

/// The walk back from an attempt stops at one A sent itself: a task A
/// sends again starts its own chain, so a cancel of the task before it does
/// not reach the attempts B starts from the new one.
#[tokio::test]
async fn the_cancel_walk_stops_at_an_attempt_a_sent() {
    let mut w = World::new().await;
    w.a.set_usage_settle(std::time::Duration::ZERO);
    w.a.set_usage_settle_min(std::time::Duration::ZERO);
    w.a.set_usage_settle_max(std::time::Duration::ZERO);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    // A sent the task again: its own attempt, with a key of its own.
    let mut y = x.clone();
    y.local_id = "a-sent".into();
    y.task_id = Some("b-task-y".into());
    y.resubmit_of = Some(x.local_id.clone());
    y.state = Some(batonly_client::model::TaskState::Failed);
    y.resubmittable = Some(true);
    y.resubmitted = true;
    y.touch();
    w.a.store().put_task(&y).unwrap();
    let mut key = newest_key(&w, &x.local_id);
    key.local_id = "a-sent".into();
    key.credential_id = "019a7a3e-5c00-7000-8000-0000000f7002".into();
    key.auto_attempt_ms = None;
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", key.credential_id),
            &serde_json::to_string(&key).unwrap(),
        )
        .unwrap();
    // B started an attempt from it by itself.
    let mut z = y.clone();
    z.local_id = "auto-z".into();
    z.task_id = Some("b-task-z".into());
    z.resubmit_of = Some("a-sent".into());
    z.resubmitted = false;
    z.state = Some(batonly_client::model::TaskState::Working);
    z.touch();
    w.a.store().put_task(&z).unwrap();
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-z", "reason": "missing"}),
    );
    let before = w.minted();
    for _ in 0..4 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(w.minted(), before + 1, "a key for the attempt");
}

fn settle_now(w: &mut World) {
    w.a.set_usage_settle(std::time::Duration::ZERO);
    w.a.set_usage_settle_min(std::time::Duration::ZERO);
    w.a.set_usage_settle_max(std::time::Duration::ZERO);
}

/// B's status update for its task `task_id`.
fn status(w: &mut World, task_id: &str, context: &str, state: &str, meta: &Value) {
    ev(
        w,
        &json!({"statusUpdate": {"taskId": task_id, "contextId": context,
            "status": {"state": state}, "metadata": {EXT: meta}}}),
    );
}

/// Keys minted for B's attempt `b-task-3` of X after B's `missing` request.
async fn ask_first_key(w: &mut World, task_id: &str) -> usize {
    w.deliver(
        "credential.request",
        &json!({"task_id": task_id, "reason": "missing"}),
    );
    let before = w.minted();
    for _ in 0..4 {
        w.a.service_credentials().await.unwrap();
    }
    w.minted() - before
}

/// A resubmits the failed task X as Y and cancels Y; B refuses Y without
/// naming a task and starts its own attempt of X. The cancel covers the
/// whole chain, so that attempt gets no key (audit M2-04).
#[tokio::test]
async fn a_cancel_of_as_resubmission_covers_the_attempts_b_starts_from_the_task() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    w.a.cancel_task(&y).unwrap();
    assert_eq!(marks(&w), 2, "the attempt and the task it came from");
    w.a.service_credentials().await.unwrap();
    // B refuses Y's request without naming a task: Y is rejected.
    let rpc =
        w.a.store()
            .meta_prefixed("requester/rpc/")
            .unwrap()
            .into_iter()
            .find(|(_, v)| v.contains("SendMessage") && v.contains(&y))
            .expect("Y's request row");
    let id = rpc.0["requester/rpc/".len()..].to_owned();
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": id,
            "error": {"code": -32602, "message": "refused"}}}),
    );
    w.a.service_credentials().await.unwrap();
    // Y is over (rejected), and both marks stay: whatever state a task is
    // in, only its wall clock ends its mark.
    assert_eq!(marks(&w), 2);
    // B starts its own attempt of X.
    status(
        &mut w,
        "b-task-3",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    assert!(
        w.a.store()
            .tasks()
            .unwrap()
            .iter()
            .any(|t| t.task_id.as_deref() == Some("b-task-3")),
        "seeded"
    );
    assert_eq!(ask_first_key(&mut w, "b-task-3").await, 0);
}

/// A task A sends again after a cancel is a new action: its own key is
/// minted, and so is B's attempt from it (a chain of its own).
#[tokio::test]
async fn a_resubmission_by_a_after_a_cancel_still_gets_keys() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "key_revoked", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    let before = w.minted();
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    assert_eq!(w.minted(), before + 1, "A's own resubmission has its key");
    // B started Y and then an attempt of its own from it.
    let mut yv = w.a.store().task(&y).unwrap().unwrap();
    yv.task_id = Some("b-task-y".into());
    yv.state = Some(batonly_client::model::TaskState::Failed);
    yv.resubmittable = Some(true);
    yv.resubmitted = true;
    yv.touch();
    w.a.store().put_task(&yv).unwrap();
    let mut z = yv.clone();
    z.local_id = "auto-z".into();
    z.task_id = Some("b-task-z".into());
    z.resubmit_of = Some(y.clone());
    z.resubmitted = false;
    z.state = Some(batonly_client::model::TaskState::Working);
    z.touch();
    w.a.store().put_task(&z).unwrap();
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1);
}

/// B withdraws `resubmittable` on the old task after resubmitting it by
/// itself: the old task's mark stays (it was resubmitted), so the attempt
/// still gets no key.
#[tokio::test]
async fn the_mark_stays_when_b_withdraws_resubmittable_after_resubmitting() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": false}),
    );
    let o = w.a.store().task(&x.local_id).unwrap().unwrap();
    assert!(o.resubmitted && o.resubmittable != Some(true), "{o:?}");
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 1);
    assert_eq!(ask_first_key(&mut w, "b-task-2").await, 0);
}

/// A mark goes when its task's wall clock and the delivery allowance are
/// long past and every key of it is off, whatever the task's state.
#[tokio::test]
async fn an_old_marks_goes_at_the_end_of_its_wall_clock() {
    let mut w = World::new().await;
    let mut t = working_task(&mut w).await;
    w.a.cancel_task(&t.local_id).unwrap();
    t.state = Some(batonly_client::model::TaskState::Failed);
    t.resubmittable = Some(true);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 1, "a recent task keeps it");
    t.created_at = "2026-01-01T00:00:00Z".into();
    t.wall_clock_started_at = None;
    t.touch();
    w.a.store().put_task(&t).unwrap();
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 0);
}

/// No mark for a task A does not pay for.
#[tokio::test]
async fn a_cancel_of_a_mode_1_task_leaves_no_mark() {
    let mut w = World::new().await;
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(1), None).await, Ok(1));
    let t = w.a.store().tasks().unwrap().remove(0);
    w.a.cancel_task(&t.local_id).unwrap();
    assert_eq!(marks(&w), 0);
}

/// A mark stays whatever state its task ends in: B can bring most of them
/// back (a late answer, a flipped `resubmittable`), so only the task's wall
/// clock ends it.
#[tokio::test]
async fn a_mark_stays_whatever_state_its_task_ends_in() {
    use batonly_client::model::TaskState as S;
    let ends: [(Option<S>, Option<&str>); 5] = [
        (None, Some(batonly_client::model::reason::CONNECTOR_FAULT)),
        (Some(S::Canceled), None),
        (Some(S::Rejected), Some("request_refused")),
        (Some(S::Completed), None),
        (Some(S::Failed), Some("interrupted")),
    ];
    for (state, reason) in ends {
        let mut w = World::new().await;
        let mut t = working_task(&mut w).await;
        w.a.cancel_task(&t.local_id).unwrap();
        w.a.service_credentials().await.unwrap();
        t.state = state;
        t.reason = reason.map(str::to_owned);
        t.resubmittable = Some(false);
        t.touch();
        w.a.store().put_task(&t).unwrap();
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
        assert_eq!(marks(&w), 1, "{state:?} {reason:?}");
    }
}

/// A cancel asks for a key pass at once (the app runs one when asked).
#[tokio::test]
async fn a_cancel_asks_for_a_key_pass_at_once() {
    let mut w = World::new().await;
    let t = working_task(&mut w).await;
    let _ = w.a.take_keys_wanted();
    w.a.cancel_task(&t.local_id).unwrap();
    assert!(w.a.take_keys_wanted());
}

/// A mark that cannot be read for one pass must not disable or delete the
/// key of a task nobody cancelled, and B's request for it is answered on a
/// later pass.
#[tokio::test]
async fn an_unreadable_mark_leaves_a_running_tasks_key_alone() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    ask_expiring(&w, "b-task-1", &key);
    batonly_client::requester::set_mark_read_failure(true);
    w.a.service_credentials().await.unwrap();
    batonly_client::requester::set_mark_read_failure(false);
    assert!(
        !off(&w, &key.name),
        "the key is neither disabled nor deleted"
    );
    assert_eq!(requests(&w).len(), 1, "the request waits");
    let before = w.minted();
    w.a.service_credentials().await.unwrap();
    assert_eq!(w.minted(), before + 1, "answered on a later pass");
    assert!(!off(&w, &key.name));
}

/// The same for the first key of an attempt B started: nothing is minted
/// while the marks cannot be read, and the request is kept.
#[tokio::test]
async fn an_unreadable_mark_keeps_an_attempts_first_key_request() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-2", "reason": "missing"}),
    );
    let before = w.minted();
    // Only the walk back to the old attempt reads its mark (the new
    // attempt's own mark reads fine).
    batonly_client::requester::set_mark_read_failure_for(&x.local_id);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    batonly_client::requester::set_mark_read_failure(false);
    assert_eq!(w.minted(), before);
    assert_eq!(requests(&w).len(), 1, "the request is kept");
    w.a.service_credentials().await.unwrap();
    assert_eq!(w.minted(), before + 1, "answered once the mark reads");
}

/// A cancelled task whose mark cannot be read for a pass: the next pass
/// (when it reads) disables the key.
#[tokio::test]
async fn an_unreadable_mark_delays_a_cancelled_tasks_disable_by_a_pass() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    w.a.cancel_task(&t.local_id).unwrap();
    batonly_client::requester::set_mark_read_failure(true);
    w.a.service_credentials().await.unwrap();
    batonly_client::requester::set_mark_read_failure(false);
    assert!(!off(&w, &key.name), "not on a doubt");
    w.a.service_credentials().await.unwrap();
    assert!(off(&w, &key.name), "the next pass disables it");
}

fn requests(w: &World) -> Vec<(String, String)> {
    w.a.store().meta_prefixed("requester/credreq/").unwrap()
}

/// Audit M2-08: a key request is stored with only the fields A reads, each short,
/// and goes when the peer is unpaired.
#[tokio::test]
async fn a_key_request_is_stored_small_and_goes_with_the_pairing() {
    let mut w = World::new().await;
    w.deliver(
        "credential.request",
        &json!({
            "task_id": "unknown-task",
            "credential_id": "c".repeat(5000),
            "reason": "missing",
            "junk": "x".repeat(100_000),
        }),
    );
    let rows = requests(&w);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].1.len() < 1000, "{} bytes", rows[0].1.len());
    let b: Value = serde_json::from_str(&rows[0].1).unwrap();
    assert_eq!(b["task_id"], "unknown-task");
    assert_eq!(b["reason"], "missing");
    assert_eq!(b["credential_id"].as_str().unwrap().len(), 128);
    assert!(b.get("junk").is_none());

    let peer = w.b_id.clone();
    w.a.unpair(&peer).unwrap();
    assert_eq!(requests(&w), Vec::<(String, String)>::new());
}

/// Audit M2-08: the reason is cut by characters (never inside one), and
/// another device's requests outlast B's unpairing.
#[tokio::test]
async fn a_long_reason_is_cut_by_characters_and_other_devices_rows_stay() {
    let mut w = World::new().await;
    w.deliver(
        "credential.request",
        &json!({"task_id": "unknown-task", "reason": "é".repeat(300)}),
    );
    let rows = requests(&w);
    let b: Value = serde_json::from_str(&rows[0].1).unwrap();
    assert_eq!(b["reason"].as_str().unwrap().chars().count(), 128);
    let other = DeviceKey::generate().unwrap().device_id();
    let theirs = format!("requester/credreq/{other}/t");
    w.a.store().set_meta(&theirs, "{}").unwrap();
    let peer = w.b_id.clone();
    w.a.unpair(&peer).unwrap();
    let left = requests(&w);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].0, theirs);
}

/// B unpairing A also clears B's requests.
#[tokio::test]
async fn b_unpairing_clears_its_key_requests() {
    let mut w = World::new().await;
    w.deliver(
        "credential.request",
        &json!({"task_id": "unknown-task", "reason": "missing"}),
    );
    assert_eq!(requests(&w).len(), 1);
    w.deliver("pair.remove", &json!({}));
    w.a.service_credentials().await.unwrap();
    assert_eq!(requests(&w), Vec::<(String, String)>::new());
}

/// Without a provider nothing answers a key request for a task A does not
/// hold: it is dropped (B asks again once there is one).
#[tokio::test]
async fn without_a_provider_requests_for_unheld_tasks_are_dropped() {
    let mut w = World::new().await;
    w.deliver(
        "credential.request",
        &json!({"task_id": "unknown-task", "reason": "missing"}),
    );
    assert_eq!(requests(&w).len(), 1);
    let World { a, dir, .. } = w;
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    a.service_credentials().await.unwrap();
    assert_eq!(
        a.store().meta_prefixed("requester/credreq/").unwrap(),
        Vec::<(String, String)>::new()
    );
}

/// The CLI's cancel runs only `disable_finished_keys` after the flush
/// (`--no-wait` or no answer from B): the key is off by that alone.
#[tokio::test]
async fn a_cancel_is_enough_for_the_cli_pass_that_only_disables() {
    let mut w = World::new().await;
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    w.a.cancel_task(&t.local_id).unwrap();
    w.a.disable_finished_keys().await.unwrap();
    assert!(off(&w, &key.name));
}

/// The rotation path: B moved to a new key and A declines it; the old
/// key's requests go with its documents.
#[tokio::test]
async fn a_declined_rotation_clears_the_old_keys_requests() {
    let mut w = World::new().await;
    w.deliver(
        "credential.request",
        &json!({"task_id": "unknown-task", "reason": "missing"}),
    );
    assert_eq!(requests(&w).len(), 1);
    let new = DeviceKey::generate().unwrap();
    let enc = EncKeyStatement::sign(
        &new,
        &EncryptionSecret::generate().unwrap().public_key(),
        Timestamp::now(),
    );
    let rotate = batonly_core::pairing::Rotation::sign(&w.b, &new, &enc, Timestamp::now()).unwrap();
    w.deliver("identity.update", &json!({ "rotate": rotate }));
    assert!(!w.a.knows(&w.b_id), "the old key is no longer a peer");
    // Declined: the new key is not verified.
    w.a.unpair(&new.device_id()).unwrap();
    assert_eq!(requests(&w), Vec::<(String, String)>::new());
}

// The state space of a cancel, row by row of the review's table (the tests
// name theirs): B starting attempts after it, in any order, through
// restarts, siblings and A's own resubmissions.

fn tree_issue_restart(w: &mut World, revision: u64, auto: u64) {
    let mut g = json!({
        "v": 1,
        "grant_id": "019a7a3e-4000-7000-8000-000000000001",
        "revision": revision,
        "status": "active",
        "provider": w.b_id.as_str(),
        "requester": w.a.device_id().as_str(),
        "issued_at": "2026-11-12T14:05:00Z",
        "expires_at": null,
        "agents": [agent("research", &json!([1, 2]), 1)],
        "caps": {"spend_usd": "50"},
        "concurrent_tasks": 2,
        "timeouts": {"approval_s": 86400, "input_s": 86400},
        "restart": {"auto_resubmit_max": auto},
        "mode2": {"providers": ["openrouter"], "formats": ["openai-chat-completions"]},
        "signatures": [],
    });
    let sig = jws::sign(&g, w.b.signing_key(), DocumentType::Grant).unwrap();
    g["signatures"] = json!([sig]);
    w.deliver("grant.issue", &json!({ "grant": g }));
}

fn tree_rpc(w: &World, method: &str, local: &str) -> String {
    let rpc =
        w.a.store()
            .meta_prefixed("requester/rpc/")
            .unwrap()
            .into_iter()
            .find(|(_, v)| v.contains(method) && v.contains(local))
            .unwrap_or_else(|| panic!("{method} row of {local}"));
    rpc.0["requester/rpc/".len()..].to_owned()
}

fn tree_seeded(w: &World, task_id: &str) -> Option<batonly_client::model::TaskView> {
    w.a.store()
        .tasks()
        .unwrap()
        .into_iter()
        .find(|t| t.task_id.as_deref() == Some(task_id))
}

/// N1. A sends T and cancels it before B answers. B answers the `SendMessage`
/// with an internal error (`connector_fault`), a pass runs, then B answers the
/// `CancelTask` with a FAILED resubmittable task, starts its own attempt and
/// asks for a key.
async fn tree_connector_fault(passes: usize, cancel: bool) -> (usize, bool, usize) {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let t = w.a.store().tasks().unwrap().remove(0);
    if cancel {
        w.a.cancel_task(&t.local_id).unwrap();
        assert_eq!(marks(&w), 1);
    }
    w.a.service_credentials().await.unwrap();
    let send = tree_rpc(&w, "SendMessage", &t.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "error": {"code": -32603, "message": "boom"}}}),
    );
    for _ in 0..passes {
        w.a.service_credentials().await.unwrap();
    }
    let marks_in_window = marks(&w);
    if cancel {
        let c = tree_rpc(&w, "CancelTask", &t.local_id);
        w.deliver(
            "a2a.response",
            &json!({"rpc": {"jsonrpc": "2.0", "id": c,
                "result": {"id": "b-task-1", "contextId": t.context_id,
                    "status": {"state": "TASK_STATE_FAILED"},
                    "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}),
        );
    }
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-2",
        &t.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    let seeded = tree_seeded(&w, "b-task-2").is_some();
    let minted = ask_first_key(&mut w, "b-task-2").await;
    (marks_in_window, seeded, minted)
}

#[tokio::test]
async fn tree_n1_connector_fault_then_cancel_answer_no_pass() {
    let (_, _, minted) = tree_connector_fault(0, true).await;
    assert_eq!(
        minted, 0,
        "a key for an attempt that descends from a cancelled task"
    );
}

#[tokio::test]
async fn tree_n1_connector_fault_then_cancel_answer_one_pass() {
    let (_, _, minted) = tree_connector_fault(1, true).await;
    assert_eq!(
        minted, 0,
        "a key for an attempt that descends from a cancelled task"
    );
}

/// N2. The same inside a chain: X failed, A resubmits as Y and cancels Y; B
/// faults Y's `SendMessage`, then answers Y's `CancelTask` FAILED resubmittable
/// and starts Z from Y.
#[tokio::test]
async fn tree_n2_connector_fault_of_as_resubmission() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    w.a.cancel_task(&y).unwrap();
    assert_eq!(marks(&w), 2);
    w.a.service_credentials().await.unwrap();
    let send = tree_rpc(&w, "SendMessage", &y);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "error": {"code": -32603, "message": "boom"}}}),
    );
    w.a.service_credentials().await.unwrap();
    let c = tree_rpc(&w, "CancelTask", &y);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": c,
            "result": {"id": "b-task-y", "contextId": x.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}),
    );
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-z",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-y", "attempt": 3}),
    );
    let minted = ask_first_key(&mut w, "b-task-z").await;
    assert_eq!(
        minted, 0,
        "a key for an attempt that descends from a cancelled attempt"
    );
}

/// N3. Terminal states keep the mark: cancel X, B answers CANCELED, a pass,
/// B then says FAILED resubmittable and starts an attempt.
#[tokio::test]
async fn tree_n3_canceled_then_b_flips_to_failed() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    for end in ["TASK_STATE_CANCELED", "TASK_STATE_FAILED"] {
        status(
            &mut w,
            "b-task-1",
            &x.context_id,
            end,
            &json!({"reason": "interrupted", "resubmittable": true}),
        );
        w.a.service_credentials().await.unwrap();
    }
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    let seeded = tree_seeded(&w, "b-task-2").is_some();
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(minted, 0);
    assert!(!seeded);
}

/// X (A) fails; B starts Y by itself and gets its key. Returns (w, x, y local).
async fn tree_b_started(auto: u64) -> (World, batonly_client::model::TaskView, String) {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, auto);
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    let y = tree_seeded(&w, "b-task-2").expect("Y seeded").local_id;
    assert_eq!(ask_first_key(&mut w, "b-task-2").await, 1, "Y's first key");
    (w, x, y)
}

/// N4. X (A) -> Y (B, keyed). A cancels Y. B fails Y and starts Z from Y.
#[tokio::test]
async fn tree_n4_cancel_of_bs_attempt_covers_the_next() {
    let (mut w, x, y) = tree_b_started(3).await;
    let ykey = newest_key(&w, &y);
    w.a.cancel_task(&y).unwrap();
    assert_eq!(marks(&w), 2);
    w.a.service_credentials().await.unwrap();
    assert!(off(&w, &ykey.name), "Y's key is off");
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "key_revoked", "resubmittable": true}),
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    status(
        &mut w,
        "b-task-3",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-2", "attempt": 3}),
    );
    let minted = ask_first_key(&mut w, "b-task-3").await;
    assert_eq!(minted, 0);
    // A sibling from X.
    status(
        &mut w,
        "b-task-4",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    let minted = ask_first_key(&mut w, "b-task-4").await;
    assert_eq!(minted, 0);
}

/// N5. After N4's cancel of Y: can A resubmit X (the predecessor)? And A's
/// own resubmission of Y starts a new chain.
#[tokio::test]
async fn tree_n5_a_resubmits_after_cancel_of_bs_attempt() {
    let (mut w, x, y) = tree_b_started(3).await;
    w.a.cancel_task(&y).unwrap();
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "key_revoked", "resubmittable": true}),
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let rx = w.a.resubmit_task_minting(&x.local_id, Vec::new()).await;
    assert!(rx.is_err());
    let before = w.minted();
    // A's own resubmission of the cancelled attempt is a new action: it
    // gets its own key.
    let ry = w.a.resubmit_task_minting(&y, Vec::new()).await;
    assert!(ry.is_ok(), "{:?}", ry.err().map(|e| e.to_string()));
    assert_eq!(w.minted(), before + 1);
}

/// N6. The walk over more than one attempt of B's: X (A) cancelled; B starts
/// D from X (no key: refused), fails D resubmittable and starts E from D.
#[tokio::test]
async fn tree_n6_two_attempts_of_bs_after_the_cancel() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    assert_eq!(ask_first_key(&mut w, "b-task-2").await, 0, "D gets none");
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-3",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-2", "attempt": 3}),
    );
    let seeded = tree_seeded(&w, "b-task-3").is_some();
    let minted = ask_first_key(&mut w, "b-task-3").await;
    assert!(seeded, "E is followed");
    assert_eq!(
        minted, 0,
        "E gets none: the walk reaches X's mark through D"
    );
}

/// N7. After the wall clock: the mark is gone, and the first key is refused
/// for the wall clock.
#[tokio::test]
async fn tree_n7_after_the_wall_clock_no_first_key() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    let mut t = w.a.store().task(&x.local_id).unwrap().unwrap();
    t.created_at = "2026-01-01T00:00:00Z".into();
    t.wall_clock_started_at = None;
    t.touch();
    w.a.store().put_task(&t).unwrap();
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 0, "the mark went with the wall clock");
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(minted, 0);
}

/// N9. A cancels a task B has not answered; the relay reports it undelivered;
/// passes; B answers after all and starts its own attempt.
#[tokio::test]
async fn tree_n9_undelivered_then_b_answers_failed_and_resubmits() {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let t = w.a.store().tasks().unwrap().remove(0);
    w.a.cancel_task(&t.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    let mut v = w.a.store().task(&t.local_id).unwrap().unwrap();
    v.delivery = batonly_client::model::DeliveryState::Expired;
    v.reason = Some(batonly_client::model::reason::UNDELIVERED.into());
    v.touch();
    w.a.store().put_task(&v).unwrap();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    let send = tree_rpc(&w, "SendMessage", &t.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-1", "contextId": t.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}}),
    );
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-2",
        &t.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(minted, 0);
}

/// N12. A sibling: X failed; A resubmits it as Y1, which the relay reports
/// undelivered (B holds it); A resubmits X again as Y2 and cancels Y2. B then
/// answers Y1 after all, fails it resubmittable and starts Z from Y1.
async fn tree_sibling(cancel: bool) -> (usize, usize) {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    let y1 =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    // As `Requester::expired` writes it, with the predecessor offered again.
    let mut v = w.a.store().task(&y1).unwrap().unwrap();
    v.delivery = batonly_client::model::DeliveryState::Expired;
    v.reason = Some(batonly_client::model::reason::UNDELIVERED.into());
    v.touch();
    w.a.store().put_task(&v).unwrap();
    let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
    xv.resubmitted = false;
    xv.touch();
    w.a.store().put_task(&xv).unwrap();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    let y2 = w.a.resubmit_task_minting(&x.local_id, Vec::new()).await;
    let y2 = y2.unwrap().task.local_id;
    if cancel {
        w.a.cancel_task(&y2).unwrap();
    }
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    // B answers Y1's request after all.
    let send = tree_rpc(&w, "SendMessage", &y1);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-y1", "contextId": x.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}}),
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    status(
        &mut w,
        "b-task-z",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-y1", "attempt": 3}),
    );
    let minted = ask_first_key(&mut w, "b-task-z").await;
    (marks(&w), minted)
}

#[tokio::test]
async fn tree_n12_sibling_attempt_after_cancel() {
    let (_, with) = tree_sibling(true).await;
    assert_eq!(with, 0, "a key for B's attempt of a task A canceled");
}

fn tree_fail(w: &mut World, task: &str, ctx: &str, resubmittable: bool) {
    status(
        w,
        task,
        ctx,
        "TASK_STATE_FAILED",
        &json!({"reason": "interrupted", "resubmittable": resubmittable}),
    );
}

fn tree_start(w: &mut World, task: &str, ctx: &str, of: &str, attempt: u64) -> bool {
    status(
        w,
        task,
        ctx,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": of, "attempt": attempt}),
    );
    tree_seeded(w, task).is_some()
}

/// P1. Not resubmittable (the mark stays), then B flips it back and starts
/// an attempt.
#[tokio::test]
async fn tree_p1_withdrawn_then_flipped_back() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    tree_fail(&mut w, "b-task-1", &x.context_id, false);
    w.a.service_credentials().await.unwrap();
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    tree_start(&mut w, "b-task-2", &x.context_id, "b-task-1", 2);
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(minted, 0);
}

/// P2. A cancels before B answers; B then answers the `SendMessage` with a
/// FAILED resubmittable task (no fault) and starts its own attempt.
#[tokio::test]
async fn tree_p2_cancel_before_answer_then_failed_answer() {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let t = w.a.store().tasks().unwrap().remove(0);
    w.a.cancel_task(&t.local_id).unwrap();
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let send = tree_rpc(&w, "SendMessage", &t.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-1", "contextId": t.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}}),
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    tree_start(&mut w, "b-task-2", &t.context_id, "b-task-1", 2);
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(minted, 0);
}

/// P3. The request arrives before the event that names the attempt, and
/// twice; the old task's FAILED arrives after the new attempt's first event.
#[tokio::test]
async fn tree_p3_reordered_and_duplicated() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    let before = w.minted();
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-2", "reason": "missing"}),
    );
    // The new attempt's event before the old one's end: not followed yet.
    tree_start(&mut w, "b-task-2", &x.context_id, "b-task-1", 2);
    w.a.service_credentials().await.unwrap();
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-2", &x.context_id, "b-task-1", 2);
    for _ in 0..2 {
        w.deliver(
            "credential.request",
            &json!({"task_id": "b-task-2", "reason": "missing"}),
        );
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
    }
    assert_eq!(w.minted(), before);
}

/// P4. A restart between the cancel and the pass, and between B's FAILED and
/// its new attempt.
fn tree_reopen(w: World) -> World {
    let World {
        a,
        a_enc_pk,
        b,
        b_id,
        seq,
        mock,
        dir,
    } = w;
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    a.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
    renewals_at_once(&mut a);
    a.set_usage_settle(std::time::Duration::ZERO);
    a.set_usage_settle_min(std::time::Duration::ZERO);
    a.set_usage_settle_max(std::time::Duration::ZERO);
    World {
        a,
        a_enc_pk,
        b,
        b_id,
        seq,
        mock,
        dir,
    }
}

#[tokio::test]
async fn tree_p4_restarts_between_steps() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    let key = newest_key(&w, &x.local_id);
    w.a.cancel_task(&x.local_id).unwrap();
    let mut w = tree_reopen(w);
    w.a.service_credentials().await.unwrap();
    assert!(off(&w, &key.name), "off after the restart");
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    let mut w = tree_reopen(w);
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-2", &x.context_id, "b-task-1", 2);
    let mut w = tree_reopen(w);
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(minted, 0);
}

/// P5. X cancelled; B starts D (refused), moves D to REJECTED and withdraws
/// X's offer (both marks stay); then tries again from X and from D.
#[tokio::test]
async fn tree_p5_rejected_child_and_withdrawn_offer() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    tree_start(&mut w, "b-task-2", &x.context_id, "b-task-1", 2);
    let first = ask_first_key(&mut w, "b-task-2").await;
    status(
        &mut w,
        "b-task-2",
        &x.context_id,
        "TASK_STATE_REJECTED",
        &json!({"reason": "not_resubmittable"}),
    );
    tree_fail(&mut w, "b-task-1", &x.context_id, false);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    tree_fail(&mut w, "b-task-2", &x.context_id, true);
    tree_start(&mut w, "b-task-3", &x.context_id, "b-task-1", 2);
    tree_start(&mut w, "b-task-4", &x.context_id, "b-task-2", 3);
    let m1 = ask_first_key(&mut w, "b-task-3").await;
    let m2 = ask_first_key(&mut w, "b-task-4").await;
    assert_eq!(first + m1 + m2, 0);
}

/// P6. Adopt: X failed; A resubmits as Y and cancels Y before B names it; B
/// then names Y through an event and asks for keys for it.
#[tokio::test]
async fn tree_p6_cancelled_resubmission_adopted() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    w.a.service_credentials().await.unwrap();
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    let ykey = newest_key(&w, &y);
    w.a.cancel_task(&y).unwrap();
    w.a.service_credentials().await.unwrap();
    let before = w.minted();
    status(
        &mut w,
        "b-task-y",
        &x.context_id,
        "TASK_STATE_WORKING",
        &json!({"resubmit_of": "b-task-1", "attempt": 2}),
    );
    for body in [
        json!({"task_id": "b-task-y", "reason": "missing"}),
        json!({"task_id": "b-task-y", "reason": "missing", "credential_id": ykey.credential_id}),
    ] {
        w.deliver("credential.request", &body);
        for _ in 0..4 {
            w.a.service_credentials().await.unwrap();
        }
    }
    // Then B fails Y and starts Z from it.
    tree_fail(&mut w, "b-task-y", &x.context_id, true);
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-z", &x.context_id, "b-task-y", 3);
    ask_first_key(&mut w, "b-task-z").await;
    assert_eq!(w.minted(), before);
}

/// P7. The sibling Y1 revived as WORKING asks for its own key again (the
/// renewal path) after A cancelled Y2.
#[tokio::test]
async fn tree_p7_sibling_renewal_after_cancel() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    w.a.service_credentials().await.unwrap();
    let y1 =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    let y1key = newest_key(&w, &y1);
    let mut v = w.a.store().task(&y1).unwrap().unwrap();
    v.delivery = batonly_client::model::DeliveryState::Expired;
    v.reason = Some(batonly_client::model::reason::UNDELIVERED.into());
    v.touch();
    w.a.store().put_task(&v).unwrap();
    let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
    xv.resubmitted = false;
    xv.touch();
    w.a.store().put_task(&xv).unwrap();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    let y2 =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    w.a.cancel_task(&y2).unwrap();
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let send = tree_rpc(&w, "SendMessage", &y1);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-y1", "contextId": x.context_id,
                "status": {"state": "TASK_STATE_WORKING"}}}}}),
    );
    let before = w.minted();
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-y1", "reason": "missing", "credential_id": y1key.credential_id}),
    );
    for _ in 0..6 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(w.minted(), before, "no key for the revived sibling either");
}

// The fifth review's counterexamples (each test names its case there).

fn fifth_now_ms() -> u64 {
    u64::try_from(Timestamp::now().unix_millis()).unwrap()
}

fn fifth_provider(w: &mut World) {
    w.a.set_credential_provider(Arc::new(
        OpenRouterProvider::new(&w.mock.base_url, Secret::new(MGMT_KEY)).unwrap(),
    ));
}

/// R5-A. A cancels X, B fails it `key_revoked` resubmittable, A resubmits Y
/// (after the cancel, its own key). B refuses Y unnamed and starts Z from X
/// (back into the cancelled tree).
#[tokio::test]
async fn fifth_a_resubmission_after_cancel_then_b_goes_back_to_the_cancelled_attempt() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "key_revoked", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    let ykey = newest_key(&w, &y);
    assert_eq!(marks(&w), 1, "Y has no mark");
    let send = tree_rpc(&w, "SendMessage", &y);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "error": {"code": -32602, "message": "refused"}}}),
    );
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-3", &x.context_id, "b-task-1", 2);
    let minted = ask_first_key(&mut w, "b-task-3").await;
    assert_eq!(minted, 0, "Z from the cancelled X gets a key");
    assert!(off(&w, &ykey.name), "the refused Y's key is off");
}

/// R5-B. As R5-A but Y is named and fails resubmittable; B starts D from Y
/// (a key, by design); A cancels D; B then tries from D, from Y and from X.
#[tokio::test]
async fn fifth_b_second_cancel_covers_the_whole_tree() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    status(
        &mut w,
        "b-task-1",
        &x.context_id,
        "TASK_STATE_FAILED",
        &json!({"reason": "key_revoked", "resubmittable": true}),
    );
    w.a.service_credentials().await.unwrap();
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    let send = tree_rpc(&w, "SendMessage", &y);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-y", "contextId": x.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}}),
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    assert!(tree_start(&mut w, "b-task-d", &x.context_id, "b-task-y", 3));
    let d_keys = ask_first_key(&mut w, "b-task-d").await;
    let d = tree_seeded(&w, "b-task-d").unwrap().local_id;
    let before = w.minted();
    w.a.cancel_task(&d).unwrap();
    assert_eq!(marks(&w), 3, "X, Y and D");
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    if d_keys == 1 {
        let dkey = newest_key(&w, &d);
        assert!(off(&w, &dkey.name), "D's key is off");
        // B asks a renewal of D's key
        w.deliver(
            "credential.request",
            &json!({"task_id": "b-task-d", "reason": "missing", "credential_id": dkey.credential_id}),
        );
        for _ in 0..4 {
            w.a.service_credentials().await.unwrap();
        }
    }
    tree_fail(&mut w, "b-task-d", &x.context_id, true);
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-e", &x.context_id, "b-task-d", 4);
    ask_first_key(&mut w, "b-task-e").await;
    tree_start(&mut w, "b-task-f", &x.context_id, "b-task-y", 3);
    ask_first_key(&mut w, "b-task-f").await;
    tree_start(&mut w, "b-task-g", &x.context_id, "b-task-1", 2);
    ask_first_key(&mut w, "b-task-g").await;
    assert_eq!(w.minted(), before, "no key after the second cancel");
}

/// R5-C. A hostile B lowers its wall clock to 1 s (allowed: caps only go
/// down). A day later A cancels with no provider at hand (the CLI's exit 2
/// case); the no-provider pass keeps the mark (a key of the task may still
/// spend); when the provider is back,
/// is the cancelled task's key still switched off?
#[tokio::test]
async fn fifth_c_mark_kept_without_a_provider_so_the_key_goes_off_later() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    let created = fifth_now_ms() - 25 * 3600 * 1000;
    let mut v = w.a.store().task(&t.local_id).unwrap().unwrap();
    v.created_at = batonly_client::clock::rfc3339(created);
    v.touch();
    w.a.store().put_task(&v).unwrap();
    status(
        &mut w,
        "b-task-1",
        &t.context_id,
        "TASK_STATE_WORKING",
        &json!({"caps": {"wall_clock_s": 1},
            "wall_clock_started_at": batonly_client::clock::rfc3339(created)}),
    );
    // With a provider and no cancel the key is live (control).
    w.a.service_credentials().await.unwrap();
    w.a.clear_credential_provider();
    w.a.cancel_task(&t.local_id).unwrap();
    assert_eq!(marks(&w), 1);
    w.a.service_credentials().await.unwrap();
    fifth_provider(&mut w);
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert!(off(&w, &key.name), "the cancelled task's key is still live");
}

/// R5-D. A mark read that fails while the task is over (nobody cancelled
/// it): the ended task's key is still switched off, since the other reasons
/// are tested before the mark is read.
#[tokio::test]
async fn fifth_d_unreadable_mark_and_a_terminal_task() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let mut t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    t.state = Some(batonly_client::model::TaskState::Completed);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    batonly_client::requester::set_mark_read_failure(true);
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    batonly_client::requester::set_mark_read_failure(false);
    assert!(off(&w, &key.name), "an ended task's key stays live");
}

/// R5-E. A cancelled task whose mark cannot be read: the CLI's check does
/// not say every key is off (it returns the read error), and once the mark
/// reads the key is switched off.
#[tokio::test]
async fn fifth_e_unreadable_mark_and_the_cli_check() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    w.a.cancel_task(&t.local_id).unwrap();
    batonly_client::requester::set_mark_read_failure(true);
    w.a.disable_finished_keys().await.unwrap();
    assert!(!off(&w, &key.name), "not switched off on a doubt");
    assert!(w.a.task_keys_disabled(&t.local_id).is_err());
    assert!(w.a.task_tree_keys_disabled(&t.local_id).is_err());
    batonly_client::requester::set_mark_read_failure(false);
    w.a.disable_finished_keys().await.unwrap();
    assert!(off(&w, &key.name));
    assert!(w.a.task_tree_keys_disabled(&t.local_id).unwrap());
}

/// R5-F. The tree bound: X with 70 attempts A sent that B rejected (stored
/// directly), one of which (G's parent) has a child G that A sent; A cancels
/// the running attempt. Which attempts are marked, and how long it takes
/// with 300 other tasks in the store.
#[tokio::test]
async fn fifth_f_large_tree_and_cost() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
    xv.state = Some(batonly_client::model::TaskState::Failed);
    xv.resubmittable = Some(true);
    xv.touch();
    w.a.store().put_task(&xv).unwrap();
    for i in 0..70 {
        let mut c = xv.clone();
        c.local_id = format!("child-{i:03}");
        c.task_id = None;
        c.resubmit_of = Some(x.local_id.clone());
        c.state = Some(batonly_client::model::TaskState::Rejected);
        c.touch();
        w.a.store().put_task(&c).unwrap();
    }
    // a grandchild under child-000, and the running attempt under X
    let mut g = xv.clone();
    g.local_id = "grandchild".into();
    g.task_id = Some("b-task-g".into());
    g.resubmit_of = Some("child-000".into());
    g.touch();
    w.a.store().put_task(&g).unwrap();
    let mut r = xv.clone();
    r.local_id = "zz-running".into();
    r.task_id = Some("b-task-r".into());
    r.resubmit_of = Some(x.local_id.clone());
    r.state = Some(batonly_client::model::TaskState::Working);
    r.touch();
    w.a.store().put_task(&r).unwrap();
    for i in 0..300 {
        let mut o = xv.clone();
        o.local_id = format!("other-{i:04}");
        o.task_id = Some(format!("b-other-{i}"));
        o.resubmit_of = None;
        o.touch();
        w.a.store().put_task(&o).unwrap();
    }
    w.a.cancel_task("zz-running").unwrap();
    let rows =
        w.a.store()
            .meta_prefixed("requester/cancel_asked/")
            .unwrap();
    let has = |id: &str| rows.iter().any(|(k, _)| k.ends_with(id));
    assert!(
        has("grandchild"),
        "an attempt of the tree is left unmarked past the bound"
    );
}

/// R5-G. A chain deeper than the walk limit: 70 attempts in a line; A cancels
/// the last. Is the first attempt (and a sibling under it) marked?
#[tokio::test]
async fn fifth_g_deep_chain() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
    xv.state = Some(batonly_client::model::TaskState::Failed);
    xv.resubmittable = Some(true);
    xv.resubmitted = true;
    xv.touch();
    w.a.store().put_task(&xv).unwrap();
    let mut prev = x.local_id.clone();
    for i in 0..70 {
        let mut c = xv.clone();
        c.local_id = format!("deep-{i:03}");
        c.task_id = None;
        c.reason = Some(batonly_client::model::reason::CONNECTOR_FAULT.into());
        c.state = None;
        c.resubmit_of = Some(prev.clone());
        c.touch();
        w.a.store().put_task(&c).unwrap();
        prev = c.local_id;
    }
    let mut r = xv.clone();
    r.local_id = "deep-running".into();
    r.task_id = Some("b-task-r".into());
    r.resubmit_of = Some(prev);
    r.resubmitted = false;
    r.state = Some(batonly_client::model::TaskState::Working);
    r.touch();
    w.a.store().put_task(&r).unwrap();
    w.a.cancel_task("deep-running").unwrap();
    let rows =
        w.a.store()
            .meta_prefixed("requester/cancel_asked/")
            .unwrap();
    let has = |id: &str| rows.iter().any(|(k, _)| k.ends_with(id));
    assert!(
        has(&x.local_id),
        "the first attempt of a deep chain is unmarked"
    );
}

/// R5-H. Kept requests while the marks cannot be read: 80 requests for tasks
/// A does not hold plus one for a held task, over several passes.
#[tokio::test]
async fn fifth_h_kept_requests_are_bounded() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    batonly_client::requester::set_mark_read_failure(true);
    for i in 0..80 {
        w.deliver(
            "credential.request",
            &json!({"task_id": format!("ghost-{i}"), "reason": "missing"}),
        );
    }
    let stored: usize = requests(&w).len();
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-1", "reason": "missing", "credential_id": key.credential_id}),
    );
    let before = w.minted();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    let kept = requests(&w).len();
    let minted = w.minted() - before;
    batonly_client::requester::set_mark_read_failure(false);
    assert!(stored <= 64);
    assert_eq!(kept, 1);
    assert_eq!(minted, 0);
}

/// R5-I. A reused task ID: after A cancels X (`b-task-1`), A sends an
/// unrelated task W and B answers it with X's ID; B then asks keys and starts
/// attempts under that ID.
#[tokio::test]
async fn fifth_i_reused_task_id() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    let xkey = newest_key(&w, &x.local_id);
    w.a.cancel_task(&x.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    assert!(off(&w, &xkey.name));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let wl =
        w.a.store()
            .tasks()
            .unwrap()
            .into_iter()
            .find(|t| t.local_id != x.local_id)
            .unwrap();
    let send = tree_rpc(&w, "SendMessage", &wl.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-1", "contextId": wl.context_id,
                "status": {"state": "TASK_STATE_WORKING"}}}}}),
    );
    let before = w.minted();
    // B names X's (disabled) key under the shared ID
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-1", "reason": "missing", "credential_id": xkey.credential_id}),
    );
    for _ in 0..4 {
        w.a.service_credentials().await.unwrap();
    }
    let for_x_key = w.minted() - before;
    // B fails "b-task-1" and starts an attempt from it
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-2", &x.context_id, "b-task-1", 2);
    let parent = tree_seeded(&w, "b-task-2").and_then(|t| t.resubmit_of);
    let minted = ask_first_key(&mut w, "b-task-2").await;
    assert_eq!(for_x_key, 0);
    if parent.as_deref() == Some(x.local_id.as_str()) {
        assert_eq!(minted, 0, "an attempt from the cancelled X got a key");
    }
}

/// R5-J. A cancels X before B answers; B answers the `SendMessage` late with a
/// WORKING task (ignoring the cancel), asks a renewal, then fails it and
/// starts an attempt; later B answers the `CancelTask` naming another task.
#[tokio::test]
async fn fifth_j_late_answers() {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    tree_issue_restart(&mut w, 2, 3);
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let t = w.a.store().tasks().unwrap().remove(0);
    let key = newest_key(&w, &t.local_id);
    w.a.cancel_task(&t.local_id).unwrap();
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let before = w.minted();
    let send = tree_rpc(&w, "SendMessage", &t.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "result": {"task": {"id": "b-task-1", "contextId": t.context_id,
                "status": {"state": "TASK_STATE_WORKING"}}}}}),
    );
    for body in [
        json!({"task_id": "b-task-1", "reason": "missing"}),
        json!({"task_id": "b-task-1", "reason": "missing", "credential_id": key.credential_id}),
        json!({"task_id": "b-task-1", "reason": "expiring", "credential_id": key.credential_id}),
    ] {
        w.deliver("credential.request", &body);
        for _ in 0..3 {
            w.a.service_credentials().await.unwrap();
        }
    }
    // The CancelTask answer names another task, FAILED resubmittable.
    let c = tree_rpc(&w, "CancelTask", &t.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": c,
            "result": {"id": "b-task-other", "contextId": t.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}),
    );
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-2", &t.context_id, "b-task-other", 2);
    ask_first_key(&mut w, "b-task-2").await;
    tree_fail(&mut w, "b-task-1", &t.context_id, true);
    w.a.service_credentials().await.unwrap();
    tree_start(&mut w, "b-task-3", &t.context_id, "b-task-1", 2);
    ask_first_key(&mut w, "b-task-3").await;
    // and an attempt that names itself as its own parent, and one naming a
    // task of another context
    tree_start(&mut w, "b-task-4", &t.context_id, "b-task-4", 2);
    ask_first_key(&mut w, "b-task-4").await;
    tree_start(&mut w, "b-task-5", "another-context", "b-task-1", 2);
    ask_first_key(&mut w, "b-task-5").await;
    assert_eq!(w.minted(), before);
}

/// R5-C3. As R5-C with the provider at hand: the task is over a day old, B
/// lowered its wall clock to 1 s, so the first key pass (the task is past
/// its wall clock) and the pass after A's cancel each get a 500 from
/// OpenRouter on the disable (a passing failure). The cancel's pass keeps
/// the mark (the key may still spend), so the later passes still disable
/// the key.
#[tokio::test]
async fn fifth_c3_two_failed_disables_then_the_mark_is_kept() {
    let mut w = World::new().await;
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    let created = fifth_now_ms() - 25 * 3600 * 1000;
    let mut v = w.a.store().task(&t.local_id).unwrap().unwrap();
    v.created_at = batonly_client::clock::rfc3339(created);
    v.touch();
    w.a.store().put_task(&v).unwrap();
    status(
        &mut w,
        "b-task-1",
        &t.context_id,
        "TASK_STATE_WORKING",
        &json!({"caps": {"wall_clock_s": 1},
            "wall_clock_started_at": batonly_client::clock::rfc3339(created)}),
    );
    // The wall clock is long over, so the key is finished by itself since
    // #612 (before it, only the cancel ended it): the first disable fails,
    // the key stays live, and A's cancel comes after.
    *w.mock.state.update_answer.lock().unwrap() =
        Some((500, json!({"error": {"message": "try again"}})));
    w.a.service_credentials().await.unwrap();
    assert!(!off(&w, &key.name), "control: live after a failed disable");
    w.a.cancel_task(&t.local_id).unwrap();
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 1, "a key that may still spend keeps the mark");
    *w.mock.state.update_answer.lock().unwrap() = None;
    let mut later = Vec::new();
    for _ in 0..4 {
        later.extend(w.a.service_credentials().await.unwrap().errors);
    }
    assert!(off(&w, &key.name), "the cancelled task's key is still live");
}

/// R5-C5. No cap lowered by B. X ran, failed resubmittable late in its wall
/// clock; A resubmitted Y (its wall clock counts from X's start); Y hangs at
/// B past the wall clock; A cancels Y more than a day after that end. The
/// disable fails in the first key pass (past the wall clock) and again in the
/// cancel's pass, then goes through.
#[tokio::test]
async fn fifth_c5_resubmission_past_its_wall_clock_two_failed_disables() {
    let mut w = World::new().await;
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    w.a.set_usage_settle(std::time::Duration::ZERO);
    w.a.set_usage_settle_min(std::time::Duration::ZERO);
    w.a.set_usage_settle_max(std::time::Duration::ZERO);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task
            .local_id;
    // the default settle times again, as in the app
    w.a.set_usage_settle(std::time::Duration::from_secs(600));
    w.a.set_usage_settle_min(std::time::Duration::from_secs(600));
    w.a.set_usage_settle_max(std::time::Duration::from_secs(3600));
    let ykey = newest_key(&w, &y);
    // 49 h later by the tasks' own times: X began 49 h ago, Y was sent 26 h ago.
    let now = fifth_now_ms();
    let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
    xv.created_at = batonly_client::clock::rfc3339(now - 49 * 3_600_000);
    xv.wall_clock_started_at = Some(batonly_client::clock::rfc3339(now - 49 * 3_600_000));
    xv.touch();
    w.a.store().put_task(&xv).unwrap();
    let mut yv = w.a.store().task(&y).unwrap().unwrap();
    yv.created_at = batonly_client::clock::rfc3339(now - 26 * 3_600_000);
    yv.wall_clock_started_at = Some(batonly_client::clock::rfc3339(now - 49 * 3_600_000));
    yv.task_id = Some("b-task-y".into());
    yv.state = Some(batonly_client::model::TaskState::Working);
    yv.touch();
    w.a.store().put_task(&yv).unwrap();
    // Y is past its chain's wall clock, so its key is finished by itself
    // since #612: the first disable fails, and A's cancel comes after.
    *w.mock.state.update_answer.lock().unwrap() =
        Some((500, json!({"error": {"message": "try again"}})));
    w.a.service_credentials().await.unwrap();
    assert!(
        !off(&w, &ykey.name),
        "control: Y's key is live after a failed disable"
    );
    w.a.cancel_task(&y).unwrap();
    w.a.service_credentials().await.unwrap();
    assert_eq!(marks(&w), 1, "a key that may still spend keeps the mark");
    *w.mock.state.update_answer.lock().unwrap() = None;
    for _ in 0..4 {
        w.a.service_credentials().await.unwrap();
    }
    assert!(
        off(&w, &ykey.name),
        "the cancelled resubmission's key is still live"
    );
}

/// #612: the key of a resubmission A sends ends with its chain's wall clock
/// (plus the grace) once the first attempt's start is known; with no start
/// known it keeps its own life, and a start B reported more than a day after
/// the attempt was sent counts as reported, and a wall clock B lowered holds.
/// A chain whose wall clock has
/// ended is not resubmitted with a new key.
#[tokio::test]
async fn a_resubmissions_key_ends_with_its_chains_wall_clock() {
    // (minutes of the wall clock left when A resubmits, or None: no start
    // known; whether B reported the start over a day after X was sent;
    // minutes B took off the wall clock)
    for (left_min, late, b_less_min) in [
        (Some(60_i64), false, 0_i64),
        (Some(60), true, 0),
        (Some(60), false, 30),
        (Some(-30), false, 0),
        (None, false, 0),
    ] {
        let mut w = World::new().await;
        let x = working_task(&mut w).await;
        tree_issue_restart(&mut w, 2, 3);
        tree_fail(&mut w, "b-task-1", &x.context_id, true);
        w.a.set_usage_settle(std::time::Duration::ZERO);
        w.a.set_usage_settle_min(std::time::Duration::ZERO);
        w.a.set_usage_settle_max(std::time::Duration::ZERO);
        for _ in 0..2 {
            w.a.service_credentials().await.unwrap();
        }
        let wall_clock_s = i64::try_from(x.caps.wall_clock_s.unwrap()).unwrap();
        let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
        xv.wall_clock_started_at = left_min.map(|m| {
            batonly_client::clock::rfc3339(
                u64::try_from(
                    i64::try_from(fifth_now_ms()).unwrap() - (wall_clock_s - m * 60) * 1000,
                )
                .unwrap(),
            )
        });
        if late {
            let start = xv.wall_clock_started_at.as_deref().unwrap();
            let start_ms =
                u64::try_from(start.parse::<Timestamp>().unwrap().unix_millis()).unwrap();
            xv.created_at = batonly_client::clock::rfc3339(start_ms - 30 * 3_600_000);
        }
        if b_less_min > 0 {
            xv.b_caps = Some(batonly_client::model::Caps {
                wall_clock_s: Some(u64::try_from(wall_clock_s - b_less_min * 60).unwrap()),
                ..Default::default()
            });
        }
        xv.touch();
        w.a.store().put_task(&xv).unwrap();
        let sent = w.a.resubmit_task_minting(&x.local_id, Vec::new()).await;
        match left_min {
            Some(left) if left > 0 => {
                let y = sent.expect("resubmitted").task.local_id;
                let key = newest_key(&w, &y);
                let end_s = u64::try_from((left - b_less_min) * 60).unwrap();
                let latest = fifth_now_ms() + (end_s + 15 * 60 + 5) * 1000;
                assert!(
                    key.deadline_ms <= latest,
                    "ends with the chain's wall clock"
                );
                assert!(
                    key.deadline_ms > fifth_now_ms() + end_s * 1000,
                    "and not before it"
                );
            }
            Some(_) => assert!(sent.is_err(), "the chain's wall clock has ended"),
            None => {
                let y = sent.unwrap().task.local_id;
                assert!(
                    newest_key(&w, &y).deadline_ms > fifth_now_ms() + 25 * 3600 * 1000,
                    "no start known: the key keeps its own life"
                );
            }
        }
    }
}

/// A mark outlives its task's wall clock by a day, not less: 12 hours past
/// the end it stays, 26 hours past it goes (every key of it is off).
#[tokio::test]
async fn a_mark_outlives_its_wall_clock_by_a_day() {
    for (hours_past, kept) in [(12_u64, 1_usize), (26, 0)] {
        let mut w = World::new().await;
        let mut t = working_task(&mut w).await;
        w.a.cancel_task(&t.local_id).unwrap();
        w.a.service_credentials().await.unwrap();
        let wall_clock_s = t.caps.wall_clock_s.unwrap();
        t.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
            fifth_now_ms() - (wall_clock_s + hours_past * 3600) * 1000,
        ));
        t.touch();
        w.a.store().put_task(&t).unwrap();
        w.a.service_credentials().await.unwrap();
        assert_eq!(marks(&w), kept, "{hours_past} h past the end");
    }
}

/// A cancel marks the descendants of a sibling too: X has A's attempt Y and
/// B's attempt D, which has a child E; A cancels Y; B then starts F from E.
#[tokio::test]
async fn a_cancel_marks_the_descendants_of_a_sibling() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    tree_issue_restart(&mut w, 2, 3);
    tree_fail(&mut w, "b-task-1", &x.context_id, true);
    tree_start(&mut w, "b-task-d", &x.context_id, "b-task-1", 2);
    ask_first_key(&mut w, "b-task-d").await;
    tree_fail(&mut w, "b-task-d", &x.context_id, true);
    tree_start(&mut w, "b-task-e", &x.context_id, "b-task-d", 3);
    // A's own attempt Y of X, stored as A sends one.
    let mut y = w.a.store().task(&x.local_id).unwrap().unwrap();
    y.local_id = "a-sent-y".into();
    y.task_id = Some("b-task-y".into());
    y.resubmit_of = Some(x.local_id.clone());
    y.state = Some(batonly_client::model::TaskState::Working);
    y.resubmitted = false;
    y.touch();
    w.a.store().put_task(&y).unwrap();
    w.a.cancel_task("a-sent-y").unwrap();
    assert_eq!(marks(&w), 4, "X, Y, D and E");
    assert_eq!(
        w.a.store()
            .meta_prefixed("requester/cancel_asked/")
            .unwrap()
            .len(),
        marks(&w)
    );
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    tree_fail(&mut w, "b-task-e", &x.context_id, true);
    tree_start(&mut w, "b-task-f", &x.context_id, "b-task-e", 4);
    assert_eq!(ask_first_key(&mut w, "b-task-f").await, 0);
}

// The sixth review: attempts of one task in different conversations.

/// B's internal error answers the `SendMessage` of `local`: a task its
/// connector could not take.
fn sixth_fault(w: &mut World, local: &str) {
    let send = tree_rpc(w, "SendMessage", local);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send,
            "error": {"code": -32603, "message": "boom"}}}),
    );
}

/// X, a task B's connector could not take. A resubmits it as Y1, which goes
/// out as a new task in a NEW conversation; the relay reports Y1 undelivered
/// and A resubmits X again as Y2 (a third conversation), which B runs.
async fn sixth_siblings(
    w: &mut World,
) -> (
    batonly_client::model::TaskView,
    batonly_client::model::TaskView,
    batonly_client::model::TaskView,
) {
    settle_now(w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let x = w.a.store().tasks().unwrap().remove(0);
    tree_issue_restart(w, 2, 3);
    sixth_fault(w, &x.local_id);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let y1 =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task;
    let mut v = w.a.store().task(&y1.local_id).unwrap().unwrap();
    v.delivery = batonly_client::model::DeliveryState::Expired;
    v.reason = Some(batonly_client::model::reason::UNDELIVERED.into());
    v.touch();
    w.a.store().put_task(&v).unwrap();
    let mut xv = w.a.store().task(&x.local_id).unwrap().unwrap();
    xv.resubmitted = false;
    xv.touch();
    w.a.store().put_task(&xv).unwrap();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    let y2 =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task;
    assert_ne!(y1.context_id, x.context_id, "a new conversation");
    assert_ne!(y2.context_id, y1.context_id, "another new conversation");
    let send2 = tree_rpc(w, "SendMessage", &y2.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send2,
            "result": {"task": {"id": "b-task-y2", "contextId": y2.context_id,
                "status": {"state": "TASK_STATE_WORKING"}}}}}),
    );
    w.a.service_credentials().await.unwrap();
    // Y2's key holds part of the task's cap, not all of it, so that B's
    // attempt of Y1 still has a budget (#625: every attempt counts).
    let y2_key = newest_key(w, &y2.local_id);
    edit_row(w, &y2_key.credential_id, |r| {
        r.limit_usd = Some("0.4".into());
    });
    (x, y1, y2)
}

/// B answers Y1's request after all: failed, resubmittable.
fn sixth_late_answer(w: &mut World, y1: &batonly_client::model::TaskView) {
    let send1 = tree_rpc(w, "SendMessage", &y1.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send1,
            "result": {"task": {"id": "b-task-y1", "contextId": y1.context_id,
                "status": {"state": "TASK_STATE_FAILED"},
                "metadata": {EXT: {"reason": "interrupted", "resubmittable": true}}}}}}),
    );
}

/// R6-A. A cancel marks siblings in other conversations too: B's attempt of
/// the sibling that it answers after the cancel gets no key (control: with
/// no cancel it does).
#[tokio::test]
async fn sixth_a_a_sibling_in_another_conversation_is_covered() {
    for (cancel, keys) in [(false, 1_usize), (true, 0)] {
        let mut w = World::new().await;
        let (x, y1, y2) = sixth_siblings(&mut w).await;
        if cancel {
            w.a.cancel_task(&y2.local_id).unwrap();
            assert_eq!(marks(&w), 3, "X, Y1 and Y2");
        }
        for _ in 0..2 {
            w.a.service_credentials().await.unwrap();
        }
        sixth_late_answer(&mut w, &y1);
        for _ in 0..2 {
            w.a.service_credentials().await.unwrap();
        }
        assert!(tree_start(
            &mut w,
            "b-task-z",
            &y1.context_id,
            "b-task-y1",
            2
        ));
        assert_eq!(
            ask_first_key(&mut w, "b-task-z").await,
            keys,
            "cancel {cancel} ({})",
            x.local_id
        );
    }
}

/// R6-A3. B answers Y1 and starts Z (which gets its key) before the cancel
/// of Y2: Z's key is switched off, no renewal of it is minted, and the
/// CLI's check does not say every key is off before that.
#[tokio::test]
async fn sixth_a3_a_live_key_of_a_sibling_in_another_conversation() {
    let mut w = World::new().await;
    let (_x, y1, y2) = sixth_siblings(&mut w).await;
    sixth_late_answer(&mut w, &y1);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    assert!(tree_start(
        &mut w,
        "b-task-z",
        &y1.context_id,
        "b-task-y1",
        2
    ));
    assert_eq!(
        ask_first_key(&mut w, "b-task-z").await,
        1,
        "control: Z's key"
    );
    let z = tree_seeded(&w, "b-task-z").unwrap().local_id;
    let zkey = newest_key(&w, &z);
    assert!(!off(&w, &zkey.name), "control: live");
    w.a.cancel_task(&y2.local_id).unwrap();
    assert!(
        !w.a.task_tree_keys_disabled(&y2.local_id).unwrap(),
        "keys are live until a pass"
    );
    w.a.disable_finished_keys().await.unwrap();
    assert!(off(&w, &zkey.name), "Z's key is off");
    assert!(w.a.task_tree_keys_disabled(&y2.local_id).unwrap());
    ask_expiring(&w, "b-task-z", &zkey);
    let before = w.minted();
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(w.minted(), before, "no renewal after the cancel");
}

/// R6-A2. B names Y1 and rejects it, A resubmits X again as Y2 and cancels
/// it; B moves Y1 to FAILED resubmittable and starts Z from it: no key.
#[tokio::test]
async fn sixth_a2_a_rejected_sibling_in_another_conversation() {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let x = w.a.store().tasks().unwrap().remove(0);
    tree_issue_restart(&mut w, 2, 3);
    sixth_fault(&mut w, &x.local_id);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let y1 =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task;
    let send1 = tree_rpc(&w, "SendMessage", &y1.local_id);
    w.deliver(
        "a2a.response",
        &json!({"rpc": {"jsonrpc": "2.0", "id": send1,
            "result": {"task": {"id": "b-task-y1", "contextId": y1.context_id,
                "status": {"state": "TASK_STATE_REJECTED"},
                "metadata": {EXT: {"reason": "not_resubmittable"}}}}}}),
    );
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    // A may resubmit X again only if the rejection offered it back.
    let Ok(y2) =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .map(|r| r.task)
    else {
        return;
    };
    w.a.cancel_task(&y2.local_id).unwrap();
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    tree_fail(&mut w, "b-task-y1", &y1.context_id, true);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    tree_start(&mut w, "b-task-z", &y1.context_id, "b-task-y1", 2);
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 0);
}

/// The cancel of a task in a store of 3,000 tasks in 200 conversations
/// marks the whole tree (a line of 40 attempts).
#[tokio::test]
async fn sixth_the_cancel_cost_in_a_large_store() {
    let mut w = World::new().await;
    let x = working_task(&mut w).await;
    let mut prev = x.local_id.clone();
    for i in 0..40 {
        let mut a = x.clone();
        a.local_id = format!("line-{i}");
        a.task_id = Some(format!("b-line-{i}"));
        a.resubmit_of = Some(prev.clone());
        a.state = Some(if i == 39 {
            batonly_client::model::TaskState::Working
        } else {
            batonly_client::model::TaskState::Failed
        });
        a.touch();
        w.a.store().put_task(&a).unwrap();
        prev = a.local_id;
    }
    for i in 0..3000 {
        let mut o = x.clone();
        o.local_id = format!("other-{i:04}");
        o.task_id = Some(format!("b-other-{i}"));
        o.context_id = format!("ctx-{}", i % 200);
        o.resubmit_of = None;
        o.state = Some(batonly_client::model::TaskState::Completed);
        o.touch();
        w.a.store().put_task(&o).unwrap();
    }
    let started = std::time::Instant::now();
    w.a.cancel_task(&prev).unwrap();
    let took = started.elapsed();
    assert_eq!(marks(&w), 41);
    // The time is for the record (about 0.7 s in a debug build, on a busy
    // machine more): it is not asserted, so a slow runner cannot fail it.
    eprintln!("cancel in a store of 3040 tasks: {took:?}");
}

/// A sibling's live key keeps the tree check false even when the cancelled
/// attempt's own keys are off.
#[tokio::test]
async fn sixth_the_tree_check_looks_at_the_siblings_keys() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let x = working_task(&mut w).await;
    let xkey = newest_key(&w, &x.local_id);
    let mut s = x.clone();
    s.local_id = "sibling".into();
    s.task_id = Some("b-sibling".into());
    s.resubmit_of = Some(x.local_id.clone());
    s.touch();
    w.a.store().put_task(&s).unwrap();
    let mut y = x.clone();
    y.local_id = "cancelled".into();
    y.task_id = Some("b-cancelled".into());
    y.resubmit_of = Some(x.local_id.clone());
    y.touch();
    w.a.store().put_task(&y).unwrap();
    // The sibling has a live key of its own; the cancelled attempt has none.
    let mut row = xkey.clone();
    row.local_id = "sibling".into();
    row.credential_id = "019a7a3e-5c00-7000-8000-0000000f7003".into();
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
    w.a.cancel_task("cancelled").unwrap();
    assert!(!w.a.task_keys_disabled("cancelled").map(|d| !d).unwrap());
    assert!(
        !w.a.task_tree_keys_disabled("cancelled").unwrap(),
        "the sibling's key is live"
    );
}

/// The mark is kept for a key that may still spend and for no other: not
/// one already released, not one with no known handle, not one past its
/// deadline. (No provider: nothing else disables them.)
#[tokio::test]
async fn sixth_only_a_key_that_may_spend_keeps_a_mark() {
    for (case, keeps) in [
        ("live", true),
        ("released", false),
        ("no handle", false),
        ("past its deadline", false),
    ] {
        let mut w = World::new().await;
        let mut t = working_task(&mut w).await;
        let mut row = newest_key(&w, &t.local_id);
        match case {
            "released" => row.state = "released".into(),
            "no handle" => row.handle = None,
            "past its deadline" => row.deadline_ms = fifth_now_ms() - 1000,
            _ => {}
        }
        w.a.store()
            .set_meta(
                &format!("requester/ledger/{}", row.credential_id),
                &serde_json::to_string(&row).unwrap(),
            )
            .unwrap();
        w.a.cancel_task(&t.local_id).unwrap();
        // Long past its wall clock and the day after it.
        t.wall_clock_started_at = Some(batonly_client::clock::rfc3339(
            fifth_now_ms() - (t.caps.wall_clock_s.unwrap() + 3 * 86_400) * 1000,
        ));
        t.touch();
        w.a.store().put_task(&t).unwrap();
        w.a.clear_credential_provider();
        w.a.service_credentials().await.unwrap();
        assert_eq!(marks(&w), usize::from(keeps), "{case}");
    }
}

/// The refusal for a cancelled task's own mark answers the request: its row
/// goes (B is not asked again and again).
#[tokio::test]
async fn sixth_the_refusal_of_a_cancelled_task_deletes_the_request() {
    let mut w = World::new().await;
    settle_now(&mut w);
    let t = working_task(&mut w).await;
    let key = newest_key(&w, &t.local_id);
    w.a.cancel_task(&t.local_id).unwrap();
    ask_expiring(&w, "b-task-1", &key);
    assert_eq!(requests(&w).len(), 1);
    w.a.service_credentials().await.unwrap();
    assert_eq!(requests(&w), Vec::<(String, String)>::new());
}

// #625: the budget of a resubmission's first key counts every attempt of the
// task (the tree), not only the chain of the attempt it follows.

/// Rewrite the ledger row of `credential_id`.
fn edit_row(
    w: &World,
    credential_id: &str,
    f: impl FnOnce(&mut batonly_client::requester::LedgerEntry),
) {
    let mut row =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .find(|e| e.credential_id == credential_id)
            .expect("a row");
    f(&mut row);
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{credential_id}"),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
}

/// The picodollar figure of a limit text such as `0.6`.
fn pico(text: &str) -> u128 {
    text.parse::<batonly_core::types::Usd>()
        .unwrap()
        .picodollars()
}

/// X (cap $1), Y1 (X's first resubmission, answered late as failed and
/// resubmittable) and Y2 (X's second one, running, its key live with a limit of
/// `y2_limit`, `y2_noted` noted as spent). B starts Z from Y1.
async fn tree_world(
    y2_limit: &str,
    y2_noted: Option<&str>,
    start_z: bool,
) -> (
    World,
    batonly_client::model::TaskView,
    batonly_client::model::TaskView,
    batonly_client::model::TaskView,
    String,
) {
    let mut w = World::new().await;
    let (x, y1, y2) = sixth_siblings(&mut w).await;
    let key = newest_key(&w, &y2.local_id);
    assert_eq!(key.state, "live", "Y2's key is live");
    edit_row(&w, &key.credential_id, |r| {
        r.limit_usd = Some(y2_limit.into());
        r.usage_usd = y2_noted.map(Into::into);
    });
    sixth_late_answer(&mut w, &y1);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    if start_z {
        assert!(tree_start(
            &mut w,
            "b-task-z",
            &y1.context_id,
            "b-task-y1",
            2
        ));
    }
    (w, x, y1, y2, key.credential_id)
}

/// Two siblings of one task with a live key each: the second's first key is
/// what is left after the first's live key (its limit, whatever is noted as
/// spent of it), not the whole cap.
#[tokio::test]
async fn tree_625_a_siblings_live_key_comes_off_a_first_key() {
    for noted in [None, Some("0.1")] {
        let (mut w, _x, _y1, y2, y2_key) = tree_world("0.4", noted, true).await;
        assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1, "Z gets a key");
        let z = tree_seeded(&w, "b-task-z").unwrap();
        let key = newest_key(&w, &z.local_id);
        assert_eq!(
            pico(key.limit_usd.as_deref().unwrap()),
            pico("0.6"),
            "noted {noted:?}"
        );
        assert_eq!(
            w.a.store()
                .task(&z.local_id)
                .unwrap()
                .unwrap()
                .caps
                .spend_usd,
            Some("0.6".parse().unwrap()),
            "Z's stored cap is what was left"
        );
        let minted = w.mock.state.all();
        let k = minted.iter().find(|k| k.name == key.name).unwrap();
        assert!((k.limit - 0.6).abs() < 1e-9, "provider limit {}", k.limit);
        // Y2's key was not touched.
        let row =
            w.a.ledger()
                .unwrap()
                .into_iter()
                .find(|e| e.credential_id == y2_key)
                .unwrap();
        assert_eq!(row.local_id, y2.local_id);
        assert_eq!(row.state, "live");
        assert_eq!(row.limit_usd.as_deref(), Some("0.4"));
    }
}

/// A's own resubmission of Y1 (the late answer) counts Y2's live key too.
#[tokio::test]
async fn tree_625_a_manual_resubmission_counts_a_siblings_live_key() {
    let (mut w, _x, y1, _y2, _) = tree_world("0.4", Some("0.1"), false).await;
    let w_task =
        w.a.resubmit_task_minting(&y1.local_id, Vec::new())
            .await
            .unwrap()
            .task;
    let key = newest_key(&w, &w_task.local_id);
    assert_eq!(pico(key.limit_usd.as_deref().unwrap()), pico("0.6"));
    assert_eq!(w_task.caps.spend_usd, Some("0.6".parse().unwrap()));
}

/// The spend of a sibling that ended counts as it was spent (not its
/// limit), on top of the chain's own.
#[tokio::test]
async fn tree_625_an_ended_siblings_spend_and_the_chains_both_count() {
    let (mut w, x, _y1, y2, y2_key) = tree_world("0.4", Some("0.1"), true).await;
    // Y2's key is deleted with 0.15 spent; X's key spent 0.2.
    edit_row(&w, &y2_key, |r| {
        r.state = "deleted".into();
        r.usage_usd = Some("0.15".into());
        r.read_usd = Some("0.15".into());
    });
    let xkey = newest_key(&w, &x.local_id);
    edit_row(&w, &xkey.credential_id, |r| {
        r.state = "deleted".into();
        r.usage_usd = Some("0.2".into());
        r.read_usd = Some("0.2".into());
    });
    let _ = &y2;
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1);
    let z = tree_seeded(&w, "b-task-z").unwrap();
    assert_eq!(
        pico(newest_key(&w, &z.local_id).limit_usd.as_deref().unwrap()),
        pico("0.65"),
        "1.00 - 0.20 - 0.15"
    );
}

/// A chain with no other attempt: the budget is what the chain left, as before.
#[tokio::test]
async fn tree_625_a_single_chain_is_counted_as_before() {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let x = w.a.store().tasks().unwrap().remove(0);
    tree_issue_restart(&mut w, 2, 3);
    sixth_fault(&mut w, &x.local_id);
    for _ in 0..2 {
        w.a.service_credentials().await.unwrap();
    }
    let xkey = newest_key(&w, &x.local_id);
    assert_eq!(xkey.state, "deleted");
    edit_row(&w, &xkey.credential_id, |r| {
        r.usage_usd = Some("0.3".into());
        r.read_usd = Some("0.3".into());
    });
    let y =
        w.a.resubmit_task_minting(&x.local_id, Vec::new())
            .await
            .unwrap()
            .task;
    assert_eq!(
        pico(newest_key(&w, &y.local_id).limit_usd.as_deref().unwrap()),
        pico("0.7")
    );
}

/// Nothing left once the sibling's live key holds the whole cap: no key is
/// minted, for B's attempt and for A's resubmission alike (the refusal text of
/// a chain with nothing left).
#[tokio::test]
async fn tree_625_nothing_left_mints_no_key() {
    // B's attempt Z asks for its first key.
    let (mut w, ..) = tree_world("1", None, true).await;
    let before = w.minted();
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 0, "no key for Z");
    let z = tree_seeded(&w, "b-task-z").unwrap();
    assert!(
        w.a.ledger()
            .unwrap()
            .iter()
            .all(|e| e.local_id != z.local_id),
        "no row for Z"
    );
    assert_eq!(w.minted(), before, "nothing minted at all");
    // A resubmits Y1 by hand.
    let (mut w, _x, y1, ..) = tree_world("1", None, false).await;
    let before = w.minted();
    let err =
        w.a.resubmit_task_minting(&y1.local_id, Vec::new())
            .await
            .unwrap_err()
            .to_string();
    assert!(err.contains("the task's spend cap is used up"), "{err}");
    assert_eq!(w.minted(), before, "nothing minted at all");
}

/// A live key of another task (another origin) is not counted.
#[tokio::test]
async fn tree_625_keys_of_other_tasks_are_not_counted() {
    let (mut w, _x, _y1, y2, _) = tree_world("0.4", None, true).await;
    // Another task from the same B, its key live with a big limit.
    assert_eq!(w.send(Some(2), Some("1")).await, Ok(2));
    let other =
        w.a.store()
            .tasks()
            .unwrap()
            .into_iter()
            .find(|t| {
                t.resubmit_of.is_none()
                    && t.local_id != y2.local_id
                    && t.context_id != y2.context_id
                    && newest_key_opt(&w, &t.local_id).is_some_and(|k| k.state == "live")
            })
            .expect("the other task with a live key");
    let okey = newest_key(&w, &other.local_id);
    edit_row(&w, &okey.credential_id, |r| {
        r.limit_usd = Some("0.9".into());
    });
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1);
    let z = tree_seeded(&w, "b-task-z").unwrap();
    assert_eq!(
        pico(newest_key(&w, &z.local_id).limit_usd.as_deref().unwrap()),
        pico("0.6"),
        "only Y2's 0.4 comes off"
    );
}

fn newest_key_opt(w: &World, local: &str) -> Option<batonly_client::requester::LedgerEntry> {
    w.a.ledger()
        .unwrap()
        .into_iter()
        .filter(|e| e.local_id == local)
        .max_by_key(|e| e.created_ms)
}

/// A tree past the walk limit leaves nothing for a first key (attempts are
/// never dropped from the count unseen); with a few siblings the key is
/// minted as before.
#[tokio::test]
async fn tree_625_a_tree_past_the_walk_limit_leaves_nothing() {
    for (extra, keys) in [(10_usize, 1_usize), (300, 0)] {
        let (mut w, x, _y1, y2, _) = tree_world("0.4", None, true).await;
        let y2 = w.a.store().task(&y2.local_id).unwrap().unwrap();
        for n in 0..extra {
            let mut t = y2.clone();
            t.local_id = format!("filler-{n}");
            t.task_id = Some(format!("b-filler-{n}"));
            t.resubmit_of = Some(x.local_id.clone());
            w.a.store().put_task(&t).unwrap();
        }
        assert_eq!(
            ask_first_key(&mut w, "b-task-z").await,
            keys,
            "{extra} siblings"
        );
    }
}

/// #352 (issue #43): with nothing spent, a connector-started attempt seeded
/// from a resubmittable task gets a first key and a stored cap of exactly
/// 0.50, never 0.499999999999.
#[tokio::test]
async fn tree_352_a_seeded_attempts_cap_with_nothing_spent_is_exact() {
    let mut w = World::new().await;
    settle_now(&mut w);
    w.issue(1, &json!([1, 2]), 1, &json!({"spend_usd": "50"}));
    assert_eq!(w.send(Some(2), Some("0.50")).await, Ok(2));
    let mut t = w.a.store().tasks().unwrap().remove(0);
    t.task_id = Some("b-task-1".into());
    t.state = Some(batonly_client::model::TaskState::Working);
    t.touch();
    w.a.store().put_task(&t).unwrap();
    tree_fail(&mut w, "b-task-1", &t.context_id, true);
    assert!(tree_start(&mut w, "b-task-2", &t.context_id, "b-task-1", 2));
    assert_eq!(ask_first_key(&mut w, "b-task-2").await, 1, "a first key");
    let z = tree_seeded(&w, "b-task-2").unwrap();
    let key = newest_key(&w, &z.local_id);
    assert_eq!(pico(key.limit_usd.as_deref().unwrap()), pico("0.5"));
    let stored = w.a.store().task(&z.local_id).unwrap().unwrap();
    assert_eq!(stored.caps.spend_usd, Some("0.50".parse().unwrap()));
    let minted = w.mock.state.all();
    let k = minted.iter().find(|k| k.name == key.name).unwrap();
    assert!((k.limit - 0.5).abs() < 1e-12, "provider limit {}", k.limit);
}

// #742: a renewal is sized from the whole tree of its task too.

/// What the keys of the tree can add up to, in picodollars: a key that is
/// not deleted at its limit (or what is noted, if more), a deleted one at
/// what was noted.
fn tree_committed(w: &World) -> u128 {
    w.a.ledger()
        .unwrap()
        .iter()
        .map(|e| {
            let limit = e.limit_usd.as_deref().map_or(0, pico);
            let noted = e.usage_usd.as_deref().map_or(0, pico);
            if e.state == "deleted" {
                noted
            } else {
                limit.max(noted)
            }
        })
        .sum()
}

/// Y2 asks for an `expiring` renewal and the request is answered; the
/// limit of the key it gets, if any.
async fn renew_y2(w: &mut World, y2_local: &str) -> Option<u128> {
    let before: Vec<String> =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .map(|e| e.credential_id)
            .collect();
    let old = newest_key(w, y2_local);
    ask_expiring(w, "b-task-y2", &old);
    for _ in 0..6 {
        w.a.service_credentials().await.unwrap();
    }
    w.a.ledger()
        .unwrap()
        .into_iter()
        .find(|e| e.local_id == y2_local && !before.contains(&e.credential_id))
        .map(|e| pico(e.limit_usd.as_deref().unwrap()))
}

/// A renewal of one attempt, while a sibling's first key holds the rest of
/// the cap, cannot take the whole cap again: the keys of the tree together
/// stay within the cap.
#[tokio::test]
async fn tree_742_a_renewal_in_a_resubmission_tree_cannot_exceed_the_cap() {
    let (mut w, _x, _y1, y2, _) = tree_world("0.4", Some("0.1"), true).await;
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1, "Z gets 0.6");
    let got = renew_y2(&mut w, &y2.local_id).await;
    assert!(
        tree_committed(&w) <= pico("1"),
        "the tree's keys add up to {} of 1.00 (renewal {got:?})",
        tree_committed(&w)
    );
    // Budget remains (1.00 less X's nothing and Z's 0.6): a renewal is minted.
    assert!(got.is_some_and(|l| l > 0), "a renewal is minted: {got:?}");
}

/// The siblings spent more after the attempt's first key was sized: the
/// renewal is sized from the tree's spend now, not from the attempt's own
/// cap as stored.
#[tokio::test]
async fn tree_742_a_renewal_after_resubmissions_is_sized_from_the_trees_spend() {
    let (mut w, x, _y1, _y2, y2_key) = tree_world("0.4", None, true).await;
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1);
    let z = tree_seeded(&w, "b-task-z").unwrap();
    // X spent 0.2 and Y2 0.35 (ended); Z has noted 0.05 of its key.
    let xkey = newest_key(&w, &x.local_id);
    edit_row(&w, &xkey.credential_id, |r| {
        r.state = "deleted".into();
        r.usage_usd = Some("0.2".into());
        r.read_usd = Some("0.2".into());
    });
    edit_row(&w, &y2_key, |r| {
        r.state = "deleted".into();
        r.usage_usd = Some("0.35".into());
        r.read_usd = Some("0.35".into());
    });
    let zkey = newest_key(&w, &z.local_id);
    edit_row(&w, &zkey.credential_id, |r| {
        r.usage_usd = Some("0.05".into());
    });
    ask_expiring(&w, "b-task-z", &newest_key(&w, &z.local_id));
    for _ in 0..6 {
        w.a.service_credentials().await.unwrap();
    }
    let renewed =
        w.a.ledger()
            .unwrap()
            .into_iter()
            .filter(|e| e.local_id == z.local_id && e.credential_id != zkey.credential_id)
            .map(|e| pico(e.limit_usd.as_deref().unwrap()))
            .max();
    // 1.00 - 0.20 (X) - 0.35 (Y2) = 0.45 for Z's keys; its own cap alone
    // (0.6, the stored cap of its first key) less the 0.05 spent would give
    // it 0.55.
    assert!(
        renewed.is_some_and(|l| l > 0 && l <= pico("0.45")),
        "Z's renewal is {renewed:?}"
    );
    assert!(
        tree_committed(&w) <= pico("1"),
        "the tree's keys add up to {} of 1.00",
        tree_committed(&w)
    );
}

// Review of #805: the hold path, the term for what hangs off the attempt, a
// missing parent row, the walk limit exactly, and Mode 3.

/// A copy of `from`'s newest key as a key of the task `local_id`, with
/// `limit` and `noted` and in `state` (a row for a filler attempt).
fn add_key_row(w: &World, from: &str, local_id: &str, limit: &str, noted: &str, state: &str) {
    let mut row = newest_key(w, from);
    row.credential_id = format!("fake-{local_id}");
    row.name = format!("fake-name-{local_id}");
    row.local_id = local_id.into();
    row.limit_usd = Some(limit.into());
    row.usage_usd = Some(noted.into());
    row.read_usd = Some(noted.into());
    row.state = state.into();
    w.a.store()
        .set_meta(
            &format!("requester/ledger/{}", row.credential_id),
            &serde_json::to_string(&row).unwrap(),
        )
        .unwrap();
}

/// A task hanging off `parent`, a copy of `like`.
fn add_child(
    w: &World,
    like: &batonly_client::model::TaskView,
    parent: &str,
    id: &str,
) -> batonly_client::model::TaskView {
    let mut t = like.clone();
    t.local_id = id.into();
    t.task_id = Some(format!("b-{id}"));
    t.resubmit_of = Some(parent.into());
    w.a.store().put_task(&t).unwrap();
    t
}

/// What the tree's other attempts spent can't be read yet (X's key has no
/// figure): the renewal is held, A is told, the request is kept; once the
/// figure is there the renewal is sized and minted.
#[tokio::test]
async fn tree_742_a_renewal_held_by_the_tree_is_told_kept_and_retried() {
    let (mut w, x, _y1, y2, _) = tree_world("0.4", Some("0.1"), false).await;
    let xkey = newest_key(&w, &x.local_id);
    edit_row(&w, &xkey.credential_id, |r| {
        r.state = "deleted".into();
        r.usage_usd = None;
        r.read_usd = None;
    });
    // A is told only once the hold has lasted: the time of the first pass
    // counts, not the time of the latest.
    w.a.set_spend_hold_warn(std::time::Duration::from_millis(600));
    let before = w.minted();
    ask_expiring(&w, "b-task-y2", &newest_key(&w, &y2.local_id));
    for pass in 0..3 {
        w.a.service_credentials().await.unwrap();
        assert_eq!(w.minted(), before, "no key on a figure that may be short");
        assert_eq!(requests(&w).len(), 1, "the request is kept");
        if pass == 0 {
            assert_eq!(w.a.spend_holds().len(), 0, "not held for long yet");
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        } else {
            assert_eq!(w.a.spend_holds().len(), 1, "A is told (pass {pass})");
        }
    }
    // The figure is known: the renewal goes through on the next pass.
    edit_row(&w, &xkey.credential_id, |r| {
        r.usage_usd = Some("0.2".into());
        r.read_usd = Some("0.2".into());
    });
    for _ in 0..3 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(w.minted(), before + 1, "retried and minted");
    assert_eq!(requests(&w).len(), 0);
    assert!(tree_committed(&w) <= pico("1"));
}

/// An attempt under the renewing one (B started it from it) with a live key
/// comes off the renewal: without that term the tree's keys pass the cap.
#[tokio::test]
async fn tree_742_what_hangs_off_the_renewing_attempt_comes_off_its_renewal() {
    let (mut w, _x, _y1, y2, _) = tree_world("0.4", Some("0.1"), false).await;
    let child = add_child(&w, &y2, &y2.local_id, "under-y2");
    add_key_row(&w, &y2.local_id, &child.local_id, "0.35", "0", "live");
    let got = renew_y2(&mut w, &y2.local_id).await;
    assert!(
        tree_committed(&w) <= pico("1"),
        "the tree's keys add up to {} of 1.00 (renewal {got:?})",
        tree_committed(&w)
    );
    assert!(got.is_some(), "budget remains for a renewal");
}

/// A rejected attempt directly under the renewing one counts at its spend.
#[tokio::test]
async fn tree_742_a_rejected_attempt_under_the_renewing_one_counts_at_its_spend() {
    let (mut w, _x, _y1, y2, _) = tree_world("0.4", Some("0.1"), false).await;
    let mut child = add_child(&w, &y2, &y2.local_id, "rejected-under-y2");
    child.state = Some(batonly_client::model::TaskState::Rejected);
    child.touch();
    w.a.store().put_task(&child).unwrap();
    add_key_row(&w, &y2.local_id, &child.local_id, "0.35", "0.35", "deleted");
    let got = renew_y2(&mut w, &y2.local_id).await;
    assert!(
        tree_committed(&w) <= pico("1"),
        "the tree's keys add up to {} of 1.00 (renewal {got:?})",
        tree_committed(&w)
    );
    assert!(got.is_some(), "budget remains for a renewal");
}

/// An attempt that names a parent that is gone gets no renewal (as its first
/// key is refused): the request is dropped, nothing is minted.
#[tokio::test]
async fn tree_742_an_attempt_whose_parent_row_is_gone_gets_no_renewal() {
    let (mut w, _x, _y1, y2, _) = tree_world("0.4", Some("0.1"), false).await;
    let mut v = w.a.store().task(&y2.local_id).unwrap().unwrap();
    v.resubmit_of = Some("gone".into());
    v.touch();
    w.a.store().put_task(&v).unwrap();
    let before = w.minted();
    assert_eq!(renew_y2(&mut w, &y2.local_id).await, None);
    assert_eq!(w.minted(), before);
    assert_eq!(requests(&w).len(), 0, "the request is dropped");
}

/// A tree of exactly 256 attempts (the walk limit) still counts; 257 leaves
/// nothing.
#[tokio::test]
async fn tree_742_the_walk_limit_is_exactly_256_attempts() {
    // Y1 is one attempt off the chain; Y2 (the renewing one) is left out.
    for (fillers, key) in [(255_usize, true), (256, false)] {
        let (mut w, x, _y1, y2, _) = tree_world("0.4", Some("0.1"), false).await;
        let y2v = w.a.store().task(&y2.local_id).unwrap().unwrap();
        for n in 0..fillers {
            add_child(&w, &y2v, &x.local_id, &format!("filler-{n}"));
        }
        let got = renew_y2(&mut w, &y2.local_id).await;
        assert_eq!(got.is_some(), key, "{} attempts: {got:?}", fillers + 1);
    }
}

/// B's card for `research`, made for grant revision `grant_revision` and
/// offering Mode 3, says B marked A as own device; A marks B
/// (`tests/mode2_own_caps.rs`, `own_devices`).
fn own_devices(w: &mut World, grant_revision: u64) {
    let b = w.b_id.clone();
    w.a.mark_own_device(&b).unwrap();
    let mut card = json!({
        "name": "Research assistant",
        "description": "Reads and summarises.",
        "version": "1",
        "supportedInterfaces": [{
            "url": format!("batonly:{b}/agents/research"),
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
        }],
        "capabilities": {"extensions": [{
            "uri": "https://batonly.ai/ext/compute/v1",
            "params": {
                "v": 1,
                "agent_id": "research",
                "provider": b.as_str(),
                "grant_id": "019a7a3e-4000-7000-8000-000000000001",
                "grant_revision": grant_revision,
                "card_revision": grant_revision,
                "issued_at": "2026-11-12T14:05:00Z",
                "modes": [
                    {"mode": 1},
                    {"mode": 2},
                    {"mode": 3, "own_device": true, "sandbox": {
                        "image": "ghcr.io/x/tools@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29",
                        "size_mib": 1200,
                        "platforms": ["linux/arm64", "linux/amd64"],
                    }},
                ],
                "default_mode": 1,
                "caps": {"spend_usd": "5000"},
            },
        }]},
    });
    let sig = jws::sign(&card, w.b.signing_key(), DocumentType::AgentCard).unwrap();
    card["signatures"] = json!([sig]);
    w.deliver("card.update", &json!({ "cards": [card] }));
    assert!(w.a.holds_own_device(&b));
}

/// The renewal of a Mode 3 attempt (A hosts execution, A pays; its key is
/// minted only between own devices) is sized from the tree too: it is
/// minted, within what the tree leaves.
#[tokio::test]
async fn tree_742_a_mode_3_renewal_counts_the_tree() {
    let (mut w, x, y1, y2, _) = Box::pin(tree_world("0.4", Some("0.1"), true)).await;
    assert_eq!(ask_first_key(&mut w, "b-task-z").await, 1, "Z gets 0.6");
    let z = tree_seeded(&w, "b-task-z").unwrap();
    w.issue(10, &json!([1, 2, 3]), 1, &json!({"spend_usd": "50"}));
    own_devices(&mut w, 10);
    for id in [&x.local_id, &y1.local_id, &y2.local_id, &z.local_id] {
        let mut t = w.a.store().task(id).unwrap().unwrap();
        t.mode = 3;
        t.touch();
        w.a.store().put_task(&t).unwrap();
    }
    let got = renew_y2(&mut w, &y2.local_id).await;
    // 1.00 less Z's 0.6 leaves 0.4 for Y2's keys, of which 0.4 is its first
    // key's limit: a renewal is minted, and small.
    assert!(got.is_some_and(|l| l > 0), "a renewal is minted: {got:?}");
    assert!(
        tree_committed(&w) <= pico("1"),
        "the tree's keys add up to {} of 1.00 (renewal {got:?})",
        tree_committed(&w)
    );
}

/// A `missing` request of an attempt whose parent record is gone ends the
/// task with the real reason on its timeline, not the one for a spent cap.
#[tokio::test]
async fn tree_742_a_missing_request_with_the_parent_gone_says_why() {
    let (mut w, _x, _y1, y2, _) = Box::pin(tree_world("0.4", Some("0.1"), false)).await;
    let mut v = w.a.store().task(&y2.local_id).unwrap().unwrap();
    v.resubmit_of = Some("gone".into());
    v.touch();
    w.a.store().put_task(&v).unwrap();
    let key = newest_key(&w, &y2.local_id);
    let before = w.minted();
    w.deliver(
        "credential.request",
        &json!({"task_id": "b-task-y2", "reason": "missing", "credential_id": key.credential_id}),
    );
    for _ in 0..6 {
        w.a.service_credentials().await.unwrap();
    }
    assert_eq!(w.minted(), before);
    assert_eq!(requests(&w).len(), 0, "the request is dropped");
    let t = w.a.store().task(&y2.local_id).unwrap().unwrap();
    let said: Vec<&str> = t.timeline.iter().map(|l| l.text.as_str()).collect();
    assert!(
        said.contains(&batonly_client::requester::NO_KEY_PARENT_GONE),
        "{said:?}"
    );
    assert!(!said.contains(&batonly_client::requester::NO_KEY_LEFT));
}
