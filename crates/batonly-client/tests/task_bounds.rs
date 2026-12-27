//! What a paired B can make A store for one task stays within A's limits
//! (`batonly_client::bounds`, `blobs::admit`): through the real receive
//! path, with sealed and signed envelopes from B.

use batonly_client::blobs::{MAX_DOWNLOAD_BYTES, MAX_RESULT_BYTES, MAX_RESULT_FILES};
use batonly_client::bounds::{
    CUT_MARK, MAX_ARTIFACT_TEXT_BYTES, MAX_ARTIFACTS, MAX_TEXT_BYTES, MAX_TIMELINE_BYTES,
};
use batonly_client::model::{TaskState, TaskView};
use batonly_client::requester::{Received, Requester};
use batonly_core::blob::{ALG, BlobRef, CHUNK};
use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
use batonly_core::envelope::{Payload, SealParams, new_envelope_id, seal_payload};
use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
use batonly_core::types::{DeviceId, Timestamp, b64u_encode};
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use serde_json::{Value, json};

const RELAY: &str = "ws://127.0.0.1:4100/v1/ws";

/// A paired device B that seals its own envelopes.
struct B {
    key: DeviceKey,
    enc: EncKeyStatement,
    seq: u64,
}

impl B {
    fn new() -> Self {
        let key = DeviceKey::generate().unwrap();
        let secret = EncryptionSecret::generate().unwrap();
        let enc = EncKeyStatement::sign(&key, &secret.public_key(), Timestamp::now());
        Self { key, enc, seq: 0 }
    }

    fn id(&self) -> DeviceId {
        self.key.device_id()
    }
}

/// A's requester on a data directory, paired with B.
struct A {
    req: Requester,
    id: DeviceId,
    pk: [u8; 32],
}

impl A {
    fn paired(dir: &std::path::Path, b: &B) -> Self {
        let dd = DataDir::new(dir);
        let (me, _) = dd.identity(Timestamp::now()).unwrap();
        let id = me.device.device_id();
        let pk = me.enc_keys.current_statement().public_key().unwrap();
        {
            dd.save_peer(&StoredPeer {
                record: PeerRecord {
                    device_id: b.id(),
                    name: Some("B".into()),
                    enc_key: b.enc.clone(),
                    relay: RELAY.into(),
                    versions: vec![1],
                    features: Vec::new(),
                    paired_at: Timestamp::now(),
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
        }
        Self {
            req: Requester::open(dir).unwrap(),
            id,
            pk,
        }
    }

    /// B sends `kind` with `body`; A takes it.
    fn take_from(&mut self, b: &mut B, kind: &str, body: Value) {
        b.seq += 1;
        let now = Timestamp::now();
        let Value::Object(body) = body else {
            panic!("an object")
        };
        let env = seal_payload(
            &SealParams {
                sender: &b.key,
                to: &self.id,
                recipient_enc_pk: &self.pk,
                id: new_envelope_id(now).unwrap(),
                ts: u64::try_from(now.unix_millis()).unwrap(),
                ttl: 3600,
            },
            &Payload::new(b.seq, kind, body),
        )
        .unwrap()
        .to_value();
        let r = self.req.receive(&env).unwrap();
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
    }

    fn event(&mut self, b: &mut B, ev: Value) {
        let mut body = serde_json::Map::new();
        body.insert("a2a_version".into(), "1.0".into());
        body.insert("event".into(), ev);
        self.take_from(b, "a2a.event", Value::Object(body));
    }

    fn task(&self, local_id: &str) -> TaskView {
        self.req.store().task(local_id).unwrap().unwrap()
    }
}

/// A task A sent to `b`, which B took as `task_id` and is working on.
fn working(local_id: &str, task_id: &str, b: &B) -> TaskView {
    serde_json::from_value(json!({
        "local_id": local_id, "task_id": task_id, "context_id": "c",
        "agent_key": format!("{}/research", b.id()), "agent_name": "research",
        "peer_name": "B", "skill_id": null, "mode": 1, "caps": {},
        "title": "x", "prompt": "x", "attachments": [], "delivery": "acked",
        "state": "TASK_STATE_WORKING", "reason": null, "waiting_on": null,
        "status_message": null, "resubmittable": null, "artifacts": [], "usage": null,
        "timeline": [], "results_dir": null, "created_at": "2026-11-15T00:00:00Z",
        "updated_at": "2026-11-15T00:00:00Z", "version": 1, "status": "working",
        "status_label": "Working"
    }))
    .unwrap()
}

fn stored_bytes(t: &TaskView) -> usize {
    serde_json::to_vec(t).unwrap().len()
}

/// Generous ceiling on one task's stored view under the limits.
const VIEW_CEILING: usize = 4 * 1024 * 1024;

#[test]
fn one_task_stays_within_its_limits_and_keeps_its_result_and_newest_lines() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = A::paired(dir.path(), &b);
    let local = "01a1dc40-d50e-71d7-8eb5-b70a81ca1001";
    assert!(a.req.store().put_task(&working(local, "t1", &b)).unwrap());

    a.event(
        &mut b,
        json!({"task": {
            "id": "t1", "contextId": "c", "status": {"state": "TASK_STATE_COMPLETED"},
            "artifacts": [{"artifactId": "r", "name": "answer", "parts": [{"text": "42"}]}],
        }}),
    );
    // Then many large lines and new artifacts, past every limit, and texts
    // over the longest B's connector sends.
    let filler = "x".repeat(MAX_TEXT_BYTES + 4096);
    // 20 lines of 128 KiB are over the timeline's 2 MiB, 20 texts over the
    // artifacts' 1 MiB.
    let rounds = 20;
    for i in 0..rounds {
        a.event(
            &mut b,
            json!({"message": {
                "messageId": format!("m{i}"), "taskId": "t1", "role": "ROLE_AGENT",
                "parts": [{"text": format!("{i:03}{filler}")}],
            }}),
        );
        a.event(
            &mut b,
            json!({"artifactUpdate": {
                "taskId": "t1", "contextId": "c",
                "artifact": {"artifactId": format!("a{i}"), "name": format!("extra-{i}"),
                    "parts": [{"text": filler}]},
            }}),
        );
    }
    let t = a.task(local);
    assert_eq!(t.state, Some(TaskState::Completed));
    assert_eq!(
        t.artifacts[0].text.as_deref(),
        Some("42"),
        "the result is kept"
    );
    // The newest line is there, cut to the text limit.
    let last = t.timeline.last().unwrap();
    assert!(last.text.starts_with(&format!("{:03}", rounds - 1)));
    assert!(last.text.len() <= MAX_TEXT_BYTES && last.text.ends_with(CUT_MARK));
    let timeline: usize = t.timeline.iter().map(|e| e.text.len()).sum();
    assert!(timeline <= MAX_TIMELINE_BYTES);
    assert!(t.trimmed.timeline_entries > 0 && t.trimmed.texts > 0);
    let inline: usize = t
        .artifacts
        .iter()
        .filter_map(|x| x.text.as_ref())
        .map(String::len)
        .sum();
    assert!(inline <= MAX_ARTIFACT_TEXT_BYTES + MAX_ARTIFACTS * CUT_MARK.len());
    assert!(stored_bytes(&t) < VIEW_CEILING, "{}", stored_bytes(&t));
    // What the app gets says so (left out when nothing was cut).
    let v = serde_json::to_value(&t).unwrap();
    assert!(v["trimmed"]["timeline_entries"].as_u64().unwrap() > 0);
}

#[test]
fn new_artifacts_stop_at_the_limit_and_changed_ones_still_replace() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = A::paired(dir.path(), &b);
    let local = "01a1dc40-d50e-71d7-8eb5-b70a81ca1005";
    assert!(a.req.store().put_task(&working(local, "t5", &b)).unwrap());
    let art = |id: String, text: &str| {
        json!({"artifactUpdate": {"taskId": "t5", "contextId": "c",
            "artifact": {"artifactId": id.clone(), "name": id, "parts": [{"text": text}]}}})
    };
    a.event(&mut b, art("answer".into(), "42"));
    for i in 0..(MAX_ARTIFACTS + 10) {
        a.event(&mut b, art(format!("s{i}"), "s"));
    }
    let t = a.task(local);
    assert_eq!(t.artifacts.len(), MAX_ARTIFACTS);
    assert_eq!(t.trimmed.artifacts, 11);
    a.event(&mut b, art("answer".into(), "43"));
    let t = a.task(local);
    assert_eq!(t.artifacts.len(), MAX_ARTIFACTS);
    assert_eq!(t.artifacts[0].text.as_deref(), Some("43"));
    // A text cut once is not cut, or counted, again when it is re-sent.
    let long = "L".repeat(MAX_TEXT_BYTES + 10);
    a.event(&mut b, art("answer".into(), &long));
    let cut = a.task(local).trimmed.texts;
    a.event(&mut b, art("answer".into(), &long));
    let t = a.task(local);
    assert_eq!(t.trimmed.texts, cut);
    assert!(t.artifacts[0].text.as_ref().unwrap().ends_with(CUT_MARK));
}

#[test]
fn result_files_are_taken_within_count_bytes_and_one_per_blob() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = A::paired(dir.path(), &b);
    let local = "01a1dc40-d50e-71d7-8eb5-b70a81ca1002";
    assert!(a.req.store().put_task(&working(local, "t2", &b)).unwrap());

    let now = Timestamp::now();
    let blob = |size: u64| BlobRef {
        id: new_envelope_id(now).unwrap().as_str().to_owned(),
        size,
        sha256: b64u_encode([7u8; 32]),
        key: b64u_encode([9u8; 32]),
        alg: ALG.into(),
        chunk: CHUNK as u64,
        expires_at: now.plus_seconds(86_400),
    };
    let part = |r: &BlobRef, name: String| {
        serde_json::to_value(r.to_part(Some(name), Some("application/octet-stream".into())))
            .unwrap()
    };
    // The same large blob referenced hundreds of times: taken once.
    let same = blob(MAX_DOWNLOAD_BYTES - 1024 * 1024);
    for e in 0..5 {
        let parts: Vec<Value> = (0..300)
            .map(|i| part(&same, format!("p-{e}-{i}.bin")))
            .collect();
        a.event(
            &mut b,
            json!({"artifactUpdate": {"taskId": "t2", "contextId": "c",
                "artifact": {"artifactId": format!("files-{e}"), "parts": parts}}}),
        );
    }
    assert_eq!(a.req.result_files(local).unwrap().len(), 1);
    // Distinct large blobs: up to the byte budget.
    let parts: Vec<Value> = (0..20)
        .map(|i| {
            part(
                &blob(MAX_DOWNLOAD_BYTES - 1024 * 1024),
                format!("big-{i}.bin"),
            )
        })
        .collect();
    a.event(
        &mut b,
        json!({"artifactUpdate": {"taskId": "t2", "contextId": "c",
            "artifact": {"artifactId": "big", "parts": parts}}}),
    );
    // Distinct small blobs: up to the count.
    for e in 0..3 {
        let parts: Vec<Value> = (0..200)
            .map(|i| part(&blob(1024), format!("s-{e}-{i}")))
            .collect();
        a.event(
            &mut b,
            json!({"artifactUpdate": {"taskId": "t2", "contextId": "c",
                "artifact": {"artifactId": format!("small-{e}"), "parts": parts}}}),
        );
    }
    a.event(
        &mut b,
        json!({"statusUpdate": {"taskId": "t2", "contextId": "c",
            "status": {"state": "TASK_STATE_COMPLETED"}}}),
    );
    let files = a.req.result_files(local).unwrap();
    let total: u64 = files.iter().map(|f| f.blob.size).sum();
    let mut ids: Vec<&str> = files.iter().map(|f| f.blob.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert!(files.len() <= MAX_RESULT_FILES, "{}", files.len());
    assert_eq!(ids.len(), files.len(), "one file per blob");
    assert!(total <= MAX_RESULT_BYTES, "{total}");
    assert!(files.len() > 100, "small files still fit: {}", files.len());
    let t = a.task(local);
    assert!(t.artifacts.len() <= MAX_ARTIFACTS);
    assert!(stored_bytes(&t) < VIEW_CEILING);
}

#[test]
fn bookkeeping_b_can_trigger_stays_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = A::paired(dir.path(), &b);
    let rows = |a: &A, prefix: &str| a.req.store().meta_prefixed(prefix).unwrap().len();

    // Credential requests for tasks A doesn't hold: a few are kept.
    for i in 0..200 {
        a.take_from(
            &mut b,
            "credential.request",
            json!({"task_id": format!("nope-{i}"), "reason": "start"}),
        );
    }
    let held = rows(&a, "requester/credreq/");
    assert_eq!(held, 64);
    // One for a task A holds is always kept.
    let local = "01a1dc40-d50e-71d7-8eb5-b70a81ca1004";
    assert!(a.req.store().put_task(&working(local, "t4", &b)).unwrap());
    a.take_from(
        &mut b,
        "credential.request",
        json!({"task_id": "t4", "reason": "start"}),
    );
    assert_eq!(rows(&a, "requester/credreq/"), 65);
}

#[test]
fn an_oversized_stored_task_is_trimmed_when_a_opens_its_store() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let local = "01a1dc40-d50e-71d7-8eb5-b70a81ca1003";
    {
        let a = A::paired(dir.path(), &b);
        // As an earlier build may have stored it.
        let mut t = working(local, "t3", &b);
        t.state = Some(TaskState::Completed);
        t.timeline = (0..60)
            .map(|i| batonly_client::model::TimelineEntry {
                at: "2026-11-15T00:00:00Z".into(),
                speaker: batonly_client::model::Speaker::Agent,
                text: format!("{i:02}{}", "y".repeat(200 * 1024)),
            })
            .collect();
        assert!(a.req.store().put_task(&t).unwrap());
        assert!(stored_bytes(&a.task(local)) > 10 * 1024 * 1024);
    }
    let a = A::paired(dir.path(), &b);
    let t = a.task(local);
    assert!(stored_bytes(&t) < VIEW_CEILING, "{}", stored_bytes(&t));
    assert!(t.timeline.last().unwrap().text.starts_with("59"));
    assert!(t.trimmed.timeline_entries > 0);
    assert_eq!(t.state, Some(TaskState::Completed));
}
