//! `tunnel.*` on A's side: the receive checks, the inbox rows, the queued
//! offer and close, and the attach gate.

#![allow(clippy::assert_is_empty, clippy::many_single_char_names)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use batonly_core::mode3::{
    ACloseReason, CloseReason, Ed25519PublicKey, StreamSecret, TunnelOffer, detail::ADetail,
};
use batonly_core::types::Timestamp;
use serde_json::{Value, json};

use super::super::own_device::tests::{a_with_mode3, open_mode3, task};
use super::super::peers::tests::B;
use super::super::{Received, Requester, RequesterError};
use super::*;
use crate::mode3::record;
use crate::model::TaskState;

const KEY1: &str = "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4";
const KEY2: &str = "CkuFyogrUVPphMJ3fmHW5Kd39qoM4BBGbbAGgXkt0-o";
const TUNNEL: &str = "019a7a3e-7400-7000-8000-0000000000f1";

/// A paired with B, the pair held as own-device both ways, and one open
/// Mode 3 task whose B-side ID is `b-t1`.
fn world() -> (Requester, B, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_with_mode3(dir.path(), &mut b, true);
    a.mark_own_device(&b.id()).unwrap();
    open_mode3(&a, &b, "t1");
    (a, b, dir)
}

fn send(a: &mut Requester, b: &mut B, kind: &str, body: Value) -> Received {
    let env = b.envelope(a, kind, body);
    a.receive(&env).unwrap()
}

fn request(a: &mut Requester, b: &mut B, task_id: &str, key: &str) {
    let r = send(
        a,
        b,
        "tunnel.request",
        json!({"task_id": task_id, "client_key": key}),
    );
    assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
}

fn requests(a: &Requester) -> Vec<record::InboundRequest> {
    record::requests(a.store())
        .unwrap()
        .into_iter()
        .map(|r| r.row)
        .collect()
}

fn closes(a: &Requester) -> Vec<record::InboundClose> {
    record::closes(a.store())
        .unwrap()
        .into_iter()
        .map(|r| r.row)
        .collect()
}

/// Nothing queued for B at all of the `tunnel.*` kinds.
fn nothing_queued(a: &Requester, b: &B) {
    for k in ["tunnel.offer", "tunnel.close", "tunnel.request"] {
        assert!(b.queued(a, k).is_empty(), "{k} was queued");
    }
}

#[test]
fn a_request_for_an_open_mode3_task_is_one_inbox_row() {
    let (mut a, mut b, _d) = world();
    request(&mut a, &mut b, "b-t1", KEY1);
    let rows = requests(&a);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].peer, b.id().as_str());
    assert_eq!(rows[0].task_id, "b-t1");
    assert_eq!(rows[0].local_id, "t1");
    assert_eq!(rows[0].client_key.to_b64u(), KEY1);
    // Nothing is answered: the offer comes from the orchestrator.
    nothing_queued(&a, &b);
}

#[test]
fn a_repeat_is_the_same_request_and_a_second_key_does_not_replace_it() {
    let (mut a, mut b, _d) = world();
    request(&mut a, &mut b, "b-t1", KEY1);
    let first = requests(&a);
    request(&mut a, &mut b, "b-t1", KEY1);
    request(&mut a, &mut b, "b-t1", KEY2);
    assert_eq!(requests(&a), first, "the first request of a task stands");
}

#[test]
fn a_pair_this_device_does_not_hold_gets_no_row_and_no_answer() {
    let (mut a, mut b, _d) = world();
    a.unmark_own_device(&b.id()).unwrap();
    request(&mut a, &mut b, "b-t1", KEY1);
    send(
        &mut a,
        &mut b,
        "tunnel.close",
        json!({"task_id": "b-t1", "reason": "task_ended"}),
    );
    assert!(requests(&a).is_empty() && closes(&a).is_empty());
    nothing_queued(&a, &b);
}

#[test]
fn a_task_that_is_not_mode_3_or_not_this_peers_is_not_taken() {
    let (mut a, mut b, _d) = world();
    // The fixture's Mode 1 task `l` has B's task ID too.
    let l = task(&a, "l");
    let id = l.task_id.clone().expect("the fixture task has B's ID");
    assert_ne!(l.mode, 3);
    request(&mut a, &mut b, &id, KEY1);
    assert!(requests(&a).is_empty(), "a Mode 1 task takes no sandbox");
    send(
        &mut a,
        &mut b,
        "tunnel.close",
        json!({"task_id": id, "reason": "task_ended"}),
    );
    assert!(closes(&a).is_empty());
    nothing_queued(&a, &b);
}

#[test]
fn a_request_for_an_ended_task_is_refused_with_task_ended_and_no_row() {
    let (mut a, mut b, _d) = world();
    let mut t = task(&a, "t1");
    t.state = Some(TaskState::Completed);
    t.touch();
    a.store().put_task(&t).unwrap();
    request(&mut a, &mut b, "b-t1", KEY1);
    assert!(requests(&a).is_empty());
    let sent = b.queued(&a, "tunnel.close");
    assert_eq!(sent.len(), 1);
    let body = &sent[0].1.payload.body;
    assert_eq!(body["task_id"], "b-t1");
    assert_eq!(body["reason"], "task_ended");
    assert!(body.get("tunnel_id").is_none() && body.get("detail").is_none());
}

#[test]
fn a_request_before_the_task_binding_waits_bounded() {
    let (mut a, mut b, _d) = world();
    request(&mut a, &mut b, "not-yet", KEY1);
    let rows = requests(&a);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].local_id, "", "bound later by the orchestrator");
    for i in 0..(MAX_UNBOUND_REQUESTS + 4) {
        request(&mut a, &mut b, &format!("n-{i}"), KEY1);
    }
    assert_eq!(requests(&a).len(), MAX_UNBOUND_REQUESTS);
}

#[test]
fn a_bad_body_is_dropped_whatever_it_says() {
    let (mut a, mut b, _d) = world();
    for body in [
        json!({"task_id": "b-t1", "client_key": KEY1, "extra": 1}),
        json!({"task_id": "", "client_key": KEY1}),
        json!({"task_id": "b-t1", "client_key": "short"}),
        json!({"task_id": "b-t1"}),
    ] {
        let r = send(&mut a, &mut b, "tunnel.request", body);
        assert!(matches!(r, Received::Accepted { .. }), "acked: {r:?}");
    }
    assert!(requests(&a).is_empty());
    for body in [
        json!({"task_id": "b-t1", "reason": "error"}),
        json!({"task_id": "b-t1", "reason": "error", "detail": "Not A Code"}),
        json!({"task_id": "b-t1", "reason": "unreachable"}),
        json!({"task_id": "b-t1", "reason": "task_ended", "detail": "x"}),
        json!({"task_id": "b-t1", "reason": "whatever"}),
    ] {
        send(&mut a, &mut b, "tunnel.close", body);
    }
    assert!(closes(&a).is_empty());
    nothing_queued(&a, &b);
}

#[test]
fn a_close_is_an_inbox_row_and_a_reason_only_a_sends_reads_as_error() {
    let (mut a, mut b, _d) = world();
    send(
        &mut a,
        &mut b,
        "tunnel.close",
        json!({"task_id": "b-t1", "tunnel_id": TUNNEL, "reason": "unreachable"}),
    );
    let c = closes(&a);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].reason, CloseReason::Unreachable);
    assert_eq!(c[0].tunnel_id.as_deref(), Some(TUNNEL));
    send(
        &mut a,
        &mut b,
        "tunnel.close",
        json!({"task_id": "b-t1", "tunnel_id": TUNNEL, "reason": "sandbox_lost"}),
    );
    assert_eq!(closes(&a)[0].reason, CloseReason::Error, "A's own reason");
    // An unknown but well-formed detail code is not kept anywhere.
    send(
        &mut a,
        &mut b,
        "tunnel.close",
        json!({"task_id": "b-t1", "tunnel_id": TUNNEL, "reason": "error", "detail": "made_up"}),
    );
    assert_eq!(closes(&a)[0].reason, CloseReason::Error);
    assert!(
        !serde_json::to_string(&closes(&a))
            .unwrap()
            .contains("made_up"),
        "the detail is not stored"
    );
}

fn offer(secret: [u8; 32]) -> TunnelOffer {
    TunnelOffer {
        task_id: "b-t1".into(),
        tunnel_id: TUNNEL.parse().unwrap(),
        prev_tunnel_id: None,
        stream_secret: StreamSecret::from_bytes(secret),
        host_key: KEY2.parse::<Ed25519PublicKey>().unwrap(),
        expires_at: Timestamp::from_unix_millis(Timestamp::now().unix_millis() + 3_600_000),
    }
}

/// The offer reaches B sealed, and the secret is nowhere in the clear on
/// A's side: not in the outbox notes, not in any meta row, not in the
/// task (F10).
#[test]
fn the_offer_is_sealed_to_b_and_the_secret_is_not_kept_in_the_clear() {
    let (a, b, _d) = world();
    let secret = [0x5au8; 32];
    let o = offer(secret);
    offered_attempt(&a, &b, &o);
    a.queue_tunnel_offer(&b.id(), &o).unwrap();
    let sent = b.queued(&a, "tunnel.offer");
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].1.payload.body["stream_secret"],
        o.stream_secret.to_b64u().as_str()
    );
    let secret_forms = [
        o.stream_secret.to_b64u().to_string(),
        hex(&secret),
        <base64::engine::GeneralPurpose as base64::Engine>::encode(
            &base64::engine::general_purpose::STANDARD,
            secret,
        ),
    ];
    let mut text = String::new();
    for (k, v) in a.store().meta_prefixed("").unwrap() {
        text.push_str(&k);
        text.push_str(&v);
    }
    for t in a.store().open_tasks().unwrap() {
        text.push_str(&serde_json::to_string(&t).unwrap());
    }
    for f in &secret_forms {
        assert!(!text.contains(f.as_str()), "the secret is in a stored row");
    }
    // The outbox note of the row says only its kind.
    let notes: Vec<String> = a
        .store()
        .meta_prefixed(crate::store::OUTBOX_NOTE)
        .unwrap()
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    assert!(notes.iter().any(|n| n.contains("tunnel.offer")));
    assert!(
        notes
            .iter()
            .filter(|n| n.contains("tunnel.offer"))
            .all(|n| !n.contains("payload") && !n.contains("stream_secret"))
    );
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// No kind that can hold a stream secret is ever kept as a clear-text
/// payload by the outbox, and one that carries a `stream_secret` member is
/// kept out whatever its kind (F10).
#[test]
fn the_outbox_never_keeps_a_stream_secret_in_a_note() {
    use super::super::outbox::keeps_payload;
    let body = |v: Value| v.as_object().unwrap().clone();
    let with = body(json!({"stream_secret": "x", "task_id": "t"}));
    for kind in [
        "tunnel.offer",
        "tunnel.request",
        "tunnel.close",
        "a2a.request",
    ] {
        assert!(!keeps_payload(kind, &with), "{kind}");
    }
    assert!(!keeps_payload(
        "a2a.request",
        &body(json!({"nested": {"stream_secret": "x"}}))
    ));
    assert!(!keeps_payload(
        "tunnel.offer",
        &body(json!({"task_id": "t"}))
    ));
}

#[test]
fn an_offer_needs_the_pair_and_an_open_mode3_task_of_that_peer() {
    let (mut a, b, _d) = world();
    let mut other = offer([1; 32]);
    other.task_id = "nobody".into();
    assert!(a.queue_tunnel_offer(&b.id(), &other).is_err());
    // A Mode 1 task's ID.
    let l = task(&a, "l");
    other.task_id = l.task_id.unwrap();
    assert!(a.queue_tunnel_offer(&b.id(), &other).is_err());
    // An ended task.
    let mut t = task(&a, "t1");
    t.state = Some(TaskState::Failed);
    t.touch();
    a.store().put_task(&t).unwrap();
    assert!(a.queue_tunnel_offer(&b.id(), &offer([1; 32])).is_err());
    // The pair no longer held.
    let mut t = task(&a, "t1");
    t.state = Some(TaskState::Working);
    t.touch();
    a.store().put_task(&t).unwrap();
    a.unmark_own_device(&b.id()).unwrap();
    let e = a.queue_tunnel_offer(&b.id(), &offer([1; 32])).unwrap_err();
    assert!(matches!(
        e,
        RequesterError::Coded {
            code: "mode3_needs_own_device",
            ..
        }
    ));
    assert!(b.queued(&a, "tunnel.offer").is_empty());
}

#[test]
fn a_close_carries_only_the_reasons_and_codes_a_sends() {
    let (a, b, _d) = world();
    let id: Uuid7 = TUNNEL.parse().unwrap();
    a.queue_tunnel_close(&b.id(), "b-t1", None, ACloseReason::TaskEnded)
        .unwrap();
    a.queue_tunnel_close(&b.id(), "b-t1", Some(&id), ACloseReason::SandboxLost)
        .unwrap();
    for d in ADetail::ALL {
        a.queue_tunnel_close(&b.id(), "b-t1", Some(&id), ACloseReason::Error(d))
            .unwrap();
    }
    // A lost sandbox names its tunnel.
    assert!(
        a.queue_tunnel_close(&b.id(), "b-t1", None, ACloseReason::SandboxLost)
            .is_err()
    );
    let sent = b.queued(&a, "tunnel.close");
    assert_eq!(sent.len(), 2 + ADetail::ALL.len());
    let details: Vec<&str> = sent
        .iter()
        .filter_map(|(_, o)| o.payload.body.get("detail").and_then(Value::as_str))
        .collect();
    assert_eq!(details.len(), ADetail::ALL.len());
    assert!(
        details
            .iter()
            .all(|d| batonly_core::mode3::detail::A.contains(d))
    );
    // Not gated on the mark: a withdrawal's close must still go.
    let mut a = a;
    a.unmark_own_device(&b.id()).unwrap();
    a.queue_tunnel_close(&b.id(), "b-t1", Some(&id), ACloseReason::TaskEnded)
        .unwrap();
}

#[test]
fn the_attach_gate_follows_the_pair_and_the_latch() {
    let (mut a, b, _d) = world();
    let latch = Arc::new(AtomicBool::new(true));
    let gate = a.attach_gate(&b.id(), Arc::clone(&latch));
    assert!(gate());
    latch.store(false, Ordering::SeqCst);
    assert!(!gate(), "the orchestrator's latch says no");
    latch.store(true, Ordering::SeqCst);
    assert!(gate());
    // Read fresh from disk at each call: no reload of this process needed.
    a.unmark_own_device(&b.id()).unwrap();
    assert!(!gate(), "the mark is withdrawn");
}

/// The attempt record an offer answers.
fn offered_attempt(a: &Requester, b: &B, o: &TunnelOffer) {
    let mut r = attempt(o.tunnel_id.as_str(), record::AttemptState::Offered, &b.id());
    r.deadline = Some(o.expires_at.to_string());
    record::put(a.store(), &r).unwrap();
}

fn attempt(tunnel: &str, state: record::AttemptState, peer: &DeviceId) -> record::AttemptRecord {
    let mut r: record::AttemptRecord = serde_json::from_value(json!({
        "tunnel_id": tunnel, "local_id": "t1", "task_id": "b-t1",
        "peer": peer.as_str(), "sandbox": "bt-0123456789", "state": state,
        "client_key": KEY1, "secret_ref": record::secret_ref(tunnel),
        "requested_at": "2026-11-19T00:00:00Z"
    }))
    .unwrap();
    r.teardown_done = true;
    r
}

#[test]
fn a_withdrawn_pair_is_listed_while_an_attempt_has_work_left() {
    use record::AttemptState as S;
    let (mut a, b, _d) = world();
    // Held: nothing to withdraw.
    record::put(a.store(), &attempt("019a-1", S::Serving, &b.id())).unwrap();
    assert!(a.withdrawn_mode3_peers().unwrap().is_empty());
    a.unmark_own_device(&b.id()).unwrap();
    assert_eq!(a.withdrawn_mode3_peers().unwrap(), vec![b.id()]);
    // A kept sandbox is work too; a destroyed attempt is not.
    record::update(a.store(), "019a-1", |r| r.advance(S::Ending, 1)).unwrap();
    record::update(a.store(), "019a-1", |r| {
        r.advance(S::Kept, 2);
        r.teardown_done = true;
        true
    })
    .unwrap();
    assert_eq!(a.withdrawn_mode3_peers().unwrap(), vec![b.id()]);
    record::update(a.store(), "019a-1", |r| {
        r.advance(S::Destroyed, 3);
        r.teardown_done = true;
        true
    })
    .unwrap();
    assert!(a.withdrawn_mode3_peers().unwrap().is_empty());
    // A final one whose teardown is unfinished still holds its slot.
    let mut r = attempt("019a-2", S::Failed, &b.id());
    r.teardown_done = false;
    record::put(a.store(), &r).unwrap();
    assert_eq!(a.withdrawn_mode3_peers().unwrap(), vec![b.id()]);
}

fn all_files(dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            all_files(&p, out);
        } else if let Ok(b) = std::fs::read(&p) {
            out.push((p.display().to_string(), b));
        }
    }
}

/// The offer is tied to the attempt it answers: this peer's task, the
/// tunnel A made, still offered or served, ending as its sandbox does (F8).
#[test]
fn an_offer_must_match_an_offered_attempt() {
    use record::AttemptState as S;
    let (a, b, _d) = world();
    let o = offer([3; 32]);
    let refused = |a: &Requester, o: &TunnelOffer| a.queue_tunnel_offer(&b.id(), o).is_err();
    assert!(refused(&a, &o), "no attempt at all");
    // An attempt not offered yet, or over.
    let mut r = attempt(TUNNEL, S::Preparing, &b.id());
    r.deadline = Some(o.expires_at.to_string());
    record::put(a.store(), &r).unwrap();
    assert!(refused(&a, &o));
    offered_attempt(&a, &b, &o);
    // Another end for the sandbox, another tunnel.
    let mut later = o.clone();
    later.expires_at = Timestamp::from_unix_millis(o.expires_at.unix_millis() + 60_000);
    assert!(refused(&a, &later));
    let mut other = o.clone();
    other.tunnel_id = "019a7a3e-7400-7000-8000-0000000000f9".parse().unwrap();
    assert!(refused(&a, &other));
    a.queue_tunnel_offer(&b.id(), &o).unwrap();
}

/// A request for a task whose attempt is over, or whose cancel is owed, is
/// refused; a live attempt's repeat is the same request (F2).
#[test]
fn no_second_sandbox_after_a_closed_attempt_or_a_cancel() {
    use record::AttemptState as S;
    let (mut a, mut b, _d) = world();
    // A live attempt: the repeat gets a row.
    record::put(a.store(), &attempt("019a-1", S::Offered, &b.id())).unwrap();
    request(&mut a, &mut b, "b-t1", KEY1);
    assert_eq!(requests(&a).len(), 1);
    a.store()
        .delete_meta(&record::inbox_key(
            record::INBOX_REQUEST,
            b.id().as_str(),
            "b-t1",
        ))
        .unwrap();
    // The attempt is over (destroyed): no row, and one refusal.
    record::update(a.store(), "019a-1", |r| r.advance(S::Ending, 1)).unwrap();
    record::update(a.store(), "019a-1", |r| {
        r.advance(S::Destroyed, 2);
        r.teardown_done = true;
        true
    })
    .unwrap();
    request(&mut a, &mut b, "b-t1", KEY2);
    assert!(requests(&a).is_empty());
    assert_eq!(b.queued(&a, "tunnel.close").len(), 1);
    // Asked again: still one close for the task (F11).
    request(&mut a, &mut b, "b-t1", KEY2);
    assert_eq!(b.queued(&a, "tunnel.close").len(), 1);
    assert!(requests(&a).is_empty());
}

#[test]
fn a_cancel_owed_refuses_the_request_and_the_offer() {
    let (mut a, mut b, _d) = world();
    a.store()
        .set_meta(
            &format!("{}t1", super::super::own_device::CANCEL_OWED),
            "{}",
        )
        .unwrap();
    request(&mut a, &mut b, "b-t1", KEY1);
    assert!(requests(&a).is_empty());
    assert_eq!(b.queued(&a, "tunnel.close").len(), 1);
    let o = offer([4; 32]);
    offered_attempt(&a, &b, &o);
    assert!(a.queue_tunnel_offer(&b.id(), &o).is_err());
}

/// A replayed refusal-worthy request is answered once, whatever the
/// order of the checks: the replay is turned away before anything queues.
#[test]
fn a_replayed_request_for_an_ended_task_queues_one_close() {
    let (mut a, mut b, _d) = world();
    let mut t = task(&a, "t1");
    t.state = Some(TaskState::Completed);
    t.touch();
    a.store().put_task(&t).unwrap();
    let env = b.envelope(
        &a,
        "tunnel.request",
        json!({"task_id": "b-t1", "client_key": KEY1}),
    );
    a.receive(&env).unwrap();
    let again = a.receive(&env).unwrap();
    assert!(matches!(again, Received::Dropped(_)), "{again:?}");
    assert_eq!(b.queued(&a, "tunnel.close").len(), 1);
}

/// A task another device holds, or a Mode 1 task, is not found by the
/// peer filter: B can't ask for a sandbox for a task of another peer.
#[test]
fn another_peers_mode3_task_is_not_this_peers() {
    let (mut a, mut b, _d) = world();
    let other = B::new();
    let mut t = task(&a, "t1");
    t.local_id = "other".into();
    t.agent_key = format!("{}/research", other.id());
    t.task_id = Some("their-task".into());
    t.touch();
    a.store().put_task(&t).unwrap();
    assert!(a.mode3_task(&b.id(), "their-task").unwrap().is_none());
    assert!(a.mode3_task(&other.id(), "their-task").unwrap().is_some());
    request(&mut a, &mut b, "their-task", KEY1);
    assert!(
        requests(&a).is_empty(),
        "known under another device: dropped"
    );
}

/// A task ID past what A stores is dropped (F12); a close for a task whose
/// request still waits is kept for the orchestrator (F13).
#[test]
fn task_ids_are_bounded_and_a_close_follows_its_waiting_request() {
    let (mut a, mut b, _d) = world();
    request(&mut a, &mut b, &"x".repeat(200), KEY1);
    request(&mut a, &mut b, "bad\u{7}id", KEY1);
    assert!(requests(&a).is_empty());
    request(&mut a, &mut b, "not-yet", KEY1);
    send(
        &mut a,
        &mut b,
        "tunnel.close",
        json!({"task_id": "not-yet", "reason": "start_timeout"}),
    );
    assert_eq!(closes(&a).len(), 1, "kept while the request waits");
}

/// An offer not pushed yet is taken back (F9); one the relay has is not
/// in the outbox any more, and nothing is left to do.
#[test]
fn an_unpushed_offer_is_taken_back() {
    let (a, b, _d) = world();
    let o = offer([5; 32]);
    offered_attempt(&a, &b, &o);
    a.queue_tunnel_offer(&b.id(), &o).unwrap();
    assert_eq!(b.queued(&a, "tunnel.offer").len(), 1);
    assert_eq!(a.drop_unpushed_offers(&b.id(), "b-t1").unwrap(), 1);
    assert!(b.queued(&a, "tunnel.offer").is_empty());
    assert_eq!(a.drop_unpushed_offers(&b.id(), "b-t1").unwrap(), 0);
}

/// After an offer is queued the secret is in no file of A's data directory:
/// not the database, not its write-ahead log, nothing (the sealed row is
/// ciphertext).
#[test]
fn the_secret_is_in_no_file_of_the_data_directory() {
    use base64::Engine as _;
    let (a, b, d) = world();
    let o = offer([0x6b; 32]);
    offered_attempt(&a, &b, &o);
    a.queue_tunnel_offer(&b.id(), &o).unwrap();
    let raw = [0x6bu8; 32];
    let forms: Vec<Vec<u8>> = vec![
        raw.to_vec(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(raw)
            .into_bytes(),
        base64::engine::general_purpose::STANDARD
            .encode(raw)
            .into_bytes(),
        hex(&raw).into_bytes(),
    ];
    let mut files = Vec::new();
    all_files(d.path(), &mut files);
    assert!(files.iter().any(|(p, _)| p.contains("sqlite")), "{files:?}");
    for (path, bytes) in files {
        for f in &forms {
            assert!(
                !bytes.windows(f.len()).any(|w| w == f.as_slice()),
                "the secret is in {path}"
            );
        }
    }
}

/// The rows that wait on an offer or a refusal go once nothing waits on them.
#[test]
fn bookkeeping_rows_are_tidied() {
    let (a, b, _d) = world();
    let o = offer([7; 32]);
    offered_attempt(&a, &b, &o);
    a.queue_tunnel_offer(&b.id(), &o).unwrap();
    a.tidy_mode3_rows().unwrap();
    assert_eq!(
        a.store().meta_prefixed("mode3/offer-env/").unwrap().len(),
        1,
        "the offer is still waiting to be pushed"
    );
    let id = a.store().outbox_pending().unwrap()[0].envelope_id.clone();
    a.store().outbox_done(&id).unwrap();
    a.tidy_mode3_rows().unwrap();
    assert!(
        a.store()
            .meta_prefixed("mode3/offer-env/")
            .unwrap()
            .is_empty()
    );
    // A refusal row of a task nobody knows goes.
    a.store()
        .set_meta(&format!("{REFUSED}{}/ghost", b.id()), "1")
        .unwrap();
    a.tidy_mode3_rows().unwrap();
    assert!(a.store().meta_prefixed(REFUSED).unwrap().is_empty());
}

/// A task ID is ASCII, short, with no control character and no `/` (F9, F12).
#[test]
fn task_ids_with_a_slash_or_non_ascii_are_dropped() {
    let (mut a, mut b, _d) = world();
    for id in ["a/b", "caf\u{e9}", "tab\tid", &"y".repeat(129)] {
        request(&mut a, &mut b, id, KEY1);
    }
    assert!(requests(&a).is_empty());
    request(&mut a, &mut b, &"y".repeat(128), KEY1);
    assert_eq!(requests(&a).len(), 1, "128 bytes is fine");
}

/// The standing is read once and maps three ways: held, not held,
/// unreadable (a pair file that doesn't parse is not "not held").
#[test]
fn the_pair_standing_has_three_answers() {
    use crate::mode3::host::PairStanding as P;
    let (mut a, b, d) = world();
    assert_eq!(a.mode3_pair_standing(&b.id()), P::Held);
    let file = d.path().join("peers").join(format!("{}.json", b.id()));
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not json").unwrap();
    assert_eq!(a.mode3_pair_standing(&b.id()), P::Unknown);
    std::fs::write(&file, good).unwrap();
    a.unmark_own_device(&b.id()).unwrap();
    assert_eq!(a.mode3_pair_standing(&b.id()), P::NotHeld);
}

/// With no answer (the worker is gone, or never serves) every call says so
/// in its own way and none waits past its timeout (the host skips the step).
#[tokio::test]
async fn a_missing_answer_is_unknown_and_never_a_wait_forever() {
    use crate::mode3::host::{Mail as _, PairStanding};
    let (a, b, _d) = world();
    let peer = b.id();
    // The worker is gone: the channel is closed.
    let (mail, server) = crate::mode3::mail::channel(Duration::from_millis(80));
    drop(server);
    assert_eq!(mail.pair_standing(&peer).await, PairStanding::Unknown);
    assert_eq!(mail.cancel_owed("t1").await, None);
    assert_eq!(mail.allowed(&peer, "research", "img").await, None);
    assert!(mail.bind(&peer, "b-t1").await.is_err());
    assert!(mail.attach_gate(&peer, Arc::default()).await.is_none());
    assert_eq!(mail.drop_unpushed_offers(&peer, "b-t1").await, 0);
    // The worker is there but never serves: the timeout ends the wait.
    let (mail, _server) = crate::mode3::mail::channel(Duration::from_millis(80));
    let t = std::time::Instant::now();
    assert_eq!(mail.pair_standing(&peer).await, PairStanding::Unknown);
    assert_eq!(mail.cancel_owed("t1").await, None);
    assert_eq!(mail.allowed(&peer, "research", "img").await, None);
    assert!(
        mail.close(&peer, "b-t1", None, ACloseReason::TaskEnded)
            .await
            .is_err()
    );
    assert!(t.elapsed() < Duration::from_secs(5), "bounded");
    drop(a);
}

/// The worker answers at most `max` requests per turn, and answers them for
/// real (the standing, the cancel mark, the approval).
#[tokio::test]
async fn the_server_answers_a_bounded_batch() {
    use crate::mode3::host::{Mail as _, PairStanding};
    let (a, b, _d) = world();
    let peer = b.id();
    let (mail, mut server) = crate::mode3::mail::channel(Duration::from_secs(5));
    let mail = Arc::new(mail);
    let asks: Vec<_> = (0..5)
        .map(|_| {
            let (m, p) = (Arc::clone(&mail), peer.clone());
            tokio::spawn(async move { m.pair_standing(&p).await })
        })
        .collect();
    // Let every ask send its request.
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(server.serve(&a, 2), 2);
    assert_eq!(server.serve(&a, 2), 2);
    assert_eq!(server.serve(&a, 2), 1);
    assert_eq!(server.serve(&a, 2), 0);
    for t in asks {
        assert_eq!(t.await.unwrap(), PairStanding::Held);
    }
    // And the others, answered for real.
    let m = Arc::clone(&mail);
    let task = tokio::spawn(async move { m.cancel_owed("t1").await });
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    server.serve(&a, 8);
    assert_eq!(task.await.unwrap(), Some(false));
}

/// The gate for a connection being served stops it only when the pair is
/// surely gone: an unreadable standing keeps it (the attach gate refuses).
#[test]
fn the_serving_gate_keeps_a_session_on_an_unreadable_pair() {
    let (mut a, b, d) = world();
    let latch = Arc::new(AtomicBool::new(true));
    let gates = a.tunnel_gates(&b.id(), Arc::clone(&latch));
    assert!((gates.allow_attach)() && (gates.keep_serving)());
    let file = d.path().join("peers").join(format!("{}.json", b.id()));
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not json").unwrap();
    assert!(
        !(gates.allow_attach)(),
        "no new attach on a pair that can't be read"
    );
    assert!((gates.keep_serving)(), "a served one goes on");
    std::fs::write(&file, good).unwrap();
    latch.store(false, Ordering::SeqCst);
    assert!(
        !(gates.keep_serving)(),
        "the orchestrator's latch says the pair is gone"
    );
    latch.store(true, Ordering::SeqCst);
    a.unmark_own_device(&b.id()).unwrap();
    assert!(!(gates.keep_serving)(), "the mark is withdrawn");
}

/// A close whose asker timed out is not executed later (the actor takes its
/// timeout for "not done" and asks again: both would queue an envelope), R2.
///
/// On paused time: the mail channel's 30 ms wait is virtual, so a test thread
/// held off the CPU by a loaded runner cannot make the waiting asker give up
/// before the worker serves it (the 30 ms was real time, and that flaked).
#[tokio::test(start_paused = true)]
async fn a_close_nobody_waits_for_any_more_is_not_executed() {
    use crate::mode3::host::Mail as _;
    let (a, b, _d) = world();
    let peer = b.id();
    let (mail, mut server) = crate::mode3::mail::channel(Duration::from_millis(30));
    // The asker gives up before the worker looks.
    assert!(
        mail.close(&peer, "b-t1", None, ACloseReason::TaskEnded)
            .await
            .is_err()
    );
    let before = b.queued(&a, "tunnel.close").len();
    assert_eq!(server.serve(&a, 8), 1, "taken off the queue");
    assert_eq!(b.queued(&a, "tunnel.close").len(), before, "but not run");
    // An asker that is waiting is served. This one has a generous timeout:
    // the 30 ms above only has to run out for the first asker, and a loaded
    // runner can outrun it before `serve` looks.
    let (mail, mut server) = crate::mode3::mail::channel(Duration::from_secs(30));
    let mail = Arc::new(mail);
    let m = Arc::clone(&mail);
    let ask =
        tokio::spawn(async move { m.close(&peer, "b-t1", None, ACloseReason::TaskEnded).await });
    // The asker's request is in the channel once its task has run: wait for
    // that, not for a fixed number of yields.
    let mut taken = 0;
    for _ in 0..5000 {
        taken = server.serve(&a, 8);
        if taken == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(taken, 1);
    assert!(ask.await.unwrap().is_ok());
    assert_eq!(b.queued(&a, "tunnel.close").len(), before + 1);
}

/// What the worker serves per turn, and how long the actor waits, are fixed
/// numbers other code leans on.
#[test]
fn the_mail_limits_are_what_the_worker_budgets_for() {
    assert_eq!(crate::mode3::mail::DEFAULT_BATCH, 16);
    assert_eq!(crate::mode3::mail::DEFAULT_TIMEOUT, Duration::from_secs(5));
}

/// A pair that can't be read for a minute's worth of looks stops a served
/// connection; a good read starts the count again.
#[test]
fn the_serving_gate_stops_after_a_run_of_unreadable_looks() {
    let (a, b, d) = world();
    let latch = Arc::new(AtomicBool::new(true));
    let gates = a.tunnel_gates(&b.id(), latch);
    let file = d.path().join("peers").join(format!("{}.json", b.id()));
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not json").unwrap();
    let n = KEEP_SERVING_UNREADABLE_MAX;
    for _ in 0..n {
        assert!((gates.keep_serving)());
    }
    assert!(!(gates.keep_serving)(), "past the bound");
    // A good look resets the count.
    std::fs::write(&file, &good).unwrap();
    assert!((gates.keep_serving)());
    std::fs::write(&file, b"not json").unwrap();
    for _ in 0..n {
        assert!((gates.keep_serving)());
    }
    // A missing pair file is a sure answer, at once.
    std::fs::remove_file(&file).unwrap();
    assert!(!(gates.keep_serving)());
}

/// A look that has no answer in time counts as one that can't be read, in
/// the same count; it reads nothing, and a withdrawn pair's latch stops it
/// at once (N5).
#[test]
fn a_late_look_of_the_serving_gate_counts_as_unreadable() {
    let (a, b, d) = world();
    let latch = Arc::new(AtomicBool::new(true));
    let gates = a.tunnel_gates(&b.id(), Arc::clone(&latch));
    let file = d.path().join("peers").join(format!("{}.json", b.id()));
    let good = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"not json").unwrap();
    let n = KEEP_SERVING_UNREADABLE_MAX;
    // Late looks and unreadable ones, mixed: one bound for both.
    for i in 0..n {
        if i % 2 == 0 {
            assert!((gates.keep_serving_late)());
        } else {
            assert!((gates.keep_serving)());
        }
    }
    assert!(!(gates.keep_serving_late)(), "past the bound");
    // A good look resets the count for late ones too.
    std::fs::write(&file, &good).unwrap();
    assert!((gates.keep_serving)());
    for _ in 0..n {
        assert!((gates.keep_serving_late)());
    }
    assert!(!(gates.keep_serving_late)());
    assert!((gates.keep_serving)());
    // The latch alone stops it.
    latch.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(!(gates.keep_serving_late)());
}

/// Of two readings the stricter counts; a missing answer leaves a held one.
#[test]
fn the_stricter_reading_wins() {
    use crate::mode3::host::{PairStanding as P, stricter};
    assert_eq!(stricter(P::Held, P::Held), P::Held);
    assert_eq!(stricter(P::Held, P::Unknown), P::Held);
    assert_eq!(stricter(P::Held, P::NotHeld), P::NotHeld);
    assert_eq!(stricter(P::NotHeld, P::Held), P::NotHeld);
    assert_eq!(stricter(P::Unknown, P::Held), P::Unknown);
    assert_eq!(stricter(P::Unknown, P::Unknown), P::Unknown);
    assert_eq!(stricter(P::Unknown, P::NotHeld), P::NotHeld);
}

/// A store that can't be read says nothing about a pair: the flag read
/// tells it from "not flagged", and a flag only this process holds counts
/// (P1).
#[test]
fn a_flag_read_tells_a_store_error_from_no_flag() {
    use crate::mode3::host::PairStanding as P;
    let (mut a, b, d) = world();
    assert_eq!(a.reverify_unrecorded_read(&b.id()), Some(false));
    assert_eq!(a.mode3_pair_standing(&b.id()), P::Held);
    // A flag held in this process only is what the disk reading can't see:
    // the worker's answer is not held.
    a.flag_unrecorded_in_memory_only(&b.id());
    assert_eq!(a.reverify_unrecorded_read(&b.id()), Some(true));
    assert_eq!(a.mode3_pair_standing(&b.id()), P::NotHeld);
    let reader = a.pair_reader();
    assert_eq!(reader(&b.id()), P::Held, "the disk alone doesn't know it");
    // The store can't be read: unknown, not flagged.
    let (a2, b2, d2) = world();
    let conn = rusqlite::Connection::open(crate::requester::store_path(d2.path())).unwrap();
    conn.execute_batch("ALTER TABLE meta RENAME TO meta_away;")
        .unwrap();
    assert_eq!(a2.reverify_unrecorded_read(&b2.id()), None);
    assert_eq!(a2.mode3_pair_standing(&b2.id()), P::Unknown);
    // ONE read fails and every other answers (a short-lived error): never
    // a withdrawal, whichever read of the flag or of the rotations it is.
    // Unknown when it failed, held when the standing never made that read.
    let (a3, b3, d3) = world();
    let peer = b3.id();
    for of in [
        crate::requester::reverify::unrecorded_key(&peer),
        crate::requester::peers::ROTATION.to_owned(),
    ] {
        let mut failed = 0;
        for skip in 0..6 {
            a3.store().fail_one_meta_read(&of, skip);
            let got = a3.mode3_pair_standing(&peer);
            let fired = a3.store().meta_read_failed();
            assert_ne!(got, P::NotHeld, "read {skip} of {of} failed");
            assert_eq!(
                got,
                if fired { P::Unknown } else { P::Held },
                "read {skip} of {of}"
            );
            failed += usize::from(fired);
        }
        assert!(failed >= 1, "the hook reached a read of {of}");
    }
    assert_eq!(a3.mode3_pair_standing(&peer), P::Held);
    drop((a, a2, a3, b, b2, b3, d, d2, d3));
}
