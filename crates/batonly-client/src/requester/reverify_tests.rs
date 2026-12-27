//! A's side of re-verification: the other device is played with the core
//! state machine, A's payloads are read from its outbox, and the relay
//! accepting a push is reported as `flush` would.

#![allow(clippy::many_single_char_names, clippy::assert_is_empty)]

use batonly_core::pairing::kind;
use batonly_core::pairing::reverify::{
    Notice, Outbound, PresentedLog, Reverifier, Step, VerifyOutcome, VerifyResult,
};
use batonly_relay_client::device_dir::DataDir;
use serde_json::{Value, json};

use super::super::peers::tests::{B, a_paired_with, send};
use super::*;
use crate::model::{PeerStatus, ReverifyStage};

/// B's view of the pair with A.
fn b_engine(a: &Requester, b: &B) -> Reverifier {
    Reverifier::new(
        b.id(),
        b.enc.kid.clone(),
        a.device_id(),
        a.identity.enc_keys.current_statement().kid.clone(),
    )
}

/// Deliver `step`'s payloads from B to A.
fn to_a(a: &mut Requester, b: &mut B, step: &Step) {
    for o in &step.send {
        let env = b.envelope(a, o.kind(), Value::Object(o.to_body()));
        a.receive(&env).unwrap();
    }
}

/// The relay accepts every re-verification push A has queued.
fn relay_accepts(a: &mut Requester, b: &B) {
    for k in [kind::VERIFY_NONCE, kind::VERIFY_REVEAL] {
        for (id, _) in b.queued(a, k) {
            a.store.outbox_done(&id).unwrap();
            a.reverify_pushed(&id, true);
        }
    }
}

fn words_of(v: Option<ReverifyView>) -> Option<Vec<String>> {
    match v?.stage {
        ReverifyStage::Compare { words, .. } => Some(words),
        _ => None,
    }
}

/// B's user answers the request A queued (`accept`), and B reveals what A
/// needs: A then shows the words. Returns B's engine with B's words shown.
pub(crate) fn b_answers(
    a: &mut Requester,
    b: &mut B,
    accept: bool,
) -> (Reverifier, Option<Vec<String>>) {
    let mut p = b_engine(a, b);
    let (_, req) = b
        .queued(a, kind::VERIFY_REQUEST)
        .pop()
        .expect("a request for B");
    let mut log = PresentedLog::default();
    let step = p
        .handle(kind::VERIFY_REQUEST, &req.payload.body, now(), &mut log)
        .unwrap();
    let Some(Notice::Prompt { session }) = step.notices.last().cloned() else {
        panic!("B's user is asked first: {step:?}")
    };
    if !accept {
        let d = p.decline_prompt(&session).unwrap();
        to_a(a, b, &d);
        return (p, None);
    }
    let n = p.accept_prompt(&session, now()).unwrap();
    to_a(a, b, &n);
    // A reveals; it shows its words only once the relay took the reveal.
    let (_, rev) = b.queued(a, kind::VERIFY_REVEAL).pop().expect("A's reveal");
    assert!(
        words_of(a.reverify_view(&b.id())).is_none(),
        "no words before the push"
    );
    relay_accepts(a, b);
    let a_words = words_of(a.reverify_view(&b.id())).expect("A shows the words");
    let shown = p
        .handle(kind::VERIFY_REVEAL, &rev.payload.body, now(), &mut log)
        .unwrap();
    let b_words: Vec<String> = shown
        .notices
        .iter()
        .find_map(|n| match n {
            Notice::Words { code, .. } => {
                Some(code.words().iter().map(|w| (*w).to_owned()).collect())
            }
            _ => None,
        })
        .expect("B shows the words");
    assert_eq!(a_words, b_words, "both screens show the same words");
    (p, Some(b_words))
}

fn record(dir: &std::path::Path, b: &B) -> batonly_core::pairing::PeerRecord {
    DataDir::new(dir)
        .load_peer(&b.id())
        .unwrap()
        .unwrap()
        .record
}

#[test]
fn a_started_session_that_matches_verifies_with_version_2() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    // Recorded as made with the old code.
    let dd = DataDir::new(dir.path());
    let mut s = dd.load_peer(&b.id()).unwrap().unwrap();
    s.record.safety_code_version = 1;
    dd.save_peer(&s).unwrap();
    a.reload_peers().unwrap();
    assert_eq!(peer_views(dir.path(), &a.store)[0].code_version, 1);

    let v = a.reverify_start(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::WaitingForPeer);
    assert!(a.reverify_start(&b.id()).is_err(), "one session per pair");
    let (mut p, words) = b_answers(&mut a, &mut b, true);
    assert!(words.is_some());
    let done = {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_decide(&b.id(), &s, true)
    }
    .unwrap();
    assert!(
        matches!(&done.stage, ReverifyStage::Done { outcome, flagged: false, .. } if outcome == "match")
    );
    let r = record(dir.path(), &b);
    assert!(r.safety_code_verified);
    assert_eq!(r.safety_code_version, 2);
    assert!(r.safety_code_verified_at.is_some());
    assert_eq!(
        r.safety_code
            .words()
            .iter()
            .map(|w| (*w).to_owned())
            .collect::<Vec<_>>(),
        words.unwrap()
    );
    // B's "mismatch" is a warning on A, never a change to A's record.
    let session = p.incoming_session().unwrap().clone();
    let m = p.decide(&session, false, now()).unwrap();
    to_a(&mut a, &mut b, &m);
    let v = a.reverify_view(&b.id()).unwrap();
    assert!(
        v.peer_warning
            .unwrap()
            .contains("You confirmed the six words on this computer.")
    );
    assert!(record(dir.path(), &b).safety_code_verified);
}

fn peer_views(dir: &std::path::Path, store: &crate::store::Store) -> Vec<crate::model::PeerView> {
    super::super::peer_views(dir, store).unwrap()
}

#[test]
fn doesnt_match_flags_the_pair_until_a_reverification_matches() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    let done = {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_decide(&b.id(), &s, false)
    }
    .unwrap();
    assert!(matches!(
        &done.stage,
        ReverifyStage::Done { flagged: true, .. }
    ));
    assert!(!record(dir.path(), &b).safety_code_verified);
    assert_eq!(
        peer_views(dir.path(), &a.store)[0].status,
        PeerStatus::Unverified
    );
    // Still a peer (it can re-verify), but nothing new is sent to it.
    assert!(a.knows(&b.id()));
    assert!(send(&mut a, &b.id()).contains("not verified"));
    // A re-verification that matches clears it.
    a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_decide(&b.id(), &s, true)
    }
    .unwrap();
    assert!(record(dir.path(), &b).safety_code_verified);
    assert_eq!(
        peer_views(dir.path(), &a.store)[0].status,
        PeerStatus::Paired
    );
}

#[test]
fn declined_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, false);
    let v = a.reverify_view(&b.id()).unwrap();
    assert!(
        matches!(&v.stage, ReverifyStage::Done { outcome, by_peer: true, flagged: false, .. } if outcome == "declined")
    );
    assert!(record(dir.path(), &b).safety_code_verified);
}

/// B starts: A shows a prompt and sends nothing until its user accepts;
/// the request counts (on disk) against the limit.
fn b_starts(a: &mut Requester, b: &mut B, p: &mut Reverifier, session: u8) {
    let s: Uuid7 = format!("019a9b00-0000-7000-8000-0000000000{session:02x}")
        .parse()
        .unwrap();
    let step = p.start(s, now()).unwrap();
    to_a(a, b, &step);
}

#[test]
fn a_request_from_the_peer_waits_for_this_users_answer() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let v = a.reverify_view(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::Prompt);
    assert_eq!(v.side, ReverifySide::Responder);
    assert!(
        b.queued(&a, kind::VERIFY_NONCE).is_empty(),
        "nothing before the answer"
    );
    assert_eq!(
        DataDir::new(dir.path())
            .load_presented(now())
            .unwrap()
            .count(&b.id(), now()),
        1
    );
    {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_respond(&b.id(), &s, true)
    }
    .unwrap();
    let (_, n) = b.queued(&a, kind::VERIFY_NONCE).pop().expect("the nonce");
    relay_accepts(&mut a, &b);
    // R reveals; A opens the commitment and shows the words.
    let reveal = r
        .handle(
            kind::VERIFY_NONCE,
            &n.payload.body,
            now(),
            &mut PresentedLog::default(),
        )
        .unwrap();
    let Outbound::Reveal(_) = &reveal.send[0] else {
        panic!()
    };
    let session = r.outgoing_session().unwrap().clone();
    let r_words: Vec<String> = r
        .reveal_pushed(&session, now())
        .unwrap()
        .notices
        .iter()
        .find_map(|n| match n {
            Notice::Words { code, .. } => {
                Some(code.words().iter().map(|w| (*w).to_owned()).collect())
            }
            _ => None,
        })
        .unwrap();
    to_a(&mut a, &mut b, &reveal);
    assert_eq!(words_of(a.reverify_view(&b.id())), Some(r_words));
    {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_decide(&b.id(), &s, true)
    }
    .unwrap();
    assert!(record(dir.path(), &b).safety_code_verified);
}

#[test]
fn a_session_abandoned_after_the_nonce_flags_the_pair_even_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_respond(&b.id(), &s, true)
    }
    .unwrap();
    // The process ends before any reveal.
    drop(a);
    let a = Requester::open(dir.path()).unwrap();
    assert!(!record(dir.path(), &b).safety_code_verified);
    let v = a.reverify_view(&b.id()).unwrap();
    assert!(
        matches!(&v.stage, ReverifyStage::Done { outcome, flagged: true, .. } if outcome == "incomplete")
    );
    let told = b.queued(&a, kind::VERIFY_RESULT);
    assert!(told.iter().any(
        |(_, o)| VerifyResult::from_body(&o.payload.body).unwrap().result
            == VerifyOutcome::Incomplete
    ));

    // The initiator cancelling after the nonce: incomplete too.
    let mut a = a;
    let mut s = DataDir::new(dir.path())
        .load_peer(&b.id())
        .unwrap()
        .unwrap();
    s.record.safety_code_verified = true;
    DataDir::new(dir.path()).save_peer(&s).unwrap();
    a.reload_peers().unwrap();
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 2);
    {
        let s = a.reverify_view(&b.id()).unwrap().session;
        a.reverify_respond(&b.id(), &s, true)
    }
    .unwrap();
    let session = r.outgoing_session().unwrap().clone();
    let c = r.cancel(&session).unwrap();
    to_a(&mut a, &mut b, &c);
    assert!(!record(dir.path(), &b).safety_code_verified);
}

#[test]
fn three_requests_a_day_per_peer_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    for n in 1..=3u8 {
        let mut r = b_engine(&a, &b);
        b_starts(&mut a, &mut b, &mut r, n);
        assert_eq!(
            a.reverify_view(&b.id()).unwrap().stage,
            ReverifyStage::Prompt
        );
        {
            let s = a.reverify_view(&b.id()).unwrap().session;
            a.reverify_respond(&b.id(), &s, false)
        }
        .unwrap();
    }
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 4);
    assert!(a.reverify_view(&b.id()).is_none(), "not shown");
    assert!(b.queued(&a, kind::VERIFY_RESULT).iter().any(|(_, o)| {
        VerifyResult::from_body(&o.payload.body).unwrap().result == VerifyOutcome::RateLimited
    }));
}

fn marker(a: &Requester, b: &B) -> Option<String> {
    a.store.meta(&format!("{NONCE_OUT}{}", b.id())).unwrap()
}

fn reverify_again(dir: &std::path::Path, b: &B) {
    let dd = DataDir::new(dir);
    let mut st = dd.load_peer(&b.id()).unwrap().unwrap();
    st.record.safety_code_verified = true;
    dd.save_peer(&st).unwrap();
}

/// The nonce marker is on disk (naming the nonce's envelope) whenever a
/// nonce is queued, and a crash at any step leaves the pair flagged and no
/// unsent nonce behind.
#[test]
fn crashes_around_the_nonce_marker_never_lose_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let s = a.reverify_view(&b.id()).unwrap().session;
    a.reverify_respond(&b.id(), &s, true).unwrap();
    let (nonce_id, _) = b.queued(&a, kind::VERIFY_NONCE).pop().expect("queued");
    assert_eq!(marker(&a, &b), Some(format!("{s} {nonce_id}")));

    // The process ends with the nonce still unsent: the restart flags the
    // pair and drops the nonce.
    drop(a);
    let a = Requester::open(dir.path()).unwrap();
    assert!(!record(dir.path(), &b).safety_code_verified);
    assert!(
        b.queued(&a, kind::VERIFY_NONCE).is_empty(),
        "unsent nonce dropped"
    );
    assert_eq!(marker(&a, &b), None);

    // The gap between the marker and the queue: a marker whose nonce never
    // reached the outbox still flags, and nothing else breaks.
    reverify_again(dir.path(), &b);
    a.store
        .set_meta(
            &format!("{NONCE_OUT}{}", b.id()),
            "019a9b00-0000-7000-8000-000000000002 019a9b00-0000-7000-8000-0000000000aa",
        )
        .unwrap();
    drop(a);
    let a = Requester::open(dir.path()).unwrap();
    assert!(!record(dir.path(), &b).safety_code_verified);
    assert_eq!(marker(&a, &b), None);

    // A crash during recovery, after the flag was saved and before the
    // marker went: the next start finds the marker and flags again.
    a.store
        .set_meta(&format!("{NONCE_OUT}{}", b.id()), &s)
        .unwrap();
    drop(a);
    let a = Requester::open(dir.path()).unwrap();
    assert!(!record(dir.path(), &b).safety_code_verified);
    assert_eq!(marker(&a, &b), None);
}

/// Ending the interrupted sessions at start goes through every pair: one
/// whose flag can't be saved does not keep the others from being flagged,
/// counts as flagged while the process runs, and is tried again at the
/// next start.
#[test]
fn a_recovery_that_fails_for_one_pair_still_flags_every_pair() {
    use super::super::peers::tests::pin;
    let dir = tempfile::tempdir().unwrap();
    let (b1, b2) = (B::new(), B::new());
    pin(dir.path(), &b2);
    let a = a_paired_with(dir.path(), &b1);
    // The markers are gone through in key order: the first one fails.
    let (first, second) = if b1.id().as_str() < b2.id().as_str() {
        (&b1, &b2)
    } else {
        (&b2, &b1)
    };
    for b in [first, second] {
        a.store
            .set_meta(
                &format!("{NONCE_OUT}{}", b.id()),
                "019a9b00-0000-7000-8000-000000000002",
            )
            .unwrap();
    }
    // The first pair's file can't be written again.
    let blocked = dir
        .path()
        .join("peers")
        .join(format!("{}.json", first.id()));
    batonly_relay_client::device_dir::test_hooks::block_save(&blocked, true);
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    // The second pair was reached, and is flagged on disk.
    assert!(!record(dir.path(), second).safety_code_verified);
    assert_eq!(marker(&a, second), None);
    assert!(send(&mut a, &second.id()).contains("is not verified"));
    // The first could not be recorded: its file still says verified, but
    // nothing is sent to it, also once the files are read again; and its
    // marker stays.
    assert!(record(dir.path(), first).safety_code_verified);
    assert!(marker(&a, first).is_some());
    assert!(send(&mut a, &first.id()).contains("is not verified"));
    a.reload_peers().unwrap();
    assert!(send(&mut a, &first.id()).contains("is not verified"));
    assert!(a.refuse_unverified(&first.id()).is_err());
    // What is shown matches: the device list, also as the app reads it
    // (over a store connection of its own), and the standing behind the
    // actions on its tasks.
    let reader = crate::requester::open_store(dir.path()).unwrap();
    for store in [&*a.store, &reader] {
        for v in peer_views(dir.path(), store) {
            assert_eq!(v.status, PeerStatus::Unverified, "{}", v.device_id);
        }
    }
    let standings = super::super::peers::peer_standings(&a.dir, &a.store).unwrap();
    assert_eq!(
        standings.by_device.get(&first.id()),
        Some(&super::super::peers::PeerStanding::Unverified)
    );
    assert!(a.reverify_unrecorded(&first.id()));
    assert!(!a.reverify_unrecorded(&second.id()));

    // The next start tries again.
    batonly_relay_client::device_dir::test_hooks::block_save(&blocked, false);
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    assert!(!record(dir.path(), first).safety_code_verified);
    assert_eq!(marker(&a, first), None);
    assert!(send(&mut a, &first.id()).contains("is not verified"));
    // Its file says so now: the mark apart from the file is gone.
    assert!(unrecorded_in(&a.store).unwrap().is_empty());
    assert!(!a.reverify_unrecorded(&first.id()));

    // The mark alone flags a pair whose file says verified, in what is
    // enforced and in what is shown alike, until its file is written again.
    reverify_again(dir.path(), first);
    a.reload_peers().unwrap();
    a.store
        .set_meta(&format!("{UNRECORDED}{}", first.id()), "1")
        .unwrap();
    let status = |a: &Requester| {
        let views = peer_views(dir.path(), &a.store);
        let v = views.iter().find(|v| v.device_id == first.id().as_str());
        v.unwrap().status
    };
    assert_eq!(status(&a), PeerStatus::Unverified);
    assert!(send(&mut a, &first.id()).contains("is not verified"));
    a.reverify_recorded(&first.id()).unwrap();
    assert_eq!(status(&a), PeerStatus::Paired);
    assert!(send(&mut a, &first.id()).contains("no grant"));
}

/// A marker whose session can't be read still flags the pair, in this
/// process too (not only in its file).
#[test]
fn a_marker_with_no_readable_session_flags_the_pair_in_memory_too() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let a = a_paired_with(dir.path(), &b);
    a.store
        .set_meta(&format!("{NONCE_OUT}{}", b.id()), "not a session")
        .unwrap();
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    assert!(!record(dir.path(), &b).safety_code_verified);
    assert_eq!(marker(&a, &b), None);
    assert!(send(&mut a, &b.id()).contains("is not verified"));
}

/// When the markers can't be read at all, which pairs had a session cut
/// short isn't known: every pair counts as flagged while the process runs.
#[test]
fn markers_that_cant_be_read_flag_every_pair_for_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    assert!(send(&mut a, &b.id()).contains("no grant"));
    a.store
        .lock_for_tests()
        .execute_batch("ALTER TABLE meta RENAME TO meta_away")
        .unwrap();
    assert!(a.recover_reverify().is_err());
    a.store
        .lock_for_tests()
        .execute_batch("ALTER TABLE meta_away RENAME TO meta")
        .unwrap();
    // The file still says verified; nothing is sent all the same, also
    // once the files are read again.
    assert!(record(dir.path(), &b).safety_code_verified);
    assert!(a.reverify_unrecorded(&b.id()));
    assert!(send(&mut a, &b.id()).contains("is not verified"));
    a.reload_peers().unwrap();
    assert!(send(&mut a, &b.id()).contains("is not verified"));
    // Nothing was found out about this pair: no mark is kept for it, and
    // the next start reads the markers again.
    assert!(unrecorded_in(&a.store).unwrap().is_empty());
    // What is shown matches what is refused: the device list (also over a
    // store connection of its own, as the app reads it) and the standing
    // behind the actions on its tasks.
    let reader = crate::requester::open_store(dir.path()).unwrap();
    let status_of = |store: &crate::store::Store, id: &DeviceId| {
        let views = peer_views(dir.path(), store);
        let v = views.iter().find(|v| v.device_id == id.as_str());
        v.unwrap().status
    };
    let standing_of = |a: &Requester, id: &DeviceId| {
        let all = super::super::peers::peer_standings(&a.dir, &a.store).unwrap();
        all.by_device.get(id).copied()
    };
    let unverified = Some(super::super::peers::PeerStanding::Unverified);
    let paired = Some(super::super::peers::PeerStanding::Paired);
    for store in [&*a.store, &reader] {
        assert_eq!(status_of(store, &b.id()), PeerStatus::Unverified);
    }
    assert_eq!(standing_of(&a, &b.id()), unverified);
    // A pair loaded later counts the same.
    let mut later = B::new();
    super::super::peers::tests::pin(dir.path(), &later);
    a.reload_peers().unwrap();
    assert!(a.reverify_unrecorded(&later.id()));
    assert!(send(&mut a, &later.id()).contains("is not verified"));
    // Until a re-verification with it matches in this process: that pair,
    // not the other.
    a.reverify_start(&later.id()).unwrap();
    b_answers(&mut a, &mut later, true);
    let s = a.reverify_view(&later.id()).unwrap().session;
    a.reverify_decide(&later.id(), &s, true).unwrap();
    assert!(!a.reverify_unrecorded(&later.id()));
    assert!(send(&mut a, &later.id()).contains("no grant"));
    assert!(send(&mut a, &b.id()).contains("is not verified"));
    assert_eq!(status_of(&reader, &later.id()), PeerStatus::Paired);
    assert_eq!(standing_of(&a, &later.id()), paired);
    assert_eq!(status_of(&reader, &b.id()), PeerStatus::Unverified);
    assert_eq!(standing_of(&a, &b.id()), unverified);
    // A requester that opens on the directory and reads its markers:
    // nothing is flagged apart from the files any more.
    drop(a);
    let mut a = Requester::open(dir.path()).unwrap();
    assert!(!a.reverify_unrecorded(&b.id()));
    assert_eq!(status_of(&reader, &b.id()), PeerStatus::Paired);
    assert_eq!(standing_of(&a, &b.id()), paired);
    assert!(send(&mut a, &b.id()).contains("no grant"));
}

/// A store that failed for a moment at the start does not flag every pair
/// for the life of the process: the markers are read again from the tick,
/// no oftener than the wait, and then only the pairs they name are
/// flagged.
#[test]
fn markers_unread_at_the_start_are_read_again_from_the_tick() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let cut_short = B::new();
    super::super::peers::tests::pin(dir.path(), &cut_short);
    a.reload_peers().unwrap();
    a.store
        .set_meta(
            &format!("{NONCE_OUT}{}", cut_short.id()),
            "019a9b00-0000-7000-8000-000000000002",
        )
        .unwrap();
    a.store.fail_one_meta_read(NONCE_OUT, 0);
    assert!(a.recover_reverify().is_err());
    assert!(a.reverify_flagged_here(&b.id()));
    assert_eq!(a.reverify.markers_retry_wait, MARKERS_RETRY_FIRST);
    // Not before the wait is over.
    a.reverify_tick().unwrap();
    assert!(a.reverify_flagged_here(&b.id()));
    // A read that fails again: still every pair, and a longer wait.
    a.reverify.markers_retry_at = None;
    a.store.fail_one_meta_read(NONCE_OUT, 0);
    a.reverify_tick().unwrap();
    assert!(a.store.meta_read_failed());
    assert!(a.reverify_flagged_here(&b.id()));
    assert_eq!(a.reverify.markers_retry_wait, MARKERS_RETRY_FIRST * 2);
    assert!(a.reverify.markers_retry_at.is_some());
    assert!(send(&mut a, &b.id()).contains("is not verified"));
    // The read that succeeds: the pair with no marker is as its file says,
    // in what is enforced and in what is shown.
    a.reverify.markers_retry_at = None;
    let before = a.reverify.revision;
    a.reverify_tick().unwrap();
    assert!(!a.reverify.markers_unread);
    assert_ne!(a.reverify.revision, before);
    assert!(!a.reverify_unrecorded(&b.id()));
    assert!(send(&mut a, &b.id()).contains("no grant"));
    let all = super::super::peers::peer_standings(&a.dir, &a.store).unwrap();
    assert_eq!(
        all.by_device.get(&b.id()).copied(),
        Some(super::super::peers::PeerStanding::Paired)
    );
    // The pair whose session was cut short is flagged, in its file.
    assert!(!record(dir.path(), &cut_short).safety_code_verified);
    assert_eq!(marker(&a, &cut_short), None);
    assert!(send(&mut a, &cut_short.id()).contains("is not verified"));
    // Nothing is read again once the markers were read.
    a.store.fail_one_meta_read(NONCE_OUT, 0);
    a.reverify_tick().unwrap();
    assert!(!a.store.meta_read_failed(), "no further read");
}

/// A marker this process wrote for a session it still runs is not taken
/// for one cut short when the markers are read again.
#[test]
fn a_marker_of_a_running_session_is_left_when_the_markers_are_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    a.store.fail_one_meta_read(NONCE_OUT, 0);
    assert!(a.recover_reverify().is_err());
    // A re-verification B started gets as far as A's nonce.
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let s = a.reverify_view(&b.id()).unwrap().session;
    a.reverify_respond(&b.id(), &s, true).unwrap();
    let out = marker(&a, &b);
    assert!(out.is_some(), "the nonce is out");
    a.reverify.markers_retry_at = None;
    a.reverify_tick().unwrap();
    assert!(!a.reverify.markers_unread);
    assert_eq!(marker(&a, &b), out);
    assert!(record(dir.path(), &b).safety_code_verified);
    assert_eq!(a.reverify_view(&b.id()).unwrap().session, s);
    assert!(b.queued(&a, kind::VERIFY_RESULT).is_empty());
}

/// A marker of a session cut short before the start, removed or replaced
/// by this process before the markers could be read: the pair is flagged
/// when its marker is first touched, so the read made again (which no
/// longer finds the marker) does not take the flag away. By a request of
/// the peer's, and by this user starting a re-verification.
#[test]
fn a_marker_touched_before_the_markers_are_read_still_flags_its_pair() {
    for by_peer in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        a.store
            .set_meta(
                &format!("{NONCE_OUT}{}", b.id()),
                "019a9b00-0000-7000-8000-000000000002",
            )
            .unwrap();
        a.store.fail_one_meta_read(NONCE_OUT, 0);
        assert!(a.recover_reverify().is_err());
        // A step of a new session with the pair: its marker goes.
        if by_peer {
            let mut r = b_engine(&a, &b);
            b_starts(&mut a, &mut b, &mut r, 1);
        } else {
            a.reverify_start(&b.id()).unwrap();
        }
        assert_eq!(marker(&a, &b), None, "{by_peer}");
        // The markers are read: nothing names the pair any more.
        a.reverify.markers_retry_at = None;
        a.reverify_tick().unwrap();
        assert!(!a.reverify.markers_unread);
        assert!(a.reverify_unrecorded(&b.id()), "{by_peer}");
        assert!(
            send(&mut a, &b.id()).contains("is not verified"),
            "{by_peer}"
        );
        // And at the next start too.
        drop(a);
        let mut a = Requester::open(dir.path()).unwrap();
        assert!(
            send(&mut a, &b.id()).contains("is not verified"),
            "{by_peer}"
        );
    }
}

/// A read that fails again takes nothing back from a pair re-verified in
/// this process since the first: in what is enforced and in what is shown.
#[test]
fn a_second_failed_read_keeps_a_pair_verified_since_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    a.store.fail_one_meta_read(NONCE_OUT, 0);
    assert!(a.recover_reverify().is_err());
    a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    let s = a.reverify_view(&b.id()).unwrap().session;
    a.reverify_decide(&b.id(), &s, true).unwrap();
    let standing = |a: &Requester| {
        let all = super::super::peers::peer_standings(&a.dir, &a.store).unwrap();
        all.by_device.get(&b.id()).copied()
    };
    let paired = Some(super::super::peers::PeerStanding::Paired);
    assert_eq!(standing(&a), paired);
    a.reverify.markers_retry_at = None;
    a.store.fail_one_meta_read(NONCE_OUT, 0);
    a.reverify_tick().unwrap();
    assert!(a.reverify.markers_unread);
    assert!(!a.reverify_unrecorded(&b.id()));
    assert_eq!(standing(&a), paired, "what is shown matches");
    assert!(send(&mut a, &b.id()).contains("no grant"));
}

/// A marker for a pair this process holds whose file is gone: nothing
/// could be recorded, so the pair counts as flagged and the marker stays.
#[test]
fn a_marker_for_a_pair_whose_file_is_gone_flags_it() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    a.store
        .set_meta(
            &format!("{NONCE_OUT}{}", b.id()),
            "019a9b00-0000-7000-8000-000000000002",
        )
        .unwrap();
    DataDir::new(dir.path()).remove_peer(&b.id()).unwrap();
    assert!(a.knows(&b.id()));
    a.recover_reverify().unwrap();
    assert!(a.reverify_unrecorded(&b.id()));
    assert!(send(&mut a, &b.id()).contains("is not verified"));
    assert!(marker(&a, &b).is_some());
}

/// Two interrupted sessions whose pins can't be read when they are
/// recovered: both pairs count as flagged (in memory and apart from their
/// files), their markers stay, and once the pins read again the flag is
/// written to them as they load.
#[test]
fn recovery_flags_every_pair_even_when_their_pins_cant_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let c = B::new();
    super::super::peers::tests::pin(dir.path(), &c);
    let b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut good = Vec::new();
    for (n, d) in [&b, &c].into_iter().enumerate() {
        a.store
            .set_meta(
                &format!("{NONCE_OUT}{}", d.id()),
                &format!("019a9b00-0000-7000-8000-00000000000{n}"),
            )
            .unwrap();
        let path = super::super::peers::tests::pin_path(dir.path(), &d.id());
        good.push((path.clone(), std::fs::read(&path).unwrap()));
        std::fs::write(&path, b"not a pin").unwrap();
    }
    a.recover_reverify().unwrap();
    for d in [&b, &c] {
        assert!(!a.peers[&d.id()].safety_code_verified, "flagged in memory");
        assert!(a.reverify_unrecorded(&d.id()));
        assert!(marker(&a, d).is_some(), "tried again at the next start");
    }
    // Readable again, as they were (verified): flagged as they load.
    for (path, bytes) in &good {
        std::fs::write(path, bytes).unwrap();
    }
    a.reload_peers().unwrap();
    for d in [&b, &c] {
        assert!(!a.peers[&d.id()].safety_code_verified);
        assert!(!record(dir.path(), d).safety_code_verified, "on the pin");
        assert!(!a.reverify_unrecorded(&d.id()));
    }
    assert!(send(&mut a, &b.id()).contains("not verified"));
}

/// The answer binds to the request shown: a request that replaced it
/// needs its own answer.
#[test]
fn an_answer_binds_to_the_request_shown() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let shown = a.reverify_view(&b.id()).unwrap().session;
    // B starts over before A's user answered: the prompt is replaced.
    let mut r2 = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r2, 2);
    assert!(a.reverify_respond(&b.id(), &shown, true).is_err());
    assert!(b.queued(&a, kind::VERIFY_NONCE).is_empty());
    let now_shown = a.reverify_view(&b.id()).unwrap().session;
    assert_ne!(now_shown, shown);
    a.reverify_respond(&b.id(), &now_shown, true).unwrap();
    assert_eq!(b.queued(&a, kind::VERIFY_NONCE).len(), 1);
}

/// A damaged count is set aside: nothing is shown for a day (requests are
/// answered `rate_limited`), and the damaged file is kept for a look.
#[test]
fn a_damaged_count_presents_nothing_for_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    std::fs::write(dir.path().join("reverify.json"), "not json").unwrap();
    for n in 1..=2u8 {
        let mut r = b_engine(&a, &b);
        b_starts(&mut a, &mut b, &mut r, n);
        assert!(a.reverify_view(&b.id()).is_none(), "not shown");
    }
    assert!(b.queued(&a, kind::VERIFY_RESULT).iter().all(|(_, o)| {
        VerifyResult::from_body(&o.payload.body).unwrap().result == VerifyOutcome::RateLimited
    }));
    let dd = DataDir::new(dir.path());
    assert_eq!(dd.damaged_files().len(), 1);
    // The block is on disk: a restart keeps it.
    drop(a);
    assert!(!dd.load_presented(now()).unwrap().allows(&b.id(), now()));
}

/// `envelope.unknown_type` ends this device's request only when it refers
/// to that request.
#[test]
fn unknown_type_ends_only_the_request_it_refers_to() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    a.reverify_start(&b.id()).unwrap();
    let (request_id, _) = b.queued(&a, kind::VERIFY_REQUEST).pop().unwrap();
    let other = b.envelope(
        &a,
        "envelope.error",
        json!({"ref": "019a9b00-0000-7000-8000-0000000000ff", "code": "envelope.unknown_type"}),
    );
    a.receive(&other).unwrap();
    assert_eq!(
        a.reverify_view(&b.id()).unwrap().stage,
        ReverifyStage::WaitingForPeer
    );
    let this = b.envelope(
        &a,
        "envelope.error",
        json!({"ref": request_id, "code": "envelope.unknown_type"}),
    );
    a.receive(&this).unwrap();
    assert!(matches!(
        &a.reverify_view(&b.id()).unwrap().stage,
        ReverifyStage::Done { outcome, .. } if outcome == "unsupported"
    ));
    assert_eq!(a.reverify_view(&b.id()).unwrap().expires_at, None);
}

/// The view's `expires_at`, as a time.
fn expiry(v: &ReverifyView) -> Option<batonly_core::types::Timestamp> {
    v.expires_at
        .as_deref()
        .map(|t| t.parse().expect("RFC 3339"))
}

/// The moment the clock (`reverify_tick`) ends the session with `b` at.
fn enforced(a: &Requester, b: &B) -> Option<batonly_core::types::Timestamp> {
    a.reverify.engines.get(&b.id())?.next_deadline()
}

/// `secs` after some moment between `from` and now.
fn within(
    due: Option<batonly_core::types::Timestamp>,
    from: batonly_core::types::Timestamp,
    secs: i64,
) -> bool {
    due.is_some_and(|d| d >= from.plus_seconds(secs) && d <= now().plus_seconds(secs))
}

/// The initiator's `expires_at` is the deadline the session's clock
/// enforces: 15 minutes from the request while the other user is asked,
/// then 15 minutes from when the words appear; none once it has ended.
#[test]
fn expires_at_is_the_enforced_deadline_for_the_initiator() {
    use batonly_core::pairing::reverify::PROMPT_TIMEOUT_SECS;
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let started = now();
    let v = a.reverify_start(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::WaitingForPeer);
    let asked = expiry(&v);
    assert!(within(asked, started, PROMPT_TIMEOUT_SECS), "{asked:?}");
    assert_eq!(asked, enforced(&a, &b));
    // As the UI gets it: RFC 3339, UTC.
    let json = serde_json::to_value(&v).unwrap();
    assert!(json["expires_at"].as_str().unwrap().ends_with('Z'));

    // The words appear later: their 15 minutes start then.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let shown = now();
    b_answers(&mut a, &mut b, true);
    let v = a.reverify_view(&b.id()).unwrap();
    assert!(matches!(v.stage, ReverifyStage::Compare { .. }));
    let answer = expiry(&v);
    assert!(within(answer, shown, PROMPT_TIMEOUT_SECS), "{answer:?}");
    assert!(answer > asked, "counted from the words, not the request");
    assert_eq!(answer, enforced(&a, &b));

    let done = a.reverify_decide(&b.id(), &v.session, true).unwrap();
    assert!(matches!(done.stage, ReverifyStage::Done { .. }));
    assert_eq!(done.expires_at, None);
    assert_eq!(enforced(&a, &b), None);
    assert!(
        serde_json::to_value(&done)
            .unwrap()
            .get("expires_at")
            .is_none()
    );
}

/// The responder's `expires_at`: 15 minutes for the prompt, 15 minutes
/// from the accept until the relay takes this device's nonce, then the 2
/// minutes the reveal has, then 15 minutes from when the words appear.
/// The relay taking the nonce is a change the app is told about.
#[test]
fn expires_at_is_the_enforced_deadline_for_the_responder() {
    use batonly_core::pairing::REVEAL_TIMEOUT_SECS;
    use batonly_core::pairing::reverify::PROMPT_TIMEOUT_SECS;
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    let asked = now();
    b_starts(&mut a, &mut b, &mut r, 1);
    let v = a.reverify_view(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::Prompt);
    assert!(within(expiry(&v), asked, PROMPT_TIMEOUT_SECS));
    assert_eq!(expiry(&v), enforced(&a, &b));

    // Accepted: the nonce is queued, not yet with the relay.
    let accepted = now();
    let v = a.reverify_respond(&b.id(), &v.session, true).unwrap();
    assert_eq!(v.stage, ReverifyStage::WaitingForReveal);
    assert!(within(expiry(&v), accepted, PROMPT_TIMEOUT_SECS));
    assert_eq!(expiry(&v), enforced(&a, &b));

    // The relay takes the nonce: the reveal has 2 minutes from now.
    let (_, n) = b.queued(&a, kind::VERIFY_NONCE).pop().expect("the nonce");
    let revision = a.reverify_revision();
    let pushed = now();
    relay_accepts(&mut a, &b);
    let v = a.reverify_view(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::WaitingForReveal);
    assert!(
        within(expiry(&v), pushed, REVEAL_TIMEOUT_SECS),
        "{:?}",
        v.expires_at
    );
    assert_eq!(expiry(&v), enforced(&a, &b));
    assert_ne!(a.reverify_revision(), revision, "published again");

    // The reveal opens the commitment: 15 minutes to answer the words.
    let reveal = r
        .handle(
            kind::VERIFY_NONCE,
            &n.payload.body,
            now(),
            &mut PresentedLog::default(),
        )
        .unwrap();
    let shown = now();
    to_a(&mut a, &mut b, &reveal);
    let v = a.reverify_view(&b.id()).unwrap();
    assert!(matches!(v.stage, ReverifyStage::Compare { .. }));
    assert!(within(expiry(&v), shown, PROMPT_TIMEOUT_SECS));
    assert_eq!(expiry(&v), enforced(&a, &b));

    // Cancelled at the words: ended, nothing left to run out.
    a.reverify_cancel(&b.id()).unwrap();
    let v = a.reverify_view(&b.id()).unwrap();
    assert!(matches!(v.stage, ReverifyStage::Done { .. }));
    assert_eq!(v.expires_at, None);
}

/// B's `pair.verify.result: match` for A's `session`, delivered to A.
fn b_says_match(a: &mut Requester, b: &mut B, session: &str) {
    let env = b.envelope(
        a,
        kind::VERIFY_RESULT,
        json!({"session": session, "result": "match"}),
    );
    a.receive(&env).unwrap();
}

fn done(v: &ReverifyView) -> (&str, bool, bool) {
    match &v.stage {
        ReverifyStage::Done {
            outcome,
            by_peer,
            flagged,
            ..
        } => (outcome.as_str(), *by_peer, *flagged),
        other => panic!("not ended: {other:?}"),
    }
}

/// The other device answering `match` before this one has shown its words
/// verifies nothing: the session ends as `out_of_order`, the record stays
/// as it was (here: verified with the old code), and no words follow.
#[test]
fn a_match_from_the_peer_before_the_words_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let dd = DataDir::new(dir.path());
    let mut s = dd.load_peer(&b.id()).unwrap().unwrap();
    s.record.safety_code_version = 1;
    dd.save_peer(&s).unwrap();
    a.reload_peers().unwrap();
    let before = record(dir.path(), &b);

    // A asked; B answers `match` at once, with no nonce.
    let v = a.reverify_start(&b.id()).unwrap();
    b_says_match(&mut a, &mut b, &v.session);
    let v = a.reverify_view(&b.id()).unwrap();
    assert_eq!(done(&v), ("out_of_order", false, false));
    assert_eq!(v.expires_at, None);
    assert_eq!(v.peer_warning, None);
    assert_eq!(record(dir.path(), &b), before);
    assert_eq!(peer_views(dir.path(), &a.store)[0].code_version, 1);
    assert!(
        b.queued(&a, kind::VERIFY_RESULT).is_empty(),
        "nothing is answered"
    );

    // A's reveal is queued but the relay has not taken it: the same, and
    // the relay taking it afterwards shows no words.
    let v = a.reverify_start(&b.id()).unwrap();
    let mut p = b_engine(&a, &b);
    let (_, req) = b.queued(&a, kind::VERIFY_REQUEST).pop().unwrap();
    let mut log = PresentedLog::default();
    p.handle(kind::VERIFY_REQUEST, &req.payload.body, now(), &mut log)
        .unwrap();
    let session: Uuid7 = v.session.parse().unwrap();
    let n = p.accept_prompt(&session, now()).unwrap();
    to_a(&mut a, &mut b, &n);
    assert_eq!(b.queued(&a, kind::VERIFY_REVEAL).len(), 1);
    b_says_match(&mut a, &mut b, &v.session);
    assert_eq!(
        done(&a.reverify_view(&b.id()).unwrap()),
        ("out_of_order", false, false)
    );
    relay_accepts(&mut a, &b);
    assert_eq!(
        done(&a.reverify_view(&b.id()).unwrap()),
        ("out_of_order", false, false)
    );
    assert_eq!(record(dir.path(), &b), before);

    // B asked and says `match` while A's user is still being asked: the
    // prompt ends where it is shown, and can no longer be answered.
    dismiss(&mut a, &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 7);
    let v = a.reverify_view(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::Prompt);
    b_says_match(&mut a, &mut b, &v.session);
    let ended = a.reverify_view(&b.id()).unwrap();
    assert_eq!(ended.session, v.session);
    assert_eq!(done(&ended), ("out_of_order", false, false));
    assert_eq!(ended.expires_at, None);
    assert!(a.reverify_respond(&b.id(), &v.session, true).is_err());
    assert!(b.queued(&a, kind::VERIFY_NONCE).is_empty());
    assert_eq!(record(dir.path(), &b), before);

    // A failed check B reports at the prompt: ended with B's warning, in
    // place of the prompt. B taking its request back: the prompt goes.
    dismiss(&mut a, &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 8);
    let v = a.reverify_view(&b.id()).unwrap();
    b_reports(&mut a, &mut b, &v.session, "mismatch");
    let ended = a.reverify_view(&b.id()).unwrap();
    assert_eq!(done(&ended), ("mismatch", true, false));
    assert!(ended.peer_warning.is_some());
    assert_eq!(record(dir.path(), &b), before);
    dismiss(&mut a, &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 9);
    let v = a.reverify_view(&b.id()).unwrap();
    b_reports(&mut a, &mut b, &v.session, "cancelled");
    assert_eq!(a.reverify_view(&b.id()), None);
}

/// After this device's own user tapped *Match*, the other device's
/// `match` is what it normally is: its report, changing nothing.
#[test]
fn a_match_from_the_peer_after_this_users_match_is_normal() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let v = a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    // While the words are up, B's `match` ends nothing.
    b_says_match(&mut a, &mut b, &v.session);
    let shown = a.reverify_view(&b.id()).unwrap();
    assert!(matches!(shown.stage, ReverifyStage::Compare { .. }));
    let ended = a.reverify_decide(&b.id(), &v.session, true).unwrap();
    assert_eq!(done(&ended), ("match", false, false));
    let verified = record(dir.path(), &b);
    assert!(verified.safety_code_verified);
    assert_eq!(verified.safety_code_version, 2);
    b_says_match(&mut a, &mut b, &v.session);
    let after = a.reverify_view(&b.id()).unwrap();
    assert_eq!(done(&after), ("match", false, false));
    assert_eq!(after.peer_warning, None);
    assert_eq!(record(dir.path(), &b), verified);
}

/// A flagged pair stays flagged when the other device answers `match`
/// before anything was compared: nothing new can be sent to it.
#[test]
fn a_match_from_the_peer_leaves_a_flagged_pair_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let dd = DataDir::new(dir.path());
    let mut s = dd.load_peer(&b.id()).unwrap().unwrap();
    s.record.safety_code_verified = false;
    dd.save_peer(&s).unwrap();
    a.reload_peers().unwrap();
    let before = record(dir.path(), &b);

    let v = a.reverify_start(&b.id()).unwrap();
    b_says_match(&mut a, &mut b, &v.session);
    assert_eq!(
        done(&a.reverify_view(&b.id()).unwrap()),
        ("out_of_order", false, false)
    );
    assert_eq!(record(dir.path(), &b), before);
    assert_eq!(
        peer_views(dir.path(), &a.store)[0].status,
        PeerStatus::Unverified
    );
    assert!(send(&mut a, &b.id()).contains("not verified"));
}

/// A result this build doesn't know is the other device's own text: the
/// view calls it `other`, whatever it says.
#[test]
fn an_unknown_result_from_the_peer_is_shown_as_other() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let before = record(dir.path(), &b);
    for sent in ["Match", "verified", "out_of_order"] {
        dismiss(&mut a, &b);
        let v = a.reverify_start(&b.id()).unwrap();
        let env = b.envelope(
            &a,
            kind::VERIFY_RESULT,
            json!({"session": v.session, "result": sent}),
        );
        a.receive(&env).unwrap();
        assert_eq!(
            done(&a.reverify_view(&b.id()).unwrap()),
            ("other", true, false),
            "{sent}"
        );
    }
    assert_eq!(record(dir.path(), &b), before);
}

/// Dismiss whatever finished re-verification with `b` is shown.
fn dismiss(a: &mut Requester, b: &B) {
    if let Some(v) = a.reverify_view(&b.id()) {
        a.reverify_dismiss_session(&b.id(), &v.session).unwrap();
    }
}

fn refusal<T: std::fmt::Debug>(r: std::result::Result<T, ReverifyRefused>) -> &'static str {
    r.expect_err("refused").code().expect("a code")
}

/// Cancel and dismiss act on the session named and on no other: a stale
/// session ID does nothing and says so, a running session can't be
/// dismissed, an ended one can't be cancelled.
#[test]
fn cancel_and_dismiss_act_only_on_the_session_named() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let peer = b.id();
    let stale = "019a9b00-0000-7000-8000-0000000000aa";
    // No session at all.
    assert_eq!(
        refusal(a.reverify_cancel_session(&peer, stale)),
        "reverify_session_mismatch"
    );
    assert_eq!(
        refusal(a.reverify_dismiss_session(&peer, stale)),
        "reverify_session_mismatch"
    );

    let first = a.reverify_start(&peer).unwrap();
    let snapshot = |a: &Requester, b: &B| {
        (
            a.reverify_view(&b.id()),
            a.reverify_revision(),
            b.queued(a, kind::VERIFY_RESULT).len(),
        )
    };
    let before = snapshot(&a, &b);
    // A stale session ID: nothing is cancelled, sent or republished.
    assert_eq!(
        refusal(a.reverify_cancel_session(&peer, stale)),
        "reverify_session_mismatch"
    );
    // A running session can't be dismissed.
    assert_eq!(
        refusal(a.reverify_dismiss_session(&peer, &first.session)),
        "reverify_running"
    );
    assert_eq!(snapshot(&a, &b), before);
    assert_eq!(
        before.0.as_ref().unwrap().stage,
        ReverifyStage::WaitingForPeer
    );

    // The session shown: cancelled, and the other device told.
    a.reverify_cancel_session(&peer, &first.session).unwrap();
    assert_eq!(
        done(&a.reverify_view(&peer).unwrap()),
        ("cancelled", false, false)
    );
    assert_eq!(b.queued(&a, kind::VERIFY_RESULT).len(), 1);
    // It has ended: a second cancel says so and sends nothing more.
    assert_eq!(
        refusal(a.reverify_cancel_session(&peer, &first.session)),
        "reverify_not_running"
    );
    assert_eq!(b.queued(&a, kind::VERIFY_RESULT).len(), 1);
    assert_eq!(
        refusal(a.reverify_dismiss_session(&peer, stale)),
        "reverify_session_mismatch"
    );

    // A new session took its place: the old ID touches nothing.
    let second = a.reverify_start(&peer).unwrap();
    assert_ne!(second.session, first.session);
    let before = snapshot(&a, &b);
    assert_eq!(
        refusal(a.reverify_cancel_session(&peer, &first.session)),
        "reverify_session_mismatch"
    );
    assert_eq!(
        refusal(a.reverify_dismiss_session(&peer, &first.session)),
        "reverify_session_mismatch"
    );
    assert_eq!(snapshot(&a, &b), before);
    assert_eq!(second.stage, ReverifyStage::WaitingForPeer);

    // Ended, then dismissed by its own ID, once.
    a.reverify_cancel_session(&peer, &second.session).unwrap();
    a.reverify_dismiss_session(&peer, &second.session).unwrap();
    assert_eq!(a.reverify_view(&peer), None);
    assert_eq!(
        refusal(a.reverify_dismiss_session(&peer, &second.session)),
        "reverify_session_mismatch"
    );
}

/// The other device's request was replaced by a newer one while the user
/// looked at the first: cancelling the one shown does not decline the
/// newer one.
#[test]
fn cancelling_a_replaced_request_leaves_the_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let shown = a.reverify_view(&b.id()).unwrap();
    assert_eq!(shown.stage, ReverifyStage::Prompt);
    // B asks again: the new request takes the first one's place.
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 2);
    let newer = a.reverify_view(&b.id()).unwrap();
    assert_eq!(newer.stage, ReverifyStage::Prompt);
    assert_ne!(newer.session, shown.session);

    assert_eq!(
        refusal(a.reverify_cancel_session(&b.id(), &shown.session)),
        "reverify_session_mismatch"
    );
    assert_eq!(a.reverify_view(&b.id()), Some(newer.clone()));
    assert!(
        b.queued(&a, kind::VERIFY_RESULT).is_empty(),
        "nothing declined"
    );
    // Its own ID declines it.
    a.reverify_cancel_session(&b.id(), &newer.session).unwrap();
    assert_eq!(
        done(&a.reverify_view(&b.id()).unwrap()),
        ("declined", false, false)
    );
}

/// B's `pair.verify.result` `result` for `session`, delivered to A.
fn b_reports(a: &mut Requester, b: &mut B, session: &str, result: &str) {
    let env = b.envelope(
        a,
        kind::VERIFY_RESULT,
        json!({"session": session, "result": result}),
    );
    a.receive(&env).unwrap();
}

/// The other device's *Doesn't match* that arrives after this user
/// dismissed the finished re-verification is not lost: the finished view
/// comes back with the warning, and the app is told. As always, the other
/// device's report changes nothing in this device's record; a late
/// `match` shows nothing and verifies nothing.
#[test]
fn a_late_report_of_a_failed_check_is_shown_after_a_dismiss() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let v = a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    let ended = a.reverify_decide(&b.id(), &v.session, true).unwrap();
    assert_eq!(done(&ended), ("match", false, false));
    let verified = record(dir.path(), &b);
    a.reverify_dismiss_session(&b.id(), &v.session).unwrap();
    assert_eq!(a.reverify_view(&b.id()), None);

    // B's user taps Doesn't match after that.
    let revision = a.reverify_revision();
    b_reports(&mut a, &mut b, &v.session, "mismatch");
    let back = a.reverify_view(&b.id()).expect("shown again");
    assert_eq!(back.session, v.session);
    assert_eq!(done(&back), ("match", false, false));
    assert!(
        back.peer_warning
            .as_deref()
            .is_some_and(|w| w.contains("You confirmed the six words on this computer.")),
        "{back:?}"
    );
    assert_ne!(a.reverify_revision(), revision, "the app is told");
    // The other device's report never changes this device's record.
    assert_eq!(record(dir.path(), &b), verified);

    // Seen and dismissed: the same report again doesn't bring it back.
    a.reverify_dismiss_session(&b.id(), &v.session).unwrap();
    b_reports(&mut a, &mut b, &v.session, "mismatch");
    assert_eq!(a.reverify_view(&b.id()), None);

    // This user said the words don't match and dismissed; the other
    // device's late `match` shows nothing and clears nothing.
    let v = a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    let ended = a.reverify_decide(&b.id(), &v.session, false).unwrap();
    assert_eq!(done(&ended), ("mismatch", false, true));
    a.reverify_dismiss_session(&b.id(), &v.session).unwrap();
    let flagged = record(dir.path(), &b);
    assert!(!flagged.safety_code_verified);
    b_reports(&mut a, &mut b, &v.session, "match");
    assert_eq!(a.reverify_view(&b.id()), None);
    assert_eq!(record(dir.path(), &b), flagged);
}

/// Only the most recent session with a device can come back. Once a
/// newer one has started, a late report for the older one is logged and
/// shows nothing, on the newer view or after it: an older "match" never
/// reappears over a pair the newer session flagged, nor an older flag
/// over a pair the newer session verified.
#[test]
fn a_late_report_never_brings_back_a_superseded_outcome() {
    for older_matched in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        // X: ended by this user's answer, then dismissed or left up.
        let x = a.reverify_start(&b.id()).unwrap();
        b_answers(&mut a, &mut b, true);
        a.reverify_decide(&b.id(), &x.session, older_matched)
            .unwrap();
        if older_matched {
            a.reverify_dismiss_session(&b.id(), &x.session).unwrap();
        }
        // Y: a newer session, while it runs...
        let y = a.reverify_start(&b.id()).unwrap();
        b_reports(&mut a, &mut b, &x.session, "mismatch");
        let shown = a.reverify_view(&b.id()).unwrap();
        assert_eq!(shown.session, y.session);
        assert_eq!(shown.peer_warning, None, "not on the newer session");
        // ...and once it has ended the other way.
        b_answers(&mut a, &mut b, true);
        let ended = a
            .reverify_decide(&b.id(), &y.session, !older_matched)
            .unwrap();
        assert_eq!(ended.peer_warning, None);
        let now_verified = record(dir.path(), &b).safety_code_verified;
        assert_eq!(now_verified, !older_matched);
        b_reports(&mut a, &mut b, &x.session, "mismatch");
        assert_eq!(a.reverify_view(&b.id()), Some(ended.clone()));
        // Y dismissed: X does not come back, now or for a later report.
        a.reverify_dismiss_session(&b.id(), &y.session).unwrap();
        assert_eq!(a.reverify_view(&b.id()), None, "{older_matched}");
        b_reports(&mut a, &mut b, &x.session, "mismatch");
        assert_eq!(a.reverify_view(&b.id()), None, "{older_matched}");
        assert_eq!(
            record(dir.path(), &b).safety_code_verified,
            now_verified,
            "the report changes no record"
        );
    }
}

/// A view that comes back must still say what the record says: a
/// dismissed "match" does not reappear once the pair is no longer
/// verified.
#[test]
fn a_view_that_contradicts_the_record_does_not_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let v = a.reverify_start(&b.id()).unwrap();
    b_answers(&mut a, &mut b, true);
    a.reverify_decide(&b.id(), &v.session, true).unwrap();
    a.reverify_dismiss_session(&b.id(), &v.session).unwrap();
    // The pair is flagged by something else meanwhile.
    let dd = DataDir::new(dir.path());
    let mut s = dd.load_peer(&b.id()).unwrap().unwrap();
    s.record.safety_code_verified = false;
    dd.save_peer(&s).unwrap();
    a.reload_peers().unwrap();
    b_reports(&mut a, &mut b, &v.session, "mismatch");
    assert_eq!(a.reverify_view(&b.id()), None);
}

const MINUTE_MS: i64 = 60_000;

/// An Accept that comes after the prompt's deadline, with no clock run in
/// between (the app was offline): no nonce is sent, nothing is flagged
/// now or later, and the session ends as `timeout`.
#[test]
fn an_accept_after_the_prompts_deadline_sends_no_nonce() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let before = record(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let v = a.reverify_view(&b.id()).unwrap();
    assert_eq!(v.stage, ReverifyStage::Prompt);
    let due = expiry(&v).unwrap();

    super::super::tests::advance_clock(15 * MINUTE_MS + 1);
    assert!(now() >= due, "past what the user was shown");
    let ended = a.reverify_respond(&b.id(), &v.session, true).unwrap();
    assert_eq!(done(&ended), ("timeout", false, false));
    assert_eq!(ended.expires_at, None);
    assert!(b.queued(&a, kind::VERIFY_NONCE).is_empty(), "no nonce");
    assert!(
        a.store.meta_prefixed(NONCE_OUT).unwrap().is_empty(),
        "nothing to flag after a restart"
    );
    // The clock and a restart find nothing to end: the pair is as it was.
    a.reverify_tick().unwrap();
    drop(a);
    let a = Requester::open(dir.path()).unwrap();
    assert_eq!(record(dir.path(), &b), before);
    assert_eq!(a.reverify_view(&b.id()), None);
}

/// A Match or Doesn't match that comes after the deadline shown for the
/// words changes nothing: the session ends as `timeout`.
#[test]
fn an_answer_after_the_words_deadline_changes_nothing() {
    for matched in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let dd = DataDir::new(dir.path());
        let mut s = dd.load_peer(&b.id()).unwrap().unwrap();
        s.record.safety_code_version = 1;
        dd.save_peer(&s).unwrap();
        a.reload_peers().unwrap();
        let before = record(dir.path(), &b);

        let v = a.reverify_start(&b.id()).unwrap();
        b_answers(&mut a, &mut b, true);
        let shown = a.reverify_view(&b.id()).unwrap();
        let due = expiry(&shown).unwrap();
        super::super::tests::advance_clock(15 * MINUTE_MS + 1);
        assert!(now() >= due);
        let ended = a.reverify_decide(&b.id(), &v.session, matched).unwrap();
        assert_eq!(done(&ended), ("timeout", false, false), "{matched}");
        assert_eq!(record(dir.path(), &b), before, "{matched}");
        // Back in time for the next round of the loop.
        super::super::tests::advance_clock(-(15 * MINUTE_MS + 1));
    }
}

/// The other device picks the ID of the sessions it starts. Using the ID
/// of a session that ended here again presents nothing, so an answer or a
/// cancel kept for the old session finds nothing under it.
#[test]
fn a_request_that_reuses_an_ended_sessions_id_is_not_presented() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let v = a.reverify_view(&b.id()).unwrap();
    a.reverify_respond(&b.id(), &v.session, false).unwrap();
    assert_eq!(
        done(&a.reverify_view(&b.id()).unwrap()),
        ("declined", false, false)
    );
    let presented = |dir: &std::path::Path, b: &B| {
        DataDir::new(dir)
            .load_presented(now())
            .unwrap()
            .count(&b.id(), now())
    };
    assert_eq!(presented(dir.path(), &b), 1);
    let ended = a.reverify_view(&b.id());

    // The same ID again, as a new request.
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    assert_eq!(a.reverify_view(&b.id()), ended, "no new prompt");
    assert_eq!(presented(dir.path(), &b), 1, "not counted");
    assert!(a.reverify_respond(&b.id(), &v.session, true).is_err());
    assert!(b.queued(&a, kind::VERIFY_NONCE).is_empty());
    assert_eq!(
        refusal(a.reverify_cancel_session(&b.id(), &v.session)),
        "reverify_not_running"
    );
}

/// The "needs to update" sentence is this device's own conclusion (the
/// other device doesn't know the request). A result whose text says
/// `unsupported` is an unknown result like any other.
#[test]
fn a_result_that_says_unsupported_is_not_worded_as_an_update() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let v = a.reverify_start(&b.id()).unwrap();
    b_reports(&mut a, &mut b, &v.session, "unsupported");
    let ended = a.reverify_view(&b.id()).unwrap();
    assert_eq!(done(&ended), ("other", true, false));
    let ReverifyStage::Done { message, .. } = &ended.stage else {
        unreachable!()
    };
    assert!(!message.contains("update"), "{message}");
}

/// A device whose pinned encryption key can't be used is not re-verified
/// from here (the request could not be sealed to it): refused before a
/// session starts, with nothing shown and nothing queued.
#[test]
fn reverifying_a_device_with_an_unusable_key_is_refused_before_anything_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let b = B::with_enc_pk(&[0; 32]);
    let mut a = a_paired_with(dir.path(), &b);
    let revision = a.reverify_revision();
    let why = a.reverify_start(&b.id()).unwrap_err().to_string();
    assert!(why.contains("encryption key can't be used"), "{why}");
    assert!(a.reverify_view(&b.id()).is_none());
    assert!(a.reverify_views().is_empty());
    assert_eq!(a.reverify_revision(), revision);
    assert!(a.reverify.engines.is_empty(), "no session was started");
    assert!(a.store.outbox_pending().unwrap().is_empty());
    // The pair is as it was: not flagged unverified by a session that
    // never ran.
    assert!(
        DataDir::new(dir.path())
            .load_peer(&b.id())
            .unwrap()
            .unwrap()
            .record
            .safety_code_verified
    );
}

/// A re-verification request from a device whose pinned encryption key
/// can't be used is ignored before anything is shown: no prompt, no count
/// against the limit, no session, nothing queued, and the pair is not
/// flagged.
#[test]
fn a_request_from_a_device_with_an_unusable_key_shows_no_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::with_enc_pk(&[0; 32]);
    let mut a = a_paired_with(dir.path(), &b);
    let revision = a.reverify_revision();
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    assert!(a.reverify_view(&b.id()).is_none(), "no prompt");
    assert!(a.reverify_views().is_empty());
    assert_eq!(a.reverify_revision(), revision);
    assert!(a.reverify.engines.is_empty(), "no session");
    assert_eq!(
        DataDir::new(dir.path())
            .load_presented(now())
            .unwrap()
            .count(&b.id(), now()),
        0,
        "not counted"
    );
    assert_eq!(marker(&a, &b), None);
    assert!(a.store.outbox_pending().unwrap().is_empty());
    assert!(record(dir.path(), &b).safety_code_verified);
}

/// Answering a prompt of a device whose pinned encryption key can't be
/// used is refused before the session moves on: no nonce is noted as out
/// (a marker left behind would flag the pair at the next start), nothing
/// is queued, and the pair stays as it was.
#[test]
fn answering_a_device_with_an_unusable_key_is_refused_before_a_nonce_is_noted() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut r = b_engine(&a, &b);
    b_starts(&mut a, &mut b, &mut r, 1);
    let session = a.reverify_view(&b.id()).unwrap().session;
    // Its pin can no longer be sealed to (as an earlier build could
    // store it).
    a.peers.get_mut(&b.id()).unwrap().enc_key = B::with_enc_pk(&[0; 32]).enc.clone();
    for accept in [true, false] {
        let why = a
            .reverify_respond(&b.id(), &session, accept)
            .unwrap_err()
            .to_string();
        assert!(why.contains("encryption key can't be used"), "{why}");
        assert_eq!(marker(&a, &b), None, "no nonce noted as out");
        assert!(a.store.outbox_pending().unwrap().is_empty());
        assert_eq!(
            a.reverify_view(&b.id()).unwrap().stage,
            ReverifyStage::Prompt,
            "the session did not move on"
        );
    }
    // Reopened: no marker, so the pair is not flagged.
    drop(a);
    let _a = Requester::open(dir.path()).unwrap();
    assert!(record(dir.path(), &b).safety_code_verified);
}

/// #958 review (2): a re-check request from the peer that A's user has
/// not answered does not release a key held back from A's new ID; A's
/// user accepting it does.
#[test]
fn only_a_recheck_as_users_take_part_in_releases_a_held_key() {
    use crate::requester::peer_tests::rotate_to;
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut new = B::new();
    rotate_to(&mut a, &mut b, &new);
    let me = a.device_id();
    assert!(a.hold_allow(&new.id(), &me).unwrap());
    let allow = format!("requester/relay_allow/{}", new.id());
    let mut r = b_engine(&a, &new);
    b_starts(&mut a, &mut new, &mut r, 1);
    assert_eq!(
        a.reverify_view(&new.id()).unwrap().stage,
        ReverifyStage::Prompt
    );
    a.held_allow_released(None).unwrap();
    assert!(a.store.meta(&allow).unwrap().is_none(), "not on a prompt");
    let s = a.reverify_view(&new.id()).unwrap().session;
    a.reverify_respond(&new.id(), &s, true).unwrap();
    assert!(a.store.meta(&allow).unwrap().is_some(), "A's user accepted");
}

/// #958 review (3): a key allowed under A's new ID for a re-check that a
/// restart cut short is taken off again when A opens (and held again).
#[test]
fn a_restart_takes_back_a_key_released_for_a_recheck() {
    use crate::requester::peer_tests::rotate_to;
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let new = B::new();
    rotate_to(&mut a, &mut b, &new);
    let me = a.device_id();
    assert!(a.hold_allow(&new.id(), &me).unwrap());
    a.confirm_peer(&new.id()).unwrap();
    let (allow, remove) = (
        format!("requester/relay_allow/{}", new.id()),
        format!("requester/relay_remove/{}", new.id()),
    );
    assert!(a.store.meta(&allow).unwrap().is_some());
    drop(a);
    let a = Requester::open(dir.path()).unwrap();
    assert!(a.store.meta(&allow).unwrap().is_none());
    assert!(a.store.meta(&remove).unwrap().is_some(), "taken off again");
    assert_eq!(
        a.store
            .meta(&format!(
                "requester/own_rotation_allow_held/{}/{me}",
                new.id()
            ))
            .unwrap()
            .as_deref(),
        Some("held")
    );
}

/// #964 item 5: a re-check the peer started and A's user accepted, which
/// ends without a match (A's user cancels it): the key released for it
/// under A's new ID is taken off again and held for the next re-check.
#[test]
fn a_responder_recheck_ending_without_a_match_takes_the_key_back() {
    use crate::requester::peer_tests::rotate_to;
    let dir = tempfile::tempdir().unwrap();
    let mut b = B::new();
    let mut a = a_paired_with(dir.path(), &b);
    let mut new = B::new();
    rotate_to(&mut a, &mut b, &new);
    let me = a.device_id();
    assert!(a.hold_allow(&new.id(), &me).unwrap());
    let (allow, remove) = (
        format!("requester/relay_allow/{}", new.id()),
        format!("requester/relay_remove/{}", new.id()),
    );
    let held = format!("requester/own_rotation_allow_held/{}/{me}", new.id());
    a.held_allow_released(None).unwrap();
    assert!(a.store.meta(&allow).unwrap().is_none(), "held");
    let mut r = b_engine(&a, &new);
    b_starts(&mut a, &mut new, &mut r, 1);
    let s = a.reverify_view(&new.id()).unwrap().session;
    a.reverify_respond(&new.id(), &s, true).unwrap();
    assert!(a.store.meta(&allow).unwrap().is_some(), "released");
    assert_eq!(a.store.meta(&held).unwrap().as_deref(), Some("released"));
    a.reverify_cancel(&new.id()).unwrap();
    assert!(a.store.meta(&allow).unwrap().is_none());
    assert!(a.store.meta(&remove).unwrap().is_some(), "taken off again");
    assert_eq!(a.store.meta(&held).unwrap().as_deref(), Some("held"));
}
