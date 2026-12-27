//! C49 part 4b (Dee, 15 Dec): the owner always starts the six-word check,
//! so the owner's computer is the initiator. A failed or cut-off end of
//! such a check comes only from the friend's side, and never changes the
//! initiator's record: the owner's row stays as it was, with no pause, and
//! the connector writes no pause or notice for it (it pauses for its own
//! ends only, `daemon/reverify.rs`, and for the friend's "no").

use super::*;
use crate::crypto::DeviceKey;

fn t0() -> Timestamp {
    "2026-12-15T10:00:00Z".parse().unwrap()
}

fn session() -> Uuid7 {
    "019a9b00-0000-7000-8000-0000000000c4".parse().unwrap()
}

fn dev(n: u8) -> (DeviceId, KeyId) {
    (
        DeviceKey::from_seed(&[n; 32]).device_id(),
        KeyId::of(&[n; 32]),
    )
}

/// The owner's engine (`r`, the initiator) and the friend's (`p`).
fn pair() -> (Reverifier, Reverifier) {
    let ((a, ak), (b, bk)) = (dev(1), dev(2));
    (
        Reverifier::new(a.clone(), ak.clone(), b.clone(), bk.clone()),
        Reverifier::new(b, bk, a, ak),
    )
}

fn deliver(step: &Step, to: &mut Reverifier) -> Step {
    let mut out = Step::default();
    for o in &step.send {
        let s = to
            .handle(o.kind(), &o.to_body(), t0(), &mut PresentedLog::default())
            .unwrap_or_default();
        out.send.extend(s.send);
        out.notices.extend(s.notices);
        if s.record != RecordChange::None {
            out.record = s.record;
        }
    }
    out
}

fn ended(step: &Step) -> Option<(VerifyOutcome, bool)> {
    step.notices.iter().find_map(|n| match n {
        Notice::Ended {
            outcome, by_peer, ..
        } => Some((outcome.clone(), *by_peer)),
        _ => None,
    })
}

/// The friend's own cut-off (its user cancels after its nonce, before the
/// reveal) reaches the owner as the friend's end, with no record change.
#[test]
fn the_friends_cut_off_never_changes_the_owners_record() {
    let (mut r, mut p) = pair();
    let s = session();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p);
    let nonce = p.accept_prompt(&s, t0()).unwrap();
    p.nonce_pushed(&s, t0());
    // The friend gives up before the reveal: incomplete on its side (it
    // flags the owner there), told to the owner.
    let theirs = p.cancel(&s).unwrap();
    assert_eq!(theirs.record, RecordChange::Unverified);
    // The nonce reaches the owner late, after the friend's end: nothing.
    let _ = deliver(&nonce, &mut r);
    let ours = deliver(&theirs, &mut r);
    assert_eq!(ours.record, RecordChange::None);
    // The friend's end, never the owner's own.
    assert_eq!(ended(&ours), Some((VerifyOutcome::Incomplete, true)));
}

/// Every failed or cut-off result the friend's side can send, before or
/// after the owner's words showed: the owner's engine ends as the friend's
/// (`by_peer: true`) and leaves the record alone.
#[test]
fn a_failed_or_cut_off_result_from_the_friend_never_changes_the_owners_record() {
    for result in [VerifyOutcome::Incomplete, VerifyOutcome::BadCommitment] {
        for words_shown in [false, true] {
            let (mut r, mut p) = pair();
            let s = session();
            deliver(&r.start(s.clone(), t0()).unwrap(), &mut p);
            if words_shown {
                let nonce = p.accept_prompt(&s, t0()).unwrap();
                p.nonce_pushed(&s, t0());
                let reveal = deliver(&nonce, &mut r);
                assert!(
                    reveal.send.iter().any(|o| matches!(o, Outbound::Reveal(_))),
                    "the owner reveals"
                );
                let shown = r.reveal_pushed(&s, t0()).unwrap();
                assert!(
                    shown
                        .notices
                        .iter()
                        .any(|n| matches!(n, Notice::Words { .. })),
                    "the owner's words show"
                );
            }
            let body = VerifyResult {
                session: s.clone(),
                result: result.clone(),
            }
            .to_body();
            let out = r
                .handle(
                    kind::VERIFY_RESULT,
                    &body,
                    t0(),
                    &mut PresentedLog::default(),
                )
                .unwrap();
            assert_eq!(out.record, RecordChange::None, "{result:?} {words_shown}");
            assert_eq!(ended(&out), Some((result.clone(), true)), "{result:?}");
            assert!(r.is_idle());
        }
    }
}
