//! The re-verification state machine: both sides wired together, and every
//! rule of pairing.md § Re-verifying an existing pair.

#![allow(clippy::many_single_char_names, clippy::assert_is_empty)]

use super::*;
use crate::crypto::DeviceKey;
use crate::pairing::Role;

fn t0() -> Timestamp {
    "2026-11-19T10:00:00Z".parse().unwrap()
}

fn session(n: u8) -> Uuid7 {
    format!("019a9b00-0000-7000-8000-0000000000{n:02x}")
        .parse()
        .unwrap()
}

struct Dev {
    id: DeviceId,
    kid: KeyId,
}

fn dev(n: u8) -> Dev {
    Dev {
        id: DeviceKey::from_seed(&[n; 32]).device_id(),
        kid: KeyId::of(&[n; 32]),
    }
}

/// Two devices' views of each other.
fn pair(a: &Dev, b: &Dev) -> (Reverifier, Reverifier) {
    (
        Reverifier::new(a.id.clone(), a.kid.clone(), b.id.clone(), b.kid.clone()),
        Reverifier::new(b.id.clone(), b.kid.clone(), a.id.clone(), a.kid.clone()),
    )
}

/// Deliver every payload of `step` to `to`, collecting what it answers.
fn deliver(step: &Step, to: &mut Reverifier, now: Timestamp, log: &mut PresentedLog) -> Step {
    let mut out = Step::default();
    for o in &step.send {
        let s = to
            .handle(o.kind(), &o.to_body(), now, log)
            .unwrap_or_default();
        out.send.extend(s.send);
        out.notices.extend(s.notices);
        if s.record != RecordChange::None {
            out.record = s.record;
        }
    }
    out
}

fn words(step: &Step) -> Option<SafetyCode> {
    step.notices.iter().find_map(|n| match n {
        Notice::Words { code, .. } => Some(*code),
        _ => None,
    })
}

fn results(step: &Step) -> Vec<VerifyOutcome> {
    step.send
        .iter()
        .filter_map(|o| match o {
            Outbound::Result(r) => Some(r.result.clone()),
            _ => None,
        })
        .collect()
}

fn record(code: SafetyCode) -> PeerRecord {
    let k = DeviceKey::from_seed(&[9; 32]);
    PeerRecord {
        device_id: k.device_id(),
        name: None,
        enc_key: crate::crypto::EncKeyStatement::sign(&k, &[9; 32], t0()),
        relay: "wss://relay.batonly.ai/v1/ws".into(),
        versions: vec![1],
        features: vec![],
        paired_at: t0(),
        safety_code: code,
        safety_code_verified: true,
        safety_code_version: 1,
        safety_code_verified_at: None,
        role: Role::Joiner,
        own_device: false,
        joined_by_link: false,
    }
}

/// R starts, P's user accepts, R reveals, both show the same words and
/// match: both records become verified version 2.
#[test]
fn a_full_session_matches_on_both_sides() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let (mut rlog, mut plog) = (PresentedLog::default(), PresentedLog::default());
    let s = session(1);
    let req = r.start(s.clone(), t0()).unwrap();
    assert_eq!(req.send.len(), 1);
    let prompted = deliver(&req, &mut p, t0(), &mut plog);
    // Nothing is sent until P's user accepts.
    assert!(prompted.send.is_empty());
    assert_eq!(
        prompted.notices,
        vec![Notice::Prompt { session: s.clone() }]
    );
    assert_eq!(p.pending_prompt(), Some(&s));
    assert_eq!(plog.count(&a.id, t0()), 1);

    let nonce = p.accept_prompt(&s, t0()).unwrap();
    assert!(matches!(nonce.send[..], [Outbound::Nonce(_)]));
    assert_eq!(p.nonce_outstanding(), Some(&s));
    p.nonce_pushed(&s, t0());
    let reveal = deliver(&nonce, &mut r, t0(), &mut rlog);
    assert!(matches!(reveal.send[..], [Outbound::Reveal(_)]));
    // R shows nothing until the relay accepted the reveal push.
    assert_eq!(words(&reveal), None);
    let r_words = words(&r.reveal_pushed(&s, t0()).unwrap()).unwrap();
    let p_shown = deliver(&reveal, &mut p, t0(), &mut plog);
    let p_words = words(&p_shown).unwrap();
    assert_eq!(r_words, p_words);
    assert_eq!(p.nonce_outstanding(), None);

    let later = t0().plus_seconds(30);
    let r_done = r.decide(&s, true, later).unwrap();
    assert_eq!(results(&r_done), vec![VerifyOutcome::Match]);
    let mut rec = record(SafetyCode::from_hash(&[0; 64]));
    assert!(r_done.record.apply(&mut rec));
    assert_eq!(
        (
            rec.safety_code_verified,
            rec.safety_code_version,
            rec.safety_code_verified_at,
            rec.safety_code
        ),
        (true, 2, Some(later), r_words)
    );
    // P hears R's match as a report only: its record moves only with its
    // own user's answer.
    let heard = deliver(&r_done, &mut p, later, &mut plog);
    assert_eq!(heard.record, RecordChange::None);
    assert!(matches!(heard.notices[..], [Notice::PeerReported { .. }]));
    let p_done = p.decide(&s, true, later).unwrap();
    assert!(matches!(p_done.record, RecordChange::Verified { .. }));
    assert!(r.is_idle() && p.is_idle());
}

/// The code covers the whole transcript and both nonces: another session,
/// other kids or another nonce give other words.
#[test]
fn the_code_depends_on_both_nonces_and_the_transcript() {
    let (a, b) = (dev(1), dev(2));
    let t = |s: u8, kid: &KeyId| ReverifyTranscript {
        initiator: a.id.clone(),
        initiator_kid: kid.clone(),
        responder: b.id.clone(),
        responder_kid: b.kid.clone(),
        session: session(s),
    };
    let (nr, np) = (Nonce::from_bytes([1; 32]), Nonce::from_bytes([2; 32]));
    let base = SafetyCode::compute(&t(1, &a.kid).to_jcs(), &np, &nr);
    assert_ne!(base, SafetyCode::compute(&t(2, &a.kid).to_jcs(), &np, &nr));
    assert_ne!(base, SafetyCode::compute(&t(1, &b.kid).to_jcs(), &np, &nr));
    assert_ne!(
        base,
        SafetyCode::compute(&t(1, &a.kid).to_jcs(), &Nonce::from_bytes([3; 32]), &nr)
    );
    assert_ne!(
        base,
        SafetyCode::compute(&t(1, &a.kid).to_jcs(), &np, &Nonce::from_bytes([3; 32]))
    );
}

/// A reveal that does not open the commitment is a failed check on P: it
/// sends `bad_commitment`, shows no words and flags the pair.
#[test]
fn a_bad_reveal_flags_the_pair_on_the_responder() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let s = session(1);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let _ = p.accept_prompt(&s, t0()).unwrap();
    let forged = VerifyNonce {
        session: s.clone(),
        nonce: Nonce::from_bytes([42; 32]),
    };
    let out = p
        .handle(kind::VERIFY_REVEAL, &forged.to_body(), t0(), &mut log)
        .unwrap();
    assert_eq!(results(&out), vec![VerifyOutcome::BadCommitment]);
    assert_eq!(out.record, RecordChange::Unverified);
    assert_eq!(words(&out), None);
    assert!(p.is_idle());
    let mut rec = record(SafetyCode::from_hash(&[0; 64]));
    assert!(out.record.apply(&mut rec));
    assert!(!rec.safety_code_verified);
}

/// Once P sent its nonce, a session that ends without a valid reveal is
/// incomplete and flags the pair: R cancelling, the 2-minute reveal
/// deadline, or P's user cancelling.
#[test]
fn an_abandoned_session_after_the_nonce_is_incomplete_and_flags() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    let start = |r: &mut Reverifier, p: &mut Reverifier, log: &mut PresentedLog| {
        deliver(&r.start(s.clone(), t0()).unwrap(), p, t0(), log);
        let n = p.accept_prompt(&s, t0()).unwrap();
        p.nonce_pushed(&s, t0());
        n
    };
    // The initiator cancels after the nonce.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let n = start(&mut r, &mut p, &mut log);
    deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    let cancel = r.cancel(&s).unwrap();
    let out = deliver(&cancel, &mut p, t0(), &mut log);
    assert_eq!(results(&out), vec![VerifyOutcome::Incomplete]);
    assert_eq!(out.record, RecordChange::Unverified);

    // No reveal within 2 minutes of the nonce push.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    start(&mut r, &mut p, &mut log);
    assert_eq!(p.next_deadline(), Some(t0().plus_seconds(120)));
    assert_eq!(p.tick(t0().plus_seconds(119)), Step::default());
    let out = p.tick(t0().plus_seconds(120));
    assert_eq!(results(&out), vec![VerifyOutcome::Incomplete]);
    assert_eq!(out.record, RecordChange::Unverified);

    // P's own user cancels while waiting for the reveal.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    start(&mut r, &mut p, &mut log);
    let out = p.cancel(&s).unwrap();
    assert_eq!(results(&out), vec![VerifyOutcome::Incomplete]);
    assert_eq!(out.record, RecordChange::Unverified);
}

/// Before P's nonce, nothing ends in a flag: declined, prompt timeout,
/// initiator cancel.
#[test]
fn ending_before_the_nonce_changes_nothing() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let out = p.decline_prompt(&s).unwrap();
    assert_eq!(results(&out), vec![VerifyOutcome::Declined]);
    assert_eq!(out.record, RecordChange::None);
    let heard = deliver(&out, &mut r, t0(), &mut PresentedLog::default());
    assert_eq!(heard.record, RecordChange::None);
    assert!(r.is_idle());

    let (mut r, mut p) = pair(&a, &b);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let out = p.tick(t0().plus_seconds(PROMPT_TIMEOUT_SECS));
    assert_eq!(results(&out), vec![VerifyOutcome::Timeout]);
    assert_eq!(out.record, RecordChange::None);

    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let out = deliver(&r.cancel(&s).unwrap(), &mut p, t0(), &mut log);
    assert_eq!(out.record, RecordChange::None);
    assert!(
        out.notices
            .contains(&Notice::PromptWithdrawn { session: s.clone() })
    );
    assert!(p.is_idle());
}

/// A key ID that is not current is answered `stale_key` and nothing else.
#[test]
fn stale_key_ids_are_refused() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    // R has pinned an old key of P.
    let mut r = Reverifier::new(
        a.id.clone(),
        a.kid.clone(),
        b.id.clone(),
        KeyId::of(&[77; 32]),
    );
    let mut p = Reverifier::new(b.id.clone(), b.kid.clone(), a.id.clone(), a.kid.clone());
    let mut log = PresentedLog::default();
    let out = deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    assert_eq!(results(&out), vec![VerifyOutcome::StaleKey]);
    assert!(out.notices.is_empty());
    assert!(p.is_idle());
    assert_eq!(log.count(&a.id, t0()), 0, "not presented");
    let back = deliver(&out, &mut r, t0(), &mut PresentedLog::default());
    assert!(back.notices.contains(&Notice::Ended {
        session: s,
        side: Side::Initiator,
        outcome: VerifyOutcome::StaleKey,
        by_peer: true,
    }));
}

/// One session per pair: a new request replaces a pending prompt, but
/// gets busy once P's nonce is out.
#[test]
fn one_session_per_pair() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let (s1, s2, s3) = (session(1), session(2), session(3));
    deliver(&r.start(s1.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    // R gives up locally (lost its state) and starts again.
    let mut r2 = Reverifier::new(a.id.clone(), a.kid.clone(), b.id.clone(), b.kid.clone());
    let out = deliver(&r2.start(s2.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    assert_eq!(
        out.notices,
        vec![
            Notice::PromptWithdrawn {
                session: s1.clone()
            },
            Notice::Prompt {
                session: s2.clone()
            }
        ]
    );
    let _ = p.accept_prompt(&s2, t0()).unwrap();
    let mut r3 = Reverifier::new(a.id.clone(), a.kid.clone(), b.id.clone(), b.kid.clone());
    let out = deliver(&r3.start(s3, t0()).unwrap(), &mut p, t0(), &mut log);
    assert_eq!(results(&out), vec![VerifyOutcome::Busy]);
    assert_eq!(p.nonce_outstanding(), Some(&s2), "the open session runs on");
    // This device cannot start while a session runs.
    assert_eq!(p.start(session(4), t0()).unwrap_err(), ReverifyError::Busy);
    // The same request again is a retry; a different commitment in the
    // same session is a failed check.
    let mut r4 = Reverifier::new(a.id.clone(), a.kid.clone(), b.id.clone(), b.kid.clone());
    let other = r4.start(s2.clone(), t0()).unwrap();
    let out = deliver(&other, &mut p, t0(), &mut log);
    assert_eq!(results(&out), vec![VerifyOutcome::BadCommitment]);
    assert_eq!(out.record, RecordChange::Unverified);
}

/// Both users start at once: the lower device ID's request continues, the
/// other is withdrawn before any nonce exists, and neither pair is flagged.
#[test]
fn both_starting_at_once_is_broken_by_device_id() {
    let (x, y) = (dev(1), dev(2));
    let (lo, hi) = if x.id.to_bytes() < y.id.to_bytes() {
        (x, y)
    } else {
        (y, x)
    };
    let (mut l, mut h) = pair(&lo, &hi);
    let (mut llog, mut hlog) = (PresentedLog::default(), PresentedLog::default());
    let (sl, sh) = (session(1), session(2));
    let from_l = l.start(sl.clone(), t0()).unwrap();
    let from_h = h.start(sh.clone(), t0()).unwrap();
    // The lower device answers the higher one's request busy, unprompted.
    let at_l = deliver(&from_h, &mut l, t0(), &mut llog);
    assert_eq!(results(&at_l), vec![VerifyOutcome::Busy]);
    assert!(
        !at_l
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Prompt { .. }))
    );
    // The higher device withdraws its own and prompts for the lower one's.
    let at_h = deliver(&from_l, &mut h, t0(), &mut hlog);
    assert_eq!(results(&at_h), vec![VerifyOutcome::Cancelled]);
    assert!(at_h.notices.contains(&Notice::Prompt {
        session: sl.clone()
    }));
    assert_eq!(h.outgoing_session(), None);
    // The crossing answers are for sessions that no longer exist.
    let late = deliver(&at_l, &mut h, t0(), &mut hlog);
    assert_eq!(late, Step::default());
    let late = deliver(&at_h, &mut l, t0(), &mut llog);
    assert_eq!(late.record, RecordChange::None);
    assert_eq!(l.outgoing_session(), Some(&sl));
    // It runs to the end.
    let n = h.accept_prompt(&sl, t0()).unwrap();
    let reveal = deliver(&n, &mut l, t0(), &mut llog);
    let lw = words(&l.reveal_pushed(&sl, t0()).unwrap()).unwrap();
    let hw = words(&deliver(&reveal, &mut h, t0(), &mut hlog)).unwrap();
    assert_eq!(lw, hw);
    // After a nonce exists for its own request, there is no tie-break:
    // the higher device answers busy too.
    let mut h3 = Reverifier::new(hi.id.clone(), hi.kid.clone(), lo.id.clone(), lo.kid.clone());
    let mine = h3.start(session(4), t0()).unwrap();
    let mut lo2 = Reverifier::new(lo.id.clone(), lo.kid.clone(), hi.id.clone(), hi.kid.clone());
    let mut lo2log = PresentedLog::default();
    deliver(&mine, &mut lo2, t0(), &mut lo2log);
    let n = lo2.accept_prompt(&session(4), t0()).unwrap();
    deliver(&n, &mut h3, t0(), &mut PresentedLog::default());
    let out = deliver(&from_l, &mut h3, t0(), &mut PresentedLog::default());
    assert_eq!(results(&out), vec![VerifyOutcome::Busy]);
    assert_eq!(h3.outgoing_session(), Some(&session(4)));
}

/// At most 3 requests per peer are presented in any 24 hours, whatever
/// their outcome; the count survives a restart (the log round-trips).
#[test]
fn three_requests_a_day_per_peer() {
    let (a, b) = (dev(1), dev(2));
    let mut log = PresentedLog::default();
    for n in 0..3u8 {
        let (mut r, mut p) = pair(&a, &b);
        let at = t0().plus_seconds(i64::from(n) * 60);
        let out = deliver(&r.start(session(n), at).unwrap(), &mut p, at, &mut log);
        assert!(out.notices.contains(&Notice::Prompt {
            session: session(n)
        }));
        let _ = p.decline_prompt(&session(n)).unwrap();
    }
    // A restart: the log is read back from disk.
    let mut log: PresentedLog =
        serde_json::from_str(&serde_json::to_string(&log).unwrap()).unwrap();
    let (mut r, mut p) = pair(&a, &b);
    let at = t0().plus_seconds(3600);
    let out = deliver(&r.start(session(9), at).unwrap(), &mut p, at, &mut log);
    assert_eq!(results(&out), vec![VerifyOutcome::RateLimited]);
    assert!(out.notices.is_empty(), "not shown");
    // Another peer has its own limit.
    let c = dev(3);
    assert!(log.allows(&c.id, at));
    // A day after the first, one more is presented.
    let at = t0().plus_seconds(LIMIT_WINDOW_SECS + 1);
    let (mut r, mut p) = pair(&a, &b);
    let out = deliver(&r.start(session(10), at).unwrap(), &mut p, at, &mut log);
    assert!(out.notices.contains(&Notice::Prompt {
        session: session(10)
    }));
}

/// Messages for unknown sessions, out of order, or malformed are ignored.
#[test]
fn stray_messages_are_ignored() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let n = VerifyNonce {
        session: session(5),
        nonce: Nonce::from_bytes([1; 32]),
    };
    assert_eq!(
        r.handle(kind::VERIFY_NONCE, &n.to_body(), t0(), &mut log),
        Err(ReverifyError::UnknownSession)
    );
    assert_eq!(
        p.handle(kind::VERIFY_REVEAL, &n.to_body(), t0(), &mut log),
        Err(ReverifyError::UnknownSession)
    );
    let res = VerifyResult {
        session: session(5),
        result: VerifyOutcome::Match,
    };
    assert_eq!(
        p.handle(kind::VERIFY_RESULT, &res.to_body(), t0(), &mut log),
        Err(ReverifyError::UnknownSession)
    );
    let mut bad = n.to_body();
    bad.insert("nonce".into(), json!("short"));
    assert_eq!(
        p.handle(kind::VERIFY_REVEAL, &bad, t0(), &mut log),
        Err(ReverifyError::Malformed("nonce"))
    );
    // A reveal before P's user accepted is not accepted.
    let s = session(1);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let early = VerifyNonce {
        session: s.clone(),
        nonce: Nonce::from_bytes([1; 32]),
    };
    assert!(matches!(
        p.handle(kind::VERIFY_REVEAL, &early.to_body(), t0(), &mut log),
        Err(ReverifyError::Unexpected(_))
    ));
    // Deciding before any words is refused.
    assert_eq!(p.decide(&s, true, t0()), Err(ReverifyError::UnknownSession));
    // A second, different nonce for R's session is a bad commitment.
    let real = p.accept_prompt(&s, t0()).unwrap();
    deliver(&real, &mut r, t0(), &mut log);
    let out = r
        .handle(kind::VERIFY_NONCE, &early.to_body(), t0(), &mut log)
        .unwrap();
    assert_eq!(results(&out), vec![VerifyOutcome::BadCommitment]);
    assert!(r.is_idle());
}

/// A relay refusing the reveal push ends R's session without words; P then
/// ends incomplete.
#[test]
fn a_refused_reveal_shows_no_words() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let s = session(1);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let n = p.accept_prompt(&s, t0()).unwrap();
    deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    let out = r.reveal_refused(&s);
    assert_eq!(words(&out), None);
    assert!(r.reveal_pushed(&s, t0()).is_err());
    let at_p = deliver(&out, &mut p, t0(), &mut log);
    assert_eq!(results(&at_p), vec![VerifyOutcome::Incomplete]);
}

#[test]
fn records_without_the_new_fields_are_version_1() {
    let mut v = serde_json::to_value(record(SafetyCode::from_hash(&[0; 64]))).unwrap();
    let o = v.as_object_mut().unwrap();
    o.remove("safety_code_version");
    o.remove("safety_code_verified_at");
    let r: PeerRecord = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(r.safety_code_version, 1);
    assert_eq!(r.verified_at(), r.paired_at);
    assert!(r.should_reverify());
    // Unknown fields are still refused.
    v["future_field"] = json!(1);
    assert!(serde_json::from_value::<PeerRecord>(v).is_err());
}

/// Before P's nonce, a second, different commitment in one session
/// withdraws it without flagging the pair; after the nonce it is a failed
/// check (`one_session_per_pair`).
#[test]
fn a_second_commitment_before_the_nonce_withdraws_without_a_flag() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let s = session(1);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let mut r2 = Reverifier::new(a.id.clone(), a.kid.clone(), b.id.clone(), b.kid.clone());
    let out = deliver(&r2.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    assert_eq!(results(&out), vec![VerifyOutcome::BadCommitment]);
    assert_eq!(out.record, RecordChange::None);
    assert!(
        out.notices
            .contains(&Notice::PromptWithdrawn { session: s })
    );
    assert!(p.is_idle());
}

/// Over the limit, the higher device keeps its own request instead of
/// withdrawing it for a request it can't show.
#[test]
fn over_the_limit_the_tie_break_keeps_this_devices_request() {
    let (x, y) = (dev(1), dev(2));
    let (lo, hi) = if x.id.to_bytes() < y.id.to_bytes() {
        (x, y)
    } else {
        (y, x)
    };
    let (mut l, mut h) = pair(&lo, &hi);
    let mut hlog = PresentedLog::default();
    for n in 0..3 {
        hlog.record(&lo.id, t0().plus_seconds(n));
    }
    let from_l = l.start(session(1), t0()).unwrap();
    h.start(session(2), t0()).unwrap();
    let out = deliver(&from_l, &mut h, t0(), &mut hlog);
    assert_eq!(results(&out), vec![VerifyOutcome::RateLimited]);
    assert_eq!(h.outgoing_session(), Some(&session(2)));
}

/// The initiator's 15 minutes to answer run from when its words appear.
#[test]
fn the_initiators_answer_window_runs_from_the_words() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let s = session(1);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    // P's user accepts 14 minutes later.
    let later = t0().plus_seconds(14 * 60);
    let n = p.accept_prompt(&s, later).unwrap();
    deliver(&n, &mut r, later, &mut PresentedLog::default());
    words(&r.reveal_pushed(&s, later).unwrap()).unwrap();
    // 15 minutes after the start, the words are still up.
    assert!(
        r.tick(t0().plus_seconds(PROMPT_TIMEOUT_SECS))
            .send
            .is_empty()
    );
    let out = r.tick(later.plus_seconds(PROMPT_TIMEOUT_SECS));
    assert_eq!(results(&out), vec![VerifyOutcome::Timeout]);
}

/// The responder's 15 minutes to answer run from when its words appear.
#[test]
fn the_responders_answer_window_runs_from_the_words() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let s = session(1);
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let n = p.accept_prompt(&s, t0()).unwrap();
    p.nonce_pushed(&s, t0());
    let reveal = deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    // The reveal arrives 90 s after the accept.
    let shown_at = t0().plus_seconds(90);
    words(&deliver(&reveal, &mut p, shown_at, &mut log)).unwrap();
    assert!(
        p.tick(t0().plus_seconds(PROMPT_TIMEOUT_SECS))
            .send
            .is_empty()
    );
    let out = p.tick(shown_at.plus_seconds(PROMPT_TIMEOUT_SECS));
    assert_eq!(results(&out), vec![VerifyOutcome::Timeout]);
    assert_eq!(out.record, RecordChange::None);
}

/// `deadline` is the moment `tick` ends the session at, for every step:
/// 15 minutes to accept, to answer the prompt and to answer the words
/// (counted from when they appear), 2 minutes for the reveal once the
/// relay took the nonce.
#[test]
fn the_deadline_of_each_step_is_the_one_the_clock_enforces() {
    let (a, b) = (dev(1), dev(2));
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let s = session(1);
    assert_eq!(r.deadline(&s), None, "not started");
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let asked = t0().plus_seconds(PROMPT_TIMEOUT_SECS);
    // Both wait for P's user: 15 minutes from the request.
    assert_eq!(r.deadline(&s), Some(asked));
    assert_eq!(p.deadline(&s), Some(asked));
    assert_eq!(r.deadline(&session(2)), None, "another session");

    // P's user accepts after a minute: 15 minutes from then, until the
    // relay takes the nonce, then 2 minutes for the reveal.
    let accepted = t0().plus_seconds(60);
    let n = p.accept_prompt(&s, accepted).unwrap();
    assert_eq!(
        p.deadline(&s),
        Some(accepted.plus_seconds(PROMPT_TIMEOUT_SECS))
    );
    let pushed = accepted.plus_seconds(5);
    p.nonce_pushed(&s, pushed);
    let reveal_due = pushed.plus_seconds(REVEAL_TIMEOUT_SECS);
    assert_eq!(p.deadline(&s), Some(reveal_due));
    assert_eq!(p.next_deadline(), Some(reveal_due));
    // The initiator's limit still runs from its start while it reveals.
    let reveal = deliver(&n, &mut r, pushed, &mut PresentedLog::default());
    assert_eq!(r.deadline(&s), Some(asked));

    // The words: 15 minutes from when each side shows them.
    let r_shown = pushed.plus_seconds(10);
    words(&r.reveal_pushed(&s, r_shown).unwrap()).unwrap();
    let r_due = r_shown.plus_seconds(PROMPT_TIMEOUT_SECS);
    assert_eq!(r.deadline(&s), Some(r_due));
    let p_shown = pushed.plus_seconds(20);
    words(&deliver(&reveal, &mut p, p_shown, &mut log)).unwrap();
    let p_due = p_shown.plus_seconds(PROMPT_TIMEOUT_SECS);
    assert_eq!(p.deadline(&s), Some(p_due), "the reveal limit is over");

    // The clock ends each side exactly there, and not a second sooner.
    assert_eq!(r.tick(r_due.plus_seconds(-1)), Step::default());
    assert_eq!(results(&r.tick(r_due)), vec![VerifyOutcome::Timeout]);
    assert_eq!(r.deadline(&s), None, "ended");
    assert_eq!(p.tick(p_due.plus_seconds(-1)), Step::default());
    assert_eq!(results(&p.tick(p_due)), vec![VerifyOutcome::Timeout]);
    assert_eq!(p.deadline(&s), None);

    // A reveal that doesn't come ends the responder at the 2 minutes.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    p.accept_prompt(&s, t0()).unwrap();
    p.nonce_pushed(&s, t0());
    let due = p.deadline(&s).unwrap();
    assert_eq!(due, t0().plus_seconds(REVEAL_TIMEOUT_SECS));
    assert_eq!(p.tick(due.plus_seconds(-1)), Step::default());
    assert_eq!(results(&p.tick(due)), vec![VerifyOutcome::Incomplete]);
}

/// How a step says the session ended: (outcome, by the peer).
fn ended(step: &Step) -> Option<(VerifyOutcome, bool)> {
    step.notices.iter().find_map(|n| match n {
        Notice::Ended {
            outcome, by_peer, ..
        } => Some((outcome.clone(), *by_peer)),
        _ => None,
    })
}

/// The peer's `pair.verify.result` for `s`, handled by `to`.
fn peer_says(to: &mut Reverifier, s: &Uuid7, result: VerifyOutcome) -> Step {
    let body = VerifyResult {
        session: s.clone(),
        result,
    }
    .to_body();
    to.handle(
        kind::VERIFY_RESULT,
        &body,
        t0(),
        &mut PresentedLog::default(),
    )
    .unwrap()
}

/// A `match` from the peer before this device showed its words is out of
/// order: the session ends, never as a match, with nothing sent and no
/// change to the record. Only a responder whose nonce is out flags, as it
/// does however a session ends there.
#[test]
fn a_match_from_the_peer_before_the_words_is_out_of_order() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    let out_of_order = Some((VerifyOutcome::OutOfOrder, false));

    // The initiator, still waiting for the nonce.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let request = r.start(s.clone(), t0()).unwrap();
    let out = peer_says(&mut r, &s, VerifyOutcome::Match);
    assert_eq!(ended(&out), out_of_order);
    assert!(out.send.is_empty());
    assert_eq!(out.record, RecordChange::None);
    assert!(r.is_idle());

    // The responder, still asking its user: the prompt ends where it is
    // shown (it is not withdrawn), and can no longer be answered.
    deliver(&request, &mut p, t0(), &mut log);
    let out = peer_says(&mut p, &s, VerifyOutcome::Match);
    assert_eq!(
        out.notices,
        vec![Notice::Ended {
            session: s.clone(),
            side: Side::Responder,
            outcome: VerifyOutcome::OutOfOrder,
            by_peer: false,
        }]
    );
    assert!(out.send.is_empty());
    assert_eq!(out.record, RecordChange::None);
    assert!(p.is_idle());
    assert_eq!(
        p.accept_prompt(&s, t0()),
        Err(ReverifyError::UnknownSession)
    );
    // A failed check reported at the prompt: the peer's warning, then the
    // end, in place of the prompt; nothing changes here.
    let (_, mut p) = pair(&a, &b);
    deliver(&request, &mut p, t0(), &mut PresentedLog::default());
    let out = peer_says(&mut p, &s, VerifyOutcome::Mismatch);
    assert_eq!(
        out.notices,
        vec![
            Notice::PeerReported {
                session: s.clone(),
                result: VerifyOutcome::Mismatch,
            },
            Notice::Ended {
                session: s.clone(),
                side: Side::Responder,
                outcome: VerifyOutcome::Mismatch,
                by_peer: true,
            },
        ]
    );
    assert_eq!(out.record, RecordChange::None);
    // The initiator taking its request back just withdraws the prompt.
    let (_, mut p) = pair(&a, &b);
    deliver(&request, &mut p, t0(), &mut PresentedLog::default());
    let out = peer_says(&mut p, &s, VerifyOutcome::Cancelled);
    assert!(
        out.notices
            .contains(&Notice::PromptWithdrawn { session: s.clone() })
    );
    assert_eq!(ended(&out), Some((VerifyOutcome::Cancelled, true)));

    // The initiator with its reveal queued, not yet taken by the relay:
    // no words appear afterwards either.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let n = p.accept_prompt(&s, t0()).unwrap();
    let reveal = deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    assert!(matches!(reveal.send[0], Outbound::Reveal(_)));
    let out = peer_says(&mut r, &s, VerifyOutcome::Match);
    assert_eq!(ended(&out), out_of_order);
    assert!(out.send.is_empty());
    assert_eq!(out.record, RecordChange::None);
    assert_eq!(
        r.reveal_pushed(&s, t0()),
        Err(ReverifyError::UnknownSession)
    );

    // The responder with its nonce out and no valid reveal: incomplete,
    // as for any ending there, whatever the result says.
    let out = peer_says(&mut p, &s, VerifyOutcome::Match);
    assert_eq!(ended(&out), Some((VerifyOutcome::Incomplete, false)));
    assert_eq!(results(&out), vec![VerifyOutcome::Incomplete]);
    assert_eq!(out.record, RecordChange::Unverified);

    // A `mismatch` before the words is the peer's own report: the session
    // ends as its failed check, a warning, and nothing changes here.
    let (mut r, _) = pair(&a, &b);
    r.start(s.clone(), t0()).unwrap();
    let out = peer_says(&mut r, &s, VerifyOutcome::Mismatch);
    assert_eq!(ended(&out), Some((VerifyOutcome::Mismatch, true)));
    assert_eq!(out.record, RecordChange::None);
}

/// Once this device shows its words, the peer's `match` is its report:
/// the session goes on until this device's own user answers, and only
/// that answer changes the record. A report after it changes nothing.
#[test]
fn a_match_from_the_peer_after_the_words_is_its_report() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    let report = vec![Notice::PeerReported {
        session: s.clone(),
        result: VerifyOutcome::Match,
    }];
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let n = p.accept_prompt(&s, t0()).unwrap();
    let reveal = deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    words(&r.reveal_pushed(&s, t0()).unwrap()).unwrap();
    words(&deliver(&reveal, &mut p, t0(), &mut log)).unwrap();

    // Before either user answered: both sessions stay open.
    for dev in [&mut r, &mut p] {
        let out = peer_says(dev, &s, VerifyOutcome::Match);
        assert_eq!(out.notices, report);
        assert_eq!(out.record, RecordChange::None);
        assert!(!dev.is_idle());
    }
    // Each user's own answer is what verifies; the peer's later report
    // changes nothing.
    for dev in [&mut r, &mut p] {
        let own = dev.decide(&s, true, t0()).unwrap();
        assert_eq!(ended(&own), Some((VerifyOutcome::Match, false)));
        assert!(matches!(own.record, RecordChange::Verified { .. }));
        let out = peer_says(dev, &s, VerifyOutcome::Match);
        assert_eq!(out.notices, report);
        assert_eq!(out.record, RecordChange::None);
    }
}

/// A user's answer at or after the deadline comes too late, whether or
/// not the clock was run in time: an Accept sends no nonce and flags
/// nothing, a Match verifies nothing, a Doesn't match flags nothing; the
/// session ends as `timeout`, exactly as the clock would have ended it.
#[test]
fn an_answer_after_the_deadline_is_too_late() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    let timeout = Some((VerifyOutcome::Timeout, false));

    // Accept, a second before the prompt's deadline: the nonce goes out.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let due = p.deadline(&s).unwrap();
    let out = p.accept_prompt(&s, due.plus_seconds(-1)).unwrap();
    assert!(matches!(out.send[..], [Outbound::Nonce(_)]));

    // Accept at the deadline, with no tick in between: no nonce, no flag.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let due = p.deadline(&s).unwrap();
    let out = p.accept_prompt(&s, due).unwrap();
    assert_eq!(ended(&out), timeout);
    assert_eq!(results(&out), vec![VerifyOutcome::Timeout]);
    assert_eq!(out.record, RecordChange::None);
    assert_eq!(p.nonce_outstanding(), None);
    assert!(p.is_idle());
    // The clock has nothing left to end, so nothing is flagged later.
    assert_eq!(p.tick(due.plus_seconds(3600)), Step::default());

    // The words, on both sides: an answer at the deadline changes nothing.
    for matched in [true, false] {
        let (mut r, mut p) = pair(&a, &b);
        let mut log = PresentedLog::default();
        deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
        let n = p.accept_prompt(&s, t0()).unwrap();
        let reveal = deliver(&n, &mut r, t0(), &mut PresentedLog::default());
        words(&r.reveal_pushed(&s, t0()).unwrap()).unwrap();
        words(&deliver(&reveal, &mut p, t0(), &mut log)).unwrap();
        for dev in [&mut r, &mut p] {
            let due = dev.deadline(&s).unwrap();
            let out = dev.decide(&s, matched, due).unwrap();
            assert_eq!(ended(&out), timeout, "matched: {matched}");
            assert_eq!(out.record, RecordChange::None);
            assert!(dev.is_idle());
            assert_eq!(
                dev.decide(&s, matched, due),
                Err(ReverifyError::UnknownSession)
            );
        }
    }
    // A second before it, the answer counts.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let n = p.accept_prompt(&s, t0()).unwrap();
    deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    words(&r.reveal_pushed(&s, t0()).unwrap()).unwrap();
    let due = r.deadline(&s).unwrap();
    let out = r.decide(&s, true, due.plus_seconds(-1)).unwrap();
    assert!(matches!(out.record, RecordChange::Verified { .. }));
}

/// What the peer or the relay brings for a session past its deadline
/// comes too late as well: no words appear, and a reveal that is overdue
/// ends the responder as incomplete, as the clock would have.
#[test]
fn messages_after_the_deadline_are_too_late() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);

    // The initiator: the relay takes its reveal after its 15 minutes.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    let n = p.accept_prompt(&s, t0()).unwrap();
    p.nonce_pushed(&s, t0());
    let reveal = deliver(&n, &mut r, t0(), &mut PresentedLog::default());
    let late = r.deadline(&s).unwrap();
    let out = r.reveal_pushed(&s, late).unwrap();
    assert_eq!(words(&out), None);
    assert_eq!(ended(&out), Some((VerifyOutcome::Timeout, false)));

    // The responder: the reveal arrives after its 2 minutes, untick-ed.
    let due = p.deadline(&s).unwrap();
    assert_eq!(due, t0().plus_seconds(REVEAL_TIMEOUT_SECS));
    let out = deliver(&reveal, &mut p, due, &mut log);
    assert_eq!(words(&out), None);
    assert_eq!(results(&out), vec![VerifyOutcome::Incomplete]);
    assert_eq!(out.record, RecordChange::Unverified);

    // A message that is ignored does not hide what the clock ended.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    p.accept_prompt(&s, t0()).unwrap();
    p.nonce_pushed(&s, t0());
    let out = p
        .handle(kind::VERIFY_NONCE, &Map::new(), due, &mut log)
        .unwrap();
    assert_eq!(results(&out), vec![VerifyOutcome::Incomplete]);
    assert_eq!(out.record, RecordChange::Unverified);
}

/// A session ID names one session, ever: a request that uses the ID of a
/// session that ended (declined, timed out, withdrawn, or this device's
/// own) is no new request, so nothing kept for the old session can act on
/// it.
#[test]
fn a_session_id_is_not_used_twice() {
    let (a, b) = (dev(1), dev(2));
    let s = session(1);
    let again = |p: &mut Reverifier, request: &Step, log: &mut PresentedLog| {
        let before = log.clone();
        let out = deliver(request, p, t0(), log);
        assert_eq!(out, Step::default(), "not presented again");
        assert_eq!(*log, before, "not counted again");
        assert_eq!(p.pending_prompt(), None);
        assert_eq!(
            p.accept_prompt(&s, t0()),
            Err(ReverifyError::UnknownSession)
        );
        assert_eq!(p.cancel(&s), Err(ReverifyError::UnknownSession));
    };

    // Declined.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    let request = r.start(s.clone(), t0()).unwrap();
    deliver(&request, &mut p, t0(), &mut log);
    p.decline_prompt(&s).unwrap();
    again(&mut p, &request, &mut log);

    // Timed out at the prompt.
    let (_, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&request, &mut p, t0(), &mut log);
    p.tick(t0().plus_seconds(PROMPT_TIMEOUT_SECS));
    again(&mut p, &request, &mut log);

    // Taken back by the initiator, and ended as out of order.
    for result in [VerifyOutcome::Cancelled, VerifyOutcome::Match] {
        let (_, mut p) = pair(&a, &b);
        let mut log = PresentedLog::default();
        deliver(&request, &mut p, t0(), &mut log);
        peer_says(&mut p, &s, result);
        again(&mut p, &request, &mut log);
    }

    // Incomplete after the nonce.
    let (_, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&request, &mut p, t0(), &mut log);
    p.accept_prompt(&s, t0()).unwrap();
    p.cancel(&s).unwrap();
    again(&mut p, &request, &mut log);

    // The ID of a session this device itself started and ended.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    p.start(s.clone(), t0()).unwrap();
    p.cancel(&s).unwrap();
    again(&mut p, &r.start(s.clone(), t0()).unwrap(), &mut log);

    // Another ID is a new session.
    let (mut r, mut p) = pair(&a, &b);
    let mut log = PresentedLog::default();
    deliver(&r.start(s.clone(), t0()).unwrap(), &mut p, t0(), &mut log);
    p.decline_prompt(&s).unwrap();
    let (mut r, _) = pair(&a, &b);
    let out = deliver(&r.start(session(2), t0()).unwrap(), &mut p, t0(), &mut log);
    assert_eq!(
        out.notices,
        vec![Notice::Prompt {
            session: session(2)
        }]
    );
}
