//! The pairing state machines on their own: proofs that bind the relay URL
//! and the names, the commit-then-reveal exchange and every abort rule of
//! pairing.md § Aborts and timeouts, one joiner per link, session tokens,
//! the inviter's key and name checks on the joiner, and an attacker in the
//! middle of two sessions.

#![allow(clippy::many_single_char_names, clippy::assert_is_empty)]

use batonly_core::crypto::{DeviceIdentity, EncKeyStatement};
use batonly_core::envelope::Payload;
use batonly_core::pairing::{
    Abort, Commitment, Confirmation, DeclineReason, Invitation, InviterEvent, InviterStage,
    JoinerEvent, JoinerStage, Joining, Nonce, PairHello, PairNonce, PairingError, PairingPayload,
    REVEAL_TIMEOUT_SECS, SafetyCode, kind,
};
use batonly_core::types::{DeviceId, Timestamp};
use serde_json::{Map, Value, json};

const RELAY: &str = "wss://relay.batonly.ai/v1/ws";

fn now() -> Timestamp {
    "2026-11-12T14:00:00Z".parse().unwrap()
}

fn identity() -> DeviceIdentity {
    DeviceIdentity::generate(now()).unwrap()
}

fn invitation(b: &DeviceIdentity) -> Invitation {
    Invitation::new(
        &b.device,
        b.enc_keys.current_statement(),
        RELAY,
        Some("B".into()),
        vec![],
        now(),
    )
    .unwrap()
}

fn joining(payload: PairingPayload, a: &DeviceIdentity) -> Joining {
    Joining::new(
        payload,
        &a.device,
        a.enc_keys.current_statement(),
        Some("A".into()),
        vec![],
        now(),
    )
    .unwrap()
}

fn msg(kind: &str, body: Map<String, Value>) -> Payload {
    Payload::new(1, kind, body)
}

fn id(d: &DeviceIdentity) -> DeviceId {
    d.device.device_id()
}

/// The request reaches the inviter: its nonce.
fn request(inv: &mut Invitation, from: &DeviceIdentity, j: &Joining) -> PairNonce {
    match inv
        .handle(&id(from), &msg(kind::REQUEST, j.request().to_body()), now())
        .unwrap()
    {
        InviterEvent::SendNonce { body, .. } => body,
        e => panic!("expected a nonce, got {e:?}"),
    }
}

/// The nonce reaches the joiner: its reveal, pushed and accepted.
fn reveal(j: &mut Joining, inviter: &DeviceIdentity, n: &PairNonce) -> (PairNonce, Confirmation) {
    let JoinerEvent::SendReveal(r) = j
        .handle(&id(inviter), &msg(kind::NONCE, n.to_body()), now())
        .unwrap()
    else {
        panic!("expected a reveal")
    };
    let c = j.reveal_pushed().unwrap();
    (r, c)
}

/// Run a session up to both screens showing words.
fn to_words(
    inv: &mut Invitation,
    b: &DeviceIdentity,
    j: &mut Joining,
    a: &DeviceIdentity,
) -> (Confirmation, Confirmation) {
    let n = request(inv, a, j);
    inv.nonce_pushed(now());
    let (r, jc) = reveal(j, b, &n);
    let InviterEvent::Candidate(ic) = inv
        .handle(&id(a), &msg(kind::REVEAL, r.to_body()), now())
        .unwrap()
    else {
        panic!("expected a candidate")
    };
    (ic, jc)
}

fn ended(e: Result<InviterEvent, PairingError>) -> Abort {
    match e.unwrap() {
        InviterEvent::Ended(a) => a,
        e => panic!("expected the session to end, got {e:?}"),
    }
}

#[test]
fn both_sides_show_the_same_v2_words_and_complete() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut j = joining(inv.payload().clone(), &a);
    // The request carries the commitment and nothing else derived from
    // nonce_J; the inviter shows nothing before the reveal.
    let body = j.request().to_body();
    assert!(body.contains_key("commit"));
    assert!(!body.contains_key("nonce"));
    let (ic, jc) = to_words(&mut inv, &b, &mut j, &a);
    assert_eq!(ic.safety_code, jc.safety_code);
    assert_eq!((ic.code_version, jc.code_version), (2, 2));
    assert_eq!(ic.name.as_deref(), Some("A"));
    assert_eq!(jc.name.as_deref(), Some("B"));
    assert_eq!(inv.stage(), InviterStage::Shown);
    assert_eq!(j.stage(), JoinerStage::Shown);

    let accept = inv.accept().unwrap();
    assert_eq!(inv.stage(), InviterStage::Accepted);
    assert!(!inv.takes_joiners());
    assert_eq!(
        j.handle(&id(&b), &msg(kind::ACCEPT, accept.to_body()), now()),
        Ok(JoinerEvent::Accepted)
    );
    let jr = j.record(now()).unwrap();
    let InviterEvent::Confirmed(ir) = inv
        .handle(&id(&a), &msg(kind::CONFIRM, j.confirm_body()), now())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(jr.safety_code, ir.safety_code);
    assert_eq!((jr.safety_code_version, ir.safety_code_version), (2, 2));
    assert_eq!(jr.safety_code_verified_at, Some(now()));
    assert_eq!(ir.name.as_deref(), Some("A"));
    assert_eq!(jr.name.as_deref(), Some("B"));
    assert!(inv.is_done());
}

#[test]
fn a_request_over_another_relay_url_fails_the_proof() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut edited = inv.payload().clone();
    edited.relay = "wss://relay.attacker.example/v1/ws".into();
    let j = joining(edited, &a);
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REQUEST, j.request().to_body()), now()),
        Err(PairingError::BadProof)
    );
    // Even a change the relay would treat as the same URL counts.
    let mut edited = inv.payload().clone();
    edited.relay = "wss://RELAY.batonly.ai/v1/ws".into();
    let j = joining(edited, &a);
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REQUEST, j.request().to_body()), now()),
        Err(PairingError::BadProof)
    );
    // An edited inviter name, too.
    let mut edited = inv.payload().clone();
    edited.name = Some("Not B".into());
    let j = joining(edited, &a);
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REQUEST, j.request().to_body()), now()),
        Err(PairingError::BadProof)
    );
    assert_eq!(inv.joiner(), None);
    assert_eq!(inv.stage(), InviterStage::Open);
}

#[test]
fn a_handshake_1_style_request_fails_the_proof() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let j = joining(inv.payload().clone(), &a);
    // A request whose proof was made with the old label and transcript.
    let mut req = j.request();
    req.proof = batonly_core::types::b64u_encode([0u8; 32]);
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REQUEST, req.to_body()), now()),
        Err(PairingError::BadProof)
    );
    // One without a commitment is malformed.
    let mut req = j.request();
    req.commit = None;
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REQUEST, req.to_body()), now()),
        Err(PairingError::MalformedMessage("commit"))
    );
}

#[test]
fn an_accept_over_another_relay_url_fails_the_proof() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut j_ok = joining(inv.payload().clone(), &a);
    to_words(&mut inv, &b, &mut j_ok, &a);
    let accept = inv.accept().unwrap();
    // A joiner whose transcript names another relay, at the same stage.
    let mut edited = inv.payload().clone();
    edited.relay = "wss://other.example/v1/ws".into();
    let mut j = joining(edited, &a);
    let mut inv2 = invitation(&b);
    let j2 = joining(inv2.payload().clone(), &a);
    let n = request(&mut inv2, &a, &j2);
    let mut nb = n.to_body();
    nb.insert("token".into(), json!(j.token().to_b64u()));
    j.handle(&id(&b), &msg(kind::NONCE, nb), now()).unwrap();
    j.reveal_pushed().unwrap();
    let mut ab = accept.to_body();
    ab.insert("token".into(), json!(j.token().to_b64u()));
    assert_eq!(
        j.handle(&id(&b), &msg(kind::ACCEPT, ab), now()),
        Err(PairingError::BadProof)
    );
    assert!(!j.is_accepted());
}

#[test]
fn a_request_from_a_device_other_than_the_statement_fails() {
    let (b, a, m) = (identity(), identity(), identity());
    let mut inv = invitation(&b);
    let j = joining(inv.payload().clone(), &a);
    // M forwards A's request as its own: the proof is over A's ID.
    assert_eq!(
        inv.handle(&id(&m), &msg(kind::REQUEST, j.request().to_body()), now()),
        Err(PairingError::BadProof)
    );
}

/// One joiner per link: a second distinct device with a valid request ends
/// the whole session as a leaked link, at any point before an accept.
#[test]
fn a_second_joiner_ends_the_session_as_a_leaked_link() {
    for second_after_words in [false, true] {
        let (b, a, c) = (identity(), identity(), identity());
        let mut inv = invitation(&b);
        let mut ja = joining(inv.payload().clone(), &a);
        let jc = joining(inv.payload().clone(), &c);
        if second_after_words {
            to_words(&mut inv, &b, &mut ja, &a);
        } else {
            request(&mut inv, &a, &ja);
        }
        // A retry from the same joiner (same commitment) is not a second
        // joiner.
        assert_eq!(
            inv.handle(&id(&a), &msg(kind::REQUEST, ja.request().to_body()), now()),
            Ok(InviterEvent::Ignored)
        );
        let abort = ended(inv.handle(&id(&c), &msg(kind::REQUEST, jc.request().to_body()), now()));
        assert_eq!(abort.reason, DeclineReason::LinkLeaked);
        assert_eq!(abort.decline.reason.as_str(), "link_leaked");
        assert_eq!(abort.decline.token, inv.token().to_b64u());
        let told: Vec<_> = abort.notify.iter().map(|(d, _)| d.clone()).collect();
        assert_eq!(told, vec![id(&a), id(&c)]);
        assert_eq!(inv.stage(), InviterStage::Ended);
        assert!(inv.accept().is_err());
        // Late messages for the ended session are ignored.
        assert_eq!(
            inv.handle(&id(&a), &msg(kind::REQUEST, ja.request().to_body()), now()),
            Ok(InviterEvent::Ignored)
        );
        assert!(inv.admits(&id(&a)).is_empty());
        // The joiner that hears it shows the same advice.
        let d = json!({"token": ja.token().to_b64u(), "reason": "link_leaked"});
        if let Ok(JoinerEvent::Declined(r)) = ja.handle(
            &id(&b),
            &msg(kind::DECLINE, d.as_object().unwrap().clone()),
            now(),
        ) {
            assert!(r.message().contains("may have leaked"));
        } else {
            panic!("expected a decline");
        }
    }
}

/// Requests after a joiner was accepted are ignored.
#[test]
fn requests_after_an_accept_are_ignored() {
    let (b, a, c) = (identity(), identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    to_words(&mut inv, &b, &mut ja, &a);
    inv.accept().unwrap();
    let jc = joining(inv.payload().clone(), &c);
    assert_eq!(
        inv.handle(&id(&c), &msg(kind::REQUEST, jc.request().to_body()), now()),
        Ok(InviterEvent::Ignored)
    );
    assert!(inv.admits(&id(&c)).is_empty());
    assert_eq!(inv.admits(&id(&a)), kind::INVITER_FROM_ACCEPTED);
}

/// The same joiner committing twice (a different commitment) ends the
/// session as a bad commitment.
#[test]
fn a_second_commitment_from_the_same_joiner_is_a_bad_commitment() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let ja = joining(inv.payload().clone(), &a);
    request(&mut inv, &a, &ja);
    let again = joining(inv.payload().clone(), &a);
    let abort = ended(inv.handle(
        &id(&a),
        &msg(kind::REQUEST, again.request().to_body()),
        now(),
    ));
    assert_eq!(abort.reason, DeclineReason::BadCommitment);
    assert_eq!(abort.notify.len(), 1);
}

/// A reveal that does not open the commitment ends the session; no code is
/// shown.
#[test]
fn a_reveal_that_does_not_open_the_commitment_ends_the_session() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    let forged = PairNonce {
        token: n.token.clone(),
        nonce: Nonce::from_bytes([7; 32]),
    };
    let abort = ended(inv.handle(&id(&a), &msg(kind::REVEAL, forged.to_body()), now()));
    assert_eq!(abort.reason, DeclineReason::BadCommitment);
    assert_eq!(abort.reason.error_code(), Some("pair.bad_commitment"));
    assert_eq!(inv.stage(), InviterStage::Ended);
}

/// A second, different reveal after the words are shown also ends it; the
/// same one again is ignored.
#[test]
fn repeated_and_different_reveals() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    let (r, _) = reveal(&mut ja, &b, &n);
    assert!(matches!(
        inv.handle(&id(&a), &msg(kind::REVEAL, r.to_body()), now()),
        Ok(InviterEvent::Candidate(_))
    ));
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REVEAL, r.to_body()), now()),
        Ok(InviterEvent::Ignored)
    );
    let other = PairNonce {
        token: r.token.clone(),
        nonce: Nonce::from_bytes([1; 32]),
    };
    let abort = ended(inv.handle(&id(&a), &msg(kind::REVEAL, other.to_body()), now()));
    assert_eq!(abort.reason, DeclineReason::BadCommitment);
}

/// pair.reveal from a device that was not sent a nonce is ignored.
#[test]
fn a_reveal_from_another_device_is_ignored() {
    let (b, a, m) = (identity(), identity(), identity());
    let mut inv = invitation(&b);
    let ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    assert!(matches!(
        inv.handle(&id(&m), &msg(kind::REVEAL, n.to_body()), now()),
        Err(PairingError::Unexpected(_))
    ));
    assert_eq!(inv.stage(), InviterStage::AwaitingReveal);
}

/// Messages carry the session's token: another session's is ignored and
/// aborts nothing; a missing one is malformed.
#[test]
fn messages_from_another_session_are_ignored() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    let old = invitation(&b); // an earlier link of the same inviter
    let stray = PairNonce {
        token: old.token().to_b64u(),
        nonce: Nonce::from_bytes([3; 32]),
    };
    // On the joiner: a stray nonce does not count as the one nonce.
    assert_eq!(
        ja.handle(&id(&b), &msg(kind::NONCE, stray.to_body()), now()),
        Err(PairingError::WrongSession)
    );
    assert_eq!(ja.stage(), JoinerStage::AwaitingNonce);
    let mut no_token = n.to_body();
    no_token.remove("token");
    assert_eq!(
        ja.handle(&id(&b), &msg(kind::NONCE, no_token), now()),
        Err(PairingError::MalformedMessage("token"))
    );
    let d = json!({"token": old.token().to_b64u(), "reason": "mismatch"});
    assert_eq!(
        ja.handle(
            &id(&b),
            &msg(kind::DECLINE, d.as_object().unwrap().clone()),
            now()
        ),
        Err(PairingError::WrongSession)
    );
    let (r, _) = reveal(&mut ja, &b, &n);
    // On the inviter: a reveal, confirm or decline with another token.
    let mut wrong = r.to_body();
    wrong.insert("token".into(), json!(old.token().to_b64u()));
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REVEAL, wrong.clone()), now()),
        Err(PairingError::WrongSession)
    );
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::DECLINE, wrong), now()),
        Err(PairingError::WrongSession)
    );
    assert_eq!(inv.stage(), InviterStage::AwaitingReveal);
}

/// A pair.nonce from a device other than the link's inviter is ignored;
/// a second, different nonce ends the attempt.
#[test]
fn the_joiner_takes_exactly_one_nonce() {
    let (b, a, m) = (identity(), identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    assert!(matches!(
        ja.handle(&id(&m), &msg(kind::NONCE, n.to_body()), now()),
        Err(PairingError::Unexpected(_))
    ));
    assert!(matches!(
        ja.handle(&id(&b), &msg(kind::NONCE, n.to_body()), now()),
        Ok(JoinerEvent::SendReveal(_))
    ));
    assert_eq!(
        ja.handle(&id(&b), &msg(kind::NONCE, n.to_body()), now()),
        Ok(JoinerEvent::Ignored)
    );
    let other = PairNonce {
        token: n.token.clone(),
        nonce: Nonce::from_bytes([9; 32]),
    };
    let JoinerEvent::Ended(abort) = ja
        .handle(&id(&b), &msg(kind::NONCE, other.to_body()), now())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(abort.reason, DeclineReason::BadCommitment);
    assert_eq!(ja.stage(), JoinerStage::Ended);
    assert!(ja.reveal_pushed().is_err());
}

/// The joiner shows words only once the relay accepted its reveal push;
/// a refused push shows none and ends the attempt.
#[test]
fn words_only_after_the_reveal_push_is_accepted() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    assert!(ja.reveal_pushed().is_err(), "nothing pushed yet");
    ja.handle(&id(&b), &msg(kind::NONCE, n.to_body()), now())
        .unwrap();
    assert_eq!(ja.stage(), JoinerStage::Revealing);
    assert!(ja.confirmation().is_none());
    ja.reveal_refused();
    assert_eq!(ja.stage(), JoinerStage::Ended);
    assert!(ja.confirmation().is_none());
    assert!(ja.reveal_pushed().is_err());
    assert!(ja.admits(&id(&b)).is_empty());
}

/// The reveal is due 2 minutes after the relay accepted the nonce push.
#[test]
fn a_late_reveal_times_the_session_out() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let n = request(&mut inv, &a, &ja);
    assert_eq!(inv.reveal_deadline(), None, "not before the push");
    assert_eq!(inv.check_reveal_deadline(now().plus_seconds(600)), None);
    inv.nonce_pushed(now());
    let due = now().plus_seconds(REVEAL_TIMEOUT_SECS);
    assert_eq!(inv.reveal_deadline(), Some(due));
    assert_eq!(inv.check_reveal_deadline(due.plus_seconds(-1)), None);
    let abort = inv.check_reveal_deadline(due).unwrap();
    assert_eq!(abort.reason, DeclineReason::RevealTimeout);
    assert_eq!(abort.notify[0].0, id(&a));
    // The reveal that arrives afterwards is ignored.
    let (r, _) = reveal(&mut ja, &b, &n);
    assert_eq!(
        inv.handle(&id(&a), &msg(kind::REVEAL, r.to_body()), now()),
        Ok(InviterEvent::Ignored)
    );
}

#[test]
fn confirm_only_from_the_accepted_joiner() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let token = json!({"token": inv.token().to_b64u()});
    let confirm = || msg(kind::CONFIRM, token.as_object().unwrap().clone());
    to_words(&mut inv, &b, &mut ja, &a);
    // Before the user matched, a confirm means nothing.
    assert!(matches!(
        inv.handle(&id(&a), &confirm(), now()),
        Err(PairingError::Unexpected(_))
    ));
    inv.accept().unwrap();
    assert!(matches!(
        inv.handle(&id(&a), &confirm(), now()),
        Ok(InviterEvent::Confirmed(_))
    ));
    assert!(inv.is_done());
}

#[test]
fn accept_only_with_words_on_screen() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    assert!(inv.accept().is_err());
    let ja = joining(inv.payload().clone(), &a);
    request(&mut inv, &a, &ja);
    assert!(inv.accept().is_err(), "the reveal has not come");
}

#[test]
fn requests_after_the_link_expired_are_refused() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let ja = joining(inv.payload().clone(), &a);
    assert_eq!(
        inv.handle(
            &id(&a),
            &msg(kind::REQUEST, ja.request().to_body()),
            inv.expires_at()
        ),
        Err(PairingError::Expired)
    );
    assert!(matches!(
        Joining::new(
            inv.payload().clone(),
            &a.device,
            a.enc_keys.current_statement(),
            None,
            vec![],
            inv.expires_at(),
        ),
        Err(PairingError::Expired)
    ));
}

#[test]
fn the_joiner_checks_the_inviters_key_and_name_against_the_link() {
    let (b, a) = (identity(), identity());
    let setup = || {
        let mut inv = invitation(&b);
        let mut ja = joining(inv.payload().clone(), &a);
        to_words(&mut inv, &b, &mut ja, &a);
        let accept = inv.accept().unwrap();
        (ja, accept)
    };
    // B signs a different encryption key than the link carried; the proof
    // still verifies (it covers the link's key), so only step 8 catches it.
    let (mut ja, mut accept) = setup();
    let other = batonly_core::crypto::EncryptionSecret::generate().unwrap();
    accept.enc_key = EncKeyStatement::sign(&b.device, &other.public_key(), now()).to_value();
    assert_eq!(
        ja.handle(&id(&b), &msg(kind::ACCEPT, accept.to_body()), now()),
        Err(PairingError::EncKeyMismatch)
    );
    assert_eq!(ja.stage(), JoinerStage::Ended);
    // A name other than the link's, or none where the link had one.
    for name in [Some("b".to_owned()), Some("B ".to_owned()), None] {
        let (mut ja, mut accept) = setup();
        accept.name = name;
        assert_eq!(
            ja.handle(&id(&b), &msg(kind::ACCEPT, accept.to_body()), now()),
            Err(PairingError::NameMismatch)
        );
        assert!(ja.record(now()).is_err());
    }
    // A statement not signed by B is refused outright.
    let (mut ja, accept) = setup();
    let mallory = identity();
    let mut bad = PairHello::from_body(&accept.to_body()).unwrap();
    bad.enc_key = mallory.enc_keys.current_statement().to_value();
    assert!(matches!(
        ja.handle(&id(&b), &msg(kind::ACCEPT, bad.to_body()), now()),
        Err(PairingError::BadEncKey(_))
    ));
    // Messages from anyone but the inviter are refused.
    assert!(matches!(
        ja.handle(&id(&mallory), &msg(kind::ACCEPT, accept.to_body()), now()),
        Err(PairingError::Unexpected(_))
    ));
    assert!(ja.record(now()).is_err());
}

/// A link without a name: the accept omits it, and the joiner's record has
/// no name.
#[test]
fn a_link_without_a_name_binds_the_empty_name() {
    let (b, a) = (identity(), identity());
    let mut inv = Invitation::new(
        &b.device,
        b.enc_keys.current_statement(),
        RELAY,
        None,
        vec![],
        now(),
    )
    .unwrap();
    let mut ja = joining(inv.payload().clone(), &a);
    assert_eq!(ja.transcript().to_value()["inviter_name"], "");
    to_words(&mut inv, &b, &mut ja, &a);
    let accept = inv.accept().unwrap();
    assert!(!accept.to_body().contains_key("name"));
    assert_eq!(
        ja.handle(&id(&b), &msg(kind::ACCEPT, accept.to_body()), now()),
        Ok(JoinerEvent::Accepted)
    );
    assert_eq!(ja.record(now()).unwrap().name, None);
}

#[test]
fn the_joiner_hears_a_decline() {
    let (b, a) = (identity(), identity());
    let inv = invitation(&b);
    let mut ja = joining(inv.payload().clone(), &a);
    let body = json!({"token": inv.token().to_b64u(), "reason": "mismatch"});
    assert_eq!(
        ja.handle(
            &id(&b),
            &msg(kind::DECLINE, body.as_object().unwrap().clone()),
            now()
        ),
        Ok(JoinerEvent::Declined(DeclineReason::Mismatch))
    );
    assert_eq!(ja.stage(), JoinerStage::Ended);
}

#[test]
fn own_links_and_foreign_statements_are_refused() {
    let (b, a) = (identity(), identity());
    let inv = invitation(&b);
    assert!(matches!(
        Joining::new(
            inv.payload().clone(),
            &b.device,
            b.enc_keys.current_statement(),
            None,
            vec![],
            now()
        ),
        Err(PairingError::Unexpected(_))
    ));
    assert!(matches!(
        Invitation::new(
            &b.device,
            a.enc_keys.current_statement(),
            RELAY,
            None,
            vec![],
            now()
        ),
        Err(PairingError::Unexpected(_))
    ));
}

#[test]
fn hello_bodies_are_checked() {
    let (b, a) = (identity(), identity());
    let inv = invitation(&b);
    let ja = joining(inv.payload().clone(), &a);
    let good = ja.request().to_body();
    let with = |k: &str, v: Value| {
        let mut m = good.clone();
        m.insert(k.into(), v);
        PairHello::from_body(&m)
    };
    PairHello::from_body(&good).unwrap();
    assert!(with("enc_key", json!("x")).is_err());
    assert!(with("proof", json!(1)).is_err());
    assert!(with("commit", json!(1)).is_err());
    assert_eq!(
        with("versions", json!([2])),
        Err(PairingError::NoCommonVersion)
    );
    assert!(with("name", json!("a\u{202e}b")).is_err());
    assert!(with("name", json!("")).is_err());
    assert!(with("features", json!(["UPPER"])).is_err());
    with("unknown", json!(1)).unwrap();
    // Nonce bodies: canonical base64url of 32 bytes only.
    let n = PairNonce {
        token: inv.token().to_b64u(),
        nonce: Nonce::from_bytes([1; 32]),
    };
    let mut bad = n.to_body();
    bad.insert("nonce".into(), json!(format!("{}=", n.nonce.to_b64u())));
    assert_eq!(
        PairNonce::from_body(&bad),
        Err(PairingError::MalformedMessage("nonce"))
    );
}

#[test]
fn expired_encryption_key_statements_are_refused() {
    let (b, a) = (identity(), identity());
    let mut inv = invitation(&b);
    let ja = joining(inv.payload().clone(), &a);
    // A presents its current key in a statement made 31 days ago: the proof
    // (over the key) verifies, the statement has expired.
    let stale = EncKeyStatement::sign(
        &a.device,
        &a.enc_keys.current().secret.public_key(),
        now().plus_seconds(-31 * 86_400),
    );
    let mut req = ja.request();
    req.enc_key = stale.to_value();
    assert!(matches!(
        inv.handle(&id(&a), &msg(kind::REQUEST, req.to_body()), now()),
        Err(PairingError::BadEncKey(_))
    ));
    assert_eq!(inv.joiner(), None);

    // On the joiner's side: B's accept, judged after B's statement expired.
    let mut ja = joining(inv.payload().clone(), &a);
    to_words(&mut inv, &b, &mut ja, &a);
    let accept = inv.accept().unwrap();
    assert!(matches!(
        ja.handle(
            &id(&b),
            &msg(kind::ACCEPT, accept.to_body()),
            now().plus_seconds(31 * 86_400)
        ),
        Err(PairingError::BadEncKey(_))
    ));
    assert!(!ja.is_accepted());
}

/// Receiving rule 4 as the sessions see it: who may send what.
#[test]
fn what_each_side_admits_from_whom() {
    let (b, a, c) = (identity(), identity(), identity());
    let mut inv = invitation(&b);
    assert_eq!(inv.admits(&id(&a)), kind::INVITER_FROM_ANYONE);
    let mut ja = joining(inv.payload().clone(), &a);
    assert_eq!(ja.admits(&id(&b)), kind::JOINER_FROM_INVITER);
    assert!(ja.admits(&id(&c)).is_empty());
    request(&mut inv, &a, &ja);
    assert_eq!(inv.admits(&id(&a)), kind::INVITER_FROM_JOINER);
    assert_eq!(inv.admits(&id(&c)), kind::INVITER_FROM_ANYONE);
    let d = json!({"token": inv.token().to_b64u(), "reason": "cancelled"});
    ja.handle(
        &id(&b),
        &msg(kind::DECLINE, d.as_object().unwrap().clone()),
        now(),
    )
    .unwrap();
    assert!(ja.admits(&id(&b)).is_empty());
}

/// An attacker M in the middle: it answers B's link as a joiner (session
/// one) and invites A with a link it made itself (session two), relaying
/// what it can. It must commit to its nonce towards B before it learns
/// `nonce_I`, and it must send its own nonce towards A before it learns
/// `nonce_J`; so it cannot choose either input after seeing the other side's.
/// The two screens show codes over different transcripts (different device
/// IDs, keys, relay tokens), which agree only by chance (about 2^-66).
#[test]
fn an_attacker_in_the_middle_cannot_make_the_codes_match() {
    let (b, a, m) = (identity(), identity(), identity());
    // Session one: M joins B's link.
    let mut inv_b = invitation(&b);
    let mut m_join = joining(inv_b.payload().clone(), &m);
    // Session two: A joins M's link, made to look like B's (same name).
    let mut inv_m = invitation(&m);
    let mut a_join = joining(inv_m.payload().clone(), &a);
    let (b_sees, _) = to_words(&mut inv_b, &b, &mut m_join, &m);
    let (_, a_sees) = to_words(&mut inv_m, &m, &mut a_join, &a);
    assert_ne!(b_sees.safety_code, a_sees.safety_code);
    assert_eq!(b_sees.peer, id(&m), "B's screen names M's device");

    // M's best try: in session two it reuses B's nonce_I (which it has by
    // then) as its own, and in session one it must have committed before
    // seeing anything of A's. Still the transcripts differ, so the codes do.
    let jcs_one = m_join.transcript().to_jcs();
    let jcs_two = a_join.transcript().to_jcs();
    assert_ne!(jcs_one, jcs_two);
    let (n1, n2) = (Nonce::from_bytes([1; 32]), Nonce::from_bytes([2; 32]));
    assert_ne!(
        SafetyCode::compute(&jcs_one, &n1, &n2),
        SafetyCode::compute(&jcs_two, &n1, &n2),
        "same nonces, different transcripts"
    );
    // The code depends on every member of the transcript and on both
    // nonces: change any one and the words change.
    let base = m_join.transcript().clone();
    let code = |t: &batonly_core::pairing::Transcript, x: &Nonce, y: &Nonce| {
        SafetyCode::compute(&t.to_jcs(), x, y)
    };
    let c0 = code(&base, &n1, &n2);
    let mut variants = Vec::new();
    let mut t = base.clone();
    t.inviter = id(&a);
    variants.push(t);
    let mut t = base.clone();
    t.joiner = id(&a);
    variants.push(t);
    let mut t = base.clone();
    t.inviter_enc_pk = [0; 32];
    variants.push(t);
    let mut t = base.clone();
    t.joiner_enc_pk = [0; 32];
    variants.push(t);
    let mut t = base.clone();
    t.inviter_name = Some("B2".into());
    variants.push(t);
    let mut t = base.clone();
    t.joiner_name = None;
    variants.push(t);
    let mut t = base.clone();
    t.relay = "wss://relay.batonly.ai/v1/ws/".into();
    variants.push(t);
    let mut t = base.clone();
    t.token = inv_m.token();
    variants.push(t);
    // Swapping the roles changes it too.
    let mut t = base.clone();
    std::mem::swap(&mut t.inviter, &mut t.joiner);
    std::mem::swap(&mut t.inviter_enc_pk, &mut t.joiner_enc_pk);
    variants.push(t);
    for v in &variants {
        assert_ne!(code(v, &n1, &n2), c0, "{v:?}");
    }
    assert_ne!(code(&base, &Nonce::from_bytes([3; 32]), &n2), c0);
    assert_ne!(code(&base, &n1, &Nonce::from_bytes([3; 32])), c0);
    assert_ne!(code(&base, &n2, &n1), c0, "the nonces' order is fixed");

    // And the commitment binds the nonce: no other nonce opens it, so the
    // committing side cannot change its input after seeing the other's.
    let commit = Commitment::compute(&n2, &jcs_one);
    assert!(commit.opens(&n2, &jcs_one));
    for k in 0..=255u8 {
        let other = Nonce::from_bytes([k; 32]);
        if other != n2 {
            assert!(!commit.opens(&other, &jcs_one));
        }
    }
    assert!(!commit.opens(&n2, &jcs_two));
}

/// Hitting a 6-word match by chance is about 2^-66 per attempt; over many
/// random attempts no two codes from different transcripts collide.
#[test]
fn codes_from_random_attempts_do_not_collide() {
    let mut seen = std::collections::HashSet::new();
    for i in 0..2000u32 {
        let t = format!("{{\"attempt\":{i}}}");
        let c = SafetyCode::compute(
            t.as_bytes(),
            &Nonce::generate().unwrap(),
            &Nonce::generate().unwrap(),
        );
        assert!(seen.insert(c.indices()));
    }
}
