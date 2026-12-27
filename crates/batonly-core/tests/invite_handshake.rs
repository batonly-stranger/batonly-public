//! Handshake 3 (invite.md, C8 #1409): the vector reproduced byte for byte
//! with the primitives and with both sides, the owner's checks in order,
//! the friend's side and what each answer means, a second device (N3),
//! each link bound to its handshake (so the six words stay the strict
//! mode), and N4: from a device that was not admitted the owner opens
//! nothing but `invite.request`, for every envelope type.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::assert_is_empty
)]

use std::path::PathBuf;

use batonly_core::crypto::{DeviceKey, EncKeyRing, EncKeyStatement, EncryptionSecret, blake2b256};
use batonly_core::envelope::{
    self, ErrorCode, KNOWN_TYPES, OpenContext, Payload, ReceiverState, SealParams,
};
use batonly_core::pairing::invite::{
    self, CheckedRequest, DeclineReason, FriendEvent, FriendStage, InviteAccept, InviteDecline,
    InviteJoining, InviteLink, InviteRequest, InviteTranscript, JoinerKind, Outcome, RemoveReason,
    RequestRefusal, check_request, kind,
};
use batonly_core::pairing::{Invitation, PairingError, PairingPayload, PairingSecret};
use batonly_core::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};
use serde_json::{Map, Value, json};

const RELAY: &str = "wss://relay.batonly.ai/v1/ws";

fn protocol_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/protocol")
}

fn load(name: &str) -> Value {
    let text = std::fs::read_to_string(protocol_dir().join("examples").join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// validate.py's `seed(label)`.
fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[format!("batonly test vector: {label}").as_bytes()])
}

struct Dev {
    key: DeviceKey,
    enc: EncryptionSecret,
    enc_seed: [u8; 32],
    statement: EncKeyStatement,
}

impl Dev {
    fn id(&self) -> DeviceId {
        self.key.device_id()
    }

    fn enc_pk(&self) -> [u8; 32] {
        self.enc.public_key()
    }

    fn ring(&self) -> EncKeyRing {
        EncKeyRing::with_current(
            &self.key,
            EncryptionSecret::from_bytes(self.enc_seed),
            created(),
        )
    }
}

fn created() -> Timestamp {
    "2026-11-12T14:00:00Z".parse().unwrap()
}

/// An hour before the vector's link runs out.
fn now() -> Timestamp {
    "2026-11-13T13:00:00Z".parse().unwrap()
}

/// validate.py's `device(who)`, with a statement signed at its fixed time.
fn vector_dev(who: &str) -> Dev {
    let key = DeviceKey::from_seed(&seed(&format!("device {who}")));
    let enc_seed = seed(&format!("enc {who}"));
    let enc = EncryptionSecret::from_bytes(enc_seed);
    let statement = EncKeyStatement::sign(&key, &enc.public_key(), created());
    Dev {
        key,
        enc,
        enc_seed,
        statement,
    }
}

/// A fresh device, its statement signed at [`created`].
fn dev(n: u8) -> Dev {
    let key = DeviceKey::from_seed(&[n; 32]);
    let enc_seed = [n.wrapping_add(100); 32];
    let enc = EncryptionSecret::from_bytes(enc_seed);
    let statement = EncKeyStatement::sign(&key, &enc.public_key(), created());
    Dev {
        key,
        enc,
        enc_seed,
        statement,
    }
}

fn vector() -> Value {
    load("invite.vector.json")
}

fn secret_of(v: &Value) -> PairingSecret {
    let b = b64u_decode(v["secret"].as_str().unwrap()).unwrap();
    PairingSecret::from_bytes(b.try_into().unwrap())
}

/// The vector's link, made by B.
fn vector_link() -> InviteLink {
    let ex = load("pairing-payload.invite.valid.json");
    let link = format!(
        "{}{}",
        batonly_core::pairing::LINK_PREFIX,
        b64u_encode(serde_json::to_vec(&ex).unwrap())
    );
    InviteLink::parse_link(&link).unwrap()
}

/// A link made by `owner` at [`created`], 24 hours.
fn link_of(owner: &Dev, name: Option<&str>) -> InviteLink {
    InviteLink::create(
        RELAY,
        owner.id(),
        owner.enc_pk(),
        name.map(str::to_owned),
        vec![],
        created(),
    )
    .unwrap()
}

fn msg(kind: &str, body: Map<String, Value>) -> Payload {
    Payload::new(1, kind, body)
}

fn joining(link: &InviteLink, friend: &Dev, kind: JoinerKind) -> InviteJoining {
    InviteJoining::new(
        link.clone(),
        &friend.key,
        &friend.statement,
        kind,
        vec![],
        now(),
    )
    .unwrap()
}

/// The request reaches the owner and passes its checks.
fn checked(link: &InviteLink, friend: &Dev, j: &InviteJoining) -> CheckedRequest {
    check_request(link, &friend.id(), &j.request().to_body(), false, now()).unwrap()
}

// ---------- the vector ----------

/// The transcript, its JCS and both proofs are the vector's, from the
/// primitives; the handshake-2 labels give the vector's other values, and
/// they all differ.
#[test]
fn the_vector_recomputes_from_the_primitives() {
    let v = vector();
    let s = secret_of(&v);
    let (a, b) = (vector_dev("A"), vector_dev("B"));
    let t = InviteTranscript {
        inviter: b.id(),
        inviter_enc_pk: b.enc_pk(),
        inviter_name: Some("Sam".into()),
        joiner: a.id(),
        joiner_enc_pk: a.enc_pk(),
        joiner_kind: JoinerKind::Iphone,
        relay: RELAY.into(),
        token: invite::relay_token(&s),
    };
    assert_eq!(t.to_value(), v["transcript"]);
    assert_eq!(
        String::from_utf8(t.to_jcs()).unwrap(),
        v["jcs_transcript"].as_str().unwrap()
    );
    assert_eq!(b64u_encode(t.request_proof(&s)), v["request_proof"]);
    assert_eq!(b64u_encode(t.accept_proof(&s)), v["accept_proof"]);
    for k in ["relay_token", "request_proof", "accept_proof"] {
        assert_ne!(v[k], v[format!("six_word_{k}")], "{k}");
    }
    assert_eq!(invite::REQUEST_CONTEXT, b"batonly-invite-request-v3");
    assert_eq!(invite::ACCEPT_CONTEXT, b"batonly-invite-accept-v3");
}

/// Both sides run on the vector's link and keys: the friend's request is
/// the example `invite.request` body byte for byte, the owner's accept the
/// example `invite.accept` body, and the admission completes on both sides.
#[test]
fn both_sides_complete_the_vectors_admission() {
    let (a, b) = (vector_dev("A"), vector_dev("B"));
    let link = vector_link();
    let mut j = InviteJoining::new(
        link.clone(),
        &a.key,
        &a.statement,
        JoinerKind::Iphone,
        vec!["blob.v1".into()],
        now(),
    )
    .unwrap();
    let req = j.request();
    assert_eq!(
        Value::Object(req.to_body()),
        load("payload-invite.valid.json")["body"]
    );
    assert_eq!(j.transcript().to_value(), vector()["transcript"]);

    // The owner: checks 1 to 5, then the accept from the record's values.
    let c = check_request(&link, &a.id(), &req.to_body(), false, now()).unwrap();
    assert_eq!(c.joiner, a.id());
    assert_eq!(c.kind, JoinerKind::Iphone);
    assert_eq!(c.enc_key, a.statement);
    let acc = c
        .accept(&link, &b.statement, vec!["blob.v1".into()])
        .unwrap();
    assert_eq!(
        Value::Object(acc.to_body()),
        load("payload-invite.accept.valid.json")["body"]
    );
    let saved = c.friend_pair(now());
    assert_eq!(saved.device_id, a.id());
    assert_eq!(saved.kind, JoinerKind::Iphone);
    assert_eq!(saved.token, vector()["relay_token"]);

    // The friend: admits the owner's answer only, verifies, saves the pair.
    assert_eq!(j.admits(&b.id()), kind::FRIEND_FROM_OWNER);
    assert!(j.admits(&a.id()).is_empty());
    let FriendEvent::Paired(p) = j
        .handle(&b.id(), &msg(kind::ACCEPT, acc.to_body()), now())
        .unwrap()
    else {
        panic!("expected the pair")
    };
    assert_eq!(p.device_id, b.id());
    assert_eq!(p.enc_key, b.statement);
    assert_eq!(p.name.as_deref(), Some("Sam"));
    assert_eq!(p.relay, RELAY);
    assert_eq!(p.features, vec!["blob.v1".to_owned()]);
    // Then it is over: nothing more is admitted as a pairing message.
    assert_eq!(j.stage(), FriendStage::Ended);
    assert!(j.admits(&b.id()).is_empty());
    // The pairs round-trip as the stores keep them.
    let back: invite::OwnerPair =
        serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
    assert_eq!(back, *p);
    let back: invite::FriendPair =
        serde_json::from_value(serde_json::to_value(&saved).unwrap()).unwrap();
    assert_eq!(back, saved);
}

/// The vector's handshake-2 proofs never pass for an invite, on either
/// side (invite.md § Each link is bound to its handshake).
#[test]
fn the_six_word_proofs_are_refused() {
    let v = vector();
    let (a, b) = (vector_dev("A"), vector_dev("B"));
    let link = vector_link();
    let mut body = load("payload-invite.valid.json")["body"]
        .as_object()
        .unwrap()
        .clone();
    body.insert("proof".into(), v["six_word_request_proof"].clone());
    assert_eq!(
        check_request(&link, &a.id(), &body, false, now()).unwrap_err(),
        RequestRefusal::BadProof
    );
    // A request under the six-word token names no invite link.
    let mut body6 = load("payload-invite.valid.json")["body"]
        .as_object()
        .unwrap()
        .clone();
    body6.insert("token".into(), v["six_word_relay_token"].clone());
    assert_eq!(
        check_request(&link, &a.id(), &body6, false, now()).unwrap_err(),
        RequestRefusal::UnknownLink
    );

    let mut j = InviteJoining::new(
        link,
        &a.key,
        &a.statement,
        JoinerKind::Iphone,
        vec![],
        now(),
    )
    .unwrap();
    let mut acc = load("payload-invite.accept.valid.json")["body"]
        .as_object()
        .unwrap()
        .clone();
    acc.insert("proof".into(), v["six_word_accept_proof"].clone());
    assert_eq!(
        j.handle(&b.id(), &msg(kind::ACCEPT, acc), now())
            .unwrap_err(),
        PairingError::BadProof
    );
    assert_eq!(j.stage(), FriendStage::Ended);
}

// ---------- the owner's checks ----------

#[test]
fn the_owners_checks_run_in_order() {
    let (owner, friend, other) = (dev(1), dev(2), dev(3));
    let link = link_of(&owner, Some("Sam"));
    let j = joining(&link, &friend, JoinerKind::Mac);
    let good = j.request().to_body();
    let check =
        |body: &Map<String, Value>, from: &DeviceId| check_request(&link, from, body, false, now());
    assert!(check(&good, &friend.id()).is_ok());

    // 1. Closed: a name, or any other member, is malformed.
    let mut b = good.clone();
    b.insert("name".into(), json!("Maya's iPhone"));
    assert!(matches!(
        check(&b, &friend.id()),
        Err(RequestRefusal::Malformed(_))
    ));
    let mut b = good.clone();
    b.insert("kind".into(), json!("toaster"));
    assert!(matches!(
        check(&b, &friend.id()),
        Err(RequestRefusal::Malformed(_))
    ));
    let mut b = good.clone();
    b.remove("proof");
    assert!(matches!(
        check(&b, &friend.id()),
        Err(RequestRefusal::Malformed(_))
    ));
    // A token or proof that is not 32 bytes of base64url, or an enc_key
    // that is not a statement, is malformed, not an unknown link.
    for (k, v) in [
        ("token", json!("short")),
        ("proof", json!("A".repeat(44))),
        ("enc_key", json!({"x": 1})),
    ] {
        let mut b = good.clone();
        b.insert(k.into(), v);
        assert!(
            matches!(check(&b, &friend.id()), Err(RequestRefusal::Malformed(_))),
            "{k}"
        );
    }
    // The schema's invalid example is malformed too.
    let ex = load("payload-invite.invalid.json");
    assert!(matches!(
        check(ex["body"].as_object().unwrap(), &friend.id()),
        Err(RequestRefusal::Malformed(_))
    ));

    // 2. Another link's token.
    let other_link = link_of(&owner, Some("Sam"));
    assert_eq!(
        check_request(&other_link, &friend.id(), &good, false, now()).unwrap_err(),
        RequestRefusal::UnknownLink
    );

    // 3. The proof binds the sender, its key and its kind.
    assert_eq!(
        check(&good, &other.id()).unwrap_err(),
        RequestRefusal::BadProof
    );
    let mut b = good.clone();
    b.insert("kind".into(), json!("iphone"));
    assert_eq!(
        check(&b, &friend.id()).unwrap_err(),
        RequestRefusal::BadProof
    );
    let mut b = good.clone();
    b.insert("enc_key".into(), other.statement.to_value());
    assert_eq!(
        check(&b, &friend.id()).unwrap_err(),
        RequestRefusal::BadProof
    );

    // 4. A statement the sender did not sign, with a proof over its key
    // (someone holding the link replays another device's statement).
    let mut stolen = joining(&link, &other, JoinerKind::Mac).request();
    let t = InviteTranscript::for_link(&link, friend.id(), other.enc_pk(), JoinerKind::Mac);
    stolen.proof = b64u_encode(t.request_proof(&link.secret));
    assert!(matches!(
        check(&stolen.to_body(), &friend.id()),
        Err(RequestRefusal::BadEncKey(_))
    ));
    // And an expired statement.
    let late = now().plus_seconds(40 * 24 * 3600);
    let mut long = link.clone();
    long.expires_at = late.plus_seconds(3600);
    let jl = InviteJoining::new(
        long.clone(),
        &friend.key,
        &friend.statement,
        JoinerKind::Mac,
        vec![],
        late,
    )
    .unwrap();
    assert!(matches!(
        check_request(&long, &friend.id(), &jl.request().to_body(), false, late),
        Err(RequestRefusal::BadEncKey(_))
    ));

    // 5. Already paired another way.
    assert_eq!(
        check_request(&link, &friend.id(), &good, true, now()).unwrap_err(),
        RequestRefusal::AlreadyPaired
    );
    assert_eq!(
        RequestRefusal::AlreadyPaired.code(),
        Some("invite.already_paired")
    );
    assert_eq!(RequestRefusal::BadProof.code(), Some("invite.bad_proof"));
}

/// The accept carries the record's statement and name, never another key.
#[test]
fn the_accept_uses_the_links_key_and_name() {
    let (owner, friend) = (dev(1), dev(2));
    let link = link_of(&owner, None);
    let j = joining(&link, &friend, JoinerKind::Other);
    let c = checked(&link, &friend, &j);
    // A statement for another key (the owner rotated since) is refused.
    let rotated = EncKeyStatement::sign(
        &owner.key,
        &EncryptionSecret::from_bytes([77; 32]).public_key(),
        created(),
    );
    assert!(c.accept(&link, &rotated, vec![]).is_err());
    let acc = c.accept(&link, &owner.statement, vec![]).unwrap();
    // No name in the link: none in the accept.
    assert!(!acc.to_body().contains_key("name"));
    assert_eq!(acc.token, link.relay_token().to_b64u());
}

// ---------- the friend's side ----------

#[test]
fn the_friend_refuses_a_bad_accept_and_saves_nothing() {
    let (owner, friend, mallory) = (dev(1), dev(2), dev(3));
    let link = link_of(&owner, Some("Sam"));
    let good = || {
        let j = joining(&link, &friend, JoinerKind::Iphone);
        checked(&link, &friend, &j)
            .accept(&link, &owner.statement, vec![])
            .unwrap()
    };
    let run = |a: InviteAccept| {
        let mut j = joining(&link, &friend, JoinerKind::Iphone);
        let r = j.handle(&owner.id(), &msg(kind::ACCEPT, a.to_body()), now());
        (r, j.stage())
    };
    assert!(matches!(run(good()).0, Ok(FriendEvent::Paired(_))));

    let mut a = good();
    a.proof = b64u_encode([0u8; 32]);
    assert_eq!(run(a), (Err(PairingError::BadProof), FriendStage::Ended));

    // The name must be exactly the link's: another one, or none.
    let mut a = good();
    a.name = Some("Sam ".into());
    assert_eq!(
        run(a),
        (Err(PairingError::NameMismatch), FriendStage::Ended)
    );
    let mut a = good();
    a.name = None;
    assert_eq!(
        run(a),
        (Err(PairingError::NameMismatch), FriendStage::Ended)
    );

    // The owner's statement for another key than the link's.
    let mut a = good();
    a.enc_key = EncKeyStatement::sign(
        &owner.key,
        &EncryptionSecret::from_bytes([77; 32]).public_key(),
        created(),
    )
    .to_value();
    assert_eq!(
        run(a),
        (Err(PairingError::EncKeyMismatch), FriendStage::Ended)
    );
    // A statement someone else signed.
    let mut a = good();
    a.enc_key = mallory.statement.to_value();
    assert!(matches!(run(a).0, Err(PairingError::BadEncKey(_))));
    assert_eq!(Outcome::BadAccept.code(), "invite.bad_accept");

    // A malformed accept with this link's token ends the attempt too.
    let mut a = good().to_body();
    a.remove("enc_key");
    let mut j = joining(&link, &friend, JoinerKind::Iphone);
    assert!(matches!(
        j.handle(&owner.id(), &msg(kind::ACCEPT, a), now()),
        Err(PairingError::MalformedMessage(_))
    ));
    assert_eq!(j.stage(), FriendStage::Ended);
    // A malformed decline does not.
    let mut j = joining(&link, &friend, JoinerKind::Iphone);
    let mut d = Map::new();
    d.insert("token".into(), json!(link.relay_token().to_b64u()));
    assert!(matches!(
        j.handle(&owner.id(), &msg(kind::DECLINE, d), now()),
        Err(PairingError::MalformedMessage(_))
    ));
    assert_eq!(j.stage(), FriendStage::Waiting);

    // From another device, or with another token: nothing ends.
    let mut j = joining(&link, &friend, JoinerKind::Iphone);
    assert!(matches!(
        j.handle(&mallory.id(), &msg(kind::ACCEPT, good().to_body()), now()),
        Err(PairingError::Unexpected(_))
    ));
    let mut wrong = good();
    wrong.token = link_of(&owner, Some("Sam")).relay_token().to_b64u();
    assert_eq!(
        j.handle(&owner.id(), &msg(kind::ACCEPT, wrong.to_body()), now()),
        Err(PairingError::WrongSession)
    );
    assert!(matches!(
        j.handle(&owner.id(), &msg("grant.issue", good().to_body()), now()),
        Err(PairingError::Unexpected(_))
    ));
    assert_eq!(j.stage(), FriendStage::Waiting);
    assert!(matches!(
        j.handle(&owner.id(), &msg(kind::ACCEPT, good().to_body()), now()),
        Ok(FriendEvent::Paired(_))
    ));
}

#[test]
fn each_answer_maps_to_its_outcome() {
    let (owner, friend) = (dev(1), dev(2));
    let link = link_of(&owner, Some("Sam"));
    let codes = [
        (DeclineReason::LinkUsed, "invite.link_used", false),
        (DeclineReason::LinkWithdrawn, "invite.link_withdrawn", false),
        (DeclineReason::LinkExpired, "invite.link_expired", false),
        (DeclineReason::Removed, "invite.removed", false),
        (DeclineReason::AgentBusy, "invite.agent_busy", true),
    ];
    for (reason, code, again) in codes {
        let mut j = joining(&link, &friend, JoinerKind::Iphone);
        let d = checked(&link, &friend, &j).decline(reason);
        assert_eq!(d.to_body()["reason"], reason.as_str());
        let FriendEvent::Declined(o) = j
            .handle(&owner.id(), &msg(kind::DECLINE, d.to_body()), now())
            .unwrap()
        else {
            panic!("expected a decline")
        };
        assert_eq!(o, Outcome::Declined(reason));
        assert_eq!(o.code(), code);
        assert_eq!(o.may_ask_again(), again, "{code}");
        assert_eq!(reason.is_final(), !again);
        assert_eq!(j.stage(), FriendStage::Ended);
    }
    // An unknown reason from a newer owner: final, "no longer works".
    let mut j = joining(&link, &friend, JoinerKind::Iphone);
    let body = json!({"token": link.relay_token().to_b64u(), "reason": "moon_phase"});
    let FriendEvent::Declined(o) = j
        .handle(
            &owner.id(),
            &msg(kind::DECLINE, body.as_object().unwrap().clone()),
            now(),
        )
        .unwrap()
    else {
        panic!("expected a decline")
    };
    assert_eq!(o, Outcome::UnknownReason);
    assert_eq!(o.code(), "invite.used_up");
    assert!(!o.may_ask_again());
    assert_eq!(Outcome::UsedUp.code(), "invite.used_up");
    assert_eq!(Outcome::ExpiredHere.code(), "invite.link_expired");
    // The schema's decline examples.
    let ok = load("payload-invite.decline.valid.json");
    assert_eq!(
        InviteDecline::from_body(ok["body"].as_object().unwrap())
            .unwrap()
            .reason,
        Some(DeclineReason::LinkUsed)
    );
    let leaked = load("payload-invite.decline.invalid.json");
    assert_eq!(
        InviteDecline::from_body(leaked["body"].as_object().unwrap())
            .unwrap()
            .reason,
        None
    );
}

/// A link with less than a minute left is treated as expired, and the
/// request's `ttl` never outlives the link.
#[test]
fn the_request_never_outlives_the_link() {
    let (owner, friend) = (dev(1), dev(2));
    let link = link_of(&owner, None);
    let end = link.expires_at;
    assert_eq!(invite::request_ttl(created(), end), Some(86_400));
    assert_eq!(
        invite::request_ttl(Timestamp::from_unix_millis(end.unix_millis() - 60_500), end),
        Some(60)
    );
    assert_eq!(
        invite::request_ttl(Timestamp::from_unix_millis(end.unix_millis() - 59_999), end),
        None
    );
    assert_eq!(invite::request_ttl(end.plus_seconds(1), end), None);
    let late = Timestamp::from_unix_millis(end.unix_millis() - 30_000);
    assert_eq!(
        InviteJoining::new(
            link.clone(),
            &friend.key,
            &friend.statement,
            JoinerKind::Mac,
            vec![],
            late
        )
        .unwrap_err(),
        PairingError::Expired
    );
    // Implausibly far ahead of this side's clock.
    let mut far = link.clone();
    far.expires_at = created().plus_seconds(invite::LIFETIME_SECS + 3600);
    assert_eq!(
        InviteJoining::new(
            far,
            &friend.key,
            &friend.statement,
            JoinerKind::Mac,
            vec![],
            created()
        )
        .unwrap_err(),
        PairingError::Expired
    );
    // The owner's own link.
    assert!(matches!(
        InviteJoining::new(
            link,
            &owner.key,
            &owner.statement,
            JoinerKind::Mac,
            vec![],
            now()
        ),
        Err(PairingError::Unexpected(_))
    ));
}

// ---------- a second device (N3) ----------

/// The first device is in; a second opens the same link before any card.
/// Its request passes on its own transcript, the first is sent
/// `pair.remove {reason: "replaced"}` and may ask again ("Use it here"),
/// and the request it sends then is a fresh attempt on the same link.
/// Which answer the owner gives is the record's (connector,
/// `InviteRecord::answer`); its tests cover the rows.
#[test]
fn a_second_device_after_the_first_is_in() {
    let (owner, phone, laptop) = (dev(1), dev(2), dev(3));
    let link = link_of(&owner, Some("Sam"));
    let mut first = joining(&link, &phone, JoinerKind::Iphone);
    let c1 = checked(&link, &phone, &first);
    let a1 = c1.accept(&link, &owner.statement, vec![]).unwrap();
    assert!(matches!(
        first.handle(&owner.id(), &msg(kind::ACCEPT, a1.to_body()), now()),
        Ok(FriendEvent::Paired(_))
    ));

    // The second device: its own transcript and proof, admitted the same
    // way; the first device's proof does not carry over.
    let second = joining(&link, &laptop, JoinerKind::Mac);
    let c2 = checked(&link, &laptop, &second);
    assert_ne!(c2.transcript.to_jcs(), c1.transcript.to_jcs());
    assert_eq!(
        check_request(
            &link,
            &laptop.id(),
            &first.request().to_body(),
            false,
            now()
        )
        .unwrap_err(),
        RequestRefusal::BadProof
    );

    // The swap tells the first device it was replaced.
    let removal = RemoveReason::Replaced.to_body();
    assert_eq!(
        Value::Object(removal.clone()),
        load("payload-invite.remove-replaced.valid.json")["body"]
    );
    assert_eq!(RemoveReason::of_body(&removal), RemoveReason::Replaced);
    assert_eq!(RemoveReason::of_body(&Map::new()), RemoveReason::Removed);
    let mut odd = Map::new();
    odd.insert("reason".into(), json!("tidal"));
    assert_eq!(RemoveReason::of_body(&odd), RemoveReason::Removed);
    assert!(RemoveReason::Removed.to_body().is_empty());
    assert_eq!(Outcome::Replaced.code(), "invite.replaced");
    assert!(Outcome::Replaced.may_ask_again());

    // "Use it here": a new attempt on the same link, checked again.
    let back = joining(&link, &phone, JoinerKind::Iphone);
    assert_eq!(back.stage(), FriendStage::Waiting);
    assert_eq!(checked(&link, &phone, &back).joiner, phone.id());
}

// ---------- each link bound to its handshake: the strict mode ----------

/// With the strict mode on, the owner makes only six-word links. A joiner
/// cannot get in on one without the words: its parser is not the invite
/// parser, a handshake-2 session admits no `invite.request`, and an
/// invite request made with the six-word link's secret and token is
/// refused by any invite link. The six-word pairing is unchanged.
#[test]
fn a_six_word_link_never_admits_without_the_words() {
    let (owner, friend) = (dev(1), dev(2));
    let inv = Invitation::new(
        &owner.key,
        &owner.statement,
        RELAY,
        Some("Sam".into()),
        vec![],
        now(),
    )
    .unwrap();
    let six = inv.payload().clone();
    // The invite parser refuses the six-word link (older handshake).
    assert!(matches!(
        InviteLink::parse_link(&six.to_link()),
        Err(PairingError::UnsupportedVersion { version: 2, .. })
    ));
    // The six-word session admits only its own handshake from strangers.
    assert!(!inv.admits(&friend.id()).contains(&kind::REQUEST));
    assert_eq!(
        inv.admits(&friend.id()),
        batonly_core::pairing::kind::INVITER_FROM_ANYONE
    );
    // A forged invite link around the six-word secret: its token is the
    // invite token, never the six-word one the relay opened, and a request
    // with the six-word token names no invite link.
    let forged = InviteLink::with_secret(
        RELAY,
        owner.id(),
        owner.enc_pk(),
        six.secret.clone(),
        six.expires_at,
        Some("Sam".into()),
        vec![],
    )
    .unwrap();
    assert_ne!(forged.relay_token(), six.relay_token());
    let mut req = joining(&forged, &friend, JoinerKind::Iphone).request();
    req.token = six.relay_token().to_b64u();
    let real = link_of(&owner, Some("Sam"));
    assert_eq!(
        check_request(&real, &friend.id(), &req.to_body(), false, now()).unwrap_err(),
        RequestRefusal::UnknownLink
    );
    // And the six-word link still parses as one.
    assert!(PairingPayload::parse_link(&six.to_link()).is_ok());
}

// ---------- not admitted (N4) ----------

struct Owner {
    dev: Dev,
    ring: EncKeyRing,
    state: ReceiverState,
}

impl Owner {
    /// Open an envelope from a device that is not paired, with the owner's
    /// gate: `holds_invites` while it keeps an invite record.
    fn open_unpaired(&self, env: &Value, holds_invites: bool) -> Result<Payload, ErrorCode> {
        let me = self.dev.id();
        let provisional = move |_: &DeviceId| invite::owner_provisional(holds_invites);
        let cx = OpenContext {
            me: &me,
            keys: &self.ring,
            is_paired: &|_: &DeviceId| false,
            provisional: &provisional,
            state: &self.state,
            now: now(),
        };
        envelope::open_value(env, &cx)
            .map(|o| {
                assert!(o.via_pairing);
                o.payload
            })
            .map_err(|r| {
                assert!(!r.should_reply(), "nothing is ever answered");
                r.code
            })
    }
}

fn seal(from: &Dev, to: &Dev, kind: &str, body: Map<String, Value>) -> Value {
    let params = SealParams {
        sender: &from.key,
        to: &to.id(),
        recipient_enc_pk: &to.enc_pk(),
        id: envelope::new_envelope_id(now()).unwrap(),
        ts: now().unix_millis().unsigned_abs(),
        ttl: 3600,
    };
    envelope::seal_payload(&params, &msg(kind, body))
        .unwrap()
        .to_value()
}

/// A device the owner has not admitted (one that holds a spent or a
/// withdrawn link, or one removed or pushed out: none has a pair record)
/// can push any envelope while the token is open. The owner opens
/// `invite.request` from it and nothing else, for every type the core
/// knows; with no invite record kept, not even that.
#[test]
fn from_a_device_not_admitted_only_an_invite_request_opens() {
    let (owner, stranger) = (dev(1), dev(2));
    let o = Owner {
        ring: owner.ring(),
        dev: owner,
        state: ReceiverState::default(),
    };
    for t in KNOWN_TYPES {
        let env = seal(&stranger, &o.dev, t, Map::new());
        let r = o.open_unpaired(&env, true);
        if *t == kind::REQUEST {
            assert_eq!(r.unwrap().kind, kind::REQUEST);
        } else {
            assert_eq!(r.unwrap_err(), ErrorCode::UnknownSender, "{t}");
        }
        assert_eq!(
            invite::opens_from_not_admitted(t),
            *t == kind::REQUEST,
            "{t}"
        );
        assert_eq!(
            o.open_unpaired(&env, false).unwrap_err(),
            ErrorCode::UnknownSender,
            "{t}"
        );
    }
    // A task, an answer and a request with a real body, as the spec lists.
    let link = link_of(&o.dev, Some("Sam"));
    let req = joining(&link, &stranger, JoinerKind::Iphone).request();
    let task = json!({"a2a_version": "1.0", "rpc": {"jsonrpc": "2.0", "id": "x", "method": "SendMessage", "params": {}}});
    let answer = json!({"rpc": {"jsonrpc": "2.0", "id": "x", "result": {}}});
    for (t, body) in [
        ("a2a.request", task.as_object().unwrap().clone()),
        ("a2a.response", answer.as_object().unwrap().clone()),
    ] {
        let env = seal(&stranger, &o.dev, t, body);
        assert_eq!(
            o.open_unpaired(&env, true).unwrap_err(),
            ErrorCode::UnknownSender
        );
    }
    let env = seal(&stranger, &o.dev, kind::REQUEST, req.to_body());
    let p = o.open_unpaired(&env, true).unwrap();
    assert!(check_request(&link, &stranger.id(), &p.body, false, now()).is_ok());
    assert_eq!(invite::NOT_ADMITTED, "invite.not_admitted");
}

/// The bodies parse back to themselves.
#[test]
fn bodies_round_trip() {
    let (owner, friend) = (dev(1), dev(2));
    let link = link_of(&owner, Some("Sam"));
    let j = joining(&link, &friend, JoinerKind::AndroidTablet);
    let r = j.request();
    assert_eq!(InviteRequest::from_body(&r.to_body()).unwrap(), r);
    assert!(!r.to_body().contains_key("features"));
    let a = checked(&link, &friend, &j)
        .accept(&link, &owner.statement, vec!["blob.v1".into()])
        .unwrap();
    assert_eq!(InviteAccept::from_body(&a.to_body()).unwrap(), a);
    for k in JoinerKind::ALL {
        assert_eq!(JoinerKind::parse(k.as_str()), Some(k));
        assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
    }
    assert_eq!(JoinerKind::parse("toaster"), None);
}

/// No Debug output prints the link's relay token or a proof.
#[test]
fn debug_never_prints_the_token_or_a_proof() {
    let (owner, friend) = (dev(1), dev(2));
    let link = link_of(&owner, Some("Sam"));
    let j = joining(&link, &friend, JoinerKind::Mac);
    let token = link.relay_token().to_b64u();
    let r = j.request();
    let c = checked(&link, &friend, &j);
    let a = c.accept(&link, &owner.statement, vec![]).unwrap();
    for d in [
        format!("{r:?}"),
        format!("{a:?}"),
        format!("{:?}", c.decline(DeclineReason::LinkUsed)),
        format!("{:?}", c.friend_pair(now())),
        format!("{c:?}"),
        format!("{j:?}"),
    ] {
        assert!(!d.contains(&token), "{d}");
        assert!(!d.contains(&r.proof), "{d}");
        assert!(!d.contains(&a.proof), "{d}");
        assert!(!d.contains(link.secret.to_b64u().as_str()), "{d}");
    }
}
