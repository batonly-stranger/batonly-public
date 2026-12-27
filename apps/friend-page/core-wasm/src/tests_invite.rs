//! Native tests of handshake 3 on the friend's side (C67, `invite.rs`):
//! the page's ops against the owner's side of the core itself
//! (`check_request`, `CheckedRequest::accept`), so both ends of the wire
//! are the code that ships.

use batonly_core::crypto::{DeviceKey, EncKeyStatement};
use batonly_core::jws::{self, DocumentType};
use batonly_core::pairing::invite::InviteLink;
use batonly_core::pairing::invite::handshake::{DeclineReason, JoinerKind, check_request};
use batonly_core::types::{Timestamp, b64u_decode, b64u_encode};
use ed25519_dalek::Signer as _;
use serde_json::{Value, json};

use super::call;

fn run(req: &Value) -> Value {
    serde_json::from_slice(&call(req.to_string().as_bytes())).expect("answer is JSON")
}

fn ok(req: &Value) -> Value {
    let a = run(req);
    assert_eq!(a["ok"], true, "{req}: {a}");
    a["out"].clone()
}

fn code(req: &Value) -> String {
    let a = run(req);
    assert_eq!(a["ok"], false, "{req}: {a}");
    a["error"]["code"].as_str().expect("code").to_owned()
}

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn sign(key: &DeviceKey, input: &Value) -> String {
    let msg = b64u_decode(input.as_str().expect("signing_input")).expect("b64u");
    b64u_encode(key.signing_key().sign(&msg).to_bytes())
}

/// 2026-11-12, in ms.
const T0: u64 = 1_794_492_150_000;
const RELAY: &str = "wss://relay.batonly.ai/v1/ws";

fn at(ms: u64) -> Timestamp {
    Timestamp::from_unix_millis(i64::try_from(ms).expect("ms"))
}

/// A ring for `dk` made through the page's own ops; its statement.
fn new_ring(dk: &DeviceKey, now: u64) -> Value {
    let begun = ok(&json!({"op": "key_new", "device_id": dk.device_id().as_str(), "now": now}));
    ok(&json!({"op": "key_finish", "sig": sign(dk, &begun["signing_input"])}))["statement"].clone()
}

struct World {
    owner: DeviceKey,
    owner_statement: EncKeyStatement,
    friend: DeviceKey,
    link: InviteLink,
}

/// The owner's statement and link, then the friend's ring, left loaded.
fn world(name: Option<&str>) -> World {
    let owner = key(40);
    let st = new_ring(&owner, T0);
    ok(&json!({"op": "ring_forget"}));
    let owner_statement = EncKeyStatement::verify(&st, &owner.device_id()).expect("statement");
    let enc_pk = owner_statement.public_key().expect("pk");
    let link = InviteLink::create(
        RELAY,
        owner.device_id(),
        enc_pk,
        name.map(str::to_owned),
        Vec::new(),
        at(T0),
    )
    .expect("link");
    let friend = key(41);
    new_ring(&friend, T0);
    World {
        owner,
        owner_statement,
        friend,
        link,
    }
}

/// The link as the page stores it.
fn page_link(l: &InviteLink) -> Value {
    json!({
        "relay": l.relay,
        "device_id": l.device_id.as_str(),
        "enc_pk": b64u_encode(l.enc_pk),
        "secret": l.secret.to_b64u().as_str(),
        "expires_at": l.expires_at.to_string(),
        "name": l.name,
    })
}

fn request(w: &World, kind: &str, ts: u64) -> Value {
    ok(&json!({
        "op": "invite_request", "device_id": w.friend.device_id().as_str(),
        "link": page_link(&w.link), "kind": kind, "ts": ts,
    }))
}

fn answer(w: &World, sent: &Value, kind: &str, ts: u64, now: u64, ty: &str, body: &Value) -> Value {
    json!({
        "op": "invite_answer", "device_id": w.friend.device_id().as_str(),
        "link": page_link(&w.link), "kind": kind, "statement": sent["statement"], "ts": ts,
        "now": now, "from": w.owner.device_id().as_str(), "type": ty, "body": body,
    })
}

fn checked(
    w: &World,
    sent: &Value,
    now: u64,
) -> batonly_core::pairing::invite::handshake::CheckedRequest {
    check_request(
        &w.link,
        &w.friend.device_id(),
        sent["body"].as_object().expect("body"),
        false,
        at(now),
    )
    .expect("the owner's side accepts the page's request")
}

#[test]
fn the_pages_request_passes_the_owners_checks_and_its_accept_pairs() {
    let w = world(Some("Sam"));
    let sent = request(&w, "iphone", T0 + 1_000);
    assert_eq!(sent["type"], "invite.request");
    assert_eq!(sent["to"], w.owner.device_id().as_str());
    assert_eq!(sent["recipient_enc_pk"], b64u_encode(w.link.enc_pk));
    assert_eq!(sent["pair_token"], w.link.relay_token().to_b64u());
    // The ttl ends with the link, in whole seconds.
    assert_eq!(sent["ttl"], 24 * 3600 - 1);
    let c = checked(&w, &sent, T0 + 2_000);
    assert_eq!(c.kind, JoinerKind::Iphone);
    let accept = c
        .accept(&w.link, &w.owner_statement, Vec::new())
        .expect("accept");
    let out = ok(&answer(
        &w,
        &sent,
        "iphone",
        T0 + 1_000,
        T0 + 3_000,
        "invite.accept",
        &Value::Object(accept.to_body()),
    ));
    assert_eq!(out["paired"]["device_id"], w.owner.device_id().as_str());
    assert_eq!(out["paired"]["name"], "Sam");
    assert_eq!(out["paired"]["enc_key"], w.owner_statement.to_value());
}

/// A page closed overnight: the accept is read after the link ran out. It
/// is checked against the request's own time, so it still pairs.
#[test]
fn an_accept_read_after_the_link_ran_out_still_pairs() {
    let w = world(None);
    let sent = request(&w, "other", T0);
    let accept = checked(&w, &sent, T0)
        .accept(&w.link, &w.owner_statement, Vec::new())
        .expect("accept");
    let three_days = T0 + 3 * 24 * 3600 * 1000;
    let out = ok(&answer(
        &w,
        &sent,
        "other",
        T0,
        three_days,
        "invite.accept",
        &Value::Object(accept.to_body()),
    ));
    assert_eq!(out["paired"]["name"], Value::Null);
}

/// The transcript binds the name byte for byte: a name with spaces at its
/// ends goes in as the link has it.
#[test]
fn the_name_goes_in_exactly_as_the_link_has_it() {
    let w = world(Some(" Sam "));
    let sent = request(&w, "mac", T0);
    let accept = checked(&w, &sent, T0)
        .accept(&w.link, &w.owner_statement, Vec::new())
        .expect("accept");
    let body = Value::Object(accept.to_body());
    ok(&answer(&w, &sent, "mac", T0, T0, "invite.accept", &body));
    // The page that stored the name trimmed would fail the accept.
    let mut trimmed = answer(&w, &sent, "mac", T0, T0, "invite.accept", &body);
    trimmed["link"]["name"] = json!("Sam");
    assert_eq!(code(&trimmed), "invite.bad_accept");
}

#[test]
fn every_kind_of_the_list_is_sent_and_nothing_else() {
    let w = world(Some("Sam"));
    for k in JoinerKind::ALL {
        let sent = request(&w, k.as_str(), T0);
        assert_eq!(sent["body"]["kind"], k.as_str());
        assert_eq!(checked(&w, &sent, T0).kind, k);
    }
    for k in ["tablet", "Android", "", "iPhone"] {
        assert_eq!(
            code(&json!({
                "op": "invite_request", "device_id": w.friend.device_id().as_str(),
                "link": page_link(&w.link), "kind": k, "ts": T0,
            })),
            "request.invalid",
            "{k}"
        );
    }
}

#[test]
fn a_link_with_less_than_a_minute_left_sends_nothing() {
    let w = world(Some("Sam"));
    let late = T0 + (24 * 3600 - 59) * 1000;
    assert_eq!(
        code(&json!({
            "op": "invite_request", "device_id": w.friend.device_id().as_str(),
            "link": page_link(&w.link), "kind": "ipad", "ts": late,
        })),
        "invite.link_expired"
    );
}

#[test]
fn declines_map_to_their_codes_and_only_busy_may_ask_again() {
    let w = world(Some("Sam"));
    let sent = request(&w, "android_phone", T0);
    let c = checked(&w, &sent, T0);
    for (reason, want, again) in [
        (DeclineReason::LinkUsed, "invite.link_used", false),
        (DeclineReason::LinkWithdrawn, "invite.link_withdrawn", false),
        (DeclineReason::LinkExpired, "invite.link_expired", false),
        (DeclineReason::Removed, "invite.removed", false),
        (DeclineReason::AgentBusy, "invite.agent_busy", true),
    ] {
        let body = Value::Object(c.decline(reason).to_body());
        let out = ok(&answer(
            &w,
            &sent,
            "android_phone",
            T0,
            T0,
            "invite.decline",
            &body,
        ));
        assert_eq!(out["declined"], want);
        assert_eq!(out["may_ask_again"], again);
    }
    // A reason from a newer owner: final, as a link that no longer works.
    let mut body = Value::Object(c.decline(DeclineReason::LinkUsed).to_body());
    body["reason"] = json!("something_new");
    let out = ok(&answer(
        &w,
        &sent,
        "android_phone",
        T0,
        T0,
        "invite.decline",
        &body,
    ));
    assert_eq!(out["declined"], "invite.used_up");
}

#[test]
fn an_accept_that_does_not_verify_ends_the_attempt_and_others_are_dropped() {
    let w = world(Some("Sam"));
    let sent = request(&w, "windows", T0);
    let accept = Value::Object(
        checked(&w, &sent, T0)
            .accept(&w.link, &w.owner_statement, Vec::new())
            .expect("accept")
            .to_body(),
    );
    // A changed proof.
    let mut bad = accept.clone();
    bad["proof"] = json!(b64u_encode([7u8; 32]));
    assert_eq!(
        code(&answer(&w, &sent, "windows", T0, T0, "invite.accept", &bad)),
        "invite.bad_accept"
    );
    // Another name.
    let mut bad = accept.clone();
    bad["name"] = json!("Mallory");
    assert_eq!(
        code(&answer(&w, &sent, "windows", T0, T0, "invite.accept", &bad)),
        "invite.bad_accept"
    );
    // A request for another kind than the one sent: another transcript.
    assert_eq!(
        code(&answer(
            &w,
            &sent,
            "linux",
            T0,
            T0,
            "invite.accept",
            &accept
        )),
        "invite.bad_accept"
    );
    // Another link's token: ignored.
    let mut other = accept.clone();
    other["token"] = json!(b64u_encode([9u8; 32]));
    assert_eq!(
        code(&answer(
            &w,
            &sent,
            "windows",
            T0,
            T0,
            "invite.accept",
            &other
        )),
        "invite.wrong_session"
    );
    // From another device, or of another type: dropped.
    let mut from_other = answer(&w, &sent, "windows", T0, T0, "invite.accept", &accept);
    from_other["from"] = json!(key(42).device_id().as_str());
    assert_eq!(code(&from_other), "invite.unexpected");
    assert_eq!(
        code(&answer(
            &w,
            &sent,
            "windows",
            T0,
            T0,
            "card.update",
            &accept
        )),
        "invite.unexpected"
    );
    // A statement that is not this device's.
    let mut wrong = answer(&w, &sent, "windows", T0, T0, "invite.accept", &accept);
    wrong["statement"] = w.owner_statement.to_value();
    assert_eq!(code(&wrong), "request.invalid");
}

/// The example grant, made the owner's (`owner`) for `me`, with `revision`
/// and `status`, and signed.
fn signed_grant(owner: &DeviceKey, me: &str, revision: u64, status: &str) -> Value {
    let mut g: Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/examples/grant.valid.json"
    ))
    .expect("json");
    g["provider"] = json!(owner.device_id().as_str());
    g["requester"] = json!(me);
    g["revision"] = json!(revision);
    g["status"] = json!(status);
    g["signatures"] = json!([]);
    let sig = jws::sign(&g, owner.signing_key(), DocumentType::Grant).expect("sign");
    g["signatures"] = json!([sig]);
    g
}

#[test]
fn a_grant_is_accepted_as_the_core_accepts_it() {
    let owner = key(45);
    let provider = owner.device_id();
    let me = key(46).device_id();
    let other = key(47).device_id();
    let accept = |g: &Value, held: &Value, message: &str| json!({"op": "grant_accept", "grant": g, "provider": provider.as_str(), "me": me.as_str(), "held": held, "message": message});
    let g1 = signed_grant(&owner, me.as_str(), 1, "active");
    assert_eq!(ok(&accept(&g1, &Value::Null, "grant.issue")), g1);
    // A changed grant, or one signed by someone else.
    let mut changed = g1.clone();
    changed["revision"] = json!(99);
    assert_eq!(
        code(&accept(&changed, &Value::Null, "grant.issue")),
        "grant.invalid"
    );
    let stranger = signed_grant(&key(48), me.as_str(), 1, "active");
    assert_eq!(
        code(&accept(&stranger, &Value::Null, "grant.issue")),
        "grant.invalid"
    );
    // Another friend's grant.
    let theirs = signed_grant(&owner, other.as_str(), 1, "active");
    assert_eq!(
        code(&accept(&theirs, &Value::Null, "grant.issue")),
        "grant.invalid"
    );
    // A revoked grant sent as an issue; an active one sent as a revoke.
    let r2 = signed_grant(&owner, me.as_str(), 2, "revoked");
    assert_eq!(code(&accept(&r2, &g1, "grant.issue")), "grant.invalid");
    let g2 = signed_grant(&owner, me.as_str(), 2, "active");
    assert_eq!(code(&accept(&g2, &g1, "grant.revoke")), "grant.invalid");
    // Not newer than the one held.
    assert_eq!(code(&accept(&g1, &g2, "grant.issue")), "grant.invalid");
    assert_eq!(ok(&accept(&g2, &g1, "grant.issue")), g2);
    // The revoke; a re-delivered revoke; never active again.
    assert_eq!(ok(&accept(&r2, &g1, "grant.revoke")), r2);
    assert_eq!(ok(&accept(&r2, &r2, "grant.revoke")), r2);
    let g3 = signed_grant(&owner, me.as_str(), 3, "active");
    assert_eq!(code(&accept(&g3, &r2, "grant.issue")), "grant.invalid");
    // A message that is neither.
    assert_eq!(
        code(&accept(&g1, &Value::Null, "grant.change")),
        "request.invalid"
    );
}

#[test]
fn the_agent_card_verifies_against_the_pinned_owner() {
    let grant: Value = serde_json::from_str(include_str!(
        "../../../../docs/protocol/examples/grant.valid.json"
    ))
    .expect("json");
    let provider = grant["provider"].clone();
    let owner = key(44);
    let mut card = json!({"name": "Sam's agent", "skills": [], "signatures": []});
    let sig = jws::sign(&card, owner.signing_key(), DocumentType::AgentCard).expect("sign");
    card["signatures"] = json!([sig]);
    let id = owner.device_id();
    assert_eq!(
        ok(&json!({"op": "card_verify", "card": card, "provider": id.as_str()})),
        card
    );
    let mut changed = card.clone();
    changed["name"] = json!("Someone else");
    assert_eq!(
        code(&json!({"op": "card_verify", "card": changed, "provider": id.as_str()})),
        "card.bad_signature"
    );
    // A grant's signature is not an Agent Card's.
    assert_eq!(
        code(&json!({"op": "card_verify", "card": grant, "provider": provider})),
        "card.bad_signature"
    );
}
