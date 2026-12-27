//! Native tests of `open` while the page joins by an invite link (C67 part
//! two): with `joining_owner`, the link's owner is let through for
//! `invite.accept` and `invite.decline` only (`invite::handshake::kind::
//! FRIEND_FROM_OWNER`), as the real engine sends them; the six-word list
//! (`joining_inviter`) does not open them, and the two are never given
//! together.

use batonly_core::crypto::DeviceKey;
use batonly_core::types::{b64u_decode, b64u_encode};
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

fn sign(key: &DeviceKey, input: &Value) -> String {
    let msg = b64u_decode(input.as_str().expect("signing_input")).expect("b64u");
    b64u_encode(key.signing_key().sign(&msg).to_bytes())
}

/// 2026-11-12, in ms.
const T0: u64 = 1_794_492_150_000;

fn new_ring(dk: &DeviceKey, now: u64) -> Value {
    let begun = ok(&json!({"op": "key_new", "device_id": dk.device_id().as_str(), "now": now}));
    ok(&json!({"op": "key_finish", "sig": sign(dk, &begun["signing_input"])}))
}

/// The two pages' rings, made once (a ring's keys are never older than the
/// last one made); `seal` needs neither loaded.
struct Rings {
    friend: Value,
}

fn rings(owner: &DeviceKey, friend: &DeviceKey) -> Rings {
    let friend_ring = new_ring(friend, T0);
    ok(&json!({"op": "ring_forget"}));
    new_ring(owner, T0);
    Rings {
        friend: friend_ring,
    }
}

/// The owner's envelope of `kind` to the friend; the friend's ring is left
/// loaded.
fn from_owner(r: &Rings, owner: &DeviceKey, friend: &DeviceKey, kind: &str) -> Value {
    let begun = ok(&json!({
        "op": "seal", "from": owner.device_id().as_str(), "to": friend.device_id().as_str(),
        "recipient_enc_pk": r.friend["statement"]["enc_pk"], "ts": T0, "ttl": 3600,
        "payload": {"seq": 1, "type": kind, "body": {}},
    }));
    let sent = ok(
        &json!({"op": "seal_finish", "id": begun["id"], "sig": sign(owner, &begun["signing_input"])}),
    );
    ok(
        &json!({"op": "ring_load", "device_id": friend.device_id().as_str(),
        "stored": r.friend["stored"]}),
    );
    sent["envelope"].clone()
}

fn open(friend: &DeviceKey, env: &Value, joining: &[(&str, &DeviceKey)]) -> Value {
    let mut req = json!({
        "op": "open", "device_id": friend.device_id().as_str(), "envelope": env,
        "paired": [], "state": null, "now": T0 + 1_000,
    });
    for (k, d) in joining {
        req[*k] = json!(d.device_id().as_str());
    }
    req
}

#[test]
fn the_links_owner_opens_its_answer_to_the_request_and_nothing_else() {
    let (owner, friend) = (
        DeviceKey::from_seed(&[50; 32]),
        DeviceKey::from_seed(&[51; 32]),
    );
    let r = rings(&owner, &friend);
    for kind in ["invite.accept", "invite.decline"] {
        let env = from_owner(&r, &owner, &friend, kind);
        let opened = ok(&open(&friend, &env, &[("joining_owner", &owner)]));
        assert_eq!(opened["payload"]["type"], kind);
        // The six-word list is another handshake's: it does not open them.
        let refused = code(&open(&friend, &env, &[("joining_inviter", &owner)]));
        assert_ne!(refused, "ok", "{kind}");
        // Nor does a device the page is not joining.
        assert_eq!(code(&open(&friend, &env, &[])), refused, "{kind}");
    }
    for kind in ["a2a.request", "pair.nonce", "grant.issue"] {
        let env = from_owner(&r, &owner, &friend, kind);
        assert_eq!(
            code(&open(&friend, &env, &[("joining_owner", &owner)])),
            code(&open(&friend, &env, &[])),
            "{kind} from the link's owner before the page is paired"
        );
    }
}

#[test]
fn joining_by_six_words_and_by_a_link_are_never_given_together() {
    let (owner, friend) = (
        DeviceKey::from_seed(&[52; 32]),
        DeviceKey::from_seed(&[53; 32]),
    );
    let r = rings(&owner, &friend);
    let env = from_owner(&r, &owner, &friend, "invite.accept");
    assert_eq!(
        code(&open(
            &friend,
            &env,
            &[("joining_owner", &owner), ("joining_inviter", &owner)]
        )),
        "request.invalid"
    );
}
