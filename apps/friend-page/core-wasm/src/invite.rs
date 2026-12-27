//! Handshake 3 on the friend's side (invite.md § Steps 2 and 5, § Receiving
//! on the friend's side), for the page (C67, #1468): the core's own
//! [`InviteJoining`], made with the device ID only, since the page's device
//! key is a `WebCrypto` key that never enters the core (N8). Every envelope
//! is sealed and signed by the page as any other (`seal`, `seal_finish`).
//!
//! The attempt is not kept here: the page stores what it sent (the link,
//! the statement, the kind and the request's `ts`) and gives them back with
//! the answer, so an answer read days later, after a reload, is checked
//! against the very transcript the request proved.
//!
//! Also the two signed documents that follow an accept, checked against
//! the owner's pinned device: the grant (`grant.issue`) and an Agent Card
//! (`card.update`).

use batonly_core::crypto::EncKeyStatement;
use batonly_core::envelope::Payload;
use batonly_core::grant::{Grant, GrantMessage};
use batonly_core::jws::{self, DocumentType};
use batonly_core::pairing::PairingError;
use batonly_core::pairing::PairingSecret;
use batonly_core::pairing::invite::InviteLink;
use batonly_core::pairing::invite::handshake::{FriendEvent, InviteJoining, JoinerKind};
use batonly_core::types::{DeviceId, Timestamp, b64u_encode};
use serde_json::{Value, json};

use super::{R, Refusal, State, bad, device, fixed, ring, s, time};

/// The link as the page stored it: `{relay, device_id, enc_pk, secret,
/// expires_at, name}`, `name` exactly as in the link (or null).
fn link(v: &Value) -> R<InviteLink> {
    let l = v.get("link").ok_or_else(|| bad("link is missing"))?;
    let expires_at: Timestamp = s(l, "expires_at")?
        .parse()
        .map_err(|_| bad("link.expires_at is not a timestamp"))?;
    let name = match l.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(n)) => Some(n.clone()),
        Some(_) => return Err(bad("link.name is not a string")),
    };
    InviteLink::with_secret(
        s(l, "relay")?,
        device(l, "device_id")?,
        fixed(l, "enc_pk")?,
        PairingSecret::from_bytes(fixed(l, "secret")?),
        expires_at,
        name,
        Vec::new(),
    )
    .map_err(|e| pairing_refusal(&e))
}

fn kind(v: &Value) -> R<JoinerKind> {
    JoinerKind::parse(s(v, "kind")?).ok_or_else(|| bad("kind is not a kind of device"))
}

fn pairing_refusal(e: &PairingError) -> Refusal {
    let code = match e {
        PairingError::Expired => "invite.link_expired",
        PairingError::WrongSession => "invite.wrong_session",
        PairingError::Unexpected(_) => "invite.unexpected",
        PairingError::MalformedPayload(_) => "invite.malformed_link",
        PairingError::MalformedMessage(_) => "invite.malformed",
        _ => "invite.failed",
    };
    Refusal::new(code, e.to_string())
}

/// `{device_id, link, kind, ts}` -> `{to, recipient_enc_pk, type, body,
/// ttl, pair_token, statement}`: the `invite.request` to seal at `ts` (ms)
/// with this device's current statement, and push with `pair_token`.
/// `invite.link_expired` when the link has less than a minute left: send
/// nothing.
pub(crate) fn request(st: &State, v: &Value) -> R<Value> {
    let r = ring(st, v)?;
    let statement = r.keys.current_statement().clone();
    let ts = time(v, "ts")?;
    let joining =
        InviteJoining::for_device(link(v)?, &r.device, &statement, kind(v)?, Vec::new(), ts)
            .map_err(|e| pairing_refusal(&e))?;
    let ttl = joining
        .request_ttl(ts)
        .ok_or_else(|| Refusal::new("invite.link_expired", "less than a minute left"))?;
    let body = Value::Object(joining.request().to_body());
    Ok(json!({
        "to": joining.inviter().as_str(),
        "recipient_enc_pk": b64u_encode(joining.link().enc_pk),
        "type": "invite.request",
        "body": body,
        "ttl": ttl,
        "pair_token": joining.token().to_b64u(),
        "statement": statement.to_value(),
    }))
}

/// `{device_id, link, kind, statement, ts, now, from, type, body}` -> what
/// an opened answer means: `{paired: {device_id, enc_key, name, versions}}`
/// or `{declined: code, may_ask_again}`. `statement`, `kind` and `ts` are
/// the request's, as stored. Refusals: `invite.wrong_session` (another
/// link's token: ignored), `invite.unexpected` and `invite.malformed`
/// (dropped; the wait goes on), `invite.bad_accept` (an accept with this
/// link's token that does not verify: the attempt ends, nothing is saved).
pub(crate) fn answer(v: &Value) -> R<Value> {
    let me = device(v, "device_id")?;
    let statement = EncKeyStatement::verify(
        v.get("statement")
            .ok_or_else(|| bad("statement is missing"))?,
        &me,
    )
    .map_err(|_| bad("statement is not this device's"))?;
    let mut joining = InviteJoining::for_device(
        link(v)?,
        &me,
        &statement,
        kind(v)?,
        Vec::new(),
        time(v, "ts")?,
    )
    .map_err(|e| pairing_refusal(&e))?;
    let from = device(v, "from")?;
    let ty = s(v, "type")?;
    let body = v
        .get("body")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| bad("body is missing or not an object"))?;
    let payload = Payload::new(0, ty, body);
    match joining.handle(&from, &payload, time(v, "now")?) {
        Ok(FriendEvent::Paired(p)) => Ok(json!({"paired": {
            "device_id": p.device_id.as_str(),
            "enc_key": p.enc_key.to_value(),
            "name": p.name,
            "versions": p.versions,
        }})),
        Ok(FriendEvent::Declined(o)) => Ok(json!({
            "declined": o.code(),
            "may_ask_again": o.may_ask_again(),
        })),
        Err(e @ (PairingError::WrongSession | PairingError::Unexpected(_))) => {
            Err(pairing_refusal(&e))
        }
        Err(e) if ty == "invite.accept" => Err(Refusal::new("invite.bad_accept", e.to_string())),
        Err(e) => Err(pairing_refusal(&e)),
    }
}

/// `{grant, provider, me, held, message}` -> the grant as received, after
/// the checks A makes on a `grant.issue` or `grant.revoke` (`message`)
/// (grant.md § Verify, § Revocation): signed by the owner's pinned device
/// (`provider`), for this device (`me`, the requester), `status` active on
/// an issue and revoked on a revoke, and against the grant the page holds
/// (`held`, as received, or null): a higher revision of the same grant, a
/// revoked grant never active again, a re-delivered revoke accepted as is.
/// The page checks `expires_at` itself, against its own clock.
pub(crate) fn grant_accept(v: &Value) -> R<Value> {
    let raw = v.get("grant").ok_or_else(|| bad("grant is missing"))?;
    let message = match s(v, "message")? {
        "grant.issue" => GrantMessage::Issue,
        "grant.revoke" => GrantMessage::Revoke,
        _ => return Err(bad("message is not grant.issue or grant.revoke")),
    };
    let held = match v.get("held") {
        None | Some(Value::Null) => None,
        Some(h) => Some(Grant::from_value(h).map_err(|_| bad("held is not a grant"))?),
    };
    Grant::accept(
        raw,
        &device(v, "provider")?,
        &device(v, "me")?,
        held.as_ref(),
        message,
    )
    .map_err(|e| Refusal::new("grant.invalid", e.to_string()))?;
    Ok(raw.clone())
}

/// `{card, provider}` -> the Agent Card as received, its signature verified
/// against the owner's pinned device (agent-card.md § Signing, Verify,
/// step 2). The page reads the rest of it as untrusted text.
pub(crate) fn card_verify(v: &Value) -> R<Value> {
    let raw = v.get("card").ok_or_else(|| bad("card is missing"))?;
    let provider: DeviceId = device(v, "provider")?;
    jws::verify(raw, &provider, DocumentType::AgentCard)
        .map_err(|e| Refusal::new("card.bad_signature", e.to_string()))?;
    Ok(raw.clone())
}
