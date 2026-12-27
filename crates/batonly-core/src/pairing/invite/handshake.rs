//! Handshake 3: getting in on an invite link without the six words
//! (C8, #1409), exactly as [invite.md](../../../../../docs/protocol/invite.md)
//! specifies. Protocol only, with no I/O, no clock and no storage, so the
//! connector (the owner's side) and the friend's page and app (the
//! friend's side, through the wasm build) run the same code.
//!
//! - [`InviteTranscript`] and its two proofs, under their own `-v3` labels
//!   ([`REQUEST_CONTEXT`], [`ACCEPT_CONTEXT`]): a handshake-2 proof never
//!   passes as a handshake-3 one, or the reverse.
//! - The bodies: [`InviteRequest`] (closed), [`InviteAccept`] and
//!   [`InviteDecline`], and `pair.remove`'s `reason` ([`RemoveReason`]).
//! - **The owner's side:** [`check_request`] runs invite.md § Receiving a
//!   request, checks 1 to 5, and returns a [`CheckedRequest`] that can only
//!   be answered with [`CheckedRequest::accept`] or
//!   [`CheckedRequest::decline`]. Which answer is the connector's (the
//!   record's state and § The owner's answer, `InviteRecord::answer`).
//! - **The friend's side:** [`InviteJoining`]: the request it pushes, what
//!   it admits before its pair is saved, and what an answer means
//!   ([`FriendEvent`], [`Outcome`]).
//! - **Not admitted (N4):** [`kind::OWNER_FROM_NOT_ADMITTED`] is all the
//!   owner's computer opens from a device it has not admitted, for
//!   [`crate::envelope::OpenContext::provisional`]; every other type is
//!   refused in the core's receiving step 10, whatever token carried it at
//!   the relay.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{CLOCK_SLACK_SECS, HANDSHAKE, InviteLink, LIFETIME_SECS};
use crate::crypto::{DeviceKey, EncKeyStatement};
use crate::envelope::Payload;
use crate::jcs;
use crate::pairing::payload::key32;
use crate::pairing::session::verify_current;
use crate::pairing::{
    PairingError, PairingSecret, RelayToken, VERSIONS, feature_ok, mac, parse_features,
    parse_versions, proof_matches,
};
use crate::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};

/// MAC context of the request proof: `BLAKE2b-256(key=S,
/// "batonly-invite-request-v3" 0x00 JCS(transcript))`.
pub const REQUEST_CONTEXT: &[u8] = b"batonly-invite-request-v3";

/// MAC context of the accept proof, over the same transcript.
pub const ACCEPT_CONTEXT: &[u8] = b"batonly-invite-accept-v3";

/// `invite_accept_ttl` (invite.md § Values; N2): 7 days, like the
/// `grant.issue` the accept travels with.
pub const ACCEPT_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// `invite_decline_ttl` (invite.md § Values; N2): 24 hours, so a page
/// closed overnight still learns why it was refused.
pub const DECLINE_TTL_SECS: u64 = 24 * 60 * 60;

/// The shortest `ttl` of an `invite.request`: a friend's side with less
/// than this left on the link treats it as expired and sends nothing
/// (invite.md § Messages).
pub const REQUEST_TTL_MIN_SECS: u64 = 60;

/// The handshake-3 payload types, and what each side admits from a device
/// it has not paired with (envelope.md § Receiving, rule 4).
pub mod kind {
    /// Friend to owner: getting in on the link.
    pub const REQUEST: &str = "invite.request";
    /// Owner to friend: let in.
    pub const ACCEPT: &str = "invite.accept";
    /// Owner to friend: not let in, and why.
    pub const DECLINE: &str = "invite.decline";
    /// Every handshake-3 type, for the core's list of known types.
    pub const ALL: &[&str] = &[REQUEST, ACCEPT, DECLINE];
    /// What the owner's computer opens from a device it has not admitted
    /// (no pair record and no live grant from an admission), while it holds
    /// an invite record: `invite.request` only (invite.md § Not admitted,
    /// N4). Everything else is dropped unanswered and logged
    /// (`invite.not_admitted`).
    pub const OWNER_FROM_NOT_ADMITTED: &[&str] = &[REQUEST];
    /// What the friend's side opens from the owner named in the link until
    /// its pair is saved (invite.md § Receiving on the friend's side).
    pub const FRIEND_FROM_OWNER: &[&str] = &[ACCEPT, DECLINE];
}

/// The log code for an envelope from a device the owner's computer has not
/// admitted (errors.md § Invite).
pub const NOT_ADMITTED: &str = "invite.not_admitted";

/// Whether the owner's computer opens an envelope of `payload_type` from a
/// device it has not admitted (invite.md § Not admitted, N4): only
/// `invite.request`.
#[must_use]
pub fn opens_from_not_admitted(payload_type: &str) -> bool {
    kind::OWNER_FROM_NOT_ADMITTED.contains(&payload_type)
}

/// For [`crate::envelope::OpenContext::provisional`] on the owner's
/// computer: [`kind::OWNER_FROM_NOT_ADMITTED`] while it holds a live
/// invite record (`holds_invites`), nothing otherwise. With the strict mode
/// on, the owner makes no invite links, so nothing is opened.
#[must_use]
pub fn owner_provisional(holds_invites: bool) -> &'static [&'static str] {
    if holds_invites {
        kind::OWNER_FROM_NOT_ADMITTED
    } else {
        &[]
    }
}

// ---------- the kind of device ----------

/// The kind of device, as the friend's side says of itself (invite.md §
/// The kind of device): a hint, never checked, and never shown as a
/// person's name. A closed list: any other value makes the request
/// malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinerKind {
    /// An iPhone.
    Iphone,
    /// An iPad.
    Ipad,
    /// An Android phone.
    AndroidPhone,
    /// An Android tablet.
    AndroidTablet,
    /// A Mac.
    Mac,
    /// A Windows computer.
    Windows,
    /// A Linux computer.
    Linux,
    /// A Chromebook.
    Chromebook,
    /// Anything else; shown as "A web browser".
    Other,
}

impl JoinerKind {
    /// Every value, in the schema's order.
    pub const ALL: [Self; 9] = [
        Self::Iphone,
        Self::Ipad,
        Self::AndroidPhone,
        Self::AndroidTablet,
        Self::Mac,
        Self::Windows,
        Self::Linux,
        Self::Chromebook,
        Self::Other,
    ];

    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Iphone => "iphone",
            Self::Ipad => "ipad",
            Self::AndroidPhone => "android_phone",
            Self::AndroidTablet => "android_tablet",
            Self::Mac => "mac",
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Chromebook => "chromebook",
            Self::Other => "other",
        }
    }

    /// The value for a wire string, or `None` for anything off the list.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

// ---------- transcript and proofs ----------

/// The handshake-3 transcript (invite.md § Notation): both device IDs,
/// both encryption keys, the owner's name from the link, the friend's kind
/// of device, the relay URL byte for byte and the token. The owner builds
/// it from the invite record, never from its current name or key; the
/// friend from the link and its own statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteTranscript {
    /// The owner's device ID, from the link.
    pub inviter: DeviceId,
    /// The owner's X25519 public key, from the link.
    pub inviter_enc_pk: [u8; 32],
    /// The owner's name from the link; `None` is written as `""`.
    pub inviter_name: Option<String>,
    /// The friend's device ID.
    pub joiner: DeviceId,
    /// The friend's X25519 public key, from its signed statement.
    pub joiner_enc_pk: [u8; 32],
    /// The kind of device in `invite.request`.
    pub joiner_kind: JoinerKind,
    /// The relay URL from the link.
    pub relay: String,
    /// The link's relay token, also the session ID of every message.
    pub token: RelayToken,
}

impl InviteTranscript {
    /// The transcript for `link` and a friend.
    #[must_use]
    pub fn for_link(
        link: &InviteLink,
        joiner: DeviceId,
        joiner_enc_pk: [u8; 32],
        joiner_kind: JoinerKind,
    ) -> Self {
        Self {
            inviter: link.device_id.clone(),
            inviter_enc_pk: link.enc_pk,
            inviter_name: link.name.clone(),
            joiner,
            joiner_enc_pk,
            joiner_kind,
            relay: link.relay.clone(),
            token: link.relay_token(),
        }
    }

    /// The transcript as JSON ([`to_jcs`](Self::to_jcs) sorts the keys).
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "handshake": HANDSHAKE,
            "purpose": "invite",
            "inviter": b64u_encode(self.inviter.to_bytes()),
            "inviter_enc_pk": b64u_encode(self.inviter_enc_pk),
            "inviter_name": self.inviter_name.as_deref().unwrap_or(""),
            "joiner": b64u_encode(self.joiner.to_bytes()),
            "joiner_enc_pk": b64u_encode(self.joiner_enc_pk),
            "joiner_kind": self.joiner_kind.as_str(),
            "relay": self.relay,
            "token": self.token.to_b64u(),
        })
    }

    /// `JCS(transcript)`, the bytes both proofs cover.
    ///
    /// # Panics
    ///
    /// Never: the transcript holds only strings and a small integer.
    #[must_use]
    pub fn to_jcs(&self) -> Vec<u8> {
        jcs::to_vec(&self.to_value()).expect("transcript holds only strings")
    }

    /// The friend's proof: `BLAKE2b-256(key=S, "batonly-invite-request-v3"
    /// 0x00 JCS(transcript))`.
    #[must_use]
    pub fn request_proof(&self, secret: &PairingSecret) -> [u8; 32] {
        mac(secret.as_bytes(), &[REQUEST_CONTEXT, &[0], &self.to_jcs()])
    }

    /// The owner's proof, over the same transcript with
    /// `"batonly-invite-accept-v3"`.
    #[must_use]
    pub fn accept_proof(&self, secret: &PairingSecret) -> [u8; 32] {
        mac(secret.as_bytes(), &[ACCEPT_CONTEXT, &[0], &self.to_jcs()])
    }
}

/// `invite.request`'s `ttl` for an envelope stamped `ts` on a link that
/// ends at `expires_at`: whole seconds, rounded down, never past the link.
/// `None` when less than [`REQUEST_TTL_MIN_SECS`] is left: the friend's
/// side treats the link as expired and sends nothing.
#[must_use]
pub fn request_ttl(ts: Timestamp, expires_at: Timestamp) -> Option<u64> {
    let left_ms = expires_at.unix_millis().saturating_sub(ts.unix_millis());
    u64::try_from(left_ms.div_euclid(1000))
        .ok()
        .filter(|s| *s >= REQUEST_TTL_MIN_SECS)
}

/// Whether `token` (a body's base64url) is `expected`, in constant time.
/// Anything that is not exactly 32 bytes of base64url fails.
#[must_use]
pub fn token_matches(expected: &RelayToken, token: &str) -> bool {
    proof_matches(expected.as_bytes(), token)
}

/// The relay token a body names, when it is 32 bytes of base64url (for a
/// store to find the record by, in constant time).
#[must_use]
pub fn token_of(body: &Map<String, Value>) -> Option<[u8; 32]> {
    let s = body.get("token")?.as_str()?;
    if s.len() != 43 {
        return None;
    }
    b64u_decode(s).ok()?.try_into().ok()
}

// ---------- bodies ----------

/// The body of `invite.request` (invite.md § Messages). **Closed:** the
/// friend's side sends no free text about itself, so any member beyond
/// these makes it malformed.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteRequest {
    /// The link's relay token, base64url.
    pub token: String,
    /// The friend's signed encryption key statement.
    pub enc_key: Value,
    /// The kind of device.
    pub kind: JoinerKind,
    /// Versions the friend speaks.
    pub versions: Vec<u64>,
    /// Features the friend supports (never shown to anyone).
    pub features: Vec<String>,
    /// The request proof, base64url.
    pub proof: String,
}

const REQUEST_MEMBERS: &[&str] = &["token", "enc_key", "kind", "versions", "features", "proof"];

impl InviteRequest {
    /// The payload body. `features` is left out when empty.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("token".into(), json!(self.token));
        m.insert("enc_key".into(), self.enc_key.clone());
        m.insert("kind".into(), json!(self.kind.as_str()));
        m.insert("versions".into(), json!(self.versions));
        if !self.features.is_empty() {
            m.insert("features".into(), json!(self.features));
        }
        m.insert("proof".into(), json!(self.proof));
        m
    }

    /// Parse a body (invite.md § Receiving a request, check 1).
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedMessage`] for a member beyond the closed
    /// list, a missing or ill-typed one, or a `kind` off the list;
    /// [`PairingError::NoCommonVersion`].
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, PairingError> {
        let bad = PairingError::MalformedMessage;
        if m.keys().any(|k| !REQUEST_MEMBERS.contains(&k.as_str())) {
            return Err(bad("invite.request member"));
        }
        let str_of = |k: &'static str| m.get(k).and_then(Value::as_str).ok_or(bad(k));
        // `token` and `proof` are 32 bytes of base64url, and `enc_key` a
        // statement, as the closed schema says.
        let key32 = |k: &'static str| {
            str_of(k).and_then(|s| key32(Some(s)).map(|_| s.to_owned()).ok_or(bad(k)))
        };
        let enc_key = m
            .get("enc_key")
            .filter(|v| serde_json::from_value::<EncKeyStatement>((*v).clone()).is_ok())
            .ok_or(bad("enc_key"))?;
        let kind = JoinerKind::parse(str_of("kind")?).ok_or(bad("kind"))?;
        Ok(Self {
            token: key32("token")?,
            enc_key: enc_key.clone(),
            kind,
            versions: parse_versions(m.get("versions"), "versions")?,
            features: parse_features(m.get("features"), "features")?,
            proof: key32("proof")?,
        })
    }
}

/// The body of `invite.accept` (invite.md § Messages). Unknown members are
/// ignored, as for every open body.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteAccept {
    /// The link's relay token, base64url.
    pub token: String,
    /// The owner's statement for the link's `enc_pk`, from the record.
    pub enc_key: Value,
    /// Exactly the transcript's `inviter_name`; `None` when that is `""`.
    pub name: Option<String>,
    /// Versions the owner speaks.
    pub versions: Vec<u64>,
    /// Features the owner supports.
    pub features: Vec<String>,
    /// The accept proof, base64url.
    pub proof: String,
}

impl InviteAccept {
    /// The payload body. `name` and `features` are left out when absent
    /// or empty.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("token".into(), json!(self.token));
        m.insert("enc_key".into(), self.enc_key.clone());
        if let Some(n) = &self.name {
            m.insert("name".into(), json!(n));
        }
        m.insert("versions".into(), json!(self.versions));
        if !self.features.is_empty() {
            m.insert("features".into(), json!(self.features));
        }
        m.insert("proof".into(), json!(self.proof));
        m
    }

    /// Parse a body. The name is compared with the link's byte for byte
    /// later; here it only has to be a string.
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedMessage`] or
    /// [`PairingError::NoCommonVersion`].
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, PairingError> {
        let bad = PairingError::MalformedMessage;
        let str_of = |k: &'static str| m.get(k).and_then(Value::as_str).ok_or(bad(k));
        let enc_key = m
            .get("enc_key")
            .filter(|v| v.is_object())
            .ok_or(bad("enc_key"))?;
        let name = match m.get("name") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(bad("name")),
        };
        Ok(Self {
            token: str_of("token")?.to_owned(),
            enc_key: enc_key.clone(),
            name,
            versions: parse_versions(m.get("versions"), "versions")?,
            features: parse_features(m.get("features"), "features")?,
            proof: str_of("proof")?.to_owned(),
        })
    }
}

/// `invite.decline`'s `reason` (invite.md § The owner's answer). The one
/// place for these values: the connector's answer uses this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeclineReason {
    /// Another device asked on a spent link.
    LinkUsed,
    /// Another device asked on a withdrawn link.
    LinkWithdrawn,
    /// Read at or after `expires_at`.
    LinkExpired,
    /// The device the owner removed asked on the link it held.
    Removed,
    /// The agent serves someone else (C17). The link is not spent.
    AgentBusy,
}

impl DeclineReason {
    /// Every reason, in the schema's order.
    pub const ALL: [Self; 5] = [
        Self::LinkUsed,
        Self::LinkWithdrawn,
        Self::LinkExpired,
        Self::Removed,
        Self::AgentBusy,
    ];

    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinkUsed => "link_used",
            Self::LinkWithdrawn => "link_withdrawn",
            Self::LinkExpired => "link_expired",
            Self::Removed => "removed",
            Self::AgentBusy => "agent_busy",
        }
    }

    /// The reason for a wire value, or `None` for one this build does not
    /// know.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// Whether it ends this device's attempts on this link: every reason
    /// but `agent_busy`. The friend's side deletes the link's secret then.
    #[must_use]
    pub fn is_final(self) -> bool {
        self != Self::AgentBusy
    }
}

/// The body of `invite.decline`.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteDecline {
    /// The link's relay token, base64url.
    pub token: String,
    /// Why; `None` for a reason this build does not know (from a newer
    /// owner), which is treated as final.
    pub reason: Option<DeclineReason>,
}

impl InviteDecline {
    /// The payload body.
    ///
    /// # Panics
    ///
    /// When `reason` is `None`: only a received decline can carry an
    /// unknown reason.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let reason = self
            .reason
            .expect("a decline this build sends has a reason");
        let mut m = Map::new();
        m.insert("token".into(), json!(self.token));
        m.insert("reason".into(), json!(reason.as_str()));
        m
    }

    /// Parse a body. An unknown `reason` string parses, as `None`.
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedMessage`] for a missing `token` or
    /// `reason`.
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, PairingError> {
        let bad = PairingError::MalformedMessage;
        let token = m.get("token").and_then(Value::as_str).ok_or(bad("token"))?;
        let reason = m
            .get("reason")
            .and_then(Value::as_str)
            .ok_or(bad("reason"))?;
        Ok(Self {
            token: token.to_owned(),
            reason: DeclineReason::parse(reason),
        })
    }
}

/// `pair.remove`'s optional `reason` (invite.md § Messages).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveReason {
    /// No reason, or one this build does not know: removed or unpaired.
    Removed,
    /// `"replaced"`: the device's invite link moved to another device
    /// before it passed a card (`invite.replaced`).
    Replaced,
}

impl RemoveReason {
    /// `pair.remove`'s body for this reason.
    #[must_use]
    pub fn to_body(self) -> Map<String, Value> {
        let mut m = Map::new();
        if self == Self::Replaced {
            m.insert("reason".into(), json!("replaced"));
        }
        m
    }

    /// The reason a `pair.remove` body carries. A receiver that does not
    /// know a reason ignores it.
    #[must_use]
    pub fn of_body(m: &Map<String, Value>) -> Self {
        if m.get("reason").and_then(Value::as_str) == Some("replaced") {
            Self::Replaced
        } else {
            Self::Removed
        }
    }
}

// ---------- the owner's side ----------

/// Why the owner's computer drops an `invite.request` unanswered
/// (invite.md § Receiving a request). Each is logged with its code and
/// never answered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RequestRefusal {
    /// Check 1: the body breaks the closed schema.
    #[error("malformed invite.request: {0}")]
    Malformed(PairingError),
    /// Check 2: the `token` is not this link's (`invite.unknown_link`).
    #[error("invite.unknown_link")]
    UnknownLink,
    /// Check 3: the request proof does not verify (`invite.bad_proof`).
    #[error("invite.bad_proof")]
    BadProof,
    /// Check 4: `enc_key` is not a current statement signed by the sender.
    #[error("invite.request enc_key: {0}")]
    BadEncKey(PairingError),
    /// Check 5: the sender holds a pair with this computer made another
    /// way (`invite.already_paired`).
    #[error("invite.already_paired")]
    AlreadyPaired,
}

impl RequestRefusal {
    /// The errors.md code it is logged with; `None` for a malformed body
    /// or statement, which has no code of its own.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Malformed(_) | Self::BadEncKey(_) => None,
            Self::UnknownLink => Some("invite.unknown_link"),
            Self::BadProof => Some("invite.bad_proof"),
            Self::AlreadyPaired => Some("invite.already_paired"),
        }
    }
}

/// An `invite.request` that passed invite.md § Receiving a request. Only
/// such a request is answered, and only with [`accept`](Self::accept) or
/// [`decline`](Self::decline). Nothing in it is read into the grant, and
/// nothing it carries is a person's name.
#[derive(Debug, Clone)]
pub struct CheckedRequest {
    /// The friend's device: the envelope's verified sender.
    pub joiner: DeviceId,
    /// Its statement, verified against `joiner`: the key to pin.
    pub enc_key: EncKeyStatement,
    /// The kind of device it says it is.
    pub kind: JoinerKind,
    /// Versions it speaks.
    pub versions: Vec<u64>,
    /// Features it supports.
    pub features: Vec<String>,
    /// The transcript its proof covered, which the accept proof covers
    /// too.
    pub transcript: InviteTranscript,
}

/// Run invite.md § Receiving a request on an `invite.request` body from
/// `from` (the opened envelope's verified sender), for the invite link
/// `link` the owner's computer found by the body's `token`, rebuilt from
/// its record (never from the current name or key). `paired_otherwise`:
/// `from` already holds a pair with this computer made by another link or
/// by the six words (the holder of this link passes: `false`).
///
/// A token that names a six-word session is the caller's to see
/// (`invite.wrong_handshake`): such a link is never an [`InviteLink`].
///
/// # Errors
///
/// The first check that fails, in invite.md's order.
pub fn check_request(
    link: &InviteLink,
    from: &DeviceId,
    body: &Map<String, Value>,
    paired_otherwise: bool,
    now: Timestamp,
) -> Result<CheckedRequest, RequestRefusal> {
    // 1. The closed body.
    let req = InviteRequest::from_body(body).map_err(RequestRefusal::Malformed)?;
    // 2. This link's token.
    let token = link.relay_token();
    if !token_matches(&token, &req.token) {
        return Err(RequestRefusal::UnknownLink);
    }
    // 3. The proof, over the transcript this computer builds: its record's
    // values, the verified sender, the statement's key and the kind. The
    // key is read unverified here (the proof covers it, and is cheaper).
    let claimed: EncKeyStatement =
        serde_json::from_value(req.enc_key.clone()).map_err(|_| RequestRefusal::BadProof)?;
    let joiner_enc_pk = claimed.public_key().map_err(|_| RequestRefusal::BadProof)?;
    let transcript = InviteTranscript::for_link(link, from.clone(), joiner_enc_pk, req.kind);
    if !proof_matches(&transcript.request_proof(&link.secret), &req.proof) {
        return Err(RequestRefusal::BadProof);
    }
    // 4. A current statement signed by the sender.
    let enc_key = verify_current(&req.enc_key, from, now).map_err(RequestRefusal::BadEncKey)?;
    // 5. No re-pairing over a pair made another way.
    if paired_otherwise {
        return Err(RequestRefusal::AlreadyPaired);
    }
    Ok(CheckedRequest {
        joiner: from.clone(),
        enc_key,
        kind: req.kind,
        versions: req.versions,
        features: req.features,
        transcript,
    })
}

impl CheckedRequest {
    /// The `invite.accept` that answers this request: the record's
    /// statement for the link's `enc_pk` (`own`), the link's name exactly,
    /// and the accept proof over this request's transcript. Sent after the
    /// admission's durable steps (invite.md § Steps, 4), then `grant.issue`
    /// and the card list.
    ///
    /// # Errors
    ///
    /// [`PairingError::Unexpected`] when `own` is not the statement for the
    /// link's device and `enc_pk`: the record would send a key the friend
    /// refuses.
    pub fn accept(
        &self,
        link: &InviteLink,
        own: &EncKeyStatement,
        features: Vec<String>,
    ) -> Result<InviteAccept, PairingError> {
        if own.device_id != link.device_id || own.public_key()? != link.enc_pk {
            return Err(PairingError::Unexpected(
                "the statement is not the one for the link's key",
            ));
        }
        if !features.iter().all(|f| feature_ok(f)) {
            return Err(PairingError::MalformedMessage("features"));
        }
        Ok(InviteAccept {
            token: self.transcript.token.to_b64u(),
            enc_key: own.to_value(),
            name: self.transcript.inviter_name.clone(),
            versions: VERSIONS.to_vec(),
            features,
            proof: b64u_encode(self.transcript.accept_proof(&link.secret)),
        })
    }

    /// The `invite.decline` that answers this request.
    #[must_use]
    pub fn decline(&self, reason: DeclineReason) -> InviteDecline {
        InviteDecline {
            token: self.transcript.token.to_b64u(),
            reason: Some(reason),
        }
    }

    /// What the owner's computer saves at admission (invite.md § Steps, 4).
    #[must_use]
    pub fn friend_pair(&self, now: Timestamp) -> FriendPair {
        FriendPair {
            device_id: self.joiner.clone(),
            enc_key: self.enc_key.clone(),
            kind: self.kind,
            token: self.transcript.token.to_b64u(),
            versions: self.versions.clone(),
            features: self.features.clone(),
            paired_at: now,
        }
    }
}

/// The pair record the owner's computer saves for a friend an invite let
/// in (invite.md § Steps, 4): the device, its pinned statement, the kind
/// it claimed, the link's token and when. No name: a person's name is only
/// what the owner types with "Add name".
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FriendPair {
    /// The friend's device ID, pinned.
    pub device_id: DeviceId,
    /// Its encryption key statement, verified against `device_id`.
    pub enc_key: EncKeyStatement,
    /// The kind of device it claimed.
    pub kind: JoinerKind,
    /// The link's relay token, base64url.
    pub token: String,
    /// Versions it speaks.
    pub versions: Vec<u64>,
    /// Features it supports.
    pub features: Vec<String>,
    /// When it was admitted.
    pub paired_at: Timestamp,
}

// ---------- the friend's side ----------

/// The pair the friend's side saves once the owner's `invite.accept`
/// verified (invite.md § Steps, 5). From then on the owner is paired, and
/// the friend's side comes back by this pair, never by the link's secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerPair {
    /// The owner's device ID, from the link, pinned.
    pub device_id: DeviceId,
    /// The owner's statement for the link's key, verified.
    pub enc_key: EncKeyStatement,
    /// The owner's name from the link. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The relay, exactly as in the link.
    pub relay: String,
    /// Versions the owner speaks.
    pub versions: Vec<u64>,
    /// Features the owner supports.
    pub features: Vec<String>,
    /// When the pair was saved.
    pub paired_at: Timestamp,
}

/// What a friend's side shows for how an attempt ended (invite.md §
/// Receiving on the friend's side). The sentences are C39's; this is the
/// code each maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `invite.decline {reason}`.
    Declined(DeclineReason),
    /// `invite.decline` with a reason this build does not know: final,
    /// with the sentence for a link that no longer works.
    UnknownReason,
    /// `pair.remove {reason: "replaced"}`: the link moved to another
    /// device; "Use it here" asks again.
    Replaced,
    /// The relay refused the request push (`relay.not_allowed`).
    UsedUp,
    /// `expires_at` passed by this side's own clock; nothing was sent.
    ExpiredHere,
    /// The accept did not verify; nothing was saved.
    BadAccept,
}

impl Outcome {
    /// The errors.md code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Declined(DeclineReason::LinkUsed) => "invite.link_used",
            Self::Declined(DeclineReason::LinkWithdrawn) => "invite.link_withdrawn",
            Self::Declined(DeclineReason::LinkExpired) | Self::ExpiredHere => "invite.link_expired",
            Self::Declined(DeclineReason::Removed) => "invite.removed",
            Self::Declined(DeclineReason::AgentBusy) => "invite.agent_busy",
            Self::Replaced => "invite.replaced",
            Self::UnknownReason | Self::UsedUp => "invite.used_up",
            Self::BadAccept => "invite.bad_accept",
        }
    }

    /// Whether this device may ask on the link again: after `agent_busy`
    /// (by opening the link again) and after being replaced ("Use it
    /// here"). Otherwise its side deletes the link's secret.
    #[must_use]
    pub fn may_ask_again(self) -> bool {
        matches!(
            self,
            Self::Declined(DeclineReason::AgentBusy) | Self::Replaced
        )
    }
}

/// What an answer from the owner means on the friend's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FriendEvent {
    /// The accept verified: save this pair. The `grant.issue` and card
    /// list that follow are ordinary messages from a paired device.
    Paired(Box<OwnerPair>),
    /// The owner declined.
    Declined(Outcome),
}

/// Where the friend's attempt is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendStage {
    /// The request is built; waiting for the owner's answer.
    Waiting,
    /// Over: paired, declined or a bad accept.
    Ended,
}

/// The friend's side of one attempt on one link: the request it pushes and
/// what it makes of the answer. A new attempt (after `agent_busy`, or "Use
/// it here") is a new `InviteJoining` on the same link, and its request a
/// new envelope.
#[derive(Debug)]
pub struct InviteJoining {
    link: InviteLink,
    statement: EncKeyStatement,
    features: Vec<String>,
    transcript: InviteTranscript,
    stage: FriendStage,
}

/// Whether a link may still be used at `now` by this side's clock: at
/// least [`REQUEST_TTL_MIN_SECS`] left, and not implausibly far ahead
/// ([`LIFETIME_SECS`] plus [`CLOCK_SLACK_SECS`]).
///
/// # Errors
///
/// [`PairingError::Expired`].
pub fn check_fresh(link: &InviteLink, now: Timestamp) -> Result<(), PairingError> {
    let limit = now.plus_seconds(LIFETIME_SECS + CLOCK_SLACK_SECS);
    if request_ttl(now, link.expires_at).is_none() || link.expires_at > limit {
        return Err(PairingError::Expired);
    }
    Ok(())
}

impl InviteJoining {
    /// Start an attempt on `link` at `now`, as `device` with its current
    /// statement, saying it is a `kind`.
    ///
    /// # Errors
    ///
    /// [`PairingError::Expired`] (less than a minute left, nothing is
    /// sent: `invite.link_expired`); [`PairingError::Unexpected`] for this
    /// device's own link or a statement that is not `device`'s;
    /// [`PairingError::MalformedPayload`] for a bad feature.
    pub fn new(
        link: InviteLink,
        device: &DeviceKey,
        statement: &EncKeyStatement,
        kind: JoinerKind,
        features: Vec<String>,
        now: Timestamp,
    ) -> Result<Self, PairingError> {
        Self::for_device(link, &device.device_id(), statement, kind, features, now)
    }

    /// [`new`](Self::new) for a side whose device key cannot enter the
    /// core: the friend's page, whose key is a `WebCrypto` key it cannot
    /// export (N8, C67). The attempt uses the key only for its device ID;
    /// every envelope is signed outside.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn for_device(
        link: InviteLink,
        device_id: &DeviceId,
        statement: &EncKeyStatement,
        kind: JoinerKind,
        features: Vec<String>,
        now: Timestamp,
    ) -> Result<Self, PairingError> {
        check_fresh(&link, now)?;
        if &statement.device_id != device_id {
            return Err(PairingError::Unexpected("statement is not this device's"));
        }
        let enc_pk = statement.public_key()?;
        if link.device_id == statement.device_id {
            return Err(PairingError::Unexpected("this is this device's own link"));
        }
        if !features.iter().all(|f| feature_ok(f)) {
            return Err(PairingError::MalformedPayload("features"));
        }
        let transcript =
            InviteTranscript::for_link(&link, statement.device_id.clone(), enc_pk, kind);
        Ok(Self {
            link,
            statement: statement.clone(),
            features,
            transcript,
            stage: FriendStage::Waiting,
        })
    }

    /// The link.
    #[must_use]
    pub fn link(&self) -> &InviteLink {
        &self.link
    }

    /// The owner.
    #[must_use]
    pub fn inviter(&self) -> &DeviceId {
        &self.link.device_id
    }

    /// The relay token to push the request with (`pair_token`).
    #[must_use]
    pub fn token(&self) -> RelayToken {
        self.transcript.token
    }

    /// The transcript both proofs cover.
    #[must_use]
    pub fn transcript(&self) -> &InviteTranscript {
        &self.transcript
    }

    /// Where the attempt is.
    #[must_use]
    pub fn stage(&self) -> FriendStage {
        self.stage
    }

    /// The `invite.request` to push to the owner with `pair_token`. One per
    /// attempt: a retry of the push is the same envelope, never a new one.
    #[must_use]
    pub fn request(&self) -> InviteRequest {
        InviteRequest {
            token: self.transcript.token.to_b64u(),
            enc_key: self.statement.to_value(),
            kind: self.transcript.joiner_kind,
            versions: VERSIONS.to_vec(),
            features: self.features.clone(),
            proof: b64u_encode(self.transcript.request_proof(&self.link.secret)),
        }
    }

    /// The request's `ttl` for an envelope stamped `ts` ([`request_ttl`]);
    /// `None`: the link has less than a minute left, send nothing.
    #[must_use]
    pub fn request_ttl(&self, ts: Timestamp) -> Option<u64> {
        request_ttl(ts, self.link.expires_at)
    }

    /// What this attempt admits from `from`, a device that is not paired
    /// (envelope.md § Receiving, rule 4): `invite.accept` and
    /// `invite.decline` from the owner named in the link, until it ends.
    #[must_use]
    pub fn admits(&self, from: &DeviceId) -> &'static [&'static str] {
        if self.stage == FriendStage::Waiting && from == self.inviter() {
            kind::FRIEND_FROM_OWNER
        } else {
            &[]
        }
    }

    /// Act on an opened `invite.accept` or `invite.decline` from `from` at
    /// `now`.
    ///
    /// # Errors
    ///
    /// - [`PairingError::WrongSession`]: another link's `token`; ignored,
    ///   it aborts nothing.
    /// - [`PairingError::Unexpected`]: another sender, another type, or the
    ///   attempt is over; dropped and logged.
    /// - [`PairingError::MalformedMessage`] for a decline: dropped and
    ///   logged; the attempt goes on.
    /// - **Any** error on an accept with this link's token (malformed,
    ///   [`PairingError::BadProof`], [`PairingError::NameMismatch`],
    ///   [`PairingError::EncKeyMismatch`], [`PairingError::BadEncKey`],
    ///   [`PairingError::NoCommonVersion`]): the attempt ends and nothing is
    ///   saved; show [`Outcome::BadAccept`] (`invite.bad_accept`). The
    ///   stage is [`FriendStage::Ended`] then.
    pub fn handle(
        &mut self,
        from: &DeviceId,
        payload: &Payload,
        now: Timestamp,
    ) -> Result<FriendEvent, PairingError> {
        if self.stage != FriendStage::Waiting {
            return Err(PairingError::Unexpected("the attempt is over"));
        }
        if from != self.inviter() {
            return Err(PairingError::Unexpected("not the owner named in the link"));
        }
        // Another link's token is ignored before anything else is read.
        let token = payload
            .body
            .get("token")
            .and_then(Value::as_str)
            .ok_or(PairingError::MalformedMessage("token"))?;
        if !token_matches(&self.transcript.token, token) {
            return Err(PairingError::WrongSession);
        }
        match payload.kind.as_str() {
            kind::DECLINE => {
                let d = InviteDecline::from_body(&payload.body)?;
                self.stage = FriendStage::Ended;
                Ok(FriendEvent::Declined(
                    d.reason.map_or(Outcome::UnknownReason, Outcome::Declined),
                ))
            }
            kind::ACCEPT => {
                // Whatever is wrong with an accept ends the attempt.
                self.stage = FriendStage::Ended;
                let a = InviteAccept::from_body(&payload.body)?;
                self.verify_accept(&a, now)
                    .map(|p| FriendEvent::Paired(Box::new(p)))
            }
            _ => Err(PairingError::Unexpected("not an invite answer")),
        }
    }

    /// invite.md § Steps, 5: the accept proof in constant time, the name
    /// exactly the link's, and the owner's statement verified against the
    /// link's device with the link's key.
    fn verify_accept(&self, a: &InviteAccept, now: Timestamp) -> Result<OwnerPair, PairingError> {
        if !proof_matches(&self.transcript.accept_proof(&self.link.secret), &a.proof) {
            return Err(PairingError::BadProof);
        }
        if a.name != self.transcript.inviter_name {
            return Err(PairingError::NameMismatch);
        }
        let st = verify_current(&a.enc_key, self.inviter(), now)?;
        if st.public_key()? != self.link.enc_pk {
            return Err(PairingError::EncKeyMismatch);
        }
        Ok(OwnerPair {
            device_id: self.inviter().clone(),
            enc_key: st,
            name: self.link.name.clone(),
            relay: self.link.relay.clone(),
            versions: a.versions.clone(),
            features: a.features.clone(),
            paired_at: now,
        })
    }
}

// ---------- Debug without the token ----------
//
// The link's relay token lets anyone push to the owner while it is open, so
// no Debug output prints it (as `RelayToken`'s own Debug does not), nor a
// proof.

impl fmt::Debug for InviteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteRequest")
            .field("kind", &self.kind)
            .field("versions", &self.versions)
            .field("features", &self.features)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for InviteAccept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteAccept")
            .field("name", &self.name)
            .field("versions", &self.versions)
            .field("features", &self.features)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for InviteDecline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteDecline")
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for FriendPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FriendPair")
            .field("device_id", &self.device_id)
            .field("kind", &self.kind)
            .field("paired_at", &self.paired_at)
            .finish_non_exhaustive()
    }
}
