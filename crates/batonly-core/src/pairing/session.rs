//! The two sides of the handshake as state machines
//! ([pairing.md § Handshake](../../../../docs/protocol/pairing.md#handshake)).
//!
//! They take the payload of an envelope that [`crate::envelope::open`]
//! accepted, plus its verified sender, and say what happened. They never
//! touch the network, the clock or storage: the caller seals and pushes the
//! bodies they return, tells them when the relay accepted a push that
//! matters ([`Invitation::nonce_pushed`], [`Joining::reveal_pushed`]), asks
//! its user, and persists the [`PeerRecord`].
//!
//! The safety code is a commit-then-reveal short authentication string:
//! the joiner commits to `nonce_J` in `pair.request`; the inviter answers
//! with `nonce_I` in `pair.nonce`; the joiner reveals `nonce_J` in
//! `pair.reveal`. The joiner shows its words only once the relay accepted
//! the reveal push, and the inviter only once the reveal opened the
//! commitment, so neither side can pick its input after seeing the other's.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    Commitment, Nonce, PairingError, PairingPayload, REVEAL_TIMEOUT_SECS, RelayToken, SafetyCode,
    Transcript, VERSIONS, kind, parse_features, parse_name, parse_versions, proof_matches,
    relay_host,
};
use crate::crypto::{DeviceKey, EncKeyStatement};
use crate::envelope::Payload;
use crate::types::{DeviceId, Timestamp, b64u_encode};

/// `safety_code_version` of a code made by this handshake (or a
/// re-verification): the commit-then-reveal code.
pub const SAFETY_CODE_VERSION: u8 = 2;

/// Which side of the pairing this device was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// This device showed the QR code or sent the link.
    Inviter,
    /// This device scanned the QR code or opened the link.
    Joiner,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_false(b: &bool) -> bool {
    !*b
}

fn version_one() -> u8 {
    1
}

/// A pinned peer: what pairing establishes on each device
/// ([pairing.md § What pairing establishes](../../../../docs/protocol/pairing.md#what-pairing-establishes)).
/// The connector and A's app persist it; envelopes to the peer are sealed to
/// `enc_key`, and envelopes from it are checked against `device_id`.
///
/// Unknown fields are refused, so a build that writes
/// `safety_code_version` or `safety_code_verified_at` is the floor for its
/// peer store: downgrading below it is not supported. `own_device` is
/// written only when true, so an unmarked record stays readable by a build
/// without the field, and a marked one makes the build that wrote it the
/// floor in the same way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRecord {
    /// The peer's device ID (its Ed25519 public key), pinned.
    pub device_id: DeviceId,
    /// The peer's display name, the one bound in the handshake transcript.
    /// Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The peer's encryption key statement, verified against `device_id`.
    /// Later keys arrive in `identity.update` and are checked with
    /// [`EncKeyStatement::verify_update`].
    pub enc_key: EncKeyStatement,
    /// The relay both devices use, exactly as in the link.
    pub relay: String,
    /// Versions the peer speaks.
    pub versions: Vec<u64>,
    /// Features the peer supports.
    pub features: Vec<String>,
    /// When pairing completed on this device.
    pub paired_at: Timestamp,
    /// The six words last compared, for display ("compared on <date>").
    /// Showing them again is not a re-check.
    pub safety_code: SafetyCode,
    /// This device's user tapped *Match* on a code for this peer, and
    /// nothing has flagged the pair since (a device key rotation, a
    /// *Doesn't match*, a failed or incomplete re-verification).
    pub safety_code_verified: bool,
    /// How the code was made: `2` for the commit-then-reveal code, `1` for
    /// the device-ID-only code of handshake 1 (a record without the field).
    #[serde(default = "version_one")]
    pub safety_code_version: u8,
    /// When this device's user last tapped *Match*; for a record without
    /// it, [`Self::paired_at`] ([`Self::verified_at`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_code_verified_at: Option<Timestamp>,
    /// This device's role.
    pub role: Role,
    /// This device's user has marked the peer as their own device
    /// ([pairing.md § Own devices](../../../../docs/protocol/pairing.md#own-devices)).
    /// False when pairing completes; only this device's user sets and
    /// clears it, and nothing received ever does. A record written before
    /// the field existed reads as unmarked, and false is not written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub own_device: bool,
    /// The owner's computer let this device in on an invite link (handshake
    /// 3, invite.md; the owner's side only): the owner's consent is the
    /// link itself (N1), and no words were compared, so
    /// `safety_code_verified` stays false and `safety_code_verified_at`
    /// unset. Such a pair may be served ([`Self::may_be_served`]) without a
    /// six-word check. Cleared, with the check, whenever the pin's key
    /// changes. A record without the field reads as not let in by a link.
    #[serde(default, skip_serializing_if = "is_false")]
    pub joined_by_link: bool,
}

impl PeerRecord {
    /// Whether the pair may be served and sent to: its six words were
    /// checked, or an invite link let it in ([`Self::joined_by_link`]).
    #[must_use]
    pub fn may_be_served(&self) -> bool {
        self.safety_code_verified || self.joined_by_link
    }

    /// Whether `other` is the same pairing as `self`, for a receive that opened
    /// an envelope under one record and commits under another. A pairing's
    /// identity is its cryptographic one: the same device (its signing key),
    /// paired at the same time, with the same encryption key and safety code,
    /// on the same side (the side never changes within a pairing, and the
    /// safety code binds it). The rest is a flag or bookkeeping of a pairing
    /// that lives on: a name shown, the versions and features it speaks,
    /// whether and when its code was verified, which version derived the code,
    /// the own-device mark, and the relay (where the same peer is reached, not
    /// who it is). Every field is named here, so adding one fails to compile
    /// until it is classified.
    #[must_use]
    pub fn same_pairing(&self, other: &Self) -> bool {
        let Self {
            device_id,                  // identity: the peer's signing key
            name: _,                    // flag: untrusted display text
            enc_key,                    // identity: the key it is sent to
            relay: _,                   // not identity: where the same peer is reached
            versions: _,                // flag: what it speaks
            features: _,                // flag: what it supports
            paired_at,                  // identity: when this pairing began
            safety_code,                // identity: derived from the handshake
            safety_code_verified: _,    // flag
            safety_code_version: _,     // bookkeeping
            safety_code_verified_at: _, // bookkeeping
            role,                       // identity: which side it was
            own_device: _,              // flag: the own-device mark
            joined_by_link: _,          // flag: let in by a link
        } = self;
        let Self {
            device_id: other_device_id,
            name: _,
            enc_key: other_enc_key,
            relay: _,
            versions: _,
            features: _,
            paired_at: other_paired_at,
            safety_code: other_safety_code,
            safety_code_verified: _,
            safety_code_version: _,
            safety_code_verified_at: _,
            role: other_role,
            own_device: _,
            joined_by_link: _,
        } = other;
        device_id == other_device_id
            && enc_key == other_enc_key
            && paired_at == other_paired_at
            && safety_code == other_safety_code
            && role == other_role
    }

    /// The peer's current X25519 public key.
    ///
    /// # Panics
    ///
    /// When the stored key does not decode, which a verified statement
    /// rules out; a record read back from storage can be checked first with
    /// [`Self::enc_key_invalid`].
    #[must_use]
    pub fn enc_pk(&self) -> [u8; 32] {
        self.enc_key.public_key().expect("verified statement")
    }

    /// When this device's user last tapped *Match* for this peer.
    #[must_use]
    pub fn verified_at(&self) -> Timestamp {
        self.safety_code_verified_at.unwrap_or(self.paired_at)
    }

    /// Whether the apps should prompt the users to re-verify the pair: it
    /// is flagged unverified, or was verified with the old (version 1)
    /// code. The prompt for a version 1 pair does not block use.
    /// A pair an invite link let in has no words to check again.
    #[must_use]
    pub fn should_reverify(&self) -> bool {
        if self.joined_by_link && !self.safety_code_verified {
            return false;
        }
        !self.safety_code_verified || self.safety_code_version < SAFETY_CODE_VERSION
    }

    /// Whether the pinned encryption key can't be used: it does not decode
    /// as 32 bytes, or nothing can be sealed to it
    /// ([`crate::crypto::enc_pk_usable`], the check sealing makes).
    ///
    /// No new pin holds such a key: [`EncKeyStatement::verify`] refuses it
    /// at pairing, in `identity.update` and in a rotation. A record an
    /// earlier build stored may still hold one. Such a record still loads
    /// (one bad pin must not fail the whole peer list); callers check this
    /// flag and treat the peer as needing a new pairing, sending it
    /// nothing, instead of failing when sealing.
    #[must_use]
    pub fn enc_key_invalid(&self) -> bool {
        !self
            .enc_key
            .public_key()
            .is_ok_and(|pk| crate::crypto::enc_pk_usable(&pk))
    }
}

/// What a device shows its user to compare (pairing.md § Handshake, steps
/// 4 to 6). The core hands one over only when the words may be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    /// The other device.
    pub peer: DeviceId,
    /// Its display name, if it gave one. Untrusted text.
    pub name: Option<String>,
    /// The six words to compare.
    pub safety_code: SafetyCode,
    /// The relay host, shown next to the words.
    pub relay_host: String,
    /// The code's version, shown as "v2" next to the words.
    pub code_version: u8,
}

// ---------- bodies ----------

/// The body of `pair.request` and `pair.accept`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairHello {
    /// The sender's signed encryption key statement, as received.
    pub enc_key: Value,
    /// The sender's display name.
    pub name: Option<String>,
    /// Versions the sender speaks.
    pub versions: Vec<u64>,
    /// Features the sender supports.
    pub features: Vec<String>,
    /// base64url request or accept proof.
    pub proof: String,
    /// `pair.request` only: the joiner's commitment, base64url.
    pub commit: Option<String>,
    /// `pair.accept` only: the session's relay token, base64url.
    pub token: Option<String>,
}

impl PairHello {
    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        if let Some(t) = &self.token {
            m.insert("token".into(), json!(t));
        }
        m.insert("enc_key".into(), self.enc_key.clone());
        if let Some(n) = &self.name {
            m.insert("name".into(), json!(n));
        }
        m.insert("versions".into(), json!(self.versions));
        m.insert("features".into(), json!(self.features));
        if let Some(c) = &self.commit {
            m.insert("commit".into(), json!(c));
        }
        m.insert("proof".into(), json!(self.proof));
        m
    }

    /// Parse a body. Unknown members are ignored; `commit` and `token`
    /// must be strings when present (each message type checks that the one
    /// it needs is there).
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedMessage`] or [`PairingError::NoCommonVersion`].
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, PairingError> {
        let bad = PairingError::MalformedMessage;
        let enc_key = m
            .get("enc_key")
            .filter(|v| v.is_object())
            .ok_or(bad("enc_key"))?;
        let proof = m.get("proof").and_then(Value::as_str).ok_or(bad("proof"))?;
        let opt_str = |k: &'static str| match m.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(bad(k)),
        };
        Ok(Self {
            enc_key: enc_key.clone(),
            name: parse_name(m.get("name"), "name")?,
            versions: parse_versions(m.get("versions"), "versions")?,
            features: parse_features(m.get("features"), "features")?,
            proof: proof.to_owned(),
            commit: opt_str("commit")?,
            token: opt_str("token")?,
        })
    }

    /// The statement's `enc_pk`, before the statement is verified (the
    /// proof covers it, and is checked first because it is cheaper).
    fn claimed_enc_pk(&self) -> Result<[u8; 32], PairingError> {
        let st: EncKeyStatement = serde_json::from_value(self.enc_key.clone())
            .map_err(|_| PairingError::MalformedMessage("enc_key"))?;
        st.public_key()
            .map_err(|_| PairingError::MalformedMessage("enc_key"))
    }
}

/// The body of `pair.nonce` and `pair.reveal`: the session's token and a
/// nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairNonce {
    /// The session's relay token, base64url.
    pub token: String,
    /// `nonce_I` (`pair.nonce`) or `nonce_J` (`pair.reveal`).
    pub nonce: Nonce,
}

impl PairNonce {
    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("token".into(), json!(self.token));
        m.insert("nonce".into(), json!(self.nonce.to_b64u()));
        m
    }

    /// Parse a body.
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedMessage`] for a missing `token`, or a
    /// `nonce` that is not canonical base64url of 32 bytes.
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, PairingError> {
        let token = token_of(m)?;
        let nonce = m
            .get("nonce")
            .and_then(Value::as_str)
            .and_then(Nonce::parse)
            .ok_or(PairingError::MalformedMessage("nonce"))?;
        Ok(Self {
            token: token.to_owned(),
            nonce,
        })
    }
}

fn token_of(m: &Map<String, Value>) -> Result<&str, PairingError> {
    m.get("token")
        .and_then(Value::as_str)
        .ok_or(PairingError::MalformedMessage("token"))
}

/// Why a side declined or ended the session (`pair.decline {reason}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclineReason {
    /// Its user tapped *Doesn't match*.
    Mismatch,
    /// The 15-minute pairing window ran out, or no `pair.nonce` came before
    /// the link expired.
    Timeout,
    /// Its user cancelled.
    Cancelled,
    /// The revealed nonce did not open the commitment, or one session
    /// received a second, different commitment or nonce
    /// (`pair.bad_commitment`).
    BadCommitment,
    /// No `pair.reveal` within 2 minutes of the relay accepting the
    /// `pair.nonce` push (`pair.reveal_timeout`).
    RevealTimeout,
    /// A second device answered the link (`pair.link_leaked`).
    LinkLeaked,
    /// Another reason, as received (untrusted text).
    Other(String),
}

impl DeclineReason {
    /// The wire string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Mismatch => "mismatch",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::BadCommitment => "bad_commitment",
            Self::RevealTimeout => "reveal_timeout",
            Self::LinkLeaked => "link_leaked",
            Self::Other(s) => s,
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "mismatch" => Self::Mismatch,
            "timeout" => Self::Timeout,
            "cancelled" => Self::Cancelled,
            "bad_commitment" => Self::BadCommitment,
            "reveal_timeout" => Self::RevealTimeout,
            "link_leaked" => Self::LinkLeaked,
            other => Self::Other(
                other
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect(),
            ),
        }
    }

    /// The error code logged for an abort ([errors.md § Pairing]), if this
    /// reason is one.
    #[must_use]
    pub fn error_code(&self) -> Option<&'static str> {
        match self {
            Self::BadCommitment => Some("pair.bad_commitment"),
            Self::RevealTimeout => Some("pair.reveal_timeout"),
            Self::LinkLeaked => Some("pair.link_leaked"),
            _ => None,
        }
    }

    /// What to tell the user when the session ended for this reason.
    #[must_use]
    pub fn message(&self) -> &'static str {
        match self {
            Self::BadCommitment => {
                "Pairing failed: the other device's check did not pass. Ask for a new link."
            }
            Self::RevealTimeout => "The other device did not finish. Ask for a new link.",
            Self::LinkLeaked => {
                "More than one device answered this link, so it may have leaked. Nothing was paired. Make a new link and share it in person or over a channel you trust."
            }
            Self::Timeout => "The other device did not answer.",
            Self::Mismatch => "The safety words did not match. Nothing was paired.",
            Self::Cancelled | Self::Other(_) => "Pairing was cancelled.",
        }
    }
}

/// The body of `pair.decline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairDecline {
    /// The session's relay token, base64url.
    pub token: String,
    /// Why.
    pub reason: DeclineReason,
}

impl PairDecline {
    /// The payload body.
    #[must_use]
    pub fn to_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("token".into(), json!(self.token));
        m.insert("reason".into(), json!(self.reason.as_str()));
        m
    }

    /// Parse a body; a missing or non-string `reason` is an empty `Other`.
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedMessage`] without a `token`.
    pub fn from_body(m: &Map<String, Value>) -> Result<Self, PairingError> {
        let token = token_of(m)?.to_owned();
        let reason = m.get("reason").and_then(Value::as_str).unwrap_or("");
        Ok(Self {
            token,
            reason: DeclineReason::parse(reason),
        })
    }
}

/// A session that ended on this side: send `decline` to each device in
/// `notify` (sealed to its key), take any of them that were allowed off the
/// relay allowlist, close the relay token (inviter), and show
/// [`DeclineReason::message`]. Nothing learned in the attempt is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abort {
    /// Why.
    pub reason: DeclineReason,
    /// Who to tell, with the key to seal to.
    pub notify: Vec<(DeviceId, [u8; 32])>,
    /// The `pair.decline` body.
    pub decline: PairDecline,
}

fn hello(
    statement: &EncKeyStatement,
    name: Option<&String>,
    features: &[String],
    proof: [u8; 32],
) -> PairHello {
    PairHello {
        enc_key: statement.to_value(),
        name: name.cloned(),
        versions: VERSIONS.to_vec(),
        features: features.to_vec(),
        proof: b64u_encode(proof),
        commit: None,
        token: None,
    }
}

/// Check a message's `token` against the session's. Missing is malformed;
/// another session's is [`PairingError::WrongSession`] (ignored, logged).
fn check_token(m: &Map<String, Value>, token: &RelayToken) -> Result<(), PairingError> {
    if token_of(m)? == token.to_b64u() {
        Ok(())
    } else {
        Err(PairingError::WrongSession)
    }
}

// ---------- inviter ----------

#[derive(Debug, Clone)]
struct Joiner {
    id: DeviceId,
    statement: EncKeyStatement,
    enc_pk: [u8; 32],
    name: Option<String>,
    versions: Vec<u64>,
    features: Vec<String>,
    transcript: Transcript,
    commit: Commitment,
    nonce_i: Nonce,
    nonce_j: Option<Nonce>,
    code: Option<SafetyCode>,
}

/// Where the inviter's session is (pairing.md § Aborts and timeouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviterStage {
    /// The link is open; no valid request yet.
    Open,
    /// `pair.nonce` sent to the one joiner; waiting for its reveal.
    AwaitingReveal,
    /// The commitment opened; the words are on screen.
    Shown,
    /// This device's user tapped *Match*; `pair.accept` sent, waiting for
    /// `pair.confirm`.
    Accepted,
    /// The pair is complete.
    Done,
    /// The session ended without a pair.
    Ended,
}

/// What a pairing message meant to the inviter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviterEvent {
    /// The first valid request: push this `pair.nonce` to `peer` (sealed
    /// to `enc_pk`), then call [`Invitation::nonce_pushed`] once the relay
    /// accepted it. Show at most "a device is connecting".
    SendNonce {
        /// The joiner.
        peer: DeviceId,
        /// Its verified X25519 key.
        enc_pk: [u8; 32],
        /// The `pair.nonce` body.
        body: PairNonce,
    },
    /// The joiner's reveal opened its commitment: show the code and ask.
    Candidate(Confirmation),
    /// A retry, a repeat of the same value, or a request after a joiner
    /// was accepted. Nothing to do.
    Ignored,
    /// The accepted joiner confirmed: the pair is complete.
    Confirmed(Box<PeerRecord>),
    /// The joiner declined; the session is over. Take it off the allowlist
    /// if it was allowed.
    Declined {
        /// Which joiner.
        peer: DeviceId,
        /// Why.
        reason: DeclineReason,
    },
    /// The session ended on this side (bad commitment, a second joiner).
    Ended(Abort),
}

/// The inviter's side: one pairing link, one joiner.
#[derive(Debug)]
pub struct Invitation {
    payload: PairingPayload,
    token: RelayToken,
    statement: EncKeyStatement,
    name: Option<String>,
    features: Vec<String>,
    joiner: Option<Joiner>,
    stage: InviterStage,
    reveal_deadline: Option<Timestamp>,
    fixed_nonce: Option<Nonce>,
}

impl Invitation {
    /// A new invitation at `now`, for this device on `relay`.
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedPayload`] for a relay URL, name or feature
    /// the schema refuses; [`PairingError::Unexpected`] when `statement` is
    /// not `device`'s; [`PairingError::Crypto`].
    pub fn new(
        device: &DeviceKey,
        statement: &EncKeyStatement,
        relay: &str,
        name: Option<String>,
        features: Vec<String>,
        now: Timestamp,
    ) -> Result<Self, PairingError> {
        let enc_pk = own_statement(device, statement)?;
        let payload =
            PairingPayload::create(relay, device.device_id(), enc_pk, name, features, now)?;
        Self::from_payload(payload, statement)
    }

    /// An invitation for an existing payload (test vectors). The payload
    /// must name `statement`'s device and key.
    ///
    /// # Errors
    ///
    /// [`PairingError::Unexpected`] when they differ.
    pub fn from_payload(
        payload: PairingPayload,
        statement: &EncKeyStatement,
    ) -> Result<Self, PairingError> {
        if payload.device_id != statement.device_id
            || statement.public_key().ok() != Some(payload.enc_pk)
        {
            return Err(PairingError::Unexpected(
                "payload is not for this device's current key",
            ));
        }
        Ok(Self {
            token: payload.relay_token(),
            name: payload.name.clone(),
            features: payload.features.clone(),
            statement: statement.clone(),
            payload,
            joiner: None,
            stage: InviterStage::Open,
            reveal_deadline: None,
            fixed_nonce: None,
        })
    }

    /// The payload to show as a QR code or link.
    #[must_use]
    pub fn payload(&self) -> &PairingPayload {
        &self.payload
    }

    /// Use `nonce` as `nonce_I` instead of drawing one (test vectors only:
    /// a nonce is never reused).
    #[doc(hidden)]
    pub fn use_nonce_for_test_vector(&mut self, nonce: Nonce) {
        self.fixed_nonce = Some(nonce);
    }

    /// The relay token for `pair.open` and `pair.close`: the session ID.
    #[must_use]
    pub fn token(&self) -> RelayToken {
        self.token
    }

    /// When the link stops working.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.payload.expires_at
    }

    /// Where the session is.
    #[must_use]
    pub fn stage(&self) -> InviterStage {
        self.stage
    }

    /// Whether the pair completed.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.stage == InviterStage::Done
    }

    /// Whether the session is over (completed or ended).
    #[must_use]
    pub fn is_over(&self) -> bool {
        matches!(self.stage, InviterStage::Done | InviterStage::Ended)
    }

    /// Whether the session still takes joiners: open, and no joiner
    /// accepted yet.
    #[must_use]
    pub fn takes_joiners(&self) -> bool {
        matches!(
            self.stage,
            InviterStage::Open | InviterStage::AwaitingReveal | InviterStage::Shown
        )
    }

    /// The joiner whose request passed the proof check, if any.
    #[must_use]
    pub fn joiner(&self) -> Option<&DeviceId> {
        self.joiner.as_ref().map(|j| &j.id)
    }

    /// The joiner whose request the user accepted, waiting for its
    /// `pair.confirm`.
    #[must_use]
    pub fn accepted(&self) -> Option<&DeviceId> {
        (self.stage == InviterStage::Accepted)
            .then(|| self.joiner())
            .flatten()
    }

    /// The verified X25519 key of the joiner.
    #[must_use]
    pub fn joiner_enc_pk(&self, joiner: &DeviceId) -> Option<[u8; 32]> {
        self.joiner
            .as_ref()
            .filter(|j| &j.id == joiner)
            .map(|j| j.enc_pk)
    }

    /// Which payload types this session admits from `from`, a device that
    /// is not paired (envelope.md § Receiving, rule 4): `pair.request` from
    /// anyone while it takes joiners, and `pair.reveal`, `pair.confirm` and
    /// `pair.decline` from the joiner whose request passed the proof check.
    #[must_use]
    pub fn admits(&self, from: &DeviceId) -> &'static [&'static str] {
        let is_joiner = self.joiner() == Some(from);
        match self.stage {
            InviterStage::Open | InviterStage::AwaitingReveal | InviterStage::Shown => {
                if is_joiner {
                    kind::INVITER_FROM_JOINER
                } else {
                    kind::INVITER_FROM_ANYONE
                }
            }
            InviterStage::Accepted if is_joiner => kind::INVITER_FROM_ACCEPTED,
            _ => &[],
        }
    }

    /// When the reveal is due: 2 minutes after the relay accepted the
    /// `pair.nonce` push, while the session waits for it.
    #[must_use]
    pub fn reveal_deadline(&self) -> Option<Timestamp> {
        (self.stage == InviterStage::AwaitingReveal)
            .then_some(self.reveal_deadline)
            .flatten()
    }

    /// The relay accepted the `pair.nonce` push at `now`: the reveal is due
    /// within 2 minutes.
    pub fn nonce_pushed(&mut self, now: Timestamp) {
        if self.stage == InviterStage::AwaitingReveal && self.reveal_deadline.is_none() {
            self.reveal_deadline = Some(now.plus_seconds(REVEAL_TIMEOUT_SECS));
        }
    }

    /// End the session if the reveal is overdue at `now`
    /// (`pair.reveal_timeout`).
    pub fn check_reveal_deadline(&mut self, now: Timestamp) -> Option<Abort> {
        let due = self.reveal_deadline()?;
        (now >= due).then(|| self.end(DeclineReason::RevealTimeout, Vec::new()))
    }

    fn transcript(
        &self,
        joiner: &DeviceId,
        joiner_enc_pk: [u8; 32],
        joiner_name: Option<String>,
    ) -> Transcript {
        Transcript {
            inviter: self.payload.device_id.clone(),
            inviter_enc_pk: self.payload.enc_pk,
            inviter_name: self.payload.name.clone(),
            joiner: joiner.clone(),
            joiner_enc_pk,
            joiner_name,
            relay: self.payload.relay.clone(),
            token: self.token,
        }
    }

    /// End the session: tell the joiner (and `extra`), forget both nonces
    /// and everything else learned.
    fn end(&mut self, reason: DeclineReason, extra: Vec<(DeviceId, [u8; 32])>) -> Abort {
        let mut notify: Vec<(DeviceId, [u8; 32])> = self
            .joiner
            .take()
            .map(|j| (j.id, j.enc_pk))
            .into_iter()
            .collect();
        notify.extend(extra);
        self.stage = InviterStage::Ended;
        self.reveal_deadline = None;
        Abort {
            decline: PairDecline {
                token: self.token.to_b64u(),
                reason: reason.clone(),
            },
            reason,
            notify,
        }
    }

    /// Handle a pairing message from `from` (the verified envelope sender).
    ///
    /// # Errors
    ///
    /// [`PairingError::BadProof`] (log as `pair.bad_proof`, never answer),
    /// [`PairingError::WrongSession`] (another session's `token`),
    /// [`PairingError::BadEncKey`], [`PairingError::MalformedMessage`],
    /// [`PairingError::NoCommonVersion`], [`PairingError::Expired`] for a
    /// request after the link expired, [`PairingError::Unexpected`] for a
    /// message from a device that is not this session's joiner or out of
    /// order, or [`PairingError::Crypto`]. Every error means: drop the
    /// message, send nothing, keep the session as it is.
    pub fn handle(
        &mut self,
        from: &DeviceId,
        payload: &Payload,
        now: Timestamp,
    ) -> Result<InviterEvent, PairingError> {
        if self.is_over() {
            return Ok(InviterEvent::Ignored);
        }
        let body = &payload.body;
        match payload.kind.as_str() {
            kind::REQUEST => self.on_request(from, payload, now),
            kind::REVEAL | kind::CONFIRM | kind::DECLINE => {
                check_token(body, &self.token)?;
                if self.joiner() != Some(from) {
                    return Err(PairingError::Unexpected(
                        "message from a device that is not this session's joiner",
                    ));
                }
                match payload.kind.as_str() {
                    kind::REVEAL => self.on_reveal(&PairNonce::from_body(body)?),
                    kind::CONFIRM => self.on_confirm(now),
                    _ => {
                        let reason = PairDecline::from_body(body)?.reason;
                        let peer = from.clone();
                        self.joiner = None;
                        self.stage = InviterStage::Ended;
                        Ok(InviterEvent::Declined { peer, reason })
                    }
                }
            }
            _ => Err(PairingError::Unexpected(
                "not a pairing message for the inviter",
            )),
        }
    }

    fn on_request(
        &mut self,
        from: &DeviceId,
        payload: &Payload,
        now: Timestamp,
    ) -> Result<InviterEvent, PairingError> {
        if !self.takes_joiners() {
            return Ok(InviterEvent::Ignored);
        }
        if now >= self.payload.expires_at {
            return Err(PairingError::Expired);
        }
        let h = PairHello::from_body(&payload.body)?;
        let commit = h
            .commit
            .as_deref()
            .and_then(Commitment::parse)
            .ok_or(PairingError::MalformedMessage("commit"))?;
        let enc_pk = h.claimed_enc_pk()?;
        let transcript = self.transcript(from, enc_pk, h.name.clone());
        let expected = self.payload.secret.request_proof(&transcript);
        if !proof_matches(&expected, &h.proof) {
            return Err(PairingError::BadProof);
        }
        let statement = verify_current(&h.enc_key, from, now)?;
        match &self.joiner {
            Some(j) if &j.id == from => {
                if j.commit == commit {
                    // A retry of the same request.
                    Ok(InviterEvent::Ignored)
                } else {
                    Ok(InviterEvent::Ended(
                        self.end(DeclineReason::BadCommitment, Vec::new()),
                    ))
                }
            }
            Some(_) => {
                // A second device answered the link: it may have leaked.
                Ok(InviterEvent::Ended(self.end(
                    DeclineReason::LinkLeaked,
                    vec![(from.clone(), enc_pk)],
                )))
            }
            None => {
                let nonce_i = match self.fixed_nonce.take() {
                    Some(n) => n,
                    None => Nonce::generate()?,
                };
                let body = PairNonce {
                    token: self.token.to_b64u(),
                    nonce: nonce_i.clone(),
                };
                self.joiner = Some(Joiner {
                    id: from.clone(),
                    statement,
                    enc_pk,
                    name: h.name,
                    versions: h.versions,
                    features: h.features,
                    transcript,
                    commit,
                    nonce_i,
                    nonce_j: None,
                    code: None,
                });
                self.stage = InviterStage::AwaitingReveal;
                Ok(InviterEvent::SendNonce {
                    peer: from.clone(),
                    enc_pk,
                    body,
                })
            }
        }
    }

    fn on_reveal(&mut self, reveal: &PairNonce) -> Result<InviterEvent, PairingError> {
        let j = self.joiner.as_mut().expect("checked by the caller");
        match self.stage {
            InviterStage::AwaitingReveal => {
                let jcs = j.transcript.to_jcs();
                if !j.commit.opens(&reveal.nonce, &jcs) {
                    return Ok(InviterEvent::Ended(
                        self.end(DeclineReason::BadCommitment, Vec::new()),
                    ));
                }
                let code = SafetyCode::compute(&jcs, &j.nonce_i, &reveal.nonce);
                j.nonce_j = Some(reveal.nonce.clone());
                j.code = Some(code);
                self.stage = InviterStage::Shown;
                self.reveal_deadline = None;
                Ok(InviterEvent::Candidate(Confirmation {
                    peer: j.id.clone(),
                    name: j.name.clone(),
                    safety_code: code,
                    relay_host: relay_host(&self.payload.relay),
                    code_version: SAFETY_CODE_VERSION,
                }))
            }
            InviterStage::Shown | InviterStage::Accepted => {
                if j.nonce_j.as_ref() == Some(&reveal.nonce) {
                    Ok(InviterEvent::Ignored)
                } else {
                    Ok(InviterEvent::Ended(
                        self.end(DeclineReason::BadCommitment, Vec::new()),
                    ))
                }
            }
            _ => Err(PairingError::Unexpected("pair.reveal out of order")),
        }
    }

    fn on_confirm(&mut self, now: Timestamp) -> Result<InviterEvent, PairingError> {
        if self.stage != InviterStage::Accepted {
            return Err(PairingError::Unexpected(
                "pair.confirm from a joiner not accepted",
            ));
        }
        let j = self.joiner.as_ref().expect("accepted");
        let record = PeerRecord {
            device_id: j.id.clone(),
            name: j.name.clone(),
            enc_key: j.statement.clone(),
            relay: self.payload.relay.clone(),
            versions: j.versions.clone(),
            features: j.features.clone(),
            paired_at: now,
            safety_code: j.code.expect("shown before accepted"),
            safety_code_verified: true,
            safety_code_version: SAFETY_CODE_VERSION,
            safety_code_verified_at: Some(now),
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        };
        self.stage = InviterStage::Done;
        if let Some(j) = &mut self.joiner {
            j.nonce_j = None;
        }
        Ok(InviterEvent::Confirmed(Box::new(record)))
    }

    /// The user tapped *Match*: returns the `pair.accept` body. The session
    /// stops taking joiners; the caller calls `pair.close`, allows the
    /// joiner on the relay, then sends it.
    ///
    /// # Errors
    ///
    /// [`PairingError::Unexpected`] unless the words are on screen.
    ///
    /// # Panics
    ///
    /// Never: a session showing words holds its joiner.
    pub fn accept(&mut self) -> Result<PairHello, PairingError> {
        if self.stage != InviterStage::Shown {
            return Err(PairingError::Unexpected("no safety code is on screen"));
        }
        let j = self.joiner.as_ref().expect("shown");
        let proof = self.payload.secret.accept_proof(&j.transcript);
        self.stage = InviterStage::Accepted;
        let mut h = hello(&self.statement, self.name.as_ref(), &self.features, proof);
        h.token = Some(self.token.to_b64u());
        Ok(h)
    }

    /// The user tapped *Doesn't match* or cancelled, or the pairing timed
    /// out: end the session. Returns who to send `pair.decline` to.
    pub fn decline(&mut self, reason: DeclineReason) -> Abort {
        self.end(reason, Vec::new())
    }
}

/// Verify a peer's statement against its device ID, and refuse one that
/// has already expired: pinning a key the peer should have rotated away
/// from would make the first envelopes `envelope.stale_key`.
pub(crate) fn verify_current(
    received: &Value,
    from: &DeviceId,
    now: Timestamp,
) -> Result<EncKeyStatement, PairingError> {
    let st = EncKeyStatement::verify(received, from).map_err(PairingError::BadEncKey)?;
    if st.is_expired(now) {
        return Err(PairingError::BadEncKey(
            crate::crypto::CryptoError::InvalidStatement("encryption key statement has expired"),
        ));
    }
    Ok(st)
}

fn own_statement(
    device: &DeviceKey,
    statement: &EncKeyStatement,
) -> Result<[u8; 32], PairingError> {
    if statement.device_id != device.device_id() {
        return Err(PairingError::Unexpected("statement is not this device's"));
    }
    Ok(statement.public_key()?)
}

// ---------- joiner ----------

/// What a pairing message meant to the joiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinerEvent {
    /// The inviter's nonce: push this `pair.reveal` with the link's relay
    /// token, then call [`Joining::reveal_pushed`] once the relay accepted
    /// it (or [`Joining::reveal_refused`]).
    SendReveal(PairNonce),
    /// The inviter's user tapped *Match* and its accept verified. The pair
    /// completes when this device's user taps *Match* too.
    Accepted,
    /// A repeated nonce or accept. Nothing to do.
    Ignored,
    /// The inviter declined; the attempt is over.
    Declined(DeclineReason),
    /// The attempt ended on this side (a second, different nonce): send
    /// the decline and show its message.
    Ended(Abort),
}

/// Where the joiner's attempt is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinerStage {
    /// `pair.request` sent; waiting for `pair.nonce`.
    AwaitingNonce,
    /// The nonce arrived; `pair.reveal` is being pushed.
    Revealing,
    /// The relay accepted the reveal; the words are on screen.
    Shown,
    /// The attempt is over.
    Ended,
}

#[derive(Debug, Clone)]
struct Accepted {
    statement: EncKeyStatement,
    name: Option<String>,
    versions: Vec<u64>,
    features: Vec<String>,
}

/// The joiner's side: one link, one inviter, one commitment.
#[derive(Debug)]
pub struct Joining {
    payload: PairingPayload,
    statement: EncKeyStatement,
    name: Option<String>,
    features: Vec<String>,
    transcript: Transcript,
    nonce_j: Option<Nonce>,
    commit: Commitment,
    nonce_i: Option<Nonce>,
    code: Option<SafetyCode>,
    stage: JoinerStage,
    accepted: Option<Accepted>,
}

impl Joining {
    /// Start joining with a parsed link at `now`, drawing a fresh `nonce_J`.
    ///
    /// # Errors
    ///
    /// [`PairingError::Expired`] when the link is no longer valid,
    /// [`PairingError::Unexpected`] for this device's own link or a
    /// statement that is not `device`'s, [`PairingError::MalformedPayload`]
    /// for a bad own name or feature, [`PairingError::Crypto`].
    pub fn new(
        payload: PairingPayload,
        device: &DeviceKey,
        statement: &EncKeyStatement,
        name: Option<String>,
        features: Vec<String>,
        now: Timestamp,
    ) -> Result<Self, PairingError> {
        let nonce = Nonce::generate()?;
        Self::with_nonce(payload, device, statement, name, features, now, nonce)
    }

    /// As [`Self::new`] with a given `nonce_J` (test vectors only: a nonce
    /// is never reused).
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn with_nonce(
        payload: PairingPayload,
        device: &DeviceKey,
        statement: &EncKeyStatement,
        name: Option<String>,
        features: Vec<String>,
        now: Timestamp,
        nonce_j: Nonce,
    ) -> Result<Self, PairingError> {
        payload.check_fresh(now)?;
        let enc_pk = own_statement(device, statement)?;
        if payload.device_id == statement.device_id {
            return Err(PairingError::Unexpected("this is this device's own link"));
        }
        if name.as_deref().is_some_and(|n| !super::name_ok(n)) {
            return Err(PairingError::MalformedPayload("name"));
        }
        if !features.iter().all(|f| super::feature_ok(f)) {
            return Err(PairingError::MalformedPayload("features"));
        }
        let transcript = Transcript {
            inviter: payload.device_id.clone(),
            inviter_enc_pk: payload.enc_pk,
            inviter_name: payload.name.clone(),
            joiner: statement.device_id.clone(),
            joiner_enc_pk: enc_pk,
            joiner_name: name.clone(),
            relay: payload.relay.clone(),
            token: payload.relay_token(),
        };
        let commit = Commitment::compute(&nonce_j, &transcript.to_jcs());
        Ok(Self {
            payload,
            statement: statement.clone(),
            name,
            features,
            transcript,
            nonce_j: Some(nonce_j),
            commit,
            nonce_i: None,
            code: None,
            stage: JoinerStage::AwaitingNonce,
            accepted: None,
        })
    }

    /// The link's payload.
    #[must_use]
    pub fn payload(&self) -> &PairingPayload {
        &self.payload
    }

    /// The inviter.
    #[must_use]
    pub fn inviter(&self) -> &DeviceId {
        &self.payload.device_id
    }

    /// The relay token to present with the `pair.request` and
    /// `pair.reveal` pushes (and a decline before the inviter allowed this
    /// device).
    #[must_use]
    pub fn token(&self) -> RelayToken {
        self.transcript.token
    }

    /// The transcript the proofs, the commitment and the code cover.
    #[must_use]
    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// Where the attempt is.
    #[must_use]
    pub fn stage(&self) -> JoinerStage {
        self.stage
    }

    /// Which payload types this attempt admits from `from`, a device that
    /// is not paired (envelope.md § Receiving, rule 4): `pair.nonce`,
    /// `pair.accept` and `pair.decline` from the inviter named in the link.
    #[must_use]
    pub fn admits(&self, from: &DeviceId) -> &'static [&'static str] {
        if self.stage != JoinerStage::Ended && from == self.inviter() {
            kind::JOINER_FROM_INVITER
        } else {
            &[]
        }
    }

    /// The `pair.request` body, sealed to the link's `enc_pk`: it carries
    /// the commitment, and nothing else derived from `nonce_J`.
    #[must_use]
    pub fn request(&self) -> PairHello {
        let mut h = hello(
            &self.statement,
            self.name.as_ref(),
            &self.features,
            self.payload.secret.request_proof(&self.transcript),
        );
        h.commit = Some(self.commit.to_b64u());
        h
    }

    /// The relay accepted the `pair.reveal` push: the words may be shown.
    /// Returns what to show.
    ///
    /// # Errors
    ///
    /// [`PairingError::Unexpected`] when no reveal was being pushed.
    ///
    /// # Panics
    ///
    /// Never: a session revealing holds its own nonce.
    pub fn reveal_pushed(&mut self) -> Result<Confirmation, PairingError> {
        if self.stage != JoinerStage::Revealing {
            return Err(PairingError::Unexpected("no reveal was being pushed"));
        }
        let (Some(ni), Some(nj)) = (&self.nonce_i, &self.nonce_j) else {
            return Err(PairingError::Unexpected("no reveal was being pushed"));
        };
        self.code = Some(SafetyCode::compute(&self.transcript.to_jcs(), ni, nj));
        self.stage = JoinerStage::Shown;
        Ok(self.confirmation().expect("shown"))
    }

    /// The relay refused the `pair.reveal` push (for example the link's
    /// uses ran out): no words are shown, and the attempt is over.
    pub fn reveal_refused(&mut self) {
        self.forget();
    }

    fn forget(&mut self) {
        self.stage = JoinerStage::Ended;
        self.nonce_i = None;
        self.nonce_j = None;
        self.code = None;
        self.accepted = None;
    }

    /// What to show the user: the code, the inviter's name from the link
    /// (which the transcript binds) and the relay host. `None` until the
    /// relay accepted the reveal push.
    #[must_use]
    pub fn confirmation(&self) -> Option<Confirmation> {
        if self.stage != JoinerStage::Shown {
            return None;
        }
        Some(Confirmation {
            peer: self.payload.device_id.clone(),
            name: self.payload.name.clone(),
            safety_code: self.code?,
            relay_host: relay_host(&self.payload.relay),
            code_version: SAFETY_CODE_VERSION,
        })
    }

    /// Whether the inviter's accept has arrived and verified.
    #[must_use]
    pub fn is_accepted(&self) -> bool {
        self.accepted.is_some()
    }

    /// Handle a pairing message from `from` (the verified envelope sender).
    ///
    /// # Errors
    ///
    /// [`PairingError::Unexpected`] for another sender, type, or a message
    /// out of order; [`PairingError::WrongSession`] for another session's
    /// `token`; [`PairingError::BadProof`], [`PairingError::BadEncKey`],
    /// [`PairingError::MalformedMessage`] or
    /// [`PairingError::NoCommonVersion`]: drop it and keep waiting.
    /// [`PairingError::EncKeyMismatch`] or [`PairingError::NameMismatch`]
    /// (the inviter's accept does not match the link): the attempt is over.
    ///
    /// # Panics
    ///
    /// Never: the joiner's own nonce is held until the attempt ends.
    pub fn handle(
        &mut self,
        from: &DeviceId,
        payload: &Payload,
        now: Timestamp,
    ) -> Result<JoinerEvent, PairingError> {
        if self.stage == JoinerStage::Ended {
            return Ok(JoinerEvent::Ignored);
        }
        if from != self.inviter() {
            return Err(PairingError::Unexpected("message from another device"));
        }
        let body = &payload.body;
        match payload.kind.as_str() {
            kind::NONCE | kind::ACCEPT | kind::DECLINE => check_token(body, &self.token())?,
            _ => {
                return Err(PairingError::Unexpected(
                    "not a pairing message for the joiner",
                ));
            }
        }
        match payload.kind.as_str() {
            kind::NONCE => {
                let n = PairNonce::from_body(body)?;
                match (&self.nonce_i, self.stage) {
                    (None, JoinerStage::AwaitingNonce) => {
                        self.nonce_i = Some(n.nonce);
                        self.stage = JoinerStage::Revealing;
                        Ok(JoinerEvent::SendReveal(PairNonce {
                            token: self.token().to_b64u(),
                            nonce: self.nonce_j.clone().expect("held until the end"),
                        }))
                    }
                    (Some(first), _) if *first == n.nonce => Ok(JoinerEvent::Ignored),
                    _ => Ok(JoinerEvent::Ended(self.abort(DeclineReason::BadCommitment))),
                }
            }
            kind::ACCEPT => self.on_accept(from, body, now),
            _ => {
                let reason = PairDecline::from_body(body)?.reason;
                self.forget();
                Ok(JoinerEvent::Declined(reason))
            }
        }
    }

    fn on_accept(
        &mut self,
        from: &DeviceId,
        body: &Map<String, Value>,
        now: Timestamp,
    ) -> Result<JoinerEvent, PairingError> {
        if self.stage != JoinerStage::Shown {
            return Err(PairingError::Unexpected(
                "pair.accept before this device showed the words",
            ));
        }
        let h = PairHello::from_body(body)?;
        let expected = self.payload.secret.accept_proof(&self.transcript);
        if !proof_matches(&expected, &h.proof) {
            return Err(PairingError::BadProof);
        }
        let st = verify_current(&h.enc_key, from, now)?;
        // Exact UTF-8 strings: an absent name matches only "", a present
        // one only the identical string.
        if h.name.as_deref().unwrap_or("") != self.transcript.inviter_name.as_deref().unwrap_or("")
        {
            self.forget();
            return Err(PairingError::NameMismatch);
        }
        if st.public_key()? != self.payload.enc_pk {
            self.forget();
            return Err(PairingError::EncKeyMismatch);
        }
        if self.accepted.is_some() {
            return Ok(JoinerEvent::Ignored);
        }
        self.accepted = Some(Accepted {
            statement: st,
            name: h.name,
            versions: h.versions,
            features: h.features,
        });
        Ok(JoinerEvent::Accepted)
    }

    fn abort(&mut self, reason: DeclineReason) -> Abort {
        self.forget();
        Abort {
            decline: PairDecline {
                token: self.token().to_b64u(),
                reason: reason.clone(),
            },
            reason,
            notify: vec![(self.payload.device_id.clone(), self.payload.enc_pk)],
        }
    }

    /// This device's user tapped *Doesn't match* or cancelled, or the
    /// attempt timed out: end it and return the `pair.decline` body.
    pub fn decline(&mut self, reason: DeclineReason) -> PairDecline {
        self.abort(reason).decline
    }

    /// The pinned record, once the inviter accepted and this device's user
    /// tapped *Match*. Send `pair.confirm` ([`Self::confirm_body`]) after
    /// persisting it. The name is the one from `pair.accept`, which equals
    /// the transcript's.
    ///
    /// # Errors
    ///
    /// [`PairingError::Unexpected`] before the accept.
    pub fn record(&self, now: Timestamp) -> Result<PeerRecord, PairingError> {
        let a = self
            .accepted
            .as_ref()
            .ok_or(PairingError::Unexpected("the inviter has not accepted"))?;
        let code = self
            .code
            .ok_or(PairingError::Unexpected("no words were shown"))?;
        Ok(PeerRecord {
            device_id: self.payload.device_id.clone(),
            name: a.name.clone(),
            enc_key: a.statement.clone(),
            relay: self.payload.relay.clone(),
            versions: a.versions.clone(),
            features: a.features.clone(),
            paired_at: now,
            safety_code: code,
            safety_code_verified: true,
            safety_code_version: SAFETY_CODE_VERSION,
            safety_code_verified_at: Some(now),
            role: Role::Joiner,
            own_device: false,
            joined_by_link: false,
        })
    }

    /// The `pair.confirm` body: `{token}`.
    #[must_use]
    pub fn confirm_body(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("token".into(), json!(self.token().to_b64u()));
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{EncryptionSecret, small_order_points};

    fn record(enc_key: EncKeyStatement, dk: &DeviceKey) -> PeerRecord {
        PeerRecord {
            device_id: dk.device_id(),
            name: None,
            enc_key,
            relay: "wss://relay.example/v1/ws".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: Timestamp::from_unix_seconds(1_800_000_000),
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: SAFETY_CODE_VERSION,
            safety_code_verified_at: None,
            role: Role::Joiner,
            own_device: false,
            joined_by_link: false,
        }
    }

    /// A record written before the field existed reads as unmarked, an
    /// unmarked record is written without the field (so a build without it
    /// still reads the record), and a marked one round-trips.
    #[test]
    fn own_device_defaults_to_false_and_is_written_only_when_true() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let at = Timestamp::from_unix_seconds(1_800_000_000);
        let unmarked = record(EncKeyStatement::sign(&dk, &[9; 32], at), &dk);
        assert!(!unmarked.own_device);

        // False is not written.
        let stored = serde_json::to_value(&unmarked).unwrap();
        assert!(stored.get("own_device").is_none(), "{stored}");
        // An old record (no such member) reads as unmarked.
        let old: PeerRecord = serde_json::from_value(stored.clone()).unwrap();
        assert!(!old.own_device);
        assert_eq!(old, unmarked);

        // True is written, and comes back.
        let mut marked = unmarked.clone();
        marked.own_device = true;
        let stored = serde_json::to_value(&marked).unwrap();
        assert_eq!(stored["own_device"], json!(true));
        let back: PeerRecord = serde_json::from_value(stored).unwrap();
        assert!(back.own_device);
        assert_eq!(back, marked);

        // An explicit false still reads, and is dropped on the next write.
        let mut explicit = serde_json::to_value(&unmarked).unwrap();
        explicit["own_device"] = json!(false);
        let back: PeerRecord = serde_json::from_value(explicit).unwrap();
        assert!(!back.own_device);
        assert!(
            serde_json::to_value(&back)
                .unwrap()
                .get("own_device")
                .is_none()
        );

        // Anything but a boolean is refused, not read as a mark.
        for bad in [json!("yes"), json!(1), json!(null)] {
            let mut v = serde_json::to_value(&unmarked).unwrap();
            v["own_device"] = bad.clone();
            assert!(serde_json::from_value::<PeerRecord>(v).is_err(), "{bad}");
        }
    }

    /// A stored record with a key nothing can be sealed to still parses,
    /// and says so; an ordinary key does not.
    #[test]
    fn a_stored_record_with_an_unusable_key_loads_and_is_flagged() {
        let dk = DeviceKey::from_seed(&[1; 32]);
        let at = Timestamp::from_unix_seconds(1_800_000_000);
        for pk in small_order_points() {
            let r = record(EncKeyStatement::sign(&dk, &pk, at), &dk);
            let back: PeerRecord =
                serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
            assert!(back.enc_key_invalid(), "{pk:?}");
        }
        // A key that does not decode is flagged too, not a panic.
        let mut bad = record(EncKeyStatement::sign(&dk, &[9; 32], at), &dk);
        bad.enc_key.enc_pk = "short".into();
        assert!(bad.enc_key_invalid());
        for seed in 2..12u8 {
            let pk = EncryptionSecret::from_bytes([seed; 32]).public_key();
            assert!(!record(EncKeyStatement::sign(&dk, &pk, at), &dk).enc_key_invalid());
        }
    }
}
