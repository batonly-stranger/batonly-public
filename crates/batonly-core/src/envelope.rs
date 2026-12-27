//! Signed sealed envelopes (#11), exactly as
//! [envelope.md](../../../docs/protocol/envelope.md) specifies.
//!
//! - [`seal`] pads the payload JSON, encrypts it to the recipient's X25519
//!   key with an ephemeral X25519 key, a BLAKE2b-256 KDF and
//!   XChaCha20-Poly1305 (the canonical header as associated data), and signs
//!   header and ciphertext with the sender's Ed25519 device key.
//!   [`seal_unsigned`] does the same for a sender whose device key signs
//!   outside this crate (a key in the browser's key store, in the friend's page, #1431), and
//!   [`UnsignedEnvelope::attach_signature`] then adds the signature.
//! - [`open`] runs the spec's [Receiving](../../../docs/protocol/envelope.md#receiving)
//!   checklist in order (steps 1 to 10) and stops at the first failure,
//!   returning a [`Rejected`] with the errors.md code. Step 11 (commit, then
//!   ack) is the caller's: it stores [`ReceiverState::commit`]'s changes in
//!   the same transaction as the payload, then acks.
//! - [`ReceiverState`] is the receiver's bookkeeping: the seen set of
//!   `(from, id)` with expiry, and per-sender `seq` tracking with gap
//!   detection.

use std::fmt;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload as AeadPayload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::crypto::{
    self, CryptoError, DeviceKey, EncKeyRing, EncryptionSecret, KeyId, blake2b256,
    verify_with_context,
};
use crate::jcs;
use crate::types::{DeviceId, Timestamp, Uuid7, b64u_decode, b64u_encode};

mod receiver;
pub(crate) mod strict;

pub use receiver::{
    CommitError, Gap, MAX_GAPS_PER_SENDER, MAX_SEEN_PER_SENDER, OutboundSeq, ReceiverState,
    SeenRow, SeenSet, SeqStatus, SeqTracker,
};

/// Wire version of the envelope header and the inner payload.
pub const VERSION: i64 = 1;

/// The only algorithm in v1.
pub const ALG: &str = "x25519-blake2b-xchacha20poly1305";

/// Context string of the envelope signature and the key derivation.
pub const CONTEXT: &str = "batonly-envelope-v1";

/// Smallest allowed `ttl`, seconds.
pub const TTL_MIN: u64 = 60;

/// Largest allowed `ttl`, seconds (30 days).
pub const TTL_MAX: u64 = 2_592_000;

/// Largest canonical header, bytes.
pub const MAX_HEADER_BYTES: usize = 1024;

/// Largest decoded ciphertext, tag included, bytes.
pub const MAX_CIPHERTEXT_BYTES: usize = 262_144;

/// Largest relay frame, bytes. An envelope can never be larger, so [`open`]
/// refuses longer input before parsing it.
pub const MAX_FRAME_BYTES: usize = 393_216;

/// Poly1305 tag length.
pub const TAG_BYTES: usize = 16;

/// Padding buckets, bytes of padded plaintext.
pub const BUCKETS: [usize; 6] = [256, 1024, 4096, 16_384, 65_536, 262_144 - 16];

/// Largest payload JSON that fits: one byte less than the largest bucket.
pub const MAX_PLAINTEXT_BYTES: usize = BUCKETS[5] - 1;

/// Clock skew allowance, milliseconds (5 minutes).
pub const SKEW_MS: i64 = 300_000;

/// Smallest `ts` the schema allows (ms since epoch).
const TS_MIN: u64 = 1_700_000_000_000;

/// Payload types v1 defines ([envelope.md § Inner
/// payload](../../../docs/protocol/envelope.md#inner-payload)). The reserved
/// `mode2.llm.*` family is not supported by this build.
///
/// `invite.request`, `invite.accept` and `invite.decline` are handshake 3
/// ([`crate::pairing::invite`], C8).
///
/// `tunnel.request`, `tunnel.offer` and `tunnel.close` ([`crate::mode3`],
/// #22): a receiver that stores payload bodies must take `stream_secret`
/// out of a `tunnel.offer` before it stores it (the connector does, in
/// `mode3::record::take_stream_secret`, before `commit_inbound`).
pub const KNOWN_TYPES: &[&str] = &[
    "a2a.request",
    "a2a.response",
    "a2a.event",
    "card.update",
    "card.list",
    "grant.issue",
    "grant.revoke",
    "usage.record",
    "credential.provide",
    "credential.request",
    "credential.release",
    "pair.request",
    "pair.nonce",
    "pair.reveal",
    "pair.accept",
    "pair.confirm",
    "pair.decline",
    "pair.remove",
    "pair.verify.request",
    "pair.verify.nonce",
    "pair.verify.reveal",
    "pair.verify.result",
    "invite.request",
    "invite.accept",
    "invite.decline",
    "identity.update",
    "envelope.error",
    "peer.ping",
    "peer.pong",
    "tunnel.request",
    "tunnel.offer",
    "tunnel.close",
];

/// The payload type a pairing inviter accepts from any not-yet-paired
/// sender while it takes joiners (receiving step 4).
pub const PAIR_REQUEST: &str = "pair.request";

/// For [`OpenContext::provisional`] on a device with no pairing session
/// open: nothing is admitted from a sender that is not paired.
#[must_use]
pub fn no_provisional(_: &DeviceId) -> &'static [&'static str] {
    &[]
}

/// Default `ttl` in seconds for a payload type ([envelope.md §
/// TTL](../../../docs/protocol/envelope.md#ttl)). `send_message` says whether
/// an `a2a.request` carries `SendMessage`. `None` for a type the table does
/// not list.
#[must_use]
pub fn default_ttl(kind: &str, send_message: bool) -> Option<u64> {
    const H: u64 = 3600;
    let ttl = match kind {
        "a2a.request" if send_message => 72 * H,
        "a2a.request" | "card.list" => 24 * H,
        k if k.starts_with("credential.") => 24 * H,
        "a2a.response" | "a2a.event" | "usage.record" | "card.update" | "identity.update" => {
            7 * 24 * H
        }
        k if k.starts_with("grant.") => 7 * 24 * H,
        // Not part of the pairing window: B may be offline for days.
        "pair.remove" => 7 * 24 * H,
        k if k.starts_with("pair.") => 15 * 60,
        // Handshake 3 (invite.md § Values). `invite.request` has none: its
        // `ttl` runs to the link's end (`pairing::invite::request_ttl`).
        "invite.accept" => crate::pairing::invite::ACCEPT_TTL_SECS,
        "invite.decline" => crate::pairing::invite::DECLINE_TTL_SECS,
        "peer.ping" | "peer.pong" | "envelope.error" => H,
        // B's default start window; a sender with another window uses
        // `mode3::tunnel_request_ttl`.
        "tunnel.request" => crate::mode3::tunnel_request_ttl(crate::mode3::DEFAULT_START_WINDOW_S),
        "tunnel.offer" => crate::mode3::OFFER_TTL_S,
        "tunnel.close" => crate::mode3::CLOSE_TTL_S,
        _ => return None,
    };
    Some(ttl)
}

// ---------- wire types ----------

/// The envelope header: everything the relay sees. Closed in v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// Wire version (checked in receiving step 2, not by parsing).
    pub v: i64,
    /// Envelope ID, unique per sender.
    pub id: Uuid7,
    /// Sender device.
    pub from: DeviceId,
    /// Recipient device.
    pub to: DeviceId,
    /// Creation time, ms since the epoch.
    pub ts: u64,
    /// Lifetime, seconds.
    pub ttl: u64,
    /// Algorithm (checked in receiving step 2, not by parsing).
    pub alg: String,
    /// Recipient encryption key ID.
    pub rkid: KeyId,
    /// base64url ephemeral X25519 public key.
    pub epk: String,
    /// base64url 24-byte nonce.
    pub nonce: String,
}

impl Header {
    /// The canonical (JCS) bytes of this header, as the sender signs them.
    ///
    /// # Panics
    ///
    /// Never: a header holds only safe integers and strings.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        jcs::to_vec(&serde_json::to_value(self).expect("header serialises"))
            .expect("header is canonical")
    }

    /// When the envelope expires (`ts + ttl`), ms since the epoch.
    #[must_use]
    pub fn expires_at_ms(&self) -> i64 {
        ms(self.ts).saturating_add(ms(self.ttl).saturating_mul(1000))
    }
}

/// An envelope as sent on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// The header.
    pub h: Header,
    /// base64url ciphertext with the 16-byte tag appended.
    pub ct: String,
    /// base64url Ed25519 signature over header and ciphertext.
    pub sig: String,
}

impl Envelope {
    /// The envelope as JSON.
    ///
    /// # Panics
    ///
    /// Never.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("envelope serialises")
    }

    /// The envelope as compact JSON bytes.
    ///
    /// # Panics
    ///
    /// Never.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("envelope serialises")
    }
}

/// The decrypted inner payload ([envelope.md § Inner
/// payload](../../../docs/protocol/envelope.md#inner-payload)). Unknown
/// top-level members are ignored, as the payload schema allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    /// Wire version, `1`.
    pub v: i64,
    /// Per-pair sequence number, from 1.
    pub seq: u64,
    /// Payload type, such as `a2a.request`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Envelope ID this answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Uuid7>,
    /// Type-specific body.
    pub body: Map<String, Value>,
}

impl Payload {
    /// A v1 payload.
    #[must_use]
    pub fn new(seq: u64, kind: impl Into<String>, body: Map<String, Value>) -> Self {
        Self {
            v: VERSION,
            seq,
            kind: kind.into(),
            reply_to: None,
            body,
        }
    }

    /// Compact JSON bytes, zeroised on drop.
    ///
    /// # Panics
    ///
    /// Never.
    #[must_use]
    pub fn to_vec(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(self).expect("payload serialises"))
    }
}

fn ms(x: u64) -> i64 {
    i64::try_from(x).unwrap_or(i64::MAX)
}

/// A new `UUIDv7` envelope ID for `now`.
///
/// # Errors
///
/// [`CryptoError::Rng`].
///
/// # Panics
///
/// Never: the string is a valid `UUIDv7` by construction.
pub fn new_envelope_id(now: Timestamp) -> Result<Uuid7, CryptoError> {
    use std::fmt::Write as _;
    let rand = crypto::random_bytes::<10>()?;
    let millis = u64::try_from(now.unix_millis()).unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    let mut bytes = [0u8; 16];
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6..].copy_from_slice(rand.as_slice());
    bytes[6] = 0x70 | (bytes[6] & 0x0F);
    bytes[8] = 0x80 | (bytes[8] & 0x3F);
    let mut out = String::with_capacity(36);
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out.parse().expect("valid UUIDv7"))
}

// ---------- padding ----------

/// ISO/IEC 7816-4 padding to the next bucket (`0x80`, then zeros). `None`
/// when `p` is longer than [`MAX_PLAINTEXT_BYTES`].
#[must_use]
pub fn pad(p: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let size = *BUCKETS.iter().find(|&&b| b > p.len())?;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(p);
    out.push(0x80);
    out.resize(size, 0);
    Some(out)
}

/// Remove padding. The input must be exactly a bucket size, the smallest
/// one the content fits, and end in `0x80` followed by zeros; anything else
/// is `None` (`envelope.malformed`).
#[must_use]
pub fn unpad(p: &[u8]) -> Option<&[u8]> {
    let bucket = BUCKETS.iter().position(|&b| b == p.len())?;
    let end = p.iter().rposition(|&b| b != 0)?;
    if p[end] != 0x80 {
        return None;
    }
    if bucket > 0 && end < BUCKETS[bucket - 1] {
        // Fits a smaller bucket: not what a conforming sender produces.
        return None;
    }
    Some(&p[..end])
}

// ---------- sealing ----------

/// Why sealing failed. Nothing is sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    /// `ttl` outside 60 to 2,592,000 seconds.
    #[error("ttl {0} outside {TTL_MIN}..={TTL_MAX}")]
    Ttl(u64),
    /// `ts` outside the schema's range.
    #[error("ts {0} outside the allowed range")]
    Ts(u64),
    /// The payload does not fit an envelope; send it as a blob.
    #[error("payload of {0} bytes exceeds {MAX_PLAINTEXT_BYTES}; use a blob")]
    TooLarge(usize),
    /// Randomness failed, or the recipient key is a low-order point.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The signature given to [`UnsignedEnvelope::attach_signature`] is not
    /// the sender's strict Ed25519 signature over this envelope: a wrong
    /// key, wrong bytes, or a tampered signature. Nothing is sent.
    #[error("the signature is not the sender's signature over this envelope")]
    BadSignature,
}

/// Who an envelope goes to and its header values.
#[derive(Debug, Clone)]
pub struct SealParams<'a> {
    /// The sender's device key.
    pub sender: &'a DeviceKey,
    /// The recipient device.
    pub to: &'a DeviceId,
    /// The recipient's X25519 public key, from its verified statement.
    pub recipient_enc_pk: &'a [u8; 32],
    /// Envelope ID ([`new_envelope_id`]).
    pub id: Uuid7,
    /// Creation time, ms since the epoch.
    pub ts: u64,
    /// Lifetime, seconds ([`default_ttl`]).
    pub ttl: u64,
}

/// [`SealParams`] for a sender whose device key is held outside this crate
/// (the friend's page keeps it in the browser's key store, where it cannot export it, #1431):
/// only the sender's device ID is needed to seal; the signature is attached
/// afterwards ([`seal_unsigned`], [`UnsignedEnvelope::attach_signature`]).
#[derive(Debug, Clone)]
pub struct UnsignedSealParams<'a> {
    /// The sender's device ID (its Ed25519 public key).
    pub from: &'a DeviceId,
    /// The recipient device.
    pub to: &'a DeviceId,
    /// The recipient's X25519 public key, from its verified statement.
    pub recipient_enc_pk: &'a [u8; 32],
    /// Envelope ID ([`new_envelope_id`]).
    pub id: Uuid7,
    /// Creation time, ms since the epoch.
    pub ts: u64,
    /// Lifetime, seconds ([`default_ttl`]).
    pub ttl: u64,
}

/// A sealed envelope still waiting for its sender's signature: the result
/// of [`seal_unsigned`]. Hand [`signing_input`](Self::signing_input) to the
/// sender's Ed25519 key, then [`attach_signature`](Self::attach_signature).
///
/// It can only be made by sealing, so the header and ciphertext are always
/// ones this crate produced with all of [`seal`]'s checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEnvelope {
    h: Header,
    ct: String,
}

impl UnsignedEnvelope {
    /// The header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.h
    }

    /// The exact bytes the sender's Ed25519 key signs:
    /// `"batonly-envelope-v1" 0x0A JCS(h) 0x0A ct` ([envelope.md §
    /// Signing](../../../docs/protocol/envelope.md#signing)). A raw Ed25519
    /// signature over these (`crypto.subtle.sign("Ed25519", ...)` in a browser) is what
    /// [`attach_signature`](Self::attach_signature) takes.
    #[must_use]
    pub fn signing_input(&self) -> Vec<u8> {
        crypto::context_message(CONTEXT, &signed_bytes(&self.h.canonical(), &self.ct))
    }

    /// The finished envelope, once `sig` verifies (strict Ed25519) as
    /// `h.from`'s signature over [`signing_input`](Self::signing_input).
    /// Checking here means a wrong key or a broken signer is caught before
    /// anything is sent, instead of as `envelope.bad_signature` at the
    /// recipient.
    ///
    /// # Errors
    ///
    /// [`SealError::BadSignature`].
    pub fn attach_signature(self, sig: &[u8]) -> Result<Envelope, SealError> {
        verify_with_context(
            &self.h.from,
            CONTEXT,
            &signed_bytes(&self.h.canonical(), &self.ct),
            sig,
        )
        .map_err(|_| SealError::BadSignature)?;
        Ok(Envelope {
            h: self.h,
            ct: self.ct,
            sig: b64u_encode(sig),
        })
    }
}

/// Seal `plaintext` (the payload's JSON bytes) with fresh randomness.
///
/// # Errors
///
/// [`SealError`].
pub fn seal(params: &SealParams<'_>, plaintext: &[u8]) -> Result<Envelope, SealError> {
    let esk = crypto::random_bytes::<32>()?;
    let nonce = crypto::random_bytes::<24>()?;
    seal_inner(params, plaintext, &esk, &nonce)
}

/// Seal a [`Payload`] with fresh randomness.
///
/// # Errors
///
/// [`SealError`].
pub fn seal_payload(params: &SealParams<'_>, payload: &Payload) -> Result<Envelope, SealError> {
    seal(params, &payload.to_vec())
}

/// Seal `plaintext` with fresh randomness for a sender whose key signs
/// elsewhere: every check and every byte of [`seal`], without the
/// signature. Finish with [`UnsignedEnvelope::attach_signature`].
///
/// # Errors
///
/// [`SealError`].
pub fn seal_unsigned(
    params: &UnsignedSealParams<'_>,
    plaintext: &[u8],
) -> Result<UnsignedEnvelope, SealError> {
    let esk = crypto::random_bytes::<32>()?;
    let nonce = crypto::random_bytes::<24>()?;
    seal_unsigned_inner(params, plaintext, &esk, &nonce)
}

/// [`seal_unsigned`] for a [`Payload`].
///
/// # Errors
///
/// [`SealError`].
pub fn seal_payload_unsigned(
    params: &UnsignedSealParams<'_>,
    payload: &Payload,
) -> Result<UnsignedEnvelope, SealError> {
    seal_unsigned(params, &payload.to_vec())
}

/// Seal with a caller-chosen ephemeral secret and nonce. **Only for test
/// vectors**: reusing either breaks confidentiality. Compiled only with the
/// `test-vectors` feature (or in this crate's unit tests); use [`seal`].
///
/// # Errors
///
/// [`SealError`].
#[cfg(any(test, feature = "test-vectors"))]
pub fn seal_with_randomness(
    params: &SealParams<'_>,
    plaintext: &[u8],
    ephemeral_secret: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<Envelope, SealError> {
    seal_inner(params, plaintext, ephemeral_secret, nonce)
}

/// [`seal_unsigned`] with a caller-chosen ephemeral secret and nonce. **Only
/// for test vectors**, as [`seal_with_randomness`].
///
/// # Errors
///
/// [`SealError`].
#[cfg(any(test, feature = "test-vectors"))]
pub fn seal_unsigned_with_randomness(
    params: &UnsignedSealParams<'_>,
    plaintext: &[u8],
    ephemeral_secret: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<UnsignedEnvelope, SealError> {
    seal_unsigned_inner(params, plaintext, ephemeral_secret, nonce)
}

fn seal_inner(
    params: &SealParams<'_>,
    plaintext: &[u8],
    ephemeral_secret: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<Envelope, SealError> {
    let from = params.sender.device_id();
    let unsigned = seal_unsigned_inner(
        &UnsignedSealParams {
            from: &from,
            to: params.to,
            recipient_enc_pk: params.recipient_enc_pk,
            id: params.id.clone(),
            ts: params.ts,
            ttl: params.ttl,
        },
        plaintext,
        ephemeral_secret,
        nonce,
    )?;
    let sig = params.sender.sign_with_context(
        CONTEXT,
        &signed_bytes(&unsigned.h.canonical(), &unsigned.ct),
    );
    Ok(Envelope {
        h: unsigned.h,
        ct: unsigned.ct,
        sig: b64u_encode(sig),
    })
}

fn seal_unsigned_inner(
    params: &UnsignedSealParams<'_>,
    plaintext: &[u8],
    ephemeral_secret: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<UnsignedEnvelope, SealError> {
    if !(TTL_MIN..=TTL_MAX).contains(&params.ttl) {
        return Err(SealError::Ttl(params.ttl));
    }
    if !(TS_MIN..=jcs::MAX_SAFE_INTEGER).contains(&params.ts) {
        return Err(SealError::Ts(params.ts));
    }
    let padded = pad(plaintext).ok_or(SealError::TooLarge(plaintext.len()))?;
    let esk = EncryptionSecret::from_bytes(*ephemeral_secret);
    let epk = esk.public_key();
    let rpk = params.recipient_enc_pk;
    let ss = esk.diffie_hellman(rpk)?;
    let key = derive_key(&ss, &epk, rpk);
    let h = Header {
        v: VERSION,
        id: params.id.clone(),
        from: params.from.clone(),
        to: params.to.clone(),
        ts: params.ts,
        ttl: params.ttl,
        alg: ALG.to_owned(),
        rkid: KeyId::of(rpk),
        epk: b64u_encode(epk),
        nonce: b64u_encode(nonce),
    };
    let aad = h.canonical();
    let ct = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .expect("32-byte key")
        .encrypt(
            &XNonce::from(*nonce),
            AeadPayload {
                msg: &padded,
                aad: &aad,
            },
        )
        .expect("plaintext within AEAD limits");
    Ok(UnsignedEnvelope {
        h,
        ct: b64u_encode(ct),
    })
}

/// `k = BLAKE2b-256("batonly-envelope-v1" || 0x00 || ss || epk || rpk)`.
fn derive_key(ss: &[u8; 32], epk: &[u8; 32], rpk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake2b256(&[CONTEXT.as_bytes(), &[0], ss, epk, rpk]))
}

/// `JCS(h) || 0x0A || ASCII(ct)`; the signature prefixes the context.
fn signed_bytes(jcs_header: &[u8], ct: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(jcs_header.len() + 1 + ct.len());
    m.extend_from_slice(jcs_header);
    m.push(b'\n');
    m.extend_from_slice(ct.as_bytes());
    m
}

// ---------- opening ----------

/// An envelope-layer error code ([errors.md § Envelope
/// layer](../../../docs/protocol/errors.md#envelope-layer)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs)] // each variant is its wire code; errors.md gives the meaning
pub enum ErrorCode {
    Malformed,
    UnsupportedVersion,
    UnsupportedAlg,
    Misrouted,
    UnknownSender,
    BadSignature,
    Expired,
    FromFuture,
    Replay,
    StaleKey,
    DecryptFailed,
    UnknownType,
}

impl ErrorCode {
    /// Every code, in declaration order (errors.md § Envelope layer lists
    /// the same set; a test compares them).
    pub const ALL: [Self; 12] = [
        Self::Malformed,
        Self::UnsupportedVersion,
        Self::UnsupportedAlg,
        Self::Misrouted,
        Self::UnknownSender,
        Self::BadSignature,
        Self::Expired,
        Self::FromFuture,
        Self::Replay,
        Self::StaleKey,
        Self::DecryptFailed,
        Self::UnknownType,
    ];

    /// The code as it appears on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "envelope.malformed",
            Self::UnsupportedVersion => "envelope.unsupported_version",
            Self::UnsupportedAlg => "envelope.unsupported_alg",
            Self::Misrouted => "envelope.misrouted",
            Self::UnknownSender => "envelope.unknown_sender",
            Self::BadSignature => "envelope.bad_signature",
            Self::Expired => "envelope.expired",
            Self::FromFuture => "envelope.from_future",
            Self::Replay => "envelope.replay",
            Self::StaleKey => "envelope.stale_key",
            Self::DecryptFailed => "envelope.decrypt_failed",
            Self::UnknownType => "envelope.unknown_type",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why [`open`] dropped an envelope. Every envelope is acked to the relay
/// whatever the outcome.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct Rejected {
    /// The errors.md code.
    pub code: ErrorCode,
    /// A fixed, human-readable reason, for logs and `envelope.error.detail`.
    /// It never echoes plaintext: after decryption only the failing check
    /// is named.
    pub detail: String,
    /// Whether the signature verified before the failure (step 5 passed).
    pub authenticated: bool,
    /// Whether the sender is paired with this device. An unpaired sender
    /// (accepted provisionally during a pairing session) never gets a
    /// reply, whatever failed.
    pub paired: bool,
    /// Whether the rejected payload was itself an `envelope.error`, which
    /// is never answered.
    pub error_report: bool,
    /// The header, when it parsed (for `envelope.error.ref` and logs).
    pub header: Option<Box<Header>>,
}

impl Rejected {
    /// Whether the recipient may reply with an `envelope.error`: only to an
    /// authenticated, paired sender, never in answer to an
    /// `envelope.error`, and never for `misrouted`, `unknown_sender`,
    /// `bad_signature` or `replay`. On `stale_key` the reply MUST include an
    /// `identity.update` with the current key.
    #[must_use]
    pub fn should_reply(&self) -> bool {
        self.authenticated
            && self.paired
            && !self.error_report
            && !matches!(
                self.code,
                ErrorCode::Misrouted
                    | ErrorCode::UnknownSender
                    | ErrorCode::BadSignature
                    | ErrorCode::Replay
            )
    }
}

/// What the recipient knows when opening.
pub struct OpenContext<'a> {
    /// This device.
    pub me: &'a DeviceId,
    /// This device's encryption keys.
    pub keys: &'a EncKeyRing,
    /// Whether a device is paired with this one.
    pub is_paired: &'a dyn Fn(&DeviceId) -> bool,
    /// The payload types this device admits provisionally from a sender
    /// that is not paired (step 4): what its open pairing session admits
    /// from that sender (`Invitation::admits`, `Joining::admits`), empty
    /// otherwise ([`no_provisional`]). Such a sender is never treated as
    /// paired for replies.
    pub provisional: &'a dyn Fn(&DeviceId) -> &'static [&'static str],
    /// The receiver's seen set and sequence state, read only. The caller
    /// holds one lock (or transaction) across [`open`] and
    /// [`ReceiverState::commit`], so two deliveries of the same envelope
    /// cannot both pass step 7; `commit` also refuses a replay itself.
    pub state: &'a ReceiverState,
    /// The current time.
    pub now: Timestamp,
}

impl fmt::Debug for OpenContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenContext")
            .field("me", self.me)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// A verified, decrypted envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The header.
    pub header: Header,
    /// The payload.
    pub payload: Payload,
    /// The sender is not paired; this is a pairing message its open pairing
    /// session admits provisionally (step 4). The session still checks it;
    /// nothing but the handshake's own messages is ever sent back.
    pub via_pairing: bool,
}

#[derive(Clone, Copy)]
struct Fail {
    code: ErrorCode,
    detail: &'static str,
    error_report: bool,
}

fn fail(code: ErrorCode, detail: &'static str) -> Fail {
    Fail {
        code,
        detail,
        error_report: false,
    }
}

/// Open envelope JSON bytes as delivered by the relay.
///
/// Input longer than [`MAX_FRAME_BYTES`] is refused before parsing, and
/// duplicate members anywhere in the JSON are `envelope.malformed`.
///
/// # Errors
///
/// [`Rejected`] at the first failing receiving step.
pub fn open(bytes: &[u8], cx: &OpenContext<'_>) -> Result<Opened, Rejected> {
    let early = |detail| reject(fail(ErrorCode::Malformed, detail), None, false, true);
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(early("envelope larger than a relay frame"));
    }
    match strict::from_slice(bytes) {
        Ok(value) => open_value(&value, cx),
        Err(strict::Error::Duplicate) => Err(early("duplicate members")),
        Err(strict::Error::Syntax) => Err(early("not JSON")),
    }
}

/// Open an envelope already parsed as JSON (for example, from inside a
/// relay frame). The header is canonicalised as received.
///
/// This entry point relies on the caller: the frame must have been limited
/// to [`MAX_FRAME_BYTES`] before it was parsed, and parsed with duplicate
/// members rejected (a parsed [`Value`] can no longer show them). Prefer
/// [`open`] on the envelope's bytes.
///
/// # Errors
///
/// [`Rejected`] at the first failing receiving step.
pub fn open_value(value: &Value, cx: &OpenContext<'_>) -> Result<Opened, Rejected> {
    match serde_json::from_value::<Envelope>(value.clone()) {
        Ok(env) => open_parsed(&env, value, cx),
        Err(_) => Err(reject(
            fail(ErrorCode::Malformed, "envelope shape"),
            None,
            false,
            true,
        )),
    }
}

fn reject(f: Fail, header: Option<&Header>, authenticated: bool, paired: bool) -> Rejected {
    Rejected {
        code: f.code,
        detail: f.detail.to_owned(),
        authenticated,
        paired,
        error_report: f.error_report,
        header: header.cloned().map(Box::new),
    }
}

fn open_parsed(env: &Envelope, value: &Value, cx: &OpenContext<'_>) -> Result<Opened, Rejected> {
    let h = &env.h;
    // Before step 4 pairing is not looked up yet; these failures are never
    // replied to anyway (not authenticated).
    let early = |f: Fail| reject(f, Some(h), false, true);

    // 1. Size and JSON shape. The received header object is what gets
    //    canonicalised, never the typed struct.
    let jcs_h =
        jcs::to_vec(&value["h"]).map_err(|_| early(fail(ErrorCode::Malformed, "header")))?;
    let (epk, nonce, ct, sig) = check_shape(env, &jcs_h).map_err(early)?;

    // 2. Version and algorithm, before any cryptography.
    if h.v != VERSION {
        return Err(early(fail(ErrorCode::UnsupportedVersion, "header v")));
    }
    if h.alg != ALG {
        return Err(early(fail(ErrorCode::UnsupportedAlg, "alg")));
    }

    // 3. Addressed to this device.
    if &h.to != cx.me {
        return Err(early(fail(ErrorCode::Misrouted, "to is not this device")));
    }

    // 4. Known sender, or a sender the open pairing session admits some
    //    pairing message from (its type is checked after decryption).
    let paired = (cx.is_paired)(&h.from);
    let admitted = if paired {
        &[][..]
    } else {
        (cx.provisional)(&h.from)
    };
    let pre = |f: Fail| reject(f, Some(h), false, paired);
    if !paired && admitted.is_empty() {
        return Err(pre(fail(ErrorCode::UnknownSender, "sender is not paired")));
    }

    // 5. Signature over JCS(h) 0x0A ct, strict Ed25519.
    verify_with_context(&h.from, CONTEXT, &signed_bytes(&jcs_h, &env.ct), &sig)
        .map_err(|_| pre(fail(ErrorCode::BadSignature, "signature does not verify")))?;
    // After step 5 an unpaired sender is authenticated but still a
    // stranger: anything but a silent replay drop becomes unknown_sender,
    // so nothing (not even identity.update on stale_key) is sent back.
    let post = |f: Fail| {
        if paired || f.code == ErrorCode::Replay {
            reject(f, Some(h), true, paired)
        } else {
            reject(
                Fail {
                    code: ErrorCode::UnknownSender,
                    detail: "unpaired sender during pairing",
                    error_report: f.error_report,
                },
                Some(h),
                true,
                false,
            )
        }
    };

    // 6. Freshness, with 5 minutes of skew either way. Expiry is also judged
    //    against the latest time the seen set was pruned at, so a clock that
    //    steps back cannot revive an envelope whose seen entry is gone.
    let now = cx.now.unix_millis();
    if ms(h.ts) > now.saturating_add(SKEW_MS) {
        return Err(post(fail(
            ErrorCode::FromFuture,
            "ts more than 5 min ahead",
        )));
    }
    let expiry_now = now.max(cx.state.seen.horizon_ms());
    if expiry_now > h.expires_at_ms().saturating_add(SKEW_MS) {
        return Err(post(fail(ErrorCode::Expired, "past ts + ttl")));
    }

    // 7. Not seen before.
    if cx.state.seen.contains(&h.from, &h.id) {
        return Err(post(fail(ErrorCode::Replay, "(from, id) already seen")));
    }

    // 8. A current or recently retired key of this device.
    let secret = cx
        .keys
        .find(&h.rkid, cx.now)
        .ok_or_else(|| post(fail(ErrorCode::StaleKey, "rkid unknown or retired")))?;

    // 9. Decrypt (decrypt_failed), then unpad (malformed).
    let padded = decrypt(secret, &epk, &nonce, &ct, &jcs_h).map_err(post)?;
    let plaintext =
        unpad(&padded).ok_or_else(|| post(fail(ErrorCode::Malformed, "bad padding")))?;

    // 10. Payload.
    let payload = parse_payload(plaintext).map_err(post)?;
    if !paired && !admitted.contains(&payload.kind.as_str()) {
        return Err(post(fail(
            ErrorCode::UnknownSender,
            "unpaired sender sent a type its pairing session does not admit",
        )));
    }
    Ok(Opened {
        header: h.clone(),
        payload,
        via_pairing: !paired,
    })
}

type Shape = ([u8; 32], [u8; 24], Zeroizing<Vec<u8>>, [u8; 64]);

fn check_shape(env: &Envelope, jcs_h: &[u8]) -> Result<Shape, Fail> {
    let h = &env.h;
    let bad = |what| fail(ErrorCode::Malformed, what);
    if jcs_h.len() > MAX_HEADER_BYTES {
        return Err(bad("header larger than 1 KiB"));
    }
    if !(TS_MIN..=jcs::MAX_SAFE_INTEGER).contains(&h.ts) {
        return Err(bad("ts out of range"));
    }
    if !(TTL_MIN..=TTL_MAX).contains(&h.ttl) {
        return Err(bad("ttl out of range"));
    }
    let fixed = |s: &str, chars: usize| b64u_decode(s).ok().filter(|_| s.len() == chars);
    let epk: [u8; 32] = fixed(&h.epk, 43)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad("epk"))?;
    let nonce: [u8; 24] = fixed(&h.nonce, 32)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad("nonce"))?;
    let sig: [u8; 64] = fixed(&env.sig, 86)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| bad("sig"))?;
    // Bound the encoded length before decoding it.
    if env.ct.len() > MAX_CIPHERTEXT_BYTES.div_ceil(3) * 4 {
        return Err(bad("ciphertext larger than 256 KiB"));
    }
    let ct = Zeroizing::new(b64u_decode(&env.ct).map_err(|_| bad("ct is not base64url"))?);
    if ct.len() > MAX_CIPHERTEXT_BYTES {
        return Err(bad("ciphertext larger than 256 KiB"));
    }
    if ct.len() < BUCKETS[0] + TAG_BYTES {
        return Err(bad("ciphertext shorter than the smallest bucket"));
    }
    Ok((epk, nonce, ct, sig))
}

fn decrypt(
    secret: &EncryptionSecret,
    epk: &[u8; 32],
    nonce: &[u8; 24],
    ct: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Fail> {
    // A low-order epk gives an all-zero shared secret: decrypt_failed.
    let failed = || fail(ErrorCode::DecryptFailed, "AEAD open failed");
    let ss = secret.diffie_hellman(epk).map_err(|_| failed())?;
    let key = derive_key(&ss, epk, &secret.public_key());
    XChaCha20Poly1305::new_from_slice(key.as_slice())
        .expect("32-byte key")
        .decrypt(&XNonce::from(*nonce), AeadPayload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| failed())
}

/// Parse the decrypted payload. Error details are fixed strings: serde's
/// messages can quote plaintext values (keys, credentials).
fn parse_payload(plaintext: &[u8]) -> Result<Payload, Fail> {
    let value = strict::from_slice(plaintext).map_err(|e| match e {
        strict::Error::Duplicate => fail(ErrorCode::Malformed, "payload has duplicate members"),
        strict::Error::Syntax => fail(ErrorCode::Malformed, "payload is not JSON"),
    })?;
    let error_report = value.get("type").and_then(Value::as_str) == Some("envelope.error");
    let bad = |detail| Fail {
        code: ErrorCode::Malformed,
        detail,
        error_report,
    };
    let v = value
        .as_object()
        .ok_or_else(|| bad("payload is not an object"))?
        .get("v")
        .ok_or_else(|| bad("payload has no v"))?;
    match v.as_i64() {
        Some(VERSION) => {}
        Some(_) => {
            return Err(Fail {
                code: ErrorCode::UnsupportedVersion,
                detail: "payload v",
                error_report,
            });
        }
        None => return Err(bad("payload v is not an integer")),
    }
    let p: Payload = serde_json::from_value(value).map_err(|_| bad("payload shape"))?;
    if p.seq == 0 || p.seq > jcs::MAX_SAFE_INTEGER {
        return Err(bad("payload seq out of range"));
    }
    if !type_pattern(&p.kind) {
        return Err(bad("payload type"));
    }
    if !KNOWN_TYPES.contains(&p.kind.as_str()) {
        return Err(Fail {
            code: ErrorCode::UnknownType,
            detail: "unknown payload type",
            error_report,
        });
    }
    Ok(p)
}

/// `^[a-z0-9]+(\.[a-z0-9_]+)+$`
fn type_pattern(s: &str) -> bool {
    let mut parts = s.split('.');
    let first = parts.next().unwrap_or_default();
    let ok_first = !first.is_empty()
        && first
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let mut rest = 0;
    let ok_rest = parts.all(|p| {
        rest += 1;
        !p.is_empty()
            && p.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    });
    ok_first && ok_rest && rest > 0
}

#[cfg(test)]
mod tests;
