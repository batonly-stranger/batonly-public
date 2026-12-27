//! Pairing (#9), exactly as [pairing.md](../../../docs/protocol/pairing.md)
//! specifies. This module is the protocol only, with no I/O:
//!
//! - [`PairingPayload`]: the QR code / one-time link, base64url JSON in the
//!   fragment of `https://batonly.ai/pair#…` (or `batonly://pair#…`).
//! - [`PairingSecret`], [`RelayToken`], [`Transcript`] and the request and
//!   accept proofs: BLAKE2b-256 MACs keyed by the secret, over a transcript
//!   that binds the handshake version, the roles, both device keys, both
//!   encryption keys, both names, the relay URL (byte for byte) and the
//!   relay token.
//! - The commit-then-reveal safety code: [`Nonce`], [`Commitment`] and
//!   [`SafetyCode`], six BIP-39 English words from both nonces and the
//!   transcript. The wordlist is embedded ([`wordlist`]) and checked against
//!   its published SHA-256 by a test.
//! - [`PairHello`], [`PairNonce`] and [`PairDecline`]: the `pair.*` payload
//!   bodies.
//! - [`Invitation`] (the device that shows the QR code) and [`Joining`]
//!   (the device that scans it): state machines that take opened
//!   envelopes' payloads and return what to show and what to send. They end
//!   in a [`PeerRecord`], the pinned peer (device ID and verified encryption
//!   key statement) the connector and A's app persist.
//! - [`reverify`]: re-verifying an existing pair with a fresh code.
//! - [`Rotation`]: a device key rotation (`identity.update {"rotate": …}`),
//!   and [`own_rotation`]: the steps of rotating this device's own key.
//!
//! Running a session over the relay is `batonly-relay-client`'s `pairing` module.

use std::fmt;

use blake2::Blake2bMac;
use blake2::digest::consts::U32;
use blake2::digest::{FixedOutput as _, KeyInit as _, Update as _};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError};
use crate::jcs;
use crate::types::{DeviceId, b64u_decode, b64u_encode};

pub mod invite;
pub mod own_rotation;
mod payload;
pub mod reverify;
mod rotation;
mod safety;
mod session;

pub use payload::{LINK_PREFIX, LINK_PREFIX_APP, MAX_LINK_LEN, PAYLOAD_TYPE, PairingPayload};
pub use rotation::{ROTATE_CONTEXT, Rotation, RotationError};
pub use safety::{
    COMMIT_CONTEXT, Commitment, Nonce, SAFETY_CONTEXT, SafetyCode, WORDLIST_SHA256, code_hash,
    wordlist,
};
pub use session::{
    Abort, Confirmation, DeclineReason, Invitation, InviterEvent, InviterStage, JoinerEvent,
    JoinerStage, Joining, PairDecline, PairHello, PairNonce, PeerRecord, Role, SAFETY_CODE_VERSION,
};

/// Wire versions this build speaks.
pub const VERSIONS: &[u64] = &[1];

/// The pairing handshake version this build implements: the link's `v`
/// and the transcript's `handshake` (pairing.md § Handshake versions).
/// Independent of [`VERSIONS`].
pub const HANDSHAKE: u64 = 2;

/// How long the inviter waits for `pair.reveal` after the relay accepted
/// its `pair.nonce` push, and a re-verification responder for
/// `pair.verify.reveal` after its nonce push: 2 minutes.
pub const REVEAL_TIMEOUT_SECS: i64 = 2 * 60;

/// How long a pairing link is valid at most, and the pairing timeout: 15
/// minutes.
pub const LIFETIME_SECS: i64 = 15 * 60;

/// Uses of one relay token (`pair.open max_uses`): retries, plus room for a
/// second joiner to show up so the inviter can warn.
pub const MAX_USES: u32 = 5;

/// Clock skew allowed when checking a link's `expires_at`, as for envelopes.
pub const SKEW_SECS: i64 = 5 * 60;

/// Longest display name, in characters (the payload schema's `maxLength`).
pub const MAX_NAME_CHARS: usize = 64;

/// Longest relay URL, in characters (the payload schema's `maxLength`).
pub const MAX_RELAY_LEN: usize = 256;

/// MAC input of the relay token.
pub const TOKEN_CONTEXT: &[u8] = b"batonly-pair-relay-token-v1";

/// MAC context of the request proof (followed by `0x00` and the JCS
/// transcript).
pub const REQUEST_CONTEXT: &[u8] = b"batonly-pair-request-v2";

/// MAC context of the accept proof.
pub const ACCEPT_CONTEXT: &[u8] = b"batonly-pair-accept-v2";

/// Payload types of the pairing handshake and of re-verification.
pub mod kind {
    /// Joiner to inviter: encryption key, name, versions, commitment,
    /// proof.
    pub const REQUEST: &str = "pair.request";
    /// Inviter to joiner: the inviter's nonce, after a valid request.
    pub const NONCE: &str = "pair.nonce";
    /// Joiner to inviter: the joiner's nonce, opening its commitment.
    pub const REVEAL: &str = "pair.reveal";
    /// Inviter to joiner, after its user tapped *Match*.
    pub const ACCEPT: &str = "pair.accept";
    /// Joiner to inviter, after its user tapped *Match*.
    pub const CONFIRM: &str = "pair.confirm";
    /// Either side: *Doesn't match*, timeout, cancel or an abort.
    pub const DECLINE: &str = "pair.decline";
    /// Re-verification, initiator to responder: the commitment.
    pub const VERIFY_REQUEST: &str = "pair.verify.request";
    /// Re-verification, responder to initiator: its nonce, once its user
    /// accepted.
    pub const VERIFY_NONCE: &str = "pair.verify.nonce";
    /// Re-verification, initiator to responder: its nonce.
    pub const VERIFY_REVEAL: &str = "pair.verify.reveal";
    /// Re-verification, either side: how it ended.
    pub const VERIFY_RESULT: &str = "pair.verify.result";

    /// What a pairing inviter admits from a not-yet-paired sender
    /// (envelope.md § Receiving, rule 4): `pair.request` from anyone while
    /// it takes joiners.
    pub const INVITER_FROM_ANYONE: &[&str] = &[REQUEST];
    /// What a pairing inviter admits from the joiner whose request passed
    /// the proof check (plus `pair.request` while it takes joiners).
    pub const INVITER_FROM_JOINER: &[&str] = &[REQUEST, REVEAL, CONFIRM, DECLINE];
    /// The same once the inviter stopped taking joiners.
    pub const INVITER_FROM_ACCEPTED: &[&str] = &[REVEAL, CONFIRM, DECLINE];
    /// What a joiner admits from the inviter named in the link.
    pub const JOINER_FROM_INVITER: &[&str] = &[NONCE, ACCEPT, DECLINE];
}

/// Why a pairing step failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PairingError {
    /// The text is not a `https://batonly.ai/pair#…` or `batonly://pair#…`
    /// link.
    #[error("not a Batonly pairing link")]
    NotALink,
    /// The link's payload breaks the schema or pairing.md's rules.
    #[error("invalid pairing link: {0}")]
    MalformedPayload(&'static str),
    /// The link's `v` is not the handshake this build implements
    /// (`pair.unsupported_version`): `older` for a `v` below 2. `version`
    /// is that `v`, for an app to say which side has to update.
    #[error("{}", if *.older {
        "this link was made by an older version of Batonly; ask the other person to update Batonly, then send a new link"
    } else {
        "this link needs a newer version of Batonly; update Batonly, then open the link again"
    })]
    UnsupportedVersion {
        /// The link was made by an older build.
        older: bool,
        /// The link's `v` (this build implements [`HANDSHAKE`]).
        version: u64,
    },
    /// The link's `expires_at` has passed (or is implausibly far ahead).
    #[error("this pairing link expired; ask for a new one")]
    Expired,
    /// The peer does not speak protocol version 1.
    #[error("no protocol version in common")]
    NoCommonVersion,
    /// A `pair.*` body is malformed.
    #[error("malformed {0}")]
    MalformedMessage(&'static str),
    /// A request or accept proof does not verify (`pair.bad_proof`: logged,
    /// never answered).
    #[error("pairing proof does not verify")]
    BadProof,
    /// The peer's encryption key statement does not verify against its
    /// device ID.
    #[error("encryption key statement: {0}")]
    BadEncKey(CryptoError),
    /// The inviter's signed encryption key is not the one in the link
    /// (pairing.md § Handshake, step 8).
    #[error("the inviter's encryption key differs from the one in the link")]
    EncKeyMismatch,
    /// The `name` in the inviter's `pair.accept` is not the one the link
    /// carried (pairing.md § Handshake, step 8).
    #[error("the inviter's name differs from the one in the link")]
    NameMismatch,
    /// A message that does not fit the session's state (wrong type, wrong
    /// sender, or too early).
    #[error("unexpected pairing message: {0}")]
    Unexpected(&'static str),
    /// A message whose `token` (or `session`) is not this session's, for
    /// example one left over from an earlier link. Ignored and logged; it
    /// aborts nothing.
    #[error("pairing message for another session")]
    WrongSession,
    /// Randomness or canonicalisation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

// ---------- secret, token, proofs ----------

/// Keyed BLAKE2b-256 (libsodium `crypto_generichash` with a 32-byte key).
pub(crate) fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Blake2bMac<U32>>::new_from_slice(key).expect("32-byte key fits BLAKE2b");
    for p in parts {
        m.update(p);
    }
    m.finalize_fixed().into()
}

/// The pairing secret `S`: 32 random bytes, one per pairing attempt, carried
/// only in the link. Zeroised on drop; `Debug` does not print it.
#[derive(Clone)]
pub struct PairingSecret(Zeroizing<[u8; 32]>);

impl PairingSecret {
    /// A fresh secret from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(crypto::random_bytes::<32>()?))
    }

    /// A secret from known bytes (test vectors, or a parsed link).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// base64url, for the link.
    #[must_use]
    pub fn to_b64u(&self) -> Zeroizing<String> {
        Zeroizing::new(b64u_encode(self.0.as_slice()))
    }

    /// `T = BLAKE2b-256(key=S, "batonly-pair-relay-token-v1")`.
    #[must_use]
    pub fn relay_token(&self) -> RelayToken {
        RelayToken(mac(&self.0, &[TOKEN_CONTEXT]))
    }

    /// The joiner's proof: `BLAKE2b-256(key=S, "batonly-pair-request-v2"
    /// 0x00 JCS(transcript))`.
    #[must_use]
    pub fn request_proof(&self, t: &Transcript) -> [u8; 32] {
        mac(&self.0, &[REQUEST_CONTEXT, &[0], &t.to_jcs()])
    }

    /// The inviter's proof, over the same transcript with
    /// `"batonly-pair-accept-v2"`.
    #[must_use]
    pub fn accept_proof(&self, t: &Transcript) -> [u8; 32] {
        mac(&self.0, &[ACCEPT_CONTEXT, &[0], &t.to_jcs()])
    }
}

impl fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingSecret(..)")
    }
}

/// Check a received base64url proof against the expected one, in constant
/// time. Anything that is not exactly 32 bytes of canonical base64url fails.
#[must_use]
pub fn proof_matches(expected: &[u8; 32], received: &str) -> bool {
    let Ok(bytes) = b64u_decode(received) else {
        return false;
    };
    received.len() == 43 && bytes.len() == 32 && bool::from(bytes.as_slice().ct_eq(expected))
}

/// The relay token `T` derived from the secret: what `pair.open` and the
/// joiner's `push` carry. The relay never learns `S`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RelayToken(pub(crate) [u8; 32]);

impl RelayToken {
    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// base64url, as `pair.open` and `push` carry it.
    #[must_use]
    pub fn to_b64u(&self) -> String {
        b64u_encode(self.0)
    }
}

impl fmt::Debug for RelayToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A token lets its holder push to the device that opened it (an
        // invite token for 24 hours): never printed.
        f.write_str("RelayToken(..)")
    }
}

/// The pairing transcript: what both proofs, the commitment and the safety
/// code cover (pairing.md § Handshake, notation). `relay` is the exact
/// string from the link, byte for byte, never normalised: the inviter uses
/// the one it put in the link, the joiner the one it received. Keys, IDs
/// and the token are written as base64url of their bytes, recomputed here,
/// never copied from a received string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transcript {
    /// The inviter's device ID.
    pub inviter: DeviceId,
    /// The inviter's X25519 public key, from the link.
    pub inviter_enc_pk: [u8; 32],
    /// The inviter's name from the link; `None` is written as `""`.
    pub inviter_name: Option<String>,
    /// The joiner's device ID.
    pub joiner: DeviceId,
    /// The joiner's X25519 public key, from its signed statement.
    pub joiner_enc_pk: [u8; 32],
    /// The joiner's name from `pair.request`; `None` is written as `""`.
    pub joiner_name: Option<String>,
    /// The relay URL from the link.
    pub relay: String,
    /// The relay token, which is also the pairing session ID.
    pub token: RelayToken,
}

impl Transcript {
    /// The transcript as JSON (keys in any order; [`to_jcs`](Self::to_jcs)
    /// sorts them).
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "handshake": HANDSHAKE,
            "purpose": "pair",
            "inviter": b64u_encode(self.inviter.to_bytes()),
            "inviter_enc_pk": b64u_encode(self.inviter_enc_pk),
            "inviter_name": self.inviter_name.as_deref().unwrap_or(""),
            "joiner": b64u_encode(self.joiner.to_bytes()),
            "joiner_enc_pk": b64u_encode(self.joiner_enc_pk),
            "joiner_name": self.joiner_name.as_deref().unwrap_or(""),
            "relay": self.relay,
            "token": self.token.to_b64u(),
        })
    }

    /// `JCS(transcript)`, the bytes the proofs, the commitment and the
    /// code hash cover.
    ///
    /// # Panics
    ///
    /// Never: the transcript holds only strings and a small integer.
    #[must_use]
    pub fn to_jcs(&self) -> Vec<u8> {
        jcs::to_vec(&self.to_value()).expect("transcript holds only strings")
    }
}

// ---------- relay URL and names ----------

/// A relay URL, parsed once: what [`check_relay_url`] accepts and
/// [`relay_host`] shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayUrl {
    /// `wss://` rather than `ws://`.
    pub secure: bool,
    /// The host, lowercased, without IPv6 brackets (as the relay client's
    /// `relay_id` default takes it).
    pub host: String,
    /// The port, if the URL gives one.
    pub port: Option<u16>,
}

/// Parse and check a relay URL against the payload schema:
/// `wss://<host>[:port][/path]`, or `ws://` only for `127.0.0.1`, `[::1]`
/// or `localhost`. This build is stricter than the schema: only printable
/// ASCII (an IDN host must be punycode); no `user@` part, so the host shown
/// beside the safety code is plainly the host connected to; a host of
/// letters, digits, dots and hyphens or a bracketed IPv6 address; and a
/// port from 1 to 65535.
///
/// # Errors
///
/// A fixed reason.
pub fn parse_relay_url(url: &str) -> Result<RelayUrl, &'static str> {
    if url.is_empty() || url.len() > MAX_RELAY_LEN {
        return Err("relay URL length");
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("relay URL must be printable ASCII without spaces");
    }
    let (secure, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err("relay URL must be wss:// (ws:// only for loopback)");
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    // `?` or `#` straight after the authority is refused for ws and wss
    // alike (#335): only an empty tail or a path may follow it.
    if !(tail.is_empty() || tail.starts_with('/')) {
        return Err("relay URL: `?` or `#` must come after a path");
    }
    if authority.is_empty() {
        return Err("relay URL has no host");
    }
    if authority.contains('@') {
        return Err("relay URL must not carry user information");
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (inner, after) = v6.split_once(']').ok_or("relay URL IPv6 host")?;
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err("relay URL IPv6 host");
        }
        (inner, after)
    } else {
        let i = authority.find(':').unwrap_or(authority.len());
        let (h, p) = authority.split_at(i);
        if h.is_empty()
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err("relay URL host");
        }
        (h, p)
    };
    let port = if port.is_empty() {
        None
    } else {
        let digits = port.strip_prefix(':').ok_or("relay URL port")?;
        if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("relay URL port");
        }
        match digits.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => return Err("relay URL port"),
        }
    };
    let host = host.to_ascii_lowercase();
    if !secure && !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
        return Err("ws:// is allowed only for a loopback host");
    }
    Ok(RelayUrl { secure, host, port })
}

/// Check a relay URL; see [`parse_relay_url`].
///
/// # Errors
///
/// A fixed reason.
pub fn check_relay_url(url: &str) -> Result<(), &'static str> {
    parse_relay_url(url).map(drop)
}

/// The host of a relay URL, lowercased, to show beside the safety code
/// (pairing.md § Handshake, step 4). `[::1]` is shown as `::1`. Every URL a
/// session holds was checked with [`parse_relay_url`]; for anything else
/// the text after the scheme is shown up to the first `/`, so nothing is
/// hidden.
#[must_use]
pub fn relay_host(url: &str) -> String {
    parse_relay_url(url).map_or_else(
        |_| {
            let rest = url.split_once("://").map_or(url, |(_, r)| r);
            rest.split('/').next().unwrap_or("").to_ascii_lowercase()
        },
        |r| r.host,
    )
}

/// Whether a display name is acceptable: 1 to 64 characters, none of them
/// control characters or bidirectional overrides (which could make a
/// peer's name pose as part of the surrounding UI text).
#[must_use]
pub fn name_ok(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&n)
        // Something that is drawn: not only blanks and zero-width characters.
        && name
            .chars()
            .any(|c| !c.is_whitespace() && !crate::text::is_hidden(c))
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}')
                || ('\u{202A}'..='\u{202E}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
        })
}

/// Whether a feature name matches `^[a-z0-9]+([.-][a-z0-9]+)*$`.
#[must_use]
pub fn feature_ok(f: &str) -> bool {
    !f.is_empty()
        && f.split(['.', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Parse a `versions` array: non-empty, unique integers ≥ 1, containing 1.
pub(crate) fn parse_versions(
    v: Option<&Value>,
    what: &'static str,
) -> Result<Vec<u64>, PairingError> {
    let bad = || PairingError::MalformedMessage(what);
    let arr = v.and_then(Value::as_array).ok_or_else(bad)?;
    let mut out = Vec::with_capacity(arr.len());
    for x in arr {
        let n = x.as_u64().filter(|n| *n >= 1).ok_or_else(bad)?;
        if out.contains(&n) {
            return Err(bad());
        }
        out.push(n);
    }
    if out.is_empty() {
        return Err(bad());
    }
    if !out.iter().any(|n| VERSIONS.contains(n)) {
        return Err(PairingError::NoCommonVersion);
    }
    Ok(out)
}

/// Parse an optional `features` array of feature names.
pub(crate) fn parse_features(
    v: Option<&Value>,
    what: &'static str,
) -> Result<Vec<String>, PairingError> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let bad = || PairingError::MalformedMessage(what);
    let arr = v.as_array().ok_or_else(bad)?;
    arr.iter()
        .map(|f| {
            f.as_str()
                .filter(|s| feature_ok(s))
                .map(str::to_owned)
                .ok_or_else(bad)
        })
        .collect()
}

/// Parse an optional display name.
pub(crate) fn parse_name(
    v: Option<&Value>,
    what: &'static str,
) -> Result<Option<String>, PairingError> {
    match v {
        None => Ok(None),
        Some(Value::String(s)) if name_ok(s) => Ok(Some(s.clone())),
        Some(_) => Err(PairingError::MalformedMessage(what)),
    }
}

pub(crate) fn as_object<'a>(
    v: &'a Value,
    what: &'static str,
) -> Result<&'a Map<String, Value>, PairingError> {
    v.as_object().ok_or(PairingError::MalformedMessage(what))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls() {
        for ok in [
            "wss://relay.batonly.ai/v1/ws",
            "wss://relay.example:8443",
            "ws://127.0.0.1:8787/v1/ws",
            "ws://[::1]:1/v1/ws",
            "ws://localhost/v1/ws",
            "ws://localhost",
        ] {
            assert_eq!(check_relay_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "ws://relay.batonly.ai/v1/ws",
            "ws://127.0.0.2/v1/ws",
            "ws://localhost.evil/v1/ws",
            "ws://localhost:/v1/ws",
            "ws://localhost:123456/v1/ws",
            "ws://[::1]x/v1/ws",
            "https://relay.batonly.ai/v1/ws",
            "wss:///v1/ws",
            "wss://relay batonly/v1/ws",
            "wss://relay.batonly.ai@evil.example/v1/ws",
            "wss://réla.example/v1/ws",
            "ws://localhost:0/v1/ws",
            "ws://localhost:65536/v1/ws",
            "wss://relay.example:99999/v1/ws",
            "wss://relay.example:/v1/ws",
            "wss://relay.example:8x/v1/ws",
            "wss://[zz::1]/v1/ws",
            "wss://[::1/v1/ws",
            "wss://relay_example/v1/ws",
            "ws://localhost?x",
            "ws://localhost#x",
            "wss://relay.example?x",
            "wss://relay.example#x",
            "wss://relay.example:8443?x=/v1/ws",
        ] {
            assert!(check_relay_url(bad).is_err(), "{bad}");
        }
        assert!(check_relay_url(&format!("wss://{}", "a".repeat(260))).is_err());
    }

    #[test]
    fn hosts() {
        assert_eq!(
            relay_host("wss://Relay.Batonly.AI/v1/ws"),
            "relay.batonly.ai"
        );
        assert_eq!(relay_host("ws://127.0.0.1:8787/v1/ws"), "127.0.0.1");
        assert_eq!(relay_host("ws://[::1]:8787/v1/ws"), "::1");
        let u = parse_relay_url("wss://Relay.Example:8443/v1/ws").unwrap();
        assert_eq!(
            (u.secure, u.host.as_str(), u.port),
            (true, "relay.example", Some(8443))
        );
        assert_eq!(
            parse_relay_url("wss://[2001:db8::1]/x").unwrap().host,
            "2001:db8::1"
        );
        assert_eq!(relay_host("wss://a@b/c"), "a@b");
    }

    #[test]
    fn names_and_features() {
        assert!(name_ok("Sam's MacBook"));
        assert!(name_ok(&"é".repeat(64)));
        assert!(!name_ok(&"é".repeat(65)));
        assert!(!name_ok(""));
        // Nothing drawn: blanks and zero-width characters only.
        assert!(!name_ok("\u{200b}\u{200b}"));
        assert!(!name_ok("   "));
        assert!(!name_ok("evil\u{202E}koobcaM"));
        assert!(!name_ok("two\nlines"));
        assert!(!name_ok("esc\u{1b}[31m"));
        assert!(feature_ok("blob.v1"));
        assert!(feature_ok("a-b.c1"));
        for bad in ["", "Blob", "a..b", ".a", "a-", "a_b"] {
            assert!(!feature_ok(bad), "{bad}");
        }
    }

    #[test]
    fn proofs_compare_strictly() {
        let p = [7u8; 32];
        let s = b64u_encode(p);
        assert!(proof_matches(&p, &s));
        assert!(!proof_matches(&[8u8; 32], &s));
        assert!(!proof_matches(&p, &format!("{s}=")));
        assert!(!proof_matches(&p, &s[..42]));
        assert!(!proof_matches(&p, "not base64!"));
    }

    #[test]
    fn versions() {
        let v = |j: Value| parse_versions(Some(&j), "versions");
        assert_eq!(v(json!([1])), Ok(vec![1]));
        assert_eq!(v(json!([2, 1])), Ok(vec![2, 1]));
        assert_eq!(v(json!([2])), Err(PairingError::NoCommonVersion));
        assert!(v(json!([])).is_err());
        assert!(v(json!([1, 1])).is_err());
        assert!(v(json!([0, 1])).is_err());
        assert!(v(json!([1.0])).is_err());
        assert!(v(json!("1")).is_err());
        assert!(parse_versions(None, "versions").is_err());
    }
}
