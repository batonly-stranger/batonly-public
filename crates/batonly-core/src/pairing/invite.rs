//! The invite link (`v: 3`) and its relay token, exactly as
//! [invite.md](../../../../docs/protocol/invite.md) specifies, with the
//! one place for the invite values the owner's side and the friend's side
//! share ([`LIFETIME_SECS`], [`CLOCK_SLACK_SECS`], [`TOKEN_USES`]).
//!
//! The link is C12's (#1413): what the owner's computer makes and hands
//! out. Handshake 3 itself (`invite.request`, `invite.accept`,
//! `invite.decline`, the transcript and its proofs, both sides and the
//! not-admitted gate) is C8's (#1409), in [`handshake`], re-exported here.
//!
//! An invite link is the [pairing payload](super::PairingPayload) with
//! `v: 3`, a lifetime of [`LIFETIME_SECS`], and a relay token derived under
//! its own label ([`TOKEN_CONTEXT`]), so a six-word link's secret opens no
//! invite token at the relay, and the reverse (invite.md § Each link is
//! bound to its handshake).

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

pub mod handshake;
pub use handshake::{
    ACCEPT_CONTEXT, ACCEPT_TTL_SECS, CheckedRequest, DECLINE_TTL_SECS, DeclineReason, FriendEvent,
    FriendPair, FriendStage, InviteAccept, InviteDecline, InviteJoining, InviteRequest,
    InviteTranscript, JoinerKind, NOT_ADMITTED, Outcome, OwnerPair, REQUEST_CONTEXT,
    REQUEST_TTL_MIN_SECS, RemoveReason, RequestRefusal, check_fresh, check_request, kind,
    opens_from_not_admitted, owner_provisional, request_ttl, token_matches, token_of,
};

use super::payload::key32;
use super::{
    LINK_PREFIX, LINK_PREFIX_APP, MAX_LINK_LEN, PAYLOAD_TYPE, PairingError, PairingSecret,
    RelayToken, VERSIONS, as_object, check_relay_url, feature_ok, mac, name_ok, parse_features,
    parse_name, parse_versions,
};
use crate::envelope::strict;
use crate::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};

/// The link's `v` and the transcript's `handshake` for an invite.
pub const HANDSHAKE: u64 = 3;

/// `invite_lifetime` (invite.md § Values; N4, Sam's rule of 13 Dec): an
/// invite link lives 24 hours from when it is made. No other lifetime is
/// offered.
pub const LIFETIME_SECS: i64 = 24 * 60 * 60;

/// `clock_slack` (invite.md § Values): how far past [`LIFETIME_SECS`] the
/// relay accepts an invite token's `expires_at` ahead of its own clock, and
/// how long the owner keeps an invite record past `expires_at`, so a request
/// read just after the link ran out is answered `link_expired`.
pub const CLOCK_SLACK_SECS: i64 = 5 * 60;

/// `invite_token_uses` (invite.md § Values; N4): the invite token's
/// `max_uses` at the relay.
pub const TOKEN_USES: u32 = 10;

/// `invite_tokens_per_device` (invite.md § Values; N4, C7): the live
/// invite tokens one device may hold at the relay. The relay enforces it;
/// the owner's side only says it.
pub const TOKENS_PER_DEVICE: u32 = 20;

/// `pair.open`'s `kind` for an invite token (relay.md § pair.open and
/// pair.close).
pub const PAIR_OPEN_KIND: &str = "invite";

/// MAC input of an invite link's relay token: `T = BLAKE2b-256(key=S,
/// "batonly-invite-relay-token-v3")`.
pub const TOKEN_CONTEXT: &[u8] = b"batonly-invite-relay-token-v3";

/// The relay token of an invite link with secret `secret`. Never the
/// six-word token ([`PairingSecret::relay_token`]) of the same secret.
#[must_use]
pub fn relay_token(secret: &PairingSecret) -> RelayToken {
    RelayToken(mac(secret.as_bytes(), &[TOKEN_CONTEXT]))
}

/// MAC input of a link's local reference ([`local_ref`]). Never on the
/// wire.
pub const LOCAL_REF_CONTEXT: &[u8] = b"batonly-invite-local-ref-v1";

/// A reference to the link with `secret` for use on the owner's own
/// computer (the terminal names a pasted link to the connector by it):
/// `BLAKE2b-256(key=S, "batonly-invite-local-ref-v1")`, base64url. It says
/// nothing of the secret or the relay token, and is never sent to anyone.
#[must_use]
pub fn local_ref(secret: &PairingSecret) -> String {
    b64u_encode(mac(secret.as_bytes(), &[LOCAL_REF_CONTEXT]))
}

/// An invite link (`v: 3`). Unsigned: trusted because it arrived out of
/// band. Holds the secret, so `Debug` redacts it and the encoded forms are
/// zeroised on drop.
#[derive(Clone)]
pub struct InviteLink {
    /// Versions the owner speaks; always contains 1.
    pub versions: Vec<u64>,
    /// The owner's relay URL, exactly as written.
    pub relay: String,
    /// The owner's device ID.
    pub device_id: DeviceId,
    /// The owner's X25519 public key.
    pub enc_pk: [u8; 32],
    /// The link's secret.
    pub secret: PairingSecret,
    /// When the link stops working: at most [`LIFETIME_SECS`] after it was
    /// made.
    pub expires_at: Timestamp,
    /// The owner's name as friends see it (N15), or none when the owner's
    /// computer has none to give.
    pub name: Option<String>,
    /// Features the owner supports.
    pub features: Vec<String>,
}

impl std::fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteLink")
            .field("relay", &self.relay)
            .field("device_id", &self.device_id)
            .field("expires_at", &self.expires_at)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl InviteLink {
    /// A new link made at `now`: a fresh secret, and `expires_at`
    /// [`LIFETIME_SECS`] ahead, rounded down to whole seconds.
    ///
    /// # Errors
    ///
    /// [`PairingError::MalformedPayload`] for a relay URL, name or feature
    /// the schema refuses; [`PairingError::Crypto`] when randomness fails.
    pub fn create(
        relay: &str,
        device_id: DeviceId,
        enc_pk: [u8; 32],
        name: Option<String>,
        features: Vec<String>,
        now: Timestamp,
    ) -> Result<Self, PairingError> {
        let expires_at =
            Timestamp::from_unix_seconds(now.unix_millis().div_euclid(1000) + LIFETIME_SECS);
        Self::with_secret(
            relay,
            device_id,
            enc_pk,
            PairingSecret::generate()?,
            expires_at,
            name,
            features,
        )
    }

    /// A link with a given secret and expiry (a stored invite record, test
    /// vectors).
    ///
    /// # Errors
    ///
    /// As [`create`](Self::create).
    pub fn with_secret(
        relay: &str,
        device_id: DeviceId,
        enc_pk: [u8; 32],
        secret: PairingSecret,
        expires_at: Timestamp,
        name: Option<String>,
        features: Vec<String>,
    ) -> Result<Self, PairingError> {
        check_relay_url(relay).map_err(PairingError::MalformedPayload)?;
        if name.as_deref().is_some_and(|n| !name_ok(n)) {
            return Err(PairingError::MalformedPayload("name"));
        }
        if !features.iter().all(|f| feature_ok(f)) {
            return Err(PairingError::MalformedPayload("features"));
        }
        Ok(Self {
            versions: VERSIONS.to_vec(),
            relay: relay.to_owned(),
            device_id,
            enc_pk,
            secret,
            expires_at,
            name,
            features,
        })
    }

    /// The link's relay token ([`relay_token`]).
    #[must_use]
    pub fn relay_token(&self) -> RelayToken {
        relay_token(&self.secret)
    }

    /// The payload as JSON, members in the spec's order. It holds the
    /// secret: prefer [`to_link`](Self::to_link).
    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), json!(HANDSHAKE));
        m.insert("type".into(), json!(PAYLOAD_TYPE));
        m.insert("versions".into(), json!(self.versions));
        m.insert("relay".into(), json!(self.relay));
        m.insert("device_id".into(), json!(self.device_id.as_str()));
        m.insert("enc_pk".into(), json!(b64u_encode(self.enc_pk)));
        m.insert("secret".into(), json!(self.secret.to_b64u().as_str()));
        m.insert("expires_at".into(), json!(self.expires_at.to_string()));
        if let Some(n) = &self.name {
            m.insert("name".into(), json!(n));
        }
        if !self.features.is_empty() {
            m.insert("features".into(), json!(self.features));
        }
        Value::Object(m)
    }

    fn to_json(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(&self.to_value()).expect("payload serialises"))
    }

    /// `https://batonly.ai/pair#<base64url(JSON)>`: the link the owner
    /// sends. It carries the secret.
    #[must_use]
    pub fn to_link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{LINK_PREFIX}{}", b64u_encode(&*self.to_json())))
    }

    /// `batonly://pair#<base64url(JSON)>`, the same secret.
    #[must_use]
    pub fn to_app_link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{LINK_PREFIX_APP}{}",
            b64u_encode(&*self.to_json())
        ))
    }

    /// Parse an invite link in either form. Surrounding whitespace is
    /// ignored; nothing else is.
    ///
    /// # Errors
    ///
    /// [`PairingError::NotALink`]; [`PairingError::UnsupportedVersion`]
    /// when `v` is not 3 (a six-word link is not an invite link);
    /// [`PairingError::MalformedPayload`] or
    /// [`PairingError::NoCommonVersion`].
    pub fn parse_link(link: &str) -> Result<Self, PairingError> {
        let link = link.trim();
        if link.len() > MAX_LINK_LEN {
            return Err(PairingError::MalformedPayload("link too long"));
        }
        let encoded = link
            .strip_prefix(LINK_PREFIX)
            .or_else(|| link.strip_prefix(LINK_PREFIX_APP))
            .ok_or(PairingError::NotALink)?;
        let json = Zeroizing::new(
            b64u_decode(encoded)
                .map_err(|_| PairingError::MalformedPayload("fragment is not base64url"))?,
        );
        Self::from_json(&json)
    }

    fn from_json(bytes: &[u8]) -> Result<Self, PairingError> {
        let v =
            strict::from_slice(bytes).map_err(|_| PairingError::MalformedPayload("not JSON"))?;
        let m = as_object(&v, "payload").map_err(|_| PairingError::MalformedPayload("payload"))?;
        let bad = PairingError::MalformedPayload;
        let s = |k: &str| m.get(k).and_then(Value::as_str);
        match m.get("v").and_then(Value::as_u64) {
            Some(HANDSHAKE) => {}
            Some(v) => {
                return Err(PairingError::UnsupportedVersion {
                    older: v < HANDSHAKE,
                    version: v,
                });
            }
            None => return Err(bad("v")),
        }
        if s("type") != Some(PAYLOAD_TYPE) {
            return Err(bad("type"));
        }
        let versions = parse_versions(m.get("versions"), "versions").map_err(|e| match e {
            PairingError::NoCommonVersion => e,
            _ => bad("versions"),
        })?;
        if !versions.contains(&1) {
            return Err(PairingError::NoCommonVersion);
        }
        let relay = s("relay").ok_or(bad("relay"))?;
        check_relay_url(relay).map_err(bad)?;
        let device_id: DeviceId = s("device_id")
            .and_then(|d| d.parse().ok())
            .ok_or(bad("device_id"))?;
        let enc_pk = key32(s("enc_pk")).ok_or(bad("enc_pk"))?;
        let secret = key32(s("secret")).ok_or(bad("secret"))?;
        let expires_at: Timestamp = s("expires_at")
            .and_then(|t| t.parse().ok())
            .ok_or(bad("expires_at"))?;
        let name = parse_name(m.get("name"), "name").map_err(|_| bad("name"))?;
        let features =
            parse_features(m.get("features"), "features").map_err(|_| bad("features"))?;
        Ok(Self {
            versions,
            relay: relay.to_owned(),
            device_id,
            enc_pk,
            secret: PairingSecret::from_bytes(secret),
            expires_at,
            name,
            features,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeviceKey;
    use crate::pairing::PairingPayload;

    fn vector() -> Value {
        serde_json::from_str(include_str!(
            "../../../../docs/protocol/examples/invite.vector.json"
        ))
        .unwrap()
    }

    fn secret_of(v: &Value) -> PairingSecret {
        let b = b64u_decode(v["secret"].as_str().unwrap()).unwrap();
        PairingSecret::from_bytes(b.try_into().unwrap())
    }

    /// The invite token is the vector's, and never the six-word token of
    /// the same secret (invite.md § Each link is bound to its handshake).
    #[test]
    fn the_invite_token_is_the_vectors_and_not_the_six_word_one() {
        let v = vector();
        let s = secret_of(&v);
        assert_eq!(
            relay_token(&s).to_b64u(),
            v["relay_token"].as_str().unwrap()
        );
        assert_eq!(
            s.relay_token().to_b64u(),
            v["six_word_relay_token"].as_str().unwrap()
        );
        assert_ne!(relay_token(&s), s.relay_token());
    }

    /// The values are the ones invite.md § Values names.
    #[test]
    fn the_values_are_invite_mds() {
        assert_eq!(LIFETIME_SECS, 86_400);
        assert_eq!(CLOCK_SLACK_SECS, 300);
        assert_eq!(TOKEN_USES, 10);
        assert_eq!(TOKENS_PER_DEVICE, 20);
        assert_eq!(HANDSHAKE, 3);
    }

    fn sample(now: Timestamp, name: Option<&str>) -> InviteLink {
        InviteLink::create(
            "wss://relay.batonly.ai/v1/ws",
            DeviceKey::from_seed(&[3; 32]).device_id(),
            [9; 32],
            name.map(str::to_owned),
            vec![],
            now,
        )
        .unwrap()
    }

    #[test]
    fn a_link_lives_24_hours_and_round_trips() {
        let now = Timestamp::from_unix_millis(1_763_000_000_123);
        let l = sample(now, Some("Sam"));
        assert_eq!(l.expires_at.unix_millis(), 1_763_000_000_000 + 86_400_000);
        for link in [l.to_link(), l.to_app_link()] {
            let q = InviteLink::parse_link(&format!("  {}\n", link.as_str())).unwrap();
            assert_eq!(q.to_json(), l.to_json());
            assert_eq!(q.relay_token(), l.relay_token());
            assert_eq!(q.name.as_deref(), Some("Sam"));
        }
        // The payload says v 3 and matches the schema's example's members.
        let v: Value = serde_json::from_slice(&l.to_json()).unwrap();
        assert_eq!(v["v"], 3);
        assert_eq!(v["type"], PAYLOAD_TYPE);
    }

    #[test]
    fn a_link_without_a_name_carries_none() {
        let l = sample(Timestamp::from_unix_millis(0), None);
        let v: Value = serde_json::from_slice(&l.to_json()).unwrap();
        assert!(v.get("name").is_none());
        let q = InviteLink::parse_link(&l.to_link()).unwrap();
        assert_eq!(q.name, None);
    }

    /// A six-word link is not an invite link, and an invite link is not a
    /// six-word link: each parser refuses the other's `v`.
    #[test]
    fn each_parser_refuses_the_other_handshake() {
        let now = Timestamp::from_unix_millis(1_763_000_000_000);
        let six = PairingPayload::create(
            "wss://relay.batonly.ai/v1/ws",
            DeviceKey::from_seed(&[3; 32]).device_id(),
            [9; 32],
            None,
            vec![],
            now,
        )
        .unwrap();
        assert_eq!(
            InviteLink::parse_link(&six.to_link()).unwrap_err(),
            PairingError::UnsupportedVersion {
                older: true,
                version: 2
            }
        );
        let inv = sample(now, None);
        assert_eq!(
            PairingPayload::parse_link(&inv.to_link()).unwrap_err(),
            PairingError::UnsupportedVersion {
                older: false,
                version: 3
            }
        );
    }

    /// The schema's own invite example parses.
    #[test]
    fn the_schema_example_parses() {
        let ex =
            include_str!("../../../../docs/protocol/examples/pairing-payload.invite.valid.json");
        let link = format!("{LINK_PREFIX}{}", b64u_encode(ex.trim().as_bytes()));
        let l = InviteLink::parse_link(&link).unwrap();
        assert_eq!(l.versions, vec![1]);
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let l = sample(Timestamp::from_unix_millis(0), Some("Sam"));
        let d = format!("{l:?}");
        assert!(!d.contains(l.secret.to_b64u().as_str()));
        assert!(!d.contains("secret"));
    }

    #[test]
    fn a_bad_name_is_refused() {
        let r = InviteLink::create(
            "wss://relay.batonly.ai/v1/ws",
            DeviceKey::from_seed(&[3; 32]).device_id(),
            [9; 32],
            Some("\u{202E}maS".into()),
            vec![],
            Timestamp::from_unix_millis(0),
        );
        assert_eq!(r.unwrap_err(), PairingError::MalformedPayload("name"));
    }
}
