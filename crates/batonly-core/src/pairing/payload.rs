//! The pairing payload: what the QR code and the one-time link carry
//! ([pairing.md § Pairing payload](../../../../docs/protocol/pairing.md#pairing-payload),
//! `schemas/pairing-payload.schema.json`).

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{
    HANDSHAKE, LIFETIME_SECS, PairingError, PairingSecret, RelayToken, SKEW_SECS, VERSIONS,
    as_object, check_relay_url, name_ok, parse_features, parse_name, parse_versions,
};
use crate::envelope::strict;
use crate::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};

/// The payload's `type`.
pub const PAYLOAD_TYPE: &str = "batonly-pair";

/// The universal / app link form: `https://batonly.ai/pair#<payload>`. The
/// fragment is never sent to a web server.
pub const LINK_PREFIX: &str = "https://batonly.ai/pair#";

/// The custom-scheme form the app also accepts.
pub const LINK_PREFIX_APP: &str = "batonly://pair#";

/// Longest link accepted before decoding, characters. A real one is about
/// 450.
pub const MAX_LINK_LEN: usize = 2048;

/// A pairing payload. Unsigned: it is trusted because it arrived out of
/// band. Holds the pairing secret, so `Debug` redacts it and the encoded
/// forms are zeroised on drop.
#[derive(Debug, Clone)]
pub struct PairingPayload {
    /// Versions the inviter speaks; always contains 1.
    pub versions: Vec<u64>,
    /// The inviter's relay URL, exactly as written.
    pub relay: String,
    /// The inviter's device ID.
    pub device_id: DeviceId,
    /// The inviter's X25519 public key.
    pub enc_pk: [u8; 32],
    /// The pairing secret.
    pub secret: PairingSecret,
    /// When the link stops working, at most 15 minutes after creation.
    pub expires_at: Timestamp,
    /// The inviter's display name.
    pub name: Option<String>,
    /// Features the inviter supports.
    pub features: Vec<String>,
}

impl PairingPayload {
    /// The relay token derived from the secret.
    #[must_use]
    pub fn relay_token(&self) -> RelayToken {
        self.secret.relay_token()
    }

    /// The payload as JSON, members in the spec's order. It holds the
    /// secret, and a `serde_json::Value` cannot be zeroised: prefer
    /// [`to_json`](Self::to_json) or [`to_link`](Self::to_link).
    #[must_use]
    pub fn to_value(&self) -> Value {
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

    /// Compact JSON bytes.
    ///
    /// # Panics
    ///
    /// Never.
    #[must_use]
    pub fn to_json(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(&self.to_value()).expect("payload serialises"))
    }

    /// `https://batonly.ai/pair#<base64url(JSON)>`, for the QR code and the
    /// one-time link.
    #[must_use]
    pub fn to_link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{LINK_PREFIX}{}", b64u_encode(&*self.to_json())))
    }

    /// `batonly://pair#<base64url(JSON)>`.
    #[must_use]
    pub fn to_app_link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{LINK_PREFIX_APP}{}",
            b64u_encode(&*self.to_json())
        ))
    }

    /// Parse a link in either form. Surrounding whitespace is ignored;
    /// nothing else is (no other host, path, query, or a bare payload).
    ///
    /// # Errors
    ///
    /// [`PairingError::NotALink`] or [`PairingError::MalformedPayload`].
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

    /// Parse and check the payload JSON. Duplicate members are rejected;
    /// unknown members are ignored, as the schema allows.
    ///
    /// # Errors
    ///
    /// [`PairingError::UnsupportedVersion`] when `v` is an integer other
    /// than 2 (checked first, so nothing else about such a link matters);
    /// [`PairingError::MalformedPayload`], or
    /// [`PairingError::NoCommonVersion`] when `versions` lacks 1.
    pub fn from_json(bytes: &[u8]) -> Result<Self, PairingError> {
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

    /// A new payload for an invitation created at `now`: a fresh secret and
    /// `expires_at` 15 minutes ahead, rounded down to whole seconds.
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

    /// A payload with a given secret and expiry (test vectors).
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
        if !features.iter().all(|f| super::feature_ok(f)) {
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

    /// Whether the link can still be used at `now`: `expires_at` is in the
    /// future, and not more than 15 minutes (plus 5 minutes of clock skew)
    /// ahead, since no inviter makes a link that lives longer.
    ///
    /// # Errors
    ///
    /// [`PairingError::Expired`].
    pub fn check_fresh(&self, now: Timestamp) -> Result<(), PairingError> {
        let limit = now.plus_seconds(LIFETIME_SECS + SKEW_SECS);
        if self.expires_at <= now || self.expires_at > limit {
            return Err(PairingError::Expired);
        }
        Ok(())
    }
}

pub(crate) fn key32(s: Option<&str>) -> Option<[u8; 32]> {
    let s = s?;
    let b = Zeroizing::new(b64u_decode(s).ok()?);
    (s.len() == 43).then_some(())?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeviceKey;

    fn sample(now: Timestamp) -> PairingPayload {
        PairingPayload::create(
            "wss://relay.batonly.ai/v1/ws",
            DeviceKey::from_seed(&[3; 32]).device_id(),
            [9; 32],
            Some("Sam's MacBook".into()),
            vec!["blob.v1".into()],
            now,
        )
        .unwrap()
    }

    #[test]
    fn link_round_trip() {
        let now = Timestamp::from_unix_millis(1_763_000_000_123);
        let p = sample(now);
        assert_eq!(p.expires_at.unix_millis(), 1_763_000_000_000 + 900_000);
        for link in [p.to_link(), p.to_app_link()] {
            let q = PairingPayload::parse_link(&format!("  {}\n", link.as_str())).unwrap();
            assert_eq!(q.to_json(), p.to_json());
            assert_eq!(q.relay_token(), p.relay_token());
        }
        assert!(p.to_link().len() < 600);
        p.check_fresh(now).unwrap();
        assert_eq!(p.check_fresh(p.expires_at), Err(PairingError::Expired));
        assert_eq!(
            p.check_fresh(now.plus_seconds(-(10 * 60))),
            Err(PairingError::Expired),
            "more than 15 + 5 minutes ahead"
        );
        assert!(!format!("{p:?}").contains(p.secret.to_b64u().as_str()));
    }

    #[test]
    fn rejects() {
        let p = sample(Timestamp::from_unix_seconds(1_763_000_000));
        let body = b64u_encode(&*p.to_json());
        assert_eq!(
            PairingPayload::parse_link(&format!("https://evil.example/pair#{body}")).unwrap_err(),
            PairingError::NotALink
        );
        assert_eq!(
            PairingPayload::parse_link(&body).unwrap_err(),
            PairingError::NotALink
        );
        assert!(PairingPayload::parse_link(&format!("{LINK_PREFIX}{body}=")).is_err());
        let with = |k: &str, v: Value| {
            let mut j = p.to_value();
            j[k] = v;
            PairingPayload::from_json(&serde_json::to_vec(&j).unwrap())
        };
        assert_eq!(
            with("v", json!(1)).unwrap_err(),
            PairingError::UnsupportedVersion {
                older: true,
                version: 1
            }
        );
        assert_eq!(
            with("v", json!(3)).unwrap_err(),
            PairingError::UnsupportedVersion {
                older: false,
                version: 3
            }
        );
        assert_eq!(
            with("v", json!("2")).unwrap_err(),
            PairingError::MalformedPayload("v")
        );
        assert_eq!(
            with("v", json!(-1)).unwrap_err(),
            PairingError::MalformedPayload("v")
        );
        // A relay host with a non-ASCII character is malformed.
        assert!(with("relay", json!("wss://réla.example/v1/ws")).is_err());
        assert!(with("type", json!("other")).is_err());
        assert_eq!(
            with("versions", json!([2])).unwrap_err(),
            PairingError::NoCommonVersion
        );
        assert!(with("relay", json!("ws://relay.batonly.ai/v1/ws")).is_err());
        assert!(with("device_id", json!("short")).is_err());
        assert!(with("enc_pk", json!(b64u_encode([1u8; 31]))).is_err());
        assert!(with("secret", Value::Null).is_err());
        assert!(with("expires_at", json!("2026-11-12 14:17:00")).is_err());
        assert!(with("name", json!("")).is_err());
        assert!(with("features", json!(["Bad"])).is_err());
        // Unknown members are ignored.
        with("extra", json!(true)).unwrap();
        // Duplicate members are not.
        let dup = br#"{"v":2,"v":2}"#;
        assert!(PairingPayload::from_json(dup).is_err());
    }

    #[test]
    fn parses_the_spec_examples() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/protocol/examples");
        for f in [
            "pairing-payload.valid.json",
            "pairing-payload.loopback.valid.json",
        ] {
            let bytes = std::fs::read(dir.join(f)).unwrap();
            PairingPayload::from_json(&bytes).unwrap();
        }
        let bytes = std::fs::read(dir.join("pairing-payload.invalid.json")).unwrap();
        assert!(PairingPayload::from_json(&bytes).is_err());
    }
}
