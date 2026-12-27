//! Device key rotation after a suspected compromise
//! ([pairing.md § Key rotation](../../../../docs/protocol/pairing.md#key-rotation)):
//! the `rotate` member of `identity.update`.
//!
//! ```text
//! {"old": <old id>, "new": <new id>, "at": "<time>", "enc_key": {<statement signed by the new key>},
//!  "sig_old": "<Ed25519(old, 'batonly-rotate-v1' 0x0A JCS({at,new,old}))>", "sig_new": "<same input, new key>"}
//! ```
//!
//! [`Rotation::sign`] makes one (the rotating device), [`Rotation::verify`]
//! checks one against the pinned old device ID (its peers). Verifying does
//! not make the new key trusted: the peer must still have its user re-check
//! the new safety code before using the pair again.

use serde_json::{Map, Value, json};

use crate::crypto::{self, CryptoError, DeviceKey, EncKeyStatement};
use crate::jcs;
use crate::types::{DeviceId, Timestamp, b64u_decode, b64u_encode};

/// Signature context of a rotation (followed by `0x0A` and
/// `JCS({at,new,old})`).
pub const ROTATE_CONTEXT: &str = "batonly-rotate-v1";

/// The members of a `rotate` object; it is closed.
const MEMBERS: [&str; 6] = ["at", "enc_key", "new", "old", "sig_new", "sig_old"];

/// A verified device key rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The device ID being retired (the pinned one).
    pub old: DeviceId,
    /// The device's new ID.
    pub new: DeviceId,
    /// When the device rotated, by its own clock.
    pub at: Timestamp,
    /// The new key's encryption key statement, verified against `new`.
    pub enc_key: EncKeyStatement,
}

/// Why a `rotate` object was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RotationError {
    /// Not an object with exactly the members pairing.md lists, or a
    /// member of the wrong type.
    #[error("malformed rotate: {0}")]
    Malformed(&'static str),
    /// `old` is not the device the envelope came from (the pinned one).
    #[error("rotate names another device as old")]
    NotPinned,
    /// `new` is the same as `old`.
    #[error("rotate does not change the device key")]
    Unchanged,
    /// `sig_old` or `sig_new` does not verify.
    #[error("rotate {0} does not verify")]
    BadSignature(&'static str),
    /// The new key's encryption key statement does not verify against it.
    #[error("rotate enc_key: {0}")]
    BadEncKey(CryptoError),
    /// Canonicalisation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

fn signed_bytes(old: &DeviceId, new: &DeviceId, at: Timestamp) -> Result<Vec<u8>, CryptoError> {
    Ok(jcs::to_vec(
        &json!({"at": at, "new": new.as_str(), "old": old.as_str()}),
    )?)
}

impl Rotation {
    /// The `rotate` object for moving from `old` to `new` at `at`, with the
    /// new key's current encryption key statement.
    ///
    /// # Errors
    ///
    /// Canonicalisation (never for these strings).
    pub fn sign(
        old: &DeviceKey,
        new: &DeviceKey,
        enc_key: &EncKeyStatement,
        at: Timestamp,
    ) -> Result<Value, CryptoError> {
        let (o, n) = (old.device_id(), new.device_id());
        let msg = signed_bytes(&o, &n, at)?;
        Ok(json!({
            "old": o.as_str(),
            "new": n.as_str(),
            "at": at,
            "enc_key": enc_key.to_value(),
            "sig_old": b64u_encode(old.sign_with_context(ROTATE_CONTEXT, &msg)),
            "sig_new": b64u_encode(new.sign_with_context(ROTATE_CONTEXT, &msg)),
        }))
    }

    /// Verify a received `rotate` object from the pinned device `pinned`
    /// (the envelope's authenticated sender): exactly the six members,
    /// `old` is `pinned`, `new` differs, both signatures verify (strict
    /// Ed25519) over `batonly-rotate-v1` 0x0A `JCS({at,new,old})`, and
    /// `enc_key` verifies against `new`.
    ///
    /// Freshness (`at` against the receiver's clock and earlier rotations)
    /// is the caller's.
    ///
    /// # Errors
    ///
    /// The first check that fails.
    pub fn verify(received: &Value, pinned: &DeviceId) -> Result<Self, RotationError> {
        let obj: &Map<String, Value> = received
            .as_object()
            .ok_or(RotationError::Malformed("not an object"))?;
        if obj.len() != MEMBERS.len() || !MEMBERS.iter().all(|m| obj.contains_key(*m)) {
            return Err(RotationError::Malformed("members"));
        }
        let s = |k: &'static str| {
            obj.get(k)
                .and_then(Value::as_str)
                .ok_or(RotationError::Malformed(k))
        };
        let old: DeviceId = s("old")?
            .parse()
            .map_err(|_| RotationError::Malformed("old"))?;
        let new: DeviceId = s("new")?
            .parse()
            .map_err(|_| RotationError::Malformed("new"))?;
        let at: Timestamp = s("at")?
            .parse()
            .map_err(|_| RotationError::Malformed("at"))?;
        if &old != pinned {
            return Err(RotationError::NotPinned);
        }
        if new == old {
            return Err(RotationError::Unchanged);
        }
        let msg = signed_bytes(&old, &new, at)?;
        for (k, signer) in [("sig_old", &old), ("sig_new", &new)] {
            let sig = b64u_decode(s(k)?).map_err(|_| RotationError::Malformed(k))?;
            crypto::verify_with_context(signer, ROTATE_CONTEXT, &msg, &sig).map_err(
                |e| match e {
                    CryptoError::Malformed(_) => RotationError::Malformed(k),
                    _ => RotationError::BadSignature(k),
                },
            )?;
        }
        let enc_key =
            EncKeyStatement::verify(&obj["enc_key"], &new).map_err(RotationError::BadEncKey)?;
        Ok(Self {
            old,
            new,
            at,
            enc_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (DeviceKey, DeviceKey) {
        (
            DeviceKey::from_seed(&[1; 32]),
            DeviceKey::from_seed(&[2; 32]),
        )
    }

    fn rotate() -> (DeviceKey, DeviceKey, Value) {
        let (o, n) = keys();
        let at = Timestamp::from_unix_seconds(1_800_000_000);
        let st = EncKeyStatement::sign(&n, &[9; 32], at);
        let v = Rotation::sign(&o, &n, &st, at).unwrap();
        (o, n, v)
    }

    #[test]
    fn a_signed_rotation_verifies() {
        let (o, n, v) = rotate();
        let r = Rotation::verify(&v, &o.device_id()).unwrap();
        assert_eq!(r.old, o.device_id());
        assert_eq!(r.new, n.device_id());
        assert_eq!(r.enc_key.device_id, n.device_id());
    }

    #[test]
    fn a_rotation_from_another_pin_is_refused() {
        let (_, n, v) = rotate();
        assert_eq!(
            Rotation::verify(&v, &n.device_id()),
            Err(RotationError::NotPinned)
        );
    }

    #[test]
    fn each_signature_and_member_is_checked() {
        let (o, n, v) = rotate();
        let pinned = o.device_id();
        // A thief without the new key cannot sign for it, and the other way.
        let mut bad = v.clone();
        bad["sig_new"] = bad["sig_old"].clone();
        assert_eq!(
            Rotation::verify(&bad, &pinned),
            Err(RotationError::BadSignature("sig_new"))
        );
        let mut bad = v.clone();
        bad["sig_old"] = bad["sig_new"].clone();
        assert_eq!(
            Rotation::verify(&bad, &pinned),
            Err(RotationError::BadSignature("sig_old"))
        );
        // The signed time cannot be changed.
        let mut bad = v.clone();
        bad["at"] = json!("2027-01-01T00:00:00Z");
        assert!(matches!(
            Rotation::verify(&bad, &pinned),
            Err(RotationError::BadSignature(_))
        ));
        // Closed object.
        let mut bad = v.clone();
        bad["extra"] = json!(1);
        assert_eq!(
            Rotation::verify(&bad, &pinned),
            Err(RotationError::Malformed("members"))
        );
        let mut bad = v.clone();
        bad.as_object_mut().unwrap().remove("sig_new");
        assert_eq!(
            Rotation::verify(&bad, &pinned),
            Err(RotationError::Malformed("members"))
        );
        // The encryption key must be the new key's.
        let mut bad = v.clone();
        bad["enc_key"] =
            EncKeyStatement::sign(&o, &[9; 32], Timestamp::from_unix_seconds(1)).to_value();
        assert!(matches!(
            Rotation::verify(&bad, &pinned),
            Err(RotationError::BadEncKey(_))
        ));
        let _ = n;
    }

    #[test]
    fn a_rotation_to_the_same_key_is_refused() {
        let (o, _) = keys();
        let at = Timestamp::from_unix_seconds(1_800_000_000);
        let st = EncKeyStatement::sign(&o, &[9; 32], at);
        let v = Rotation::sign(&o, &o, &st, at).unwrap();
        assert_eq!(
            Rotation::verify(&v, &o.device_id()),
            Err(RotationError::Unchanged)
        );
    }
}
