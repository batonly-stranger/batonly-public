//! The encryption key statement example in `docs/protocol/examples/`:
//! Rust signs it byte for byte as validate.py does, and verifies it.

use std::path::PathBuf;

use batonly_core::crypto::{CryptoError, DeviceKey, EncKeyStatement, EncryptionSecret, blake2b256};
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/protocol/examples")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// validate.py's `seed(label)`.
fn seed(label: &str) -> [u8; 32] {
    blake2b256(&[b"batonly test vector: ", label.as_bytes()])
}

#[test]
fn example_statement_signs_and_verifies() {
    let file = load("enc-key-statement.valid.json");
    let a = DeviceKey::from_seed(&seed("device A"));
    let enc = EncryptionSecret::from_bytes(seed("enc A"));
    let st = EncKeyStatement::sign(
        &a,
        &enc.public_key(),
        "2026-11-12T14:00:00Z".parse().unwrap(),
    );
    assert_eq!(st.to_value(), file);
    assert_eq!(EncKeyStatement::verify(&file, &a.device_id()).unwrap(), st);
    // Pinned to another device: refused.
    let b = DeviceKey::from_seed(&seed("device B")).device_id();
    assert_eq!(
        EncKeyStatement::verify(&file, &b),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn invalid_example_is_rejected() {
    let a = DeviceKey::from_seed(&seed("device A")).device_id();
    assert!(EncKeyStatement::verify(&load("enc-key-statement.invalid.json"), &a).is_err());
}

/// The outside signer (#1431): the example statement made without the
/// device key, signed elsewhere, is the same statement byte for byte; a
/// signature that is not the device's is refused.
#[test]
fn example_statement_with_an_outside_signer() {
    use ed25519_dalek::Signer as _;
    let file = load("enc-key-statement.valid.json");
    let a = DeviceKey::from_seed(&seed("device A"));
    let enc = EncryptionSecret::from_bytes(seed("enc A"));
    let unsigned = EncKeyStatement::unsigned(
        &a.device_id(),
        &enc.public_key(),
        "2026-11-12T14:00:00Z".parse().unwrap(),
    );
    assert_eq!(unsigned.device_id(), &a.device_id());
    let sig = a.signing_key().sign(&unsigned.signing_input()).to_bytes();
    let st = unsigned.clone().attach_signature(&sig).unwrap();
    assert_eq!(st.to_value(), file);

    let b = DeviceKey::from_seed(&seed("device B"));
    let wrong = b.signing_key().sign(&unsigned.signing_input()).to_bytes();
    assert_eq!(
        unsigned.clone().attach_signature(&wrong),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        unsigned.attach_signature(&sig[..10]),
        Err(CryptoError::Malformed("signature"))
    );
}

/// A ring kept by an outside signer: made from a signed statement, rotated
/// with a newer one, exported and imported again.
#[test]
fn ring_with_an_outside_signer() {
    use batonly_core::crypto::EncKeyRing;
    use batonly_core::types::Timestamp;
    use ed25519_dalek::Signer as _;

    let a = DeviceKey::from_seed(&seed("device A"));
    let id = a.device_id();
    let sign = |secret: &EncryptionSecret, at: Timestamp| {
        let u = EncKeyStatement::unsigned(&id, &secret.public_key(), at);
        let sig = a.signing_key().sign(&u.signing_input()).to_bytes();
        u.attach_signature(&sig).unwrap()
    };
    let t0: Timestamp = "2026-11-12T14:00:00Z".parse().unwrap();
    let first = EncryptionSecret::from_bytes(seed("enc A"));
    let st0 = sign(&first, t0);
    // A statement for another secret is refused.
    let other = EncryptionSecret::from_bytes(seed("enc B"));
    assert_eq!(
        EncKeyRing::with_signed_current(&id, EncryptionSecret::from_bytes(seed("enc B")), &st0)
            .unwrap_err(),
        CryptoError::InvalidStatement("the statement is not for this secret")
    );
    // Another device's statement is refused.
    let b = DeviceKey::from_seed(&seed("device B")).device_id();
    assert!(
        EncKeyRing::with_signed_current(&b, EncryptionSecret::from_bytes(seed("enc A")), &st0)
            .is_err()
    );
    let mut ring = EncKeyRing::with_signed_current(&id, first, &st0).unwrap();
    assert_eq!(ring.current_statement(), &st0);

    // Rotation needs a strictly newer statement.
    let same_time = sign(&other, t0);
    assert_eq!(
        ring.rotate_to_signed(&id, EncryptionSecret::from_bytes(seed("enc B")), &same_time)
            .unwrap_err(),
        CryptoError::ClockBehind
    );
    let t1 = t0.plus_seconds(30 * 86_400);
    let st1 = sign(&other, t1);
    assert_eq!(ring.rotate_to_signed(&id, other, &st1).unwrap(), &st1);
    assert_eq!(ring.retired().len(), 1);
    assert_eq!(ring.retired()[0].retired_at, Some(t1));
    assert!(ring.find(&st0.kid, t1).is_some());

    // Export and import: the same keys; another device's import refused.
    let text = ring.export();
    let back = EncKeyRing::import(&text, &id).unwrap();
    assert_eq!(back.current_statement(), &st1);
    assert_eq!(back.retired().len(), 1);
    assert_eq!(
        back.current().secret.to_bytes(),
        ring.current().secret.to_bytes()
    );
    assert!(EncKeyRing::import(&text, &b).is_err());
    assert_eq!(
        EncKeyRing::import("{}", &id).unwrap_err(),
        CryptoError::Malformed("stored key ring")
    );
}
