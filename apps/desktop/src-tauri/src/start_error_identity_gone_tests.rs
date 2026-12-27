//! C89 (#1777): the connector's refusal to start on a key store that no longer holds the identity reaches the screen
//! as `key_store_identity_gone`, only the code; a locked keychain does not.

use super::*;

const NOW: i64 = 1_797_100_300_000;

fn at(offset_s: i64, rest: &str) -> String {
    let ts = Timestamp::from_unix_millis(NOW + offset_s * 1000);
    format!("{ts} {rest}")
}

#[test]
fn an_identity_the_key_store_lost_is_key_store_identity_gone() {
    let lines = vec![at(
        -5,
        &format!(
            "error: cannot load the device identity: {}",
            batonly_core::crypto::KeyStoreError::IdentityMissing
        ),
    )];
    let (e, _) = newest_error(&lines, NOW).unwrap();
    assert_eq!(
        serde_json::to_value(&e).unwrap(),
        serde_json::json!({"code": "key_store_identity_gone"})
    );
}

#[test]
fn a_locked_keychain_is_not_identity_gone() {
    let lines = vec![at(
        -5,
        "error: cannot load the device identity: OS key store: platform failure: errSecAuthFailed",
    )];
    assert_eq!(newest_error(&lines, NOW).unwrap().0.code, "other");
}
