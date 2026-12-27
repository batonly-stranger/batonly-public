//! C89 (#1777): the window tells a key store that no longer holds this device's identity by its code, and the raw
//! line (which names a file) leaves the list; a denied prompt keeps its own code, and a locked keychain keeps its line.

use super::*;

fn gone_line() -> String {
    format!(
        "cannot load the device identity: {}",
        batonly_core::crypto::KeyStoreError::IdentityMissing
    )
}

#[test]
fn the_identity_gone_line_is_a_code_and_leaves_the_list() {
    let other = "Can't reach the relay (network). Retrying...".to_owned();
    let mut lines = vec![gone_line(), other.clone()];
    assert_eq!(
        take_key_store_failure(&mut lines),
        Some("app_key_store_identity_gone")
    );
    assert_eq!(lines, vec![other]);
}

#[test]
fn a_denied_prompt_keeps_its_code_and_a_locked_keychain_keeps_its_line() {
    let denied = "cannot load the device identity: OS key store: key_store_canceled: the keychain prompt was denied".to_owned();
    let mut lines = vec![denied];
    assert_eq!(
        take_key_store_failure(&mut lines),
        Some("app_key_store_canceled")
    );
    assert_eq!(lines, Vec::<String>::new());
    let locked =
        "cannot load the device identity: OS key store: platform failure: errSecAuthFailed"
            .to_owned();
    let mut lines = vec![locked.clone()];
    assert_eq!(take_key_store_failure(&mut lines), None);
    assert_eq!(lines, vec![locked]);
}
