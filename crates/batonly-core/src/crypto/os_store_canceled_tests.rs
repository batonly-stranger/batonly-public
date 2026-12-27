//! C106 (#1853; Tess, Mac, 17 Dec): a denied keychain prompt
//! (`errSecUserCanceled`, -128) has its own code, `key_store_canceled`; a
//! locked keychain and every other failure keep their text.

use super::*;

#[test]
fn only_the_user_canceled_status_is_a_denied_prompt() {
    assert!(canceled_code(-128));
    // errSecAuthFailed, errSecInteractionNotAllowed (a locked keychain), errSecNotAvailable.
    for code in [-25293, -25308, -25291, 0] {
        assert!(!canceled_code(code), "{code}");
    }
}

#[test]
fn the_denied_text_carries_its_code_and_a_locked_one_does_not() {
    let denied = KeyStoreError::OsStore(canceled_text()).to_string();
    assert!(is_key_store_canceled(&denied), "{denied}");
    assert!(denied.contains(KEY_STORE_CANCELED));
    let locked =
        KeyStoreError::OsStore(format!("{NO_ACCESS}: errSecInteractionNotAllowed")).to_string();
    assert!(!is_key_store_canceled(&locked), "{locked}");
    assert!(!is_key_store_canceled("platform failure: errSecAuthFailed"));
}

/// The keychain store passes -128 on as a platform failure holding the
/// Security framework's error (apple-native-keyring-store 1.0.2,
/// `keychain::decode_error`); a locked keychain is `NoStorageAccess`.
#[cfg(all(target_os = "macos", feature = "os-key-store"))]
#[test]
fn the_keychain_stores_canceled_status_is_told_apart() {
    use keyring_core::Error;
    use security_framework::base::Error as SecError;
    let canceled = Error::PlatformFailure(Box::new(SecError::from_code(-128)));
    assert!(native::canceled(&canceled));
    let locked = Error::NoStorageAccess(Box::new(SecError::from_code(-25308)));
    assert!(!native::canceled(&locked));
    let other = Error::PlatformFailure(Box::new(SecError::from_code(-25293)));
    assert!(!native::canceled(&other));
    assert!(!native::canceled(&Error::NoEntry));
}
