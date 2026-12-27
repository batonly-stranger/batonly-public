//! C106 (#1853; Tess, Mac, 17 Dec): a denied keychain prompt reaches the screen as `key_store_canceled`, a locked
//! keychain does not, and while the denied marker holds the connector that is the reason however old the log is.

use super::*;

const NOW: i64 = 1_797_100_300_000;

fn at(offset_s: i64, rest: &str) -> String {
    let ts = Timestamp::from_unix_millis(NOW + offset_s * 1000);
    format!("{ts} {rest}")
}

#[test]
fn a_denied_prompt_is_key_store_canceled_and_only_the_code_goes_to_the_screen() {
    let lines = vec![at(
        -5,
        "error: cannot load the device identity: OS key store: key_store_canceled: the keychain prompt was denied",
    )];
    let (e, _) = newest_error(&lines, NOW).unwrap();
    assert_eq!(
        serde_json::to_value(&e).unwrap(),
        serde_json::json!({"code": "key_store_canceled"})
    );
    let held = vec![at(
        -5,
        &format!(
            "error: {}",
            batonly_connector::daemon::keychain_denied::HELD_LINE
        ),
    )];
    assert_eq!(
        newest_error(&held, NOW).unwrap().0.code,
        "key_store_canceled"
    );
}

#[test]
fn a_locked_keychain_is_not_a_denied_prompt() {
    let lines = vec![at(
        -5,
        "error: cannot load the device identity: OS key store: no access (is it locked?): errSecInteractionNotAllowed",
    )];
    assert_eq!(newest_error(&lines, NOW).unwrap().0.code, "other");
}

/// On a Mac, the marker alone says why, with no log line at all.
#[cfg(target_os = "macos")]
#[test]
fn the_marker_says_why_with_no_log_line() {
    let d = tempfile::tempdir().unwrap();
    let cdir = batonly_connector::daemon::connector_dir(d.path());
    std::fs::create_dir_all(&cdir).unwrap();
    assert!(start_error_in(d.path(), NOW).is_none_or(|(e, _)| e.code != "key_store_canceled"));
    std::fs::write(
        batonly_connector::daemon::keychain_denied::marker_path(d.path()),
        b"",
    )
    .unwrap();
    assert_eq!(
        start_error_in(d.path(), NOW).unwrap().0.code,
        "key_store_canceled"
    );
}
