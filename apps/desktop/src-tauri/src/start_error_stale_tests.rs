//! C106 (#1853; Randy, Steerer): a second "Turn sharing on" within 100 s of a Deny. The press takes the marker away, but
//! the log still holds the first start's `key_store_canceled` line (never rotated, and fresh for 100 s); it must not
//! report a denied prompt again for the start that is under way.

use super::*;

const NOW: i64 = 1_797_100_300_000;

fn at(offset_s: i64, rest: &str) -> String {
    let ts = Timestamp::from_unix_millis(NOW + offset_s * 1000);
    format!("{ts} {rest}")
}

const DENIED: &str = "error: cannot load the device identity: OS key store: key_store_canceled: the keychain prompt was denied";

#[test]
fn a_denied_line_from_before_the_press_is_not_the_reason_of_the_start_after_it() {
    // Denied 40 s ago; sharing was turned on again 10 s ago.
    let lines = vec![at(-40, DENIED)];
    assert_eq!(
        newest_error_since(&lines, NOW, None).unwrap().0.code,
        "key_store_canceled",
        "without the press it is still said"
    );
    assert!(newest_error_since(&lines, NOW, Some(NOW - 10_000)).is_none());
    // A line at the very moment of the press is the old start's too.
    assert!(newest_error_since(&lines, NOW, Some(NOW - 40_000)).is_none());
}

#[test]
fn a_denial_of_the_start_after_the_press_is_said() {
    // Denied 40 s ago, turned on 30 s ago, denied again 5 s ago.
    let lines = vec![at(-40, DENIED), at(-5, DENIED)];
    assert_eq!(
        newest_error_since(&lines, NOW, Some(NOW - 30_000))
            .unwrap()
            .0
            .code,
        "key_store_canceled"
    );
}

#[test]
fn another_error_after_the_press_is_said_not_the_old_denial() {
    let lines = vec![at(-40, DENIED), at(-5, "error: something else went wrong")];
    assert_eq!(
        newest_error_since(&lines, NOW, Some(NOW - 30_000))
            .unwrap()
            .0
            .code,
        "other"
    );
}

/// The whole path, on disk: the press records its time (through the connector's own `clear` and `note_start`), and
/// `start_error_in` reads the log against it.
#[test]
fn start_error_in_reads_the_log_against_the_last_press() {
    use batonly_connector::daemon::keychain_denied as k;
    let d = tempfile::tempdir().unwrap();
    let cdir = batonly_connector::daemon::connector_dir(d.path());
    std::fs::create_dir_all(&cdir).unwrap();
    let log = batonly_connector::service::log_path(d.path());
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, format!("{}\n", at(-40, DENIED))).unwrap();
    assert_eq!(
        start_error_in(d.path(), NOW).unwrap().0.code,
        "key_store_canceled"
    );
    k::note_start(d.path(), NOW - 10_000);
    assert_eq!(k::last_start_ms(d.path()), Some(NOW - 10_000));
    assert!(start_error_in(d.path(), NOW).is_none());
}
