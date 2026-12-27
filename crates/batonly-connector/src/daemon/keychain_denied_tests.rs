//! C106 (#1853): a denied keychain prompt stops the connector until sharing
//! is turned on; a locked keychain and other failures do not.

use super::*;

fn folder() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(crate::daemon::connector_dir(d.path())).unwrap();
    d
}

const DENIED: &str = "cannot load the device identity: OS key store: key_store_canceled: the keychain prompt was denied";
const LOCKED: &str = "cannot load the device identity: OS key store: no access (is it locked?): errSecInteractionNotAllowed";

#[test]
fn a_denied_prompt_on_a_mac_writes_the_marker_and_holds_the_next_run() {
    let d = folder();
    assert!(!held_on(d.path(), true));
    assert!(note_on(d.path(), DENIED, true), "the run exits 0");
    assert!(marker_path(d.path()).exists());
    assert!(held_on(d.path(), true), "the next run does not start");
}

#[test]
fn a_locked_keychain_or_another_failure_writes_nothing() {
    let d = folder();
    for e in [
        LOCKED,
        "a connector is already running",
        "OS key store: platform failure: errSecAuthFailed",
    ] {
        assert!(!note_on(d.path(), e, true), "{e}");
    }
    assert!(!marker_path(d.path()).exists());
    assert!(!held_on(d.path(), true));
}

#[test]
fn not_on_a_mac_nothing_is_written_or_held() {
    let d = folder();
    assert!(!note_on(d.path(), DENIED, false));
    assert!(!marker_path(d.path()).exists());
    std::fs::write(marker_path(d.path()), b"").unwrap();
    assert!(!held_on(d.path(), false));
}

#[test]
fn turning_sharing_on_clears_the_marker() {
    let d = folder();
    assert!(note_on(d.path(), DENIED, true));
    clear(d.path()).unwrap();
    assert!(!held_on(d.path(), true));
    // No marker: nothing to do.
    clear(d.path()).unwrap();
}

/// No connector folder, or a file in its place: no marker, nothing to do
/// (the service's own steps name the folder, `service::tests`).
#[test]
fn no_folder_or_a_file_in_its_place_is_no_marker() {
    let d = tempfile::tempdir().unwrap();
    clear(d.path()).unwrap();
    std::fs::write(crate::daemon::connector_dir(d.path()), "").unwrap();
    clear(d.path()).unwrap();
    assert!(!held_on(d.path(), true));
}

#[test]
fn the_held_line_is_read_as_a_denied_prompt() {
    assert!(is_key_store_canceled(HELD_LINE));
}
