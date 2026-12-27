//! C60 PR 5 (#1461, Petra's ruling of 17 Dec): a management key file others
//! can read is set to owner-only at start with a log line; one that can't be
//! set is only logged; the main window shows no alert for the key.

#![cfg(unix)]

use crate::key_file_mode::{Outcome, at_start, log_line, owner_only};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn key_file(dir: &Path) -> std::path::PathBuf {
    batonly_client::relay_backend::ModelKeys::in_data_dir(dir).file
}

#[test]
fn a_key_file_others_can_read_becomes_owner_only_with_a_log_line() {
    let dir = tempfile::tempdir().unwrap();
    let file = key_file(dir.path());
    std::fs::write(&file, "sk-or-v1-test-0123456789abwxyz\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let outcome = owner_only(&file);
    assert_eq!(outcome, Outcome::Set { from: 0o644 });
    assert_eq!(mode(&file), 0o600);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "sk-or-v1-test-0123456789abwxyz\n"
    );
    let line = log_line(&file, &outcome).unwrap();
    assert_eq!(
        line,
        format!(
            "batonly: management key file {} could be read by other users (mode 644): set to owner-only (600)",
            file.display()
        )
    );
    assert!(!line.contains("0123456789"), "{line}");
    // Again: nothing more to do, nothing logged.
    assert_eq!(owner_only(&file), Outcome::OwnerOnly);
    assert_eq!(log_line(&file, &Outcome::OwnerOnly), None);
}

#[test]
fn the_start_step_sets_the_data_folders_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = key_file(dir.path());
    std::fs::write(&file, "sk-or-v1-test-0123456789abwxyz\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    at_start(dir.path(), "relay");
    assert_eq!(mode(&file), 0o600);
}

#[test]
fn no_file_is_nothing_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let file = key_file(dir.path());
    assert_eq!(owner_only(&file), Outcome::Absent);
    assert_eq!(log_line(&file, &Outcome::Absent), None);
    at_start(dir.path(), "relay");
    assert!(!file.exists());
}

#[test]
fn a_symlink_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("elsewhere");
    std::fs::write(&target, "x").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    let file = key_file(dir.path());
    std::os::unix::fs::symlink(&target, &file).unwrap();
    assert_eq!(owner_only(&file), Outcome::NotAFile);
    assert_eq!(mode(&target), 0o644);
    assert!(log_line(&file, &Outcome::NotAFile).is_some());
}

/// A file of another user can't be set: only a log line, nothing changed.
/// Uses a system file others can read (never written: without root the
/// change is refused); skipped when the tests run as its owner.
#[test]
fn a_file_of_another_user_is_only_logged() {
    let me = {
        let d = tempfile::tempdir().unwrap();
        std::fs::metadata(d.path()).unwrap().uid()
    };
    let Some(theirs) = [
        "/etc/hosts",
        "/private/etc/hosts",
        "/etc/passwd",
        "/private/etc/passwd",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.file_type().is_file() && m.uid() != me && m.mode() & 0o044 != 0)
    }) else {
        eprintln!("no system file of another user that others can read: skipped");
        return;
    };
    let before = mode(theirs);
    let outcome = owner_only(theirs);
    let Outcome::NotSet { mode: m, why } = &outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(*m, before);
    assert_ne!(why.as_str(), "");
    assert_eq!(mode(theirs), before);
    let line = log_line(theirs, &outcome).unwrap();
    assert!(line.contains("could not be set to owner-only"), "{line}");
    assert!(line.contains(&format!("(mode {before:o})")), "{line}");
}

/// The main window shows no alert for the key: a key file that can't be used
/// stays out of the window's warnings (nothing there uses the key).
#[test]
fn a_key_that_cant_be_used_raises_no_alert() {
    let dir = tempfile::tempdir().unwrap();
    let file = key_file(dir.path());
    std::fs::write(&file, "not a key\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let backend = crate::relay_on(dir.path(), Some(&dir.path().join("results")));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while backend.model_key_warning().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the key file was never looked at"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let key = backend.model_key_warning().unwrap();
    assert!(backend.warnings().contains(&key), "{key}");
    let shown = crate::warnings_view(backend.as_ref(), None).lines;
    assert!(!shown.contains(&key), "{shown:?}");
}
