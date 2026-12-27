//! C106 (#1853; Petra's ruling; Tess, Mac, merge-train/235, 17 Dec): the
//! owner denied the connector's keychain prompt at a start. The `LaunchAgent`
//! starts the connector again after every failed exit (`KeepAlive`
//! `SuccessfulExit = false`, 30 s apart), so the prompt came back every
//! minute. Now such a start writes this marker and exits 0 (a successful
//! exit, which launchd does not restart). A later run that finds the marker
//! (the next login, `RunAtLoad`) exits 0 at once, without reading the key
//! store, so nothing asks again. Turning sharing on (the service's
//! install, start, turn on or restart, from the app or the command line)
//! takes the marker away first, so that start asks once more. If the owner
//! never turns sharing on again, nothing runs: by design. Mac only: only
//! the macOS keychain asks the person, and only its denied code
//! (`key_store_canceled`) writes the marker; a locked keychain and every
//! other failure exit with an error as before.

use std::path::{Path, PathBuf};

use batonly_core::crypto::is_key_store_canceled;

/// The marker's file name, in the connector folder.
pub const MARKER: &str = "keychain-denied";

/// The line a run that finds the marker writes (an `error:` line, so the
/// app's start error reads it as `key_store_canceled`).
pub const HELD_LINE: &str = "key_store_canceled: the keychain prompt was denied at an earlier start; sharing starts again when it is turned on";

/// The file that holds when sharing was last turned on (Unix milliseconds): what a start error in the log must be
/// newer than to be about the start that is under way, not an earlier one (C106; the log is never rotated).
pub const LAST_START: &str = "last-start";

/// Where the marker is.
#[must_use]
pub fn marker_path(data_dir: &Path) -> PathBuf {
    super::connector_dir(data_dir).join(MARKER)
}

/// Whether this run must not start: the owner denied the keychain prompt
/// at an earlier start and has not turned sharing on since. Reads no key
/// store. Mac only.
#[must_use]
pub fn held(data_dir: &Path) -> bool {
    held_on(data_dir, cfg!(target_os = "macos"))
}

/// [`held`] on a Mac (`mac`) or not (the tests run it on every system).
#[must_use]
pub fn held_on(data_dir: &Path, mac: bool) -> bool {
    mac && marker_path(data_dir).exists()
}

/// A start ended with error `e`: when it is a denied keychain prompt (Mac),
/// write the marker. Whether it was one (the run then exits 0).
#[must_use]
pub fn note(data_dir: &Path, e: &str) -> bool {
    note_on(data_dir, e, cfg!(target_os = "macos"))
}

/// [`note`] on a Mac (`mac`) or not.
#[must_use]
pub fn note_on(data_dir: &Path, e: &str, mac: bool) -> bool {
    if !mac || !is_key_store_canceled(e) {
        return false;
    }
    if let Err(err) = std::fs::write(marker_path(data_dir), b"") {
        // Not written: the next start asks again, as before this change.
        batonly_core::elog!("batonly-connector: the keychain-denied marker was not written: {err}");
    }
    true
}

/// Where the time of the last turn-on is.
#[must_use]
pub fn last_start_path(data_dir: &Path) -> PathBuf {
    super::connector_dir(data_dir).join(LAST_START)
}

/// When sharing was last turned on (Unix milliseconds); `None` when never, or the file does not read.
#[must_use]
pub fn last_start_ms(data_dir: &Path) -> Option<i64> {
    std::fs::read_to_string(last_start_path(data_dir))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Sharing is turned on at `now_ms`: remember it, so a start error older than this (a denied prompt from before the
/// press, still in the log) is not read as the reason this start failed. Best effort.
pub fn note_start(data_dir: &Path, now_ms: i64) {
    if let Err(e) = std::fs::write(last_start_path(data_dir), now_ms.to_string()) {
        batonly_core::elog!("batonly-connector: the time of the start was not written: {e}");
    }
}

/// Sharing is turned on: the marker goes, so the next start reads the key
/// store (and the keychain may ask once more).
///
/// # Errors
///
/// The marker is there and can't be removed. No marker (also no connector
/// folder, or a file in its place: the service's own steps name that) is
/// nothing to do.
pub fn clear(data_dir: &Path) -> std::io::Result<()> {
    let path = marker_path(data_dir);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || !path.exists() => Ok(()),
        r => r,
    }
}

#[cfg(test)]
#[path = "keychain_denied_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "keychain_denied_start_tests.rs"]
mod start_tests;
