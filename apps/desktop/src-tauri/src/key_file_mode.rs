//! C60 PR 5 (#1461, Petra's ruling of 17 Dec): the OpenRouter management
//! key file Batonly saved in its data folder (`<data dir>/openrouter-mgmt`)
//! is set to owner-only (600) at start when other users can read it, by
//! itself, with a log line and no question. AI billing is put away, so the
//! main window shows no alert for a key nothing there uses; the path and the
//! mode go to `app.log`. Where the mode can't be set (a file of another
//! user, a read-only disk) it is only logged. A symlink is never followed and
//! nothing but the mode is changed. The engine's own refusal of such a file
//! is unchanged. Windows has no such mode: nothing is done there.

use std::path::Path;

/// What the start step found and did.
#[derive(Debug, PartialEq, Eq)]
// Windows only ever finds `Absent`.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum Outcome {
    /// No file there (none saved, or it was moved into the OS key store).
    Absent,
    /// Only its owner can read or write it already.
    OwnerOnly,
    /// Other users could read or write it; it is 600 now.
    Set { from: u32 },
    /// Other users can read or write it, and it could not be set.
    NotSet { mode: u32, why: String },
    /// Not a plain file (a symlink, a folder): left alone.
    NotAFile,
    /// It could not be looked at: left alone.
    NotLooked { why: String },
}

/// Sets `file` to owner-only if others can read or write it.
#[cfg(unix)]
pub fn owner_only(file: &Path) -> Outcome {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = match std::fs::symlink_metadata(file) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Outcome::Absent,
        Err(e) => return Outcome::NotLooked { why: e.to_string() },
    };
    if !meta.file_type().is_file() {
        return Outcome::NotAFile;
    }
    let mode = meta.mode() & 0o7777;
    let others = mode & 0o077;
    if others == 0 {
        return Outcome::OwnerOnly;
    }
    // Set it through the open file, and only if it is still the file looked
    // at above (not swapped for a link meanwhile).
    let set = std::fs::File::open(file).and_then(|f| {
        let now = f.metadata()?;
        if now.dev() != meta.dev() || now.ino() != meta.ino() {
            return Err(std::io::Error::other(
                "the file changed while it was looked at",
            ));
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
    });
    match set {
        Ok(()) => Outcome::Set { from: mode },
        Err(e) => Outcome::NotSet {
            mode,
            why: e.to_string(),
        },
    }
}

/// Windows has no such mode.
#[cfg(not(unix))]
pub fn owner_only(_file: &Path) -> Outcome {
    Outcome::Absent
}

/// The `app.log` line for `outcome`, if it is worth one.
pub fn log_line(file: &Path, outcome: &Outcome) -> Option<String> {
    let p = file.display();
    match outcome {
        Outcome::Absent | Outcome::OwnerOnly => None,
        Outcome::Set { from } => Some(format!(
            "batonly: management key file {p} could be read by other users (mode {from:o}): set to owner-only (600)"
        )),
        Outcome::NotSet { mode, why } => Some(format!(
            "batonly: management key file {p} can be read by other users (mode {mode:o}) and could not be set to owner-only: {why}"
        )),
        Outcome::NotLooked { why } => Some(format!(
            "batonly: management key file {p} could not be looked at, its mode is left alone: {why}"
        )),
        Outcome::NotAFile => Some(format!(
            "batonly: management key file {p} is not a plain file: its mode is left alone"
        )),
    }
}

/// The start step: set the mode, log what was done. Called in `setup` once
/// the log is open and before anything reads the key; the relay backend's
/// data folder only (the simulated one keeps its key in memory).
pub fn at_start(data_dir: &Path, backend_kind: &str) {
    if backend_kind != "relay" {
        return;
    }
    let file = batonly_client::relay_backend::ModelKeys::in_data_dir(data_dir).file;
    if let Some(line) = log_line(&file, &owner_only(&file)) {
        batonly_core::elog!("{line}");
    }
}
