//! Swapping the running executable for the new one.
//!
//! The new binary is written next to the old one (same folder, so the
//! final rename is atomic), with the old one's permissions, and checked by
//! the caller before anything is replaced. Then:
//!
//! - **Unix:** the old binary is hard-linked to `<name>.old` (never copied,
//!   so a symlink planted there is never written through), and the new one
//!   renamed over `<name>`. The path never goes missing, and a process
//!   still running the old binary keeps it.
//!
//! The temporary file is created owner-only (`0700`, `create_new`) and gets
//! its final mode on the open handle, so under any umask no one else can
//! rewrite it between the check and the rename.
//! - **Windows**, where a running `.exe` can't be replaced or deleted but
//!   can be renamed: the old binary is renamed aside to `<stem>.old.exe`,
//!   then the new one renamed into place; if that fails, the old one is
//!   renamed back.
//!
//! Rollback by hand: move `<name>.old` back over `<name>`.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::UpdateError;

/// What [`install`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The replaced executable.
    pub exe: PathBuf,
    /// The previous executable, kept for rollback.
    pub backup: PathBuf,
}

/// `batonly` → `batonly.old`; `batonly.exe` → `batonly.old.exe`.
#[must_use]
pub fn backup_path(exe: &Path) -> PathBuf {
    sibling(exe, "old")
}

fn sibling(exe: &Path, tag: &str) -> PathBuf {
    let name = exe.file_name().map_or_else(
        || "batonly".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let new = match name.strip_suffix(".exe") {
        Some(stem) => format!("{stem}.{tag}.exe"),
        None => format!("{name}.{tag}"),
    };
    exe.with_file_name(new)
}

fn io_err(what: &str, p: &Path, e: &std::io::Error) -> UpdateError {
    let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
        " (is it installed somewhere you can't write, such as by a package manager or as another user?)"
    } else {
        ""
    };
    UpdateError::Install(format!("{what} {}: {e}{hint}", p.display()))
}

/// Replace `exe` with `binary`, keeping the old one as [`backup_path`].
/// `check` runs on the new file (at a temporary path next to `exe`) before
/// anything is replaced; an error from it stops the update.
///
/// # Errors
///
/// `check` fails, or a file can't be written or renamed. `exe` is left as
/// it was, except as noted in [`UpdateError::Install`]'s message.
pub fn install(
    exe: &Path,
    binary: &[u8],
    check: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<Installed, UpdateError> {
    install_with(exe, binary, check, cfg!(windows))
}

/// [`install`] with the swap chosen: `rename_aside` is the Windows way.
/// Both are tested on every platform.
pub(crate) fn install_with(
    exe: &Path,
    binary: &[u8],
    check: impl FnOnce(&Path) -> Result<(), String>,
    rename_aside: bool,
) -> Result<Installed, UpdateError> {
    let meta = fs::symlink_metadata(exe).map_err(|e| io_err("cannot read", exe, &e))?;
    if !meta.is_file() {
        return Err(UpdateError::Install(format!(
            "{} is not a regular file",
            exe.display()
        )));
    }
    let tmp = sibling(exe, &format!("new-{}", std::process::id()));
    let backup = backup_path(exe);
    let result = (|| {
        write_new(&tmp, binary, meta.permissions())?;
        check(&tmp).map_err(|e| {
            UpdateError::Install(format!("the new binary didn't pass its check: {e}"))
        })?;
        if rename_aside {
            swap_aside(exe, &tmp, &backup)
        } else {
            swap_linked(exe, &tmp, &backup)
        }
    })();
    let _ = fs::remove_file(&tmp);
    result?;
    if let Some(dir) = exe.parent() {
        sync_dir(dir);
    }
    Ok(Installed {
        exe: exe.to_path_buf(),
        backup,
    })
}

/// Create `tmp` for writing: new (`create_new`, so an existing file or a
/// symlink planted at that path is refused, never followed) and, on Unix,
/// owner-only (`0700`) from the start whatever the umask, so no one else
/// can open it for writing.
pub(crate) fn create_private(tmp: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o700);
    o.open(tmp)
}

/// Write the new binary to `tmp`, and give it the old binary's mode on the
/// open handle (`fchmod`), before the check runs. The handle is closed
/// before the check (Linux refuses to run a file open for writing) and the
/// file is never opened by path again.
fn write_new(tmp: &Path, binary: &[u8], perms: fs::Permissions) -> Result<(), UpdateError> {
    // A leftover from an update that died at this point.
    let _ = fs::remove_file(tmp);
    let mut f = create_private(tmp).map_err(|e| io_err("cannot write", tmp, &e))?;
    f.write_all(binary)
        .map_err(|e| io_err("cannot write", tmp, &e))?;
    f.set_permissions(perms)
        .map_err(|e| io_err("cannot set the mode of", tmp, &e))?;
    f.sync_all().map_err(|e| io_err("cannot write", tmp, &e))
}

fn remove_backup(backup: &Path) -> Result<(), UpdateError> {
    match fs::remove_file(backup) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(
            "cannot remove the previous backup (is that version still running?)",
            backup,
            &e,
        )),
    }
}

fn swap_linked(exe: &Path, tmp: &Path, backup: &Path) -> Result<(), UpdateError> {
    // A hard link only: it creates `backup` and never follows a symlink
    // there (a copy would write through one). If something reappeared at
    // `backup` in between, remove it and try once more, then refuse.
    remove_backup(backup)?;
    if fs::hard_link(exe, backup).is_err() {
        remove_backup(backup)?;
        fs::hard_link(exe, backup).map_err(|e| {
            io_err(
                "cannot keep the current binary (a hard link next to it) at",
                backup,
                &e,
            )
        })?;
    }
    fs::rename(tmp, exe).map_err(|e| io_err("cannot replace", exe, &e))
}

fn swap_aside(exe: &Path, tmp: &Path, backup: &Path) -> Result<(), UpdateError> {
    remove_backup(backup)?;
    fs::rename(exe, backup).map_err(|e| io_err("cannot move aside", exe, &e))?;
    if let Err(e) = fs::rename(tmp, exe) {
        return Err(match fs::rename(backup, exe) {
            Ok(()) => io_err("cannot replace", exe, &e),
            Err(e2) => UpdateError::Install(format!(
                "cannot replace {}: {e}; and moving the old one back failed too ({e2}): it is at {}",
                exe.display(),
                backup.display()
            )),
        });
    }
    Ok(())
}

fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}
