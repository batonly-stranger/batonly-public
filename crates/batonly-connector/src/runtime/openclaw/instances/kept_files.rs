//! C101 (#1821): the database files the connector keeps because the running
//! gateway holds them, removed by the connector itself once nothing holds
//! them any more (the gateway stopped, restarting, or not yet started when
//! sharing starts). The owner is asked for nothing, and the gateway and the
//! owner's own agents are never stopped for it.
//!
//! **What is kept, and why.** The dead end `rh-none`, while copies are
//! served and right after the way back, has its `<state>/agents/rh-none/`
//! folder emptied but for its database files
//! ([`super::OpenClawInstances::clear_agent_dir_keep_databases`]): the
//! gateway holds those open, and a database deleted under it makes OpenClaw
//! 2026.11.3 on Linux kill the whole gateway (#1770). Those files can hold a
//! removed friend's text (a stray turn's session, kept as an archive row and
//! in freed pages; threat model RT-19). The dead end's name is written to
//! [`KEPT_MARKER`] in the connector's folder, and its whole folder goes at
//! the first look that finds no process holding any file in it
//! ([`remove_unheld`]).
//!
//! **Only the dead end ([`REMOVABLE`]).** The retired shared agent's
//! folder is emptied the same way, but its database is not removed here:
//! OpenClaw keeps an agent's sign-in in that database (`auth_profile_store`)
//! and lets agents with none of their own read through to a shared store,
//! so removing it could sign the owner out. `rh-none` is Batonly's own,
//! never signed in. A name the record holds that is not in [`REMOVABLE`]
//! is never used.
//!
//! **"Nothing holds it", per platform:**
//! - **Unix:** every SQLite `-shm` sidecar in the folder is locked
//!   exclusively, without waiting (`fcntl` `F_SETLK`, the whole file).
//!   SQLite keeps a shared lock on its `-shm` for as long as a connection
//!   has the database open in WAL mode, as OpenClaw's does, so a lock
//!   refused means a process holds it: nothing is removed. The locks stay
//!   taken until the folder is gone, so a gateway starting meanwhile can't
//!   take the database up through them.
//! - **Linux, also:** no other process has any file of the folder open
//!   (`/proc/<pid>/fd`, compared by device and inode). A process of the
//!   files' owner whose open files can't be read for another reason than
//!   denied access counts as holding them. A process that denies access
//!   (not dumpable, like systemd's `(sd-pam)`; on any Linux) is skipped: the
//!   `-shm` locks above see a SQLite WAL holder, but not a holder without
//!   one (see Not covered).
//!   Linux is where OpenClaw kills the gateway for a deleted open database.
//! - **macOS:** the `-shm` locks alone (no `/proc`). OpenClaw's check of
//!   its open databases is Linux-only, so a gateway that opened the
//!   database in the instant between the locks and the removal goes on
//!   with a file no longer on disk, and is not stopped.
//! - **Windows:** each database file is opened with no sharing at all; a
//!   file another process holds refuses it. SQLite on Windows opens its
//!   files without delete sharing, so a file the gateway takes up between
//!   that look and the removal can't be deleted either: the removal fails
//!   and is tried again.
//!
//! **When:** at the copies' start, before anything is served, and then
//! every [`WATCH_EVERY`] while copies are served ([`watch`]); in shared
//! mode (after the way back), at each start, before the gateway is asked
//! anything. The look is cheap while the gateway runs (a refused lock);
//! the folder goes within [`WATCH_EVERY`] of the gateway letting go of it.
//!
//! **Not covered:** a database with no `-shm` (a gateway that stopped
//! cleanly removes it; a rollback-journal database keeps none) has no lock
//! to take, so on macOS a process that holds such a file open is not seen;
//! on Linux the `/proc` look sees it unless that process denies access to
//! its open files (not dumpable): then it is not seen either. Also not
//! seen: a lock-free descriptor or a mapping of a denying process, and a
//! file in the folder that is not a database.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::{MEASURE_MAX_DEPTH, OpenClawInstances};

/// The record, in the connector's folder, of the agents whose folder under
/// OpenClaw's `<state>/agents/` kept database files: one agent ID a line.
/// Owner-only, written without following a link.
pub const KEPT_MARKER: &str = "openclaw-kept-databases";

/// The only agents whose kept folder this removes: Batonly's own dead end.
pub const REMOVABLE: &[&str] = &[super::NONE_AGENT];

/// How often the watch looks.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);

/// One writer of [`KEPT_MARKER`] at a time in this process.
static MARKER: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn marker_lock() -> std::sync::MutexGuard<'static, ()> {
    MARKER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The last warning logged: the same one again (every look while it lasts)
/// is not logged again.
static LAST_WARNING: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Log `line` unless it is the warning logged last.
fn warn_once(line: &str) {
    let mut last = LAST_WARNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.as_deref() != Some(line) {
        batonly_core::elog!("{line}");
        *last = Some(line.to_owned());
    }
}

/// Whether `name` may be recorded and its folder removed: one of
/// [`REMOVABLE`], each a plain path component.
fn plain_name(name: &str) -> bool {
    REMOVABLE.contains(&name)
}

/// The names in [`KEPT_MARKER`]: none when it is missing; a marker that is
/// a link, or a line that is not in [`REMOVABLE`], is never used.
fn read_marker(connector_dir: &Path) -> Vec<String> {
    let path = connector_dir.join(KEPT_MARKER);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            warn_once(&format!(
                "batonly-connector: warning: {} is not a plain file; it is not used",
                path.display()
            ));
            return Vec::new();
        }
        Err(e) => {
            warn_once(&format!(
                "batonly-connector: warning: could not read {} ({e})",
                path.display()
            ));
            return Vec::new();
        }
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            warn_once(&format!(
                "batonly-connector: warning: could not read {} ({e})",
                path.display()
            ));
            return Vec::new();
        }
    };
    let mut names: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| plain_name(l))
        .map(str::to_owned)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Write `names` as [`KEPT_MARKER`] (removed when empty).
fn write_marker(connector_dir: &Path, names: &[String]) {
    let path = connector_dir.join(KEPT_MARKER);
    let res = if names.is_empty() {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r.map_err(|e| e.to_string()),
        }
    } else {
        let mut text = names.join("\n");
        text.push('\n');
        crate::runtime::hermes::profile::write_private(&path, &text).map_err(|e| e.to_string())
    };
    if let Err(e) = res {
        batonly_core::elog!(
            "batonly-connector: warning: could not record which OpenClaw database files are kept ({e}); they are removed when the connector next keeps or looks at them"
        );
    }
}

/// Record that agent `name`'s folder kept database files (only an agent of
/// [`REMOVABLE`]; any other is left as it is).
pub(super) fn note_kept(connector_dir: &Path, name: &str) {
    if !plain_name(name) {
        return;
    }
    let _g = marker_lock();
    let mut names = read_marker(connector_dir);
    if names.iter().any(|n| n == name) {
        return;
    }
    names.push(name.to_owned());
    names.sort_unstable();
    write_marker(connector_dir, &names);
}

/// The names [`KEPT_MARKER`] holds now (tests).
#[cfg(all(test, unix))]
pub(super) fn recorded(connector_dir: &Path) -> Vec<String> {
    let _g = marker_lock();
    read_marker(connector_dir)
}

/// What one look did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Swept {
    /// Agents whose folder went (or was gone already).
    pub removed: Vec<String>,
    /// Agents whose folder a process still holds, or that could not be
    /// looked at: kept for the next look.
    pub held: Vec<String>,
}

/// Remove the folder `<state>/agents/<name>` of every agent
/// [`KEPT_MARKER`] names that no process holds (see the module's
/// documentation), and forget it. A folder still held stays recorded.
#[must_use]
pub fn remove_unheld(connector_dir: &Path, state_dir: &Path) -> Swept {
    let _g = marker_lock();
    let names = read_marker(connector_dir);
    let mut out = Swept::default();
    if names.is_empty() {
        return out;
    }
    let agents = state_dir.join("agents");
    for name in names {
        match remove_one(&agents, &name) {
            Ok(true) => out.removed.push(name),
            Ok(false) => out.held.push(name),
            Err(e) => {
                warn_once(&format!(
                    "batonly-connector: warning: OpenClaw's kept database files of {name} could not be removed yet ({e}); the connector tries again"
                ));
                out.held.push(name);
            }
        }
    }
    if !out.removed.is_empty() {
        batonly_core::elog!(
            "batonly-connector: removed OpenClaw's kept database files of {} (nothing held them any more)",
            out.removed.join(", ")
        );
        write_marker(connector_dir, &out.held);
    }
    out
}

/// Remove `<agents>/<name>` unless a process holds a file in it. `true`:
/// gone (or never there).
fn remove_one(agents: &Path, name: &str) -> std::io::Result<bool> {
    let dir = agents.join(name);
    match std::fs::symlink_metadata(agents) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => return Err(std::io::Error::other("agents folder is not a plain folder")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    }
    let m = match std::fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if m.file_type().is_symlink() {
        // A link is removed itself, never followed.
        std::fs::remove_file(&dir).or_else(|_| std::fs::remove_dir(&dir))?;
        return Ok(true);
    }
    if !m.is_dir() {
        std::fs::remove_file(&dir)?;
        return Ok(true);
    }
    let mut files = Vec::new();
    list_files(&dir, 0, &mut files)?;
    // Held while this lives: the `-shm` locks (Unix).
    let Some(_held) = take_up(&files)? else {
        return Ok(false);
    };
    #[cfg(target_os = "linux")]
    if open_elsewhere(&files, agents)? {
        return Ok(false);
    }
    // The sidecars first: a removal cut short never leaves a `-wal` whose
    // frames SQLite would replay into the gateway's next, fresh database.
    for p in &files {
        let sidecar = p
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|n| n.ends_with("-wal") || n.ends_with("-journal"));
        if sidecar {
            match std::fs::remove_file(p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
    }
    std::fs::remove_dir_all(&dir)?;
    Ok(true)
}

/// Every file under `dir` (links included, never followed), depth-bounded.
fn list_files(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if depth > MEASURE_MAX_DEPTH {
        return Err(std::io::Error::other("too deep"));
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let m = std::fs::symlink_metadata(&path)?;
        if m.is_dir() && !m.file_type().is_symlink() {
            list_files(&path, depth + 1, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// Unix: lock every SQLite `-shm` sidecar among `files` exclusively,
/// without waiting. `None`: one is held by another process (SQLite keeps a
/// shared lock on it while a WAL connection is open).
#[cfg(unix)]
fn take_up(files: &[PathBuf]) -> std::io::Result<Option<Vec<std::fs::File>>> {
    use std::os::unix::fs::OpenOptionsExt as _;

    use rustix::fs::{FlockOperation, fcntl_lock};
    let mut held = Vec::new();
    for p in files {
        let is_shm = p
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|n| n.ends_with("-shm"));
        if !is_shm {
            continue;
        }
        let f = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        match fcntl_lock(&f, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => held.push(f),
            Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::ACCESS => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Some(held))
}

/// Windows: open each database file among `files` with no sharing at all;
/// `None` when another process holds one (a sharing violation).
#[cfg(windows)]
fn take_up(files: &[PathBuf]) -> std::io::Result<Option<Vec<std::fs::File>>> {
    use std::os::windows::fs::OpenOptionsExt as _;

    use super::is_database_file;
    /// `ERROR_SHARING_VIOLATION`.
    const SHARING_VIOLATION: i32 = 32;
    for p in files {
        if !p.file_name().is_some_and(is_database_file) {
            continue;
        }
        match std::fs::OpenOptions::new().read(true).share_mode(0).open(p) {
            // Closed at once: the removal below would fail on our own handle.
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(SHARING_VIOLATION) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(Vec::new()))
}

#[cfg(not(any(unix, windows)))]
fn take_up(_files: &[PathBuf]) -> std::io::Result<Option<Vec<std::fs::File>>> {
    Ok(None)
}

/// What the `/proc` look does with a process whose open files could not be
/// read (a [`judge_unreadable`] answer).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum Unreadable {
    /// Not counted as holding the files.
    Skip,
    /// Counted as holding them: the look fails closed.
    Refuse,
}

/// Decide for one process whose `/proc/<pid>/fd` read failed with `kind`;
/// `owned_by_files_owner`: the process belongs to the files' owner.
///
/// - `NotFound`: the process ended meanwhile: skipped.
/// - `PermissionDenied`: skipped, **on every Linux machine and for any
///   process, the owner's own included**. A process the kernel marks not
///   dumpable (systemd's `(sd-pam)` and other helpers) can't be read even by
///   its own user, and would otherwise block every look. What this gives up:
///   such a process holding a file of the folder is not seen here. The `-shm`
///   lock check ([`take_up`]) still sees any SQLite WAL connection, the
///   gateway's way of holding the database; it does not see a process that
///   holds a `-wal` or the database without a lock, a lock-free descriptor
///   or a mapping, or a file that is not a database.
/// - Any other error on the owner's own process: [`Unreadable::Refuse`] (it
///   can't be shown not to hold the files), as before.
/// - Any other error on another user's process: skipped, as before.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn judge_unreadable(kind: std::io::ErrorKind, owned_by_files_owner: bool) -> Unreadable {
    match kind {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => Unreadable::Skip,
        _ if owned_by_files_owner => Unreadable::Refuse,
        _ => Unreadable::Skip,
    }
}

/// Linux: whether another process has one of `files` open
/// (`/proc/<pid>/fd`, by device and inode). A process whose open files can't
/// be read is judged by [`judge_unreadable`]: access denied is skipped, any
/// other error of the owner's own process fails closed.
#[cfg(target_os = "linux")]
fn open_elsewhere(files: &[PathBuf], agents: &Path) -> std::io::Result<bool> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt as _;
    let mut ids = HashSet::new();
    for p in files {
        match std::fs::symlink_metadata(p) {
            Ok(m) => {
                ids.insert((m.dev(), m.ino()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if ids.is_empty() {
        return Ok(false);
    }
    let owner = std::fs::metadata(agents)?.uid();
    let me = std::process::id().to_string();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let pid = entry.file_name();
        let Some(pid) = pid.to_str() else { continue };
        if pid == me || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let fds = match std::fs::read_dir(entry.path().join("fd")) {
            Ok(d) => d,
            // Ended meanwhile, denied, or another error: see `judge_unreadable`.
            Err(e) => {
                let mine = std::fs::metadata(entry.path()).is_ok_and(|m| m.uid() == owner);
                match judge_unreadable(e.kind(), mine) {
                    Unreadable::Skip => continue,
                    Unreadable::Refuse => {
                        return Err(std::io::Error::other(format!(
                            "the open files of process {pid} can't be read ({e})"
                        )));
                    }
                }
            }
        };
        for fd in fds.flatten() {
            // Follows the fd's link: the open file itself, deleted or not.
            if let Ok(m) = std::fs::metadata(fd.path())
                && ids.contains(&(m.dev(), m.ino()))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Look now, off the async threads ([`remove_unheld`]).
pub(super) async fn look(rt: &OpenClawInstances) -> Swept {
    let connector = rt.cfg.connector_dir.clone();
    let state = rt.cfg.state_dir.clone();
    tokio::task::spawn_blocking(move || remove_unheld(&connector, &state))
        .await
        .unwrap_or_default()
}

/// Look every [`WATCH_EVERY`], until aborted (the copy router's shutdown).
/// A look with nothing recorded is one small read and does nothing else.
pub async fn watch(rt: Arc<OpenClawInstances>) {
    loop {
        // Off the async threads; nothing recorded is one small read.
        look(&rt).await;
        tokio::time::sleep(WATCH_EVERY).await;
    }
}

#[cfg(test)]
mod judge_tests {
    use super::{Unreadable, judge_unreadable};
    use std::io::ErrorKind::{self, NotFound, Other, PermissionDenied, TimedOut};

    fn judge(kind: ErrorKind, owner: bool) -> Unreadable {
        judge_unreadable(kind, owner)
    }

    #[test]
    fn a_denied_process_is_skipped_owner_or_not() {
        assert_eq!(judge(PermissionDenied, true), Unreadable::Skip);
        assert_eq!(judge(PermissionDenied, false), Unreadable::Skip);
    }

    #[test]
    fn an_ended_process_is_skipped() {
        assert_eq!(judge(NotFound, true), Unreadable::Skip);
        assert_eq!(judge(NotFound, false), Unreadable::Skip);
    }

    #[test]
    fn any_other_error_of_the_owners_process_fails_closed() {
        for kind in [
            Other,
            TimedOut,
            ErrorKind::InvalidData,
            ErrorKind::Interrupted,
        ] {
            assert_eq!(judge(kind, true), Unreadable::Refuse, "{kind:?}");
        }
    }

    #[test]
    fn any_other_error_of_another_users_process_is_skipped() {
        assert_eq!(judge(Other, false), Unreadable::Skip);
    }
}
