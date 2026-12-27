//! Backups of B's own runtime config before Batonly edits it, a readable
//! diff of each change, and undo (#393, UX audit 2.1).
//!
//! The connector edits B's `openclaw.json` (the shared agent's entry, its
//! A2A channel with tokens, a binding, copies and slots) through the
//! gateway's `config.patch`. Before each such write it calls
//! [`Store::take`]; after it, [`Store::written`]. A backup is taken only when
//! the file is not what Batonly last wrote, so B's own edits are always kept
//! and an unchanged file is not copied again.
//!
//! Backups live in `<data>/connector/config-backups/files/`, owner-only (the
//! file holds A2A tokens): `<id>.json` is the file's exact bytes,
//! `<id>.meta.json` says which file, when, why and the file's hashes before
//! and after the write. The first backup of each file (the file as B had it
//! before Batonly, marked in its record) is always kept, plus the newest
//! [`KEEP`].
//!
//! [`preview`] shows a change before it is made, [`Store::diff`] what
//! changed since a backup, both as dotted paths. A value under a key that
//! looks secret is never shown. [`Store::undo`] puts a backup back, but not
//! while the connector runs (it would write again at once), and not over
//! edits made since Batonly's last write unless forced.

use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Newest backups kept per file, besides the oldest.
pub const KEEP: usize = 20;

/// Why a backup, diff or undo could not be done.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("{0}")]
    Io(String),
    #[error("no backup {0} (`batonly connector config list` shows them)")]
    NoSuch(String),
    #[error(
        "the connector is running on this data folder; stop it first (it writes the config again when it starts)"
    )]
    Running,
    #[error(
        "{0} changed since Batonly last wrote it; `batonly connector config diff` shows how. Undo with --force to put the backup back anyway (the current file is backed up first)"
    )]
    ChangedSince(String),
    #[error("{0} is not JSON or JSON5 Batonly can read: {1}")]
    Unreadable(String, String),
    /// A backup record that reads but does not parse, or names another
    /// backup: it will never be usable (unlike a read that failed).
    #[error("{0}")]
    BadRecord(String),
}

impl BackupError {
    /// The stable code (errors.md § Config backup codes); the English is
    /// never parsed.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "config_backup_io",
            Self::NoSuch(_) => "config_backup_unknown",
            Self::Running => "config_undo_connector_running",
            Self::ChangedSince(_) => "config_undo_changed_since",
            Self::Unreadable(..) => "config_unreadable",
            Self::BadRecord(_) => "config_backup_bad_record",
        }
    }
}

impl From<BackupError> for crate::runtime::AdapterError {
    fn from(e: BackupError) -> Self {
        Self::Protocol(format!(
            "not writing OpenClaw's config: its backup failed ({e})"
        ))
    }
}

fn io(what: &str, p: &Path, e: &dyn fmt::Display) -> BackupError {
    BackupError::Io(format!("{what} {}: {e}", p.display()))
}

/// One backup's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backup {
    /// Sorts by time: milliseconds since the epoch, then four random hex digits.
    pub id: String,
    /// The file backed up.
    pub path: PathBuf,
    pub taken_ms: i64,
    /// What Batonly was about to write.
    pub reason: String,
    /// SHA-256 (hex) of the file when backed up; `None`: it did not exist.
    pub before: Option<String>,
    /// SHA-256 (hex) of the file just after Batonly's write, once recorded.
    #[serde(default)]
    pub after: Option<String>,
    /// The first backup of its file (the file as B had it before Batonly):
    /// kept for good. Recorded, not read from the order, which a clock set
    /// back can change.
    #[serde(default)]
    pub first: bool,
}

/// How one dotted path differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added {
        path: String,
        now: String,
    },
    Removed {
        path: String,
        was: String,
    },
    Changed {
        path: String,
        was: String,
        now: String,
    },
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Added { path, now } => write!(f, "+ {path} = {now}"),
            Self::Removed { path, was } => write!(f, "- {path} (was {was})"),
            Self::Changed { path, was, now } => write!(f, "~ {path}: {was} -> {now}"),
        }
    }
}

/// The backups of one data folder.
#[derive(Debug)]
pub struct Store {
    data_dir: PathBuf,
    dir: PathBuf,
    /// Opened to read ([`Self::open_existing`]): nothing in the store is
    /// changed by a listing.
    read_only: bool,
}

impl Store {
    /// The store of `data_dir`, created owner-only if missing.
    ///
    /// # Errors
    ///
    /// The folder cannot be made or made private.
    pub fn open(data_dir: &Path) -> Result<Self, BackupError> {
        let connector = crate::daemon::connector_dir(data_dir);
        let dir = files_dir(&connector);
        for d in [&connector, &connector.join("config-backups"), &dir] {
            batonly_relay_client::device_dir::private_dir(d).map_err(|e| io("folder", d, &e))?;
        }
        let store = Self {
            data_dir: data_dir.to_owned(),
            dir,
            read_only: false,
        };
        store.sweep();
        Ok(store)
    }

    /// The store of `data_dir` if it exists, created nowhere (for reading:
    /// `config list` and `diff` change nothing).
    ///
    /// # Errors
    ///
    /// The folder exists but cannot be read.
    pub fn open_existing(data_dir: &Path) -> Result<Option<Self>, BackupError> {
        let dir = files_dir(&crate::daemon::connector_dir(data_dir));
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => Ok(Some(Self {
                data_dir: data_dir.to_owned(),
                dir,
                read_only: true,
            })),
            Ok(_) => Err(io("folder", &dir, &"is not a folder")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("folder", &dir, &e)),
        }
    }

    /// Remove what a crash can leave in the store: temp files, and copies
    /// whose record was never written (they hold tokens and are never
    /// listed). Only those older than a minute, so a write in progress in
    /// another process is left alone. Best effort.
    fn sweep(&self) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let orphan = name
                .strip_suffix(".json")
                .filter(|id| valid_id(id))
                // A copy is an orphan only if it has no record, not even a
                // set-aside one (kept so a damaged first backup is not
                // lost); a failed look counts as having one.
                .is_some_and(|id| {
                    let meta = self.meta_path(id);
                    [meta.clone(), meta.with_extension("bad")]
                        .iter()
                        .all(|m| matches!(m.try_exists(), Ok(false)))
                });
            if (orphan || name.ends_with(".batonly-tmp")) && older_than_a_minute(&entry.path()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Back up `path` before Batonly writes it, for `reason`. `None`: the
    /// file is exactly what Batonly last wrote, so nothing new to keep.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or the backup cannot be written.
    pub fn take(&self, path: &Path, reason: &str) -> Result<Option<Backup>, BackupError> {
        self.take_inner(path, reason, false, None)
    }

    /// [`Self::take`], keeping a copy even of a file that is exactly what
    /// Batonly last wrote: for a write that must be undoable from this very
    /// copy (#1516, removing OpenClaw's setup defaults).
    ///
    /// # Errors
    ///
    /// The file cannot be read, or the backup cannot be written.
    pub fn take_always(&self, path: &Path, reason: &str) -> Result<Backup, BackupError> {
        self.take_inner(path, reason, true, None)?
            .ok_or_else(|| BackupError::Io("no backup taken".into()))
    }

    /// Where backup `b` keeps its copy; `None` when the file did not exist
    /// then.
    #[must_use]
    pub fn copy_of(&self, b: &Backup) -> Option<PathBuf> {
        b.before.as_ref().map(|_| self.copy_path(&b.id))
    }

    /// [`Self::take`]; with `always`, a copy is kept even of a file that is
    /// what Batonly last wrote (an undo must be undoable: no backup holds
    /// Batonly's own writes). The backup `protect` is never pruned by it
    /// (the one an undo is about to put back).
    fn take_inner(
        &self,
        path: &Path,
        reason: &str,
        always: bool,
        protect: Option<&str>,
    ) -> Result<Option<Backup>, BackupError> {
        let bytes = read_opt(&resolved(path))?;
        let before = bytes.as_deref().map(sha_hex);
        let earlier = self.list_for(path)?;
        if !always
            && let Some(last) = earlier.last()
            && last.after.is_some()
            && last.after == before
        {
            return Ok(None);
        }
        let b = Backup {
            id: new_id(),
            path: path.to_owned(),
            taken_ms: now_ms(),
            reason: reason.to_owned(),
            before,
            after: None,
            first: earlier.is_empty(),
        };
        if let Some(bytes) = &bytes {
            write_via_temp(&self.copy_path(&b.id), bytes, None)?;
        }
        self.write_meta(&b)?;
        self.prune(path, protect)?;
        Ok(Some(b))
    }

    /// Record the file as Batonly left it after the write `b` was taken for.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or the record cannot be written.
    pub fn written(&self, b: &Backup) -> Result<(), BackupError> {
        let mut b = b.clone();
        b.after = read_opt(&resolved(&b.path))?.as_deref().map(sha_hex);
        self.write_meta(&b)
    }

    /// Record the file as Batonly left it after a write that needed no new
    /// backup: the newest backup of `path` now ends at this state.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or the record cannot be written.
    pub fn rewritten(&self, path: &Path) -> Result<(), BackupError> {
        match self.list_for(path)?.pop() {
            Some(b) => self.written(&b),
            None => Ok(()),
        }
    }

    /// Every backup, oldest first.
    ///
    /// # Errors
    ///
    /// The folder cannot be read.
    pub fn list(&self) -> Result<Vec<Backup>, BackupError> {
        let rd = std::fs::read_dir(&self.dir).map_err(|e| io("read", &self.dir, &e))?;
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| io("read", &self.dir, &e))?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".meta.json")) else {
                continue;
            };
            if valid_id(id) {
                match self.get(id) {
                    Ok(b) => out.push(b),
                    // Pruned since the folder was read.
                    Err(BackupError::NoSuch(_)) => {}
                    // One bad record must not stop every config write
                    // (backups are fail-closed). A record that will never
                    // parse is set aside once by the connector (its copy is
                    // kept); a read that failed (busy, no access) only
                    // skips the record this time.
                    Err(BackupError::BadRecord(why)) if !self.read_only => {
                        let meta = self.meta_path(id);
                        let bad = meta.with_extension("bad");
                        match std::fs::rename(&meta, &bad) {
                            Ok(()) => batonly_core::elog!(
                                "batonly-connector: warning: config backup {id} set aside: {why}. Its record is now {id}.meta.bad; its copy {id}.json is kept in the folder"
                            ),
                            Err(e) => batonly_core::elog!(
                                "batonly-connector: warning: config backup {id} skipped ({why}); it could not be set aside: {e}"
                            ),
                        }
                    }
                    Err(e) => batonly_core::elog!(
                        "batonly-connector: warning: config backup {id} skipped this time: {e}"
                    ),
                }
            }
        }
        out.sort_by(|a, b| (a.taken_ms, &a.id).cmp(&(b.taken_ms, &b.id)));
        Ok(out)
    }

    fn list_for(&self, path: &Path) -> Result<Vec<Backup>, BackupError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|b| b.path == path)
            .collect())
    }

    /// The backup `id`.
    ///
    /// # Errors
    ///
    /// There is no such backup, or its record cannot be read.
    pub fn get(&self, id: &str) -> Result<Backup, BackupError> {
        if !valid_id(id) {
            return Err(BackupError::NoSuch(id.to_owned()));
        }
        let p = self.meta_path(id);
        let bytes = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(BackupError::NoSuch(id.to_owned()));
            }
            Err(e) => return Err(io("read", &p, &e)),
        };
        let bad =
            |why: &dyn fmt::Display| BackupError::BadRecord(format!("{}: {why}", p.display()));
        let b: Backup = serde_json::from_slice(&bytes).map_err(|e| bad(&e))?;
        if b.id != id {
            return Err(bad(&"names another backup"));
        }
        Ok(b)
    }

    /// What changed in the file since backup `id`.
    ///
    /// # Errors
    ///
    /// No such backup, or either side cannot be read as JSON5.
    pub fn diff(&self, id: &str) -> Result<Vec<Change>, BackupError> {
        let b = self.get(id)?;
        let was = self.backup_value(&b)?;
        let now = parse_opt(&b.path, read_opt(&resolved(&b.path))?.as_deref())?;
        Ok(changes(&was, &now))
    }

    /// Put backup `id` back in place, after backing up the file as it is
    /// (returned, so the undo can be undone).
    ///
    /// # Errors
    ///
    /// The connector is running; the file changed since Batonly's last write
    /// and `force` is not set; or a read or write failed.
    pub fn undo(&self, id: &str, force: bool) -> Result<Backup, BackupError> {
        let b = self.get(id)?;
        // Held, not probed, until the file is back: a connector starting
        // meanwhile stops as already running instead of writing first.
        let _lock = self.connector_lock()?;
        let target = resolved(&b.path);
        let current = read_opt(&target)?;
        let last_after = self.list_for(&b.path)?.pop().and_then(|l| l.after);
        if !force && last_after != current.as_deref().map(sha_hex) {
            return Err(BackupError::ChangedSince(b.path.display().to_string()));
        }
        // Read before the backup below, which may prune older ones.
        let restore = match &b.before {
            Some(_) => {
                let p = self.copy_path(&b.id);
                Some(std::fs::read(&p).map_err(|e| io("read", &p, &e))?)
            }
            None => None,
        };
        let saved = self
            .take_inner(&b.path, &format!("before undo to {id}"), true, Some(id))?
            .ok_or_else(|| BackupError::Io("no backup taken before the undo".into()))?;
        if let Some(bytes) = restore {
            replace_file(&target, &bytes)?;
        } else {
            // What `replace_file` does on the other branch.
            sweep_temps_of(&target);
            match std::fs::remove_file(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io("remove", &target, &e)),
            }
        }
        self.written(&saved)?;
        Ok(saved)
    }

    /// The connector's lock on this data folder, held until the guard is
    /// dropped: while it is held no connector starts here, so nothing else
    /// of Batonly's writes the config meanwhile.
    ///
    /// # Errors
    ///
    /// [`BackupError::Running`] when a connector holds it; `Io` when the
    /// lock file can't be opened.
    pub fn connector_lock(
        &self,
    ) -> Result<batonly_relay_client::device_dir::LockGuard, BackupError> {
        let lock_path =
            batonly_relay_client::device_dir::DataDir::new(&self.data_dir).daemon_lock_path();
        batonly_relay_client::device_dir::lock_file(&lock_path)
            .map_err(|e| io("lock", &lock_path, &e))?
            .ok_or(BackupError::Running)
    }

    /// The newest backup of `path`, if any.
    ///
    /// # Errors
    ///
    /// The folder cannot be read.
    pub fn newest(&self, path: &Path) -> Result<Option<Backup>, BackupError> {
        Ok(self.list_for(path)?.pop())
    }

    fn backup_value(&self, b: &Backup) -> Result<Value, BackupError> {
        if b.before.is_none() {
            return Ok(Value::Null);
        }
        let p = self.copy_path(&b.id);
        let bytes = std::fs::read(&p).map_err(|e| io("read", &p, &e))?;
        parse_opt(&p, Some(&bytes))
    }

    /// The first backup among `all` (one file's, oldest first): the one
    /// recorded as first, else (its record set aside) the oldest.
    fn first_of(all: &[Backup]) -> Option<&Backup> {
        all.iter().find(|b| b.first).or_else(|| all.first())
    }

    /// The first backup of `path`, as B had the file before Batonly.
    ///
    /// # Errors
    ///
    /// The folder cannot be read.
    pub fn first(&self, path: &Path) -> Result<Option<Backup>, BackupError> {
        Ok(Self::first_of(&self.list_for(path)?).cloned())
    }

    /// Keep the first backup of `path`, the newest [`KEEP`] and `protect`.
    fn prune(&self, path: &Path, protect: Option<&str>) -> Result<(), BackupError> {
        let all = self.list_for(path)?;
        if all.len() <= KEEP + 1 {
            return Ok(());
        }
        // The first is kept apart from the newest: a clock set back can sort
        // it last, and it must not take one of their places.
        let first = Self::first_of(&all).map(|b| b.id.clone());
        let rest: Vec<&Backup> = all
            .iter()
            .filter(|b| Some(&b.id) != first.as_ref())
            .collect();
        for b in rest[..rest.len().saturating_sub(KEEP)]
            .iter()
            .filter(|b| Some(b.id.as_str()) != protect)
        {
            // The record first: a crash between the two leaves a copy
            // without a record, which the sweep removes, never a record
            // without its copy.
            for p in [self.meta_path(&b.id), self.copy_path(&b.id)] {
                match std::fs::remove_file(&p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io("remove", &p, &e)),
                }
            }
        }
        Ok(())
    }

    fn copy_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.meta.json"))
    }

    fn write_meta(&self, b: &Backup) -> Result<(), BackupError> {
        let bytes = serde_json::to_vec_pretty(b).map_err(|e| BackupError::Io(e.to_string()))?;
        write_via_temp(&self.meta_path(&b.id), &bytes, None)
    }
}

/// Where whole-file backups live: their own folder under
/// `connector/config-backups/`, so other kinds of backup record there
/// (`connector.toml` changes, ui-contract § 5.5) are never read, set aside
/// or swept as this store's.
fn files_dir(connector: &Path) -> PathBuf {
    connector.join("config-backups").join("files")
}

/// `path` with its symlinks followed, when it exists: an undo replaces the
/// file a dotfile manager's link points to, not the link.
pub(crate) fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Replace `path` with `bytes` atomically, keeping its permissions. On
/// Windows only the read-only flag is kept: the file gets its folder's
/// inherited access list (docs/dev/connector.md says so).
fn replace_file(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    sweep_temps_of(path);
    let perms = std::fs::metadata(path).ok().map(|m| m.permissions());
    #[cfg(windows)]
    {
        // Windows will not rename over a read-only file: clear the flag,
        // replace, and set it again on the new file.
        if let Some(p) = perms.as_ref().filter(|p| p.readonly()) {
            let mut writable = p.clone();
            #[allow(clippy::permissions_set_readonly_false)] // Windows: the flag only
            writable.set_readonly(false);
            std::fs::set_permissions(path, writable).map_err(|e| io("write", path, &e))?;
            let written = write_via_temp(path, bytes, None);
            if let Err(e) = std::fs::set_permissions(path, p.clone()) {
                let state = if written.is_ok() {
                    "was restored"
                } else {
                    "was not restored"
                };
                batonly_core::elog!(
                    "batonly-connector: warning: {} {state} and could not be made read-only again: {e}",
                    path.display()
                );
            }
            return written;
        }
    }
    write_via_temp(path, bytes, perms)
}

/// Remove temp files an earlier undo of `path` left next to it when it
/// crashed (`.<name>.<id>.batonly-tmp`: they hold the file's contents).
/// Only Batonly's own names, only those older than a minute. Best effort.
fn sweep_temps_of(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let Ok(rd) = std::fs::read_dir(if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    }) else {
        return;
    };
    let prefix = format!(".{name}.");
    for entry in rd.flatten() {
        let n = entry.file_name();
        let ours = n
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix))
            .and_then(|r| r.strip_suffix(".batonly-tmp"))
            .is_some_and(valid_id);
        if ours && older_than_a_minute(&entry.path()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn older_than_a_minute(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > std::time::Duration::from_secs(60))
}

/// Write `bytes` to a new owner-only temp file next to `path` (or with
/// `perms`), sync it, and rename it over `path`.
pub(crate) fn write_via_temp(
    path: &Path,
    bytes: &[u8],
    perms: Option<std::fs::Permissions>,
) -> Result<(), BackupError> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.batonly-tmp", new_id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let written = o.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()?;
        match perms {
            Some(p) => f.set_permissions(p),
            None => Ok(()),
        }
    });
    let renamed = written.and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = renamed {
        let _ = std::fs::remove_file(&tmp);
        return Err(io("write", path, &e));
    }
    Ok(())
}

/// The changes `patch` would make to `current`, applied as `openclaw config
/// patch` does: objects merge, `null` removes, anything else (and each of
/// `replace_paths`, dotted) is set whole.
#[must_use]
pub fn preview(current: &Value, patch: &Value, replace_paths: &[String]) -> Vec<Change> {
    let mut after = current.clone();
    merge_patch(&mut after, patch, "", replace_paths);
    changes(current, &after)
}

fn merge_patch(target: &mut Value, patch: &Value, at: &str, replace: &[String]) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) if !replace.iter().any(|r| r == at) => {
            for (k, v) in p {
                let sub = join(at, k);
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v, &sub, replace);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// How `now` differs from `was`, by dotted path; objects are compared key
/// by key, anything else whole.
#[must_use]
pub fn changes(was: &Value, now: &Value) -> Vec<Change> {
    let mut out = Vec::new();
    walk(was, now, "", false, &mut out);
    out
}

/// `secret`: a key on the way here names a secret, so nothing below is shown.
fn walk(was: &Value, now: &Value, at: &str, secret: bool, out: &mut Vec<Change>) {
    let show = |v: &Value| show(secret || secret_key(last_key(at)), v);
    match (was, now) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                let p = join(at, k);
                let below = secret || secret_key(k);
                match b.get(k) {
                    Some(w) => walk(v, w, &p, below, out),
                    None => out.push(Change::Removed {
                        was: self::show(below, v),
                        path: p,
                    }),
                }
            }
            for (k, w) in b {
                if !a.contains_key(k) {
                    let p = join(at, k);
                    out.push(Change::Added {
                        now: self::show(secret || secret_key(k), w),
                        path: p,
                    });
                }
            }
        }
        (Value::Null, Value::Null) => {}
        (Value::Null, w) => out.push(Change::Added {
            path: root(at),
            now: show(w),
        }),
        (v, Value::Null) => out.push(Change::Removed {
            path: root(at),
            was: show(v),
        }),
        (v, w) if v != w => out.push(Change::Changed {
            path: root(at),
            was: show(v),
            now: show(w),
        }),
        _ => {}
    }
}

fn last_key(path: &str) -> &str {
    path.rsplit('.').next().unwrap_or(path)
}

fn root(at: &str) -> String {
    if at.is_empty() {
        "(file)".to_owned()
    } else {
        at.to_owned()
    }
}

fn join(at: &str, k: &str) -> String {
    if at.is_empty() {
        k.to_owned()
    } else {
        format!("{at}.{k}")
    }
}

/// Whether a key names a secret: its value is never shown. Also the
/// control socket's config reads' test of a key name (`daemon::config_ops`).
pub(crate) fn secret_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    // Token counts, not tokens: a key Batonly writes (`maxTokens`).
    if ["maxtokens", "max_tokens", "contexttokens", "context_tokens"].contains(&k.as_str()) {
        return false;
    }
    [
        "token",
        "secret",
        "pass",
        "pwd",
        "apikey",
        "api_key",
        "credential",
        "auth",
        "bearer",
        "cookie",
        "private",
        "signature",
        "dsn",
        "webhook",
        "jwt",
        "seed",
        "mnemonic",
    ]
    .iter()
    .any(|s| k.contains(s))
        || k == "key"
        || k.ends_with("key") && !k.ends_with("sessionkey")
}

const HIDDEN: &str = "<hidden>";

/// `v` as compact JSON for a line of the diff, with secrets hidden;
/// `secret`: all of it.
fn show(secret: bool, v: &Value) -> String {
    if secret {
        return HIDDEN.to_owned();
    }
    let s = hide(v).to_string();
    if s.chars().count() > 200 {
        let cut: String = s.chars().take(200).collect();
        format!("{cut}...")
    } else {
        s
    }
}

fn hide(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| {
                    let x = if secret_key(k) {
                        Value::String(HIDDEN.to_owned())
                    } else {
                        hide(x)
                    };
                    (k.clone(), x)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(
            a.iter()
                .enumerate()
                .map(|(i, x)| {
                    let after_flag = i > 0 && a[i - 1].as_str().is_some_and(secret_flag);
                    if after_flag {
                        Value::String(HIDDEN.to_owned())
                    } else {
                        hide(x)
                    }
                })
                .collect(),
        ),
        Value::String(s) if secret_value(s) => Value::String(HIDDEN.to_owned()),
        other => other.clone(),
    }
}

/// A string that holds a secret whatever its key: a URL with user
/// information or a secret-named parameter (query or fragment), an
/// `Authorization` value (`Bearer`, `Basic`, `token ...`), a `NAME=value`
/// or `Name: value` pair or a `--name=value` flag with a secret name, or a
/// command line with a secret-named flag. Over-hiding is the safe side.
/// Also used by the control socket's config reads (`daemon::config_ops`).
pub(crate) fn secret_value(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    // Any `@` after any `://`: user information, however the rest looks.
    let userinfo = lower.match_indices("://").any(|(i, _)| {
        lower[i + 3..]
            .split_whitespace()
            .next()
            .is_some_and(|w| w.contains('@'))
    });
    let params = s.split_once(['?', '#']).is_some_and(|(_, rest)| {
        rest.split(['&', ';', '#', '?'])
            .any(|kv| secret_key(kv.split('=').next().unwrap_or(kv)))
    });
    let words: Vec<&str> = s.split_whitespace().collect();
    let flag_then_value = words.windows(2).any(|w| secret_flag(w[0]));
    // An authorization scheme followed by its value, punctuation around
    // the scheme word ignored (`(Bearer x)`, `X-Custom:Bearer x`).
    let auth = words.iter().zip(words.iter().skip(1)).any(|(w, _)| {
        let w = w
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .rsplit(|c: char| !c.is_ascii_alphanumeric())
            .next()
            .unwrap_or(w);
        ["bearer", "basic", "token"]
            .iter()
            .any(|a| w.eq_ignore_ascii_case(a))
    });
    // The whole text before the first `=` or `:` as a name, too: a label
    // of several words (`Secret phrase: x`, `api key (live) = x`).
    let label = s
        .split_once("://")
        .map_or(s, |(before, _)| before)
        .split_once(['=', ':'])
        .is_some_and(|(name, _)| {
            let squeezed: String = name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            secret_key(&squeezed)
        });
    userinfo || params || label || named_value(s) || flag_then_value || auth
}

/// Whether any `name=` or `name:` in `s` (a `NAME=value` pair, a header,
/// a connection string, JSON or YAML in a string) has a secret name. Two
/// names are tried at each `=` or `:` (`://` is not a pair): the run of
/// letters, digits, `_`, `-` and `.` just before it (quotes, spaces,
/// tabs and backslashes skipped), and the whole label back to the previous
/// separator (`, ; = : & { }` or a newline), squeezed to letters, digits
/// and `_` (`user: bob, secret phrase: x`).
fn named_value(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().any(|(i, &c)| {
        if c != b'=' && c != b':' {
            return false;
        }
        if c == b':' && s[i..].starts_with("://") {
            return false;
        }
        let mut end = i;
        while end > 0 && matches!(b[end - 1], b' ' | b'\t' | b'"' | b'\'' | b'\\') {
            end -= 1;
        }
        let mut start = end;
        while start > 0
            && (b[start - 1].is_ascii_alphanumeric() || matches!(b[start - 1], b'_' | b'-' | b'.'))
        {
            start -= 1;
        }
        if start < end && secret_key(s[start..end].trim_start_matches('-')) {
            return true;
        }
        // The label as a whole, back to the previous separator: several
        // words (`user: bob, secret phrase: x`).
        let from = b[..i]
            .iter()
            .rposition(|c| matches!(c, b',' | b';' | b'\n' | b'=' | b':' | b'&' | b'{' | b'}'))
            .map_or(0, |p| p + 1);
        let squeezed: String = s[from..i]
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        !squeezed.is_empty() && secret_key(&squeezed)
    })
}

/// Whether `s` is a command-line flag naming a secret (`--token`), so the
/// argument after it is one.
fn secret_flag(s: &str) -> bool {
    let s = s.trim();
    s.starts_with('-') && !s.contains('=') && secret_key(s.trim_start_matches('-'))
}

fn read_opt(p: &Path) -> Result<Option<Vec<u8>>, BackupError> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io("read", p, &e)),
    }
}

fn parse_opt(p: &Path, bytes: Option<&[u8]>) -> Result<Value, BackupError> {
    let Some(bytes) = bytes else {
        return Ok(Value::Null);
    };
    let unreadable =
        |e: &dyn fmt::Display| BackupError::Unreadable(p.display().to_string(), e.to_string());
    let text = std::str::from_utf8(bytes).map_err(|e| unreadable(&e))?;
    json5::from_str(text).map_err(|e| unreadable(&e))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
        s
    })
}

fn sha_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The time part of the last id made in this process.
static LAST_ID_MS: std::sync::Mutex<i64> = std::sync::Mutex::new(0);

fn new_id() -> String {
    let mut r = [0u8; 2];
    if getrandom::fill(&mut r).is_err() {
        // Only for uniqueness within one millisecond, not a secret.
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let [.., hi, lo] = n.to_be_bytes();
        r = [hi, lo];
    }
    // Strictly increasing within this process, so ids sort in the order
    // they were made even within one millisecond.
    let ms = {
        let mut last = LAST_ID_MS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *last = (*last + 1).max(now_ms());
        *last
    };
    format!("{ms:013}-{}", hex(&r))
}

/// Ids are made only of digits, lowercase hex and one dash, so an id can
/// never name a path outside the store.
fn valid_id(id: &str) -> bool {
    let mut parts = id.split('-');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(t), Some(r), None)
            if !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit())
                && r.len() == 4 && r.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    )
}

/// One file the connector writes, with its backups: the hook a config
/// writer calls around each write. Each backup and each record is made
/// under one lock, so the store is never changed by two at once; the
/// writes themselves are not serialized here. Two overlapping writes can
/// interleave, which only ever leads to an extra backup or a more cautious
/// `undo` check, never to an edit of B's being dropped.
#[derive(Debug)]
pub struct Watched {
    store: Store,
    file: PathBuf,
    turn: std::sync::Mutex<()>,
}

impl Watched {
    /// Backups of `file` in `data_dir`'s store.
    ///
    /// # Errors
    ///
    /// The store cannot be opened.
    pub fn open(data_dir: &Path, file: &Path) -> Result<Self, BackupError> {
        Ok(Self {
            store: Store::open(data_dir)?,
            file: file.to_owned(),
            turn: std::sync::Mutex::new(()),
        })
    }

    /// Run `write` (Batonly's change to the file, for `reason`) with a
    /// backup before and the result recorded after. No backup, no write.
    ///
    /// # Errors
    ///
    /// The backup could not be taken (nothing was written), or `write`'s.
    pub async fn write<T, E, F>(&self, reason: &str, write: F) -> Result<T, E>
    where
        F: std::future::Future<Output = Result<T, E>>,
        E: From<BackupError>,
    {
        let taken = {
            let _turn = self
                .turn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.store.take(&self.file, reason)?
        };
        let out = write.await;
        let _turn = self
            .turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recorded = match &taken {
            Some(b) => self.store.written(b),
            None => self.store.rewritten(&self.file),
        };
        if let Err(e) = recorded {
            batonly_core::elog!(
                "batonly-connector: warning: could not record Batonly's write to {} for `batonly connector config undo`: {e}",
                self.file.display()
            );
        }
        out
    }
}

#[cfg(test)]
mod tests;
