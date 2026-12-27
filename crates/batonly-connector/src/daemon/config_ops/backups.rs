//! The backups `config.update` and `config.undo` keep of `connector.toml`
//! (#387 PR H2; ui-contract.md § 5.5 and § 5.9 item 3).
//!
//! A backup is the **diff** a write applied, never a copy of the file:
//! `{backup_id, at, changes: [{key, from, to}]}`, where each `key` is one
//! of [`super::WRITABLE`] and `from` and `to` are its values before and
//! after (`null`: not in the file). No backup holds a secret member: only
//! writable keys are written, a value shaped like a secret is never written
//! (`config_secret_refused`), and a change whose old value is shaped like
//! one is refused before a backup is made ([`super::write`]).
//!
//! **Where.** `connector/config-backups/toml/`, one `<backup_id>.json`
//! each. The folder (and `connector/config-backups/`) is made owner-only
//! (0700; on Windows, an owner-only access list) by
//! [`batonly_relay_client::device_dir::private_dir`], which refuses a link;
//! files are written 0600 through a temp file and a rename. A backup that
//! is a link, or not a file, is skipped and never read. The last [`KEEP`]
//! are kept. This is not #393's store (`config_backup`, whole-file copies
//! of B's `openclaw.json` in `config-backups/files/`), which is never read
//! or written here.
//!
//! **Pending, then committed.** A write keeps its backup as
//! `<backup_id>.pending`, which is not listed, renames the new file into
//! place and only then renames the backup to `<backup_id>.json`. What a
//! crash in between leaves is settled at the next start
//! ([`super::write::recover`]).
//!
//! **IDs.** Milliseconds since the epoch, a dash and eight hex digits,
//! made here, and after the newest stored backup's even when the clock was
//! set back since ([`next_id`]): the order of the IDs is the order of the
//! writes. A `backup_id` from a client is only ever compared with the
//! IDs of [`list`]; it is never joined into a path.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How many backups are kept (ui-contract.md § 5.9 item 3).
pub(crate) const KEEP: usize = 10;

/// The most bytes a backup file may have to be read (a write changes at
/// most [`super::WRITABLE`]'s keys; far below this).
const MAX_BYTES: u64 = 256 * 1024;

/// One change a write applied.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Changed {
    /// The dotted key, one of [`super::WRITABLE`].
    pub(crate) key: String,
    /// Its value before the write (`null`: not in the file).
    pub(crate) from: Value,
    /// Its value after the write (`null`: taken out).
    pub(crate) to: Value,
}

/// One backup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Backup {
    /// Its ID (the file's name without `.json`).
    #[serde(rename = "backup_id")]
    pub(crate) id: String,
    /// When the write was made (RFC 3339, UTC).
    pub(crate) at: String,
    /// What the write changed.
    pub(crate) changes: Vec<Changed>,
}

/// `connector/config-backups/toml/` of `data_dir`.
pub(crate) fn dir(data_dir: &Path) -> PathBuf {
    crate::daemon::connector_dir(data_dir)
        .join("config-backups")
        .join("toml")
}

/// Whether `id` has the shape of an ID made here: digits, a dash, eight
/// lowercase hex digits. Only such names are listed.
fn valid_id(id: &str) -> bool {
    match id.split_once('-') {
        Some((t, r)) => {
            !t.is_empty()
                && t.len() <= 20
                && t.bytes().all(|c| c.is_ascii_digit())
                && r.len() == 8
                && r.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        }
        None => false,
    }
}

/// The time part of the last ID made in this process.
static LAST_MS: std::sync::Mutex<i64> = std::sync::Mutex::new(0);

/// A new ID, after every ID made before it in this process.
pub(crate) fn new_id() -> String {
    id_after(0)
}

/// The ID of a new backup of `data_dir`: after every ID made before it in
/// this process and after every backup stored there, listed or pending
/// (read from the files' names, so one that cannot be read counts too).
///
/// # Errors
///
/// The backups' folder exists and cannot be read; the text is for the log.
pub(crate) fn next_id(data_dir: &Path) -> Result<String, String> {
    let d = dir(data_dir);
    let rd = match std::fs::read_dir(&d) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(new_id()),
        Err(e) => return Err(format!("{}: {e}", d.display())),
    };
    let mut newest = 0;
    for entry in rd {
        let name = entry
            .map_err(|e| format!("{}: {e}", d.display()))?
            .file_name();
        if let Some(id) = name
            .to_str()
            .and_then(|n| {
                n.strip_suffix(".json")
                    .or_else(|| n.strip_suffix(".pending"))
            })
            .filter(|id| valid_id(id))
        {
            newest = newest.max(i64::try_from(ms_of(id)).unwrap_or(0));
        }
    }
    Ok(id_after(newest))
}

/// A new ID whose time part is the clock's, or just after `floor` or the
/// last one made here when the clock is not past them.
fn id_after(floor: i64) -> String {
    let mut r = [0u8; 4];
    if getrandom::fill(&mut r).is_err() {
        // Only for uniqueness within one millisecond, not a secret.
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        r = n.to_be_bytes();
    }
    let ms = {
        let mut last = LAST_MS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *last = (*last)
            .max(floor)
            .saturating_add(1)
            .max(batonly_core::types::Timestamp::now().unix_millis());
        *last
    };
    format!("{ms:013}-{:02x}{:02x}{:02x}{:02x}", r[0], r[1], r[2], r[3])
}

/// The ID's time part, for ordering.
fn ms_of(id: &str) -> u128 {
    id.split_once('-')
        .and_then(|(t, _)| t.parse().ok())
        .unwrap_or(0)
}

/// Read `p` if it is a plain file (not a link), at most [`MAX_BYTES`].
fn read_plain(p: &Path) -> std::io::Result<Vec<u8>> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW);
    let f = o.open(p)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() > MAX_BYTES {
        return Err(std::io::Error::other("not a plain file of a backup's size"));
    }
    let mut out = Vec::new();
    f.take(MAX_BYTES).read_to_end(&mut out)?;
    Ok(out)
}

/// Every backup, oldest first. A folder that does not exist is no backup
/// (nothing is created). A file that is not a backup made here (another
/// name, a link, not JSON, another ID inside) is skipped, with a log line.
///
/// # Errors
///
/// The folder is not a folder (a link, say), or cannot be read; the text
/// is for the log.
pub(crate) fn list(data_dir: &Path) -> Result<Vec<Backup>, String> {
    let d = dir(data_dir);
    match std::fs::symlink_metadata(&d) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(format!("{}: not a folder", d.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", d.display())),
    }
    read_all(&d, ".json")
}

/// The backups named `<backup_id><suffix>` in `d`, oldest first.
fn read_all(d: &Path, suffix: &str) -> Result<Vec<Backup>, String> {
    let rd = std::fs::read_dir(d).map_err(|e| format!("{}: {e}", d.display()))?;
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", d.display()))?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_suffix(suffix))
            .filter(|id| valid_id(id))
        else {
            continue;
        };
        // Not a link, not a folder (the open below also refuses a link
        // on Unix).
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            batonly_core::elog!("batonly-connector: config backup {id} skipped: not a plain file");
            continue;
        }
        let b = read_plain(&entry.path())
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice::<Backup>(&bytes).map_err(|e| e.to_string()))
            .and_then(|b| {
                if b.id == id {
                    Ok(b)
                } else {
                    Err("names another backup".to_owned())
                }
            });
        match b {
            Ok(b) => out.push(b),
            Err(why) => batonly_core::elog!("batonly-connector: config backup {id} skipped: {why}"),
        }
    }
    out.sort_by(|a, b| (ms_of(&a.id), &a.id).cmp(&(ms_of(&b.id), &b.id)));
    Ok(out)
}

/// Every backup, listed or pending, oldest first: what was written, a write
/// whose backup is not listed yet included.
///
/// # Errors
///
/// As [`list`].
pub(crate) fn written(data_dir: &Path) -> Result<Vec<Backup>, String> {
    let mut all = list(data_dir)?;
    let d = dir(data_dir);
    if d.is_dir() {
        all.extend(read_all(&d, ".pending")?);
        all.sort_by(|a, b| (ms_of(&a.id), &a.id).cmp(&(ms_of(&b.id), &b.id)));
    }
    Ok(all)
}

/// The backup the client named, found by comparing `id` with the listed
/// IDs (never joined into a path); `None` when no listed backup has it.
///
/// # Errors
///
/// As [`list`].
pub(crate) fn find(data_dir: &Path, id: &str) -> Result<Option<Backup>, String> {
    Ok(list(data_dir)?.into_iter().find(|b| b.id == id))
}

/// The pending backups (writes that were cut off), oldest first; none when
/// the folder is missing or is not a folder. Best effort.
pub(crate) fn pending(data_dir: &Path) -> Vec<Backup> {
    let d = dir(data_dir);
    if !std::fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
        return Vec::new();
    }
    sweep_temps(&d, ".");
    read_all(&d, ".pending").unwrap_or_else(|e| {
        batonly_core::elog!("batonly-connector: config backups: {e}");
        Vec::new()
    })
}

/// Remove the plain files of `folder` named `<prefix><…>.batonly-tmp` where
/// what is between is a name the writer makes: an ID, or (in the backups'
/// folder, `prefix` `.`) an ID with `.json` or `.pending`. Best effort.
pub(crate) fn sweep_temps(folder: &Path, prefix: &str) {
    let Ok(rd) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let ours = name
            .to_str()
            .and_then(|n| n.strip_prefix(prefix))
            .and_then(|n| n.strip_suffix(".batonly-tmp"))
            .is_some_and(|n| {
                let n = n
                    .strip_suffix(".json")
                    .or_else(|| n.strip_suffix(".pending"))
                    .unwrap_or(n);
                valid_id(n)
            });
        if ours
            && entry.file_type().is_ok_and(|t| t.is_file())
            && let Err(e) = std::fs::remove_file(entry.path())
        {
            batonly_core::elog!(
                "batonly-connector: stale temp file {} not removed: {e}",
                entry.path().display()
            );
        }
    }
}

/// Write `b` as a new pending backup (0600, through a temp file and a rename)
/// in the owner-only folder, made if missing. [`commit`] lists it.
///
/// # Errors
///
/// The folder cannot be made private, or the file cannot be written; the
/// text is for the log.
pub(crate) fn save_pending(data_dir: &Path, b: &Backup) -> Result<(), String> {
    if !valid_id(&b.id) {
        return Err(format!("not a backup ID: {}", b.id));
    }
    let connector = crate::daemon::connector_dir(data_dir);
    let d = dir(data_dir);
    for f in [&connector, &connector.join("config-backups"), &d] {
        batonly_relay_client::device_dir::private_dir(f)
            .map_err(|e| format!("{}: {e}", f.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(b).map_err(|e| e.to_string())?;
    let path = d.join(format!("{}.pending", b.id));
    write_new(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write `bytes` to `path` through an owner-only temp file next to it and
/// a rename (`path` must not exist: an ID is new).
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.batonly-tmp"));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let written = o.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    let renamed = written.and_then(|()| std::fs::rename(&tmp, path));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    renamed
}

/// List pending backup `id`: its write is in place.
///
/// # Errors
///
/// It cannot be renamed; the text is for the log.
pub(crate) fn commit(data_dir: &Path, id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err(format!("not a backup ID: {id}"));
    }
    let d = dir(data_dir);
    std::fs::rename(
        d.join(format!("{id}.pending")),
        d.join(format!("{id}.json")),
    )
    .map_err(|e| format!("{}: {e}", d.display()))
}

/// Take pending backup `id` out (its write failed). Best effort.
pub(crate) fn remove_pending(data_dir: &Path, id: &str) {
    if valid_id(id) {
        let _ = std::fs::remove_file(dir(data_dir).join(format!("{id}.pending")));
    }
}

/// Keep the newest [`KEEP`] backups and remove the others. Best effort: a
/// file that cannot be removed is logged.
pub(crate) fn prune(data_dir: &Path) {
    let all = match list(data_dir) {
        Ok(all) => all,
        Err(e) => {
            batonly_core::elog!("batonly-connector: config backups not pruned: {e}");
            return;
        }
    };
    let d = dir(data_dir);
    for b in &all[..all.len().saturating_sub(KEEP)] {
        let p = d.join(format!("{}.json", b.id));
        if let Err(e) = std::fs::remove_file(&p) {
            batonly_core::elog!("batonly-connector: config backup {} not removed: {e}", b.id);
        }
    }
}
