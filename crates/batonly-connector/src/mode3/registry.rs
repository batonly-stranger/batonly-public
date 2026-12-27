//! How the wrapper and `tunnel attach` find a live attempt (§ 7.3).
//!
//! Both run as their own processes (the runtime starts the wrapper; the
//! master's `ProxyCommand` starts `tunnel attach`), so they look the attempt
//! up by name through [`AttemptLookup`]. The tunnel record (#22's record PR)
//! will answer from the connector's database, including OpenClaw's "the
//! current attempt of a slot" rule; until then [`FileRegistry`] keeps one
//! `0600` JSON file per live attempt in a `0700` directory under the data
//! directory, published and withdrawn by the connector.
//!
//! A record is data, not authority: it names no program, and the wrapper
//! and `tunnel attach` validate every path in it ([`super::trust`]).
//!
//! **OpenClaw's slot binding** (§ 7.2, § 7.3). OpenClaw runs every Mode 3
//! attempt in one of a fixed pool of slot agents (`rh-slot-<k>`,
//! [`crate::runtime::openclaw::slots`]), and its wrapper call names only the
//! attempt (the `-F` file's `HostName`). So the connector also keeps one
//! [`SlotRecord`] per slot in use, `<dir>/slots/<slot>.json` (`0600`, same
//! trust rules as the attempt records), and
//! [`AttemptLookup::check_openclaw_slot`] serves an OpenClaw call only while
//! exactly one record names the attempt and is [`SlotRecordState::Bound`].
//! [`REQUIRE_SLOT_BINDING`] is on: a lookup that doesn't implement the check
//! refuses every OpenClaw call. Hermes callers are bound by their shims
//! (`BATONLY_MODE3_ATTEMPT`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{AttemptName, CallLimits, Mode3Runtime};

/// The name of the attempt's `ControlPath` in its socket directory.
pub const CONTROL_SOCKET: &str = "ctl";
/// The name of the attempt's attach socket in its socket directory.
pub const ATTACH_SOCKET: &str = "att";

/// A running attempt, as the wrapper and `tunnel attach` need it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAttempt {
    /// The attempt.
    pub attempt: AttemptName,
    /// Its runtime, which fixes the call shape the wrapper accepts.
    pub runtime: Mode3Runtime,
    /// The attempt's private key (`<data>/mode3/<task_id>/…`, `0600`).
    pub key_path: PathBuf,
    /// The attempt's one-line `known_hosts`.
    pub known_hosts_path: PathBuf,
    /// The short socket directory, `/tmp/bt-<8>/` ([`super::sockdir`]).
    pub socket_dir: PathBuf,
    /// The per-call limits (§ 7.7).
    pub limits: CallLimits,
    /// Hermes: the attempt's home (`<data>/mode3/<task>/hermes/`), the only
    /// place `scp`'s local operands may be. `None` refuses every `scp`.
    #[serde(default)]
    pub local_root: Option<PathBuf>,
}

impl LiveAttempt {
    /// The master's `ControlPath`.
    #[must_use]
    pub fn control_path(&self) -> PathBuf {
        self.socket_dir.join(CONTROL_SOCKET)
    }

    /// The attach socket `tunnel attach` connects to.
    #[must_use]
    pub fn attach_socket(&self) -> PathBuf {
        self.socket_dir.join(ATTACH_SOCKET)
    }
}

/// Looks up a live attempt by name.
///
/// An implementation returns `Some` only while the attempt is `running`
/// (§ 7.3) and, for OpenClaw, while it is the current attempt of its slot.
/// Anything else (unknown, torn down, a stale slot) is `None`, and the call
/// fails.
pub trait AttemptLookup {
    /// The live attempt named `attempt`, if any.
    ///
    /// # Errors
    ///
    /// The lookup itself failed; the caller fails closed.
    fn live(&self, attempt: &AttemptName) -> io::Result<Option<LiveAttempt>>;

    /// OpenClaw: whether `attempt` is the current attempt of its slot.
    /// The default refuses while [`REQUIRE_SLOT_BINDING`] is on;
    /// [`FileRegistry`] answers from its [`SlotRecord`]s.
    ///
    /// # Errors
    ///
    /// The attempt isn't its slot's current one, or the binding isn't
    /// implemented.
    fn check_openclaw_slot(&self, attempt: &AttemptName) -> io::Result<()> {
        if REQUIRE_SLOT_BINDING {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("no OpenClaw slot binding for attempt {attempt}"),
            ))
        } else {
            Ok(())
        }
    }
}

/// Whether OpenClaw calls need [`AttemptLookup::check_openclaw_slot`].
pub const REQUIRE_SLOT_BINDING: bool = true;

/// The prefix of OpenClaw's Mode 3 slot agents: `rh-slot-<k>`.
pub const SLOT_PREFIX: &str = "rh-slot-";

/// The most slots a pool may have.
pub const MAX_SLOTS: usize = 64;

/// The slot index in a slot name `rh-slot-<k>` (`k` in decimal, no leading
/// zero, below [`MAX_SLOTS`]).
#[must_use]
pub fn slot_index(name: &str) -> Option<usize> {
    let k = name.strip_prefix(SLOT_PREFIX)?;
    let plain =
        !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()) && (k == "0" || !k.starts_with('0'));
    let k: usize = if plain { k.parse().ok()? } else { return None };
    (k < MAX_SLOTS).then_some(k)
}

/// Where a slot is in its life, as the wrapper sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SlotRecordState {
    /// Written ahead of the slot's config write: not served yet.
    Assigning,
    /// The slot runs the attempt: its calls are served.
    Bound,
    /// Being freed: no longer served.
    Freeing,
    /// Its session had not ended when the attempt did: not served, and the
    /// slot isn't reused until the session ends.
    Quarantined,
}

/// One OpenClaw slot in use: which attempt it runs, and the session key
/// (`contextId`) of that attempt, so that a restarted connector can still
/// check whether the session ended (§ 7.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotRecord {
    /// The slot, `rh-slot-<k>`.
    pub slot: String,
    /// The attempt it runs.
    pub attempt: AttemptName,
    /// The attempt's A2A `contextId` (fresh per attempt).
    pub context_id: String,
    /// Where it is.
    pub state: SlotRecordState,
    /// A turn was (or was about to be) submitted on this attempt: a
    /// missing session then doesn't mean the session ended (§ 7.6).
    #[serde(default)]
    pub turn_submitted: bool,
    /// The attempt's session was deleted from OpenClaw and seen gone, so
    /// OpenClaw's restart recovery can't resume it.
    #[serde(default)]
    pub session_deleted: bool,
}

/// The interim file-based [`AttemptLookup`]: `<dir>/<attempt>.json`.
#[derive(Debug, Clone)]
pub struct FileRegistry {
    dir: PathBuf,
}

impl FileRegistry {
    /// The registry in `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The registry under a data directory: `<data>/connector/mode3-attempts`.
    #[must_use]
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join("connector").join("mode3-attempts"))
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn file(&self, attempt: &AttemptName) -> PathBuf {
        self.dir.join(format!("{attempt}.json"))
    }

    /// The directory of [`SlotRecord`]s, `<dir>/slots` (an attempt name
    /// never ends in `.json` without one, so it can't collide).
    #[must_use]
    pub fn slots_dir(&self) -> PathBuf {
        self.dir.join("slots")
    }

    fn slot_file(&self, slot: &str) -> io::Result<PathBuf> {
        if slot_index(slot).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a slot name: {slot:?}"),
            ));
        }
        Ok(self.slots_dir().join(format!("{slot}.json")))
    }

    /// Records `rec` (atomically, `0600`), replacing the slot's record.
    ///
    /// # Errors
    ///
    /// A bad slot name, or the directory or file can't be written.
    pub fn write_slot(&self, rec: &SlotRecord) -> io::Result<()> {
        let path = self.slot_file(&rec.slot)?;
        ensure_private_dir(&self.dir)?;
        let dir = self.slots_dir();
        ensure_private_dir(&dir)?;
        let json = serde_json::to_vec_pretty(rec).map_err(io::Error::other)?;
        let tmp = dir.join(format!(".{}.tmp", rec.slot));
        let _ = fs::remove_file(&tmp);
        write_private(&tmp, &json)?;
        fs::rename(&tmp, path)
    }

    /// Removes the slot's record: from now on the slot runs no attempt.
    ///
    /// # Errors
    ///
    /// A bad slot name, or the file exists and can't be removed.
    pub fn remove_slot(&self, slot: &str) -> io::Result<()> {
        match fs::remove_file(self.slot_file(slot)?) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    /// Every slot record, checked as [`AttemptLookup::live`] checks an
    /// attempt record (owner, mode, the chain of directories), each named
    /// after its slot. No directory is no records.
    ///
    /// # Errors
    ///
    /// A record fails a check or doesn't parse: the caller fails closed.
    pub fn slot_records(&self) -> io::Result<Vec<SlotRecord>> {
        let dir = self.slots_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for e in entries {
            let e = e?;
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a slot record name is not UTF-8",
                ));
            };
            // An interrupted write's temporary file.
            if name.starts_with('.')
                && Path::new(name)
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("tmp"))
            {
                continue;
            }
            let path = e.path();
            let meta = fs::symlink_metadata(&path)?;
            check_private(&dir, &meta, &path)?;
            #[cfg(unix)]
            super::trust::check_chain(&path)?;
            let rec: SlotRecord = serde_json::from_slice(&fs::read(&path)?)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if name != format!("{}.json", rec.slot) || slot_index(&rec.slot).is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("slot record {name} names another slot"),
                ));
            }
            out.push(rec);
        }
        out.sort_by(|a, b| a.slot.cmp(&b.slot));
        Ok(out)
    }

    /// Records `live` as running (atomically, `0600`).
    ///
    /// # Errors
    ///
    /// The directory or file can't be written.
    pub fn publish(&self, live: &LiveAttempt) -> io::Result<()> {
        ensure_private_dir(&self.dir)?;
        let json = serde_json::to_vec_pretty(live).map_err(io::Error::other)?;
        let tmp = self.dir.join(format!(".{}.tmp", live.attempt));
        let _ = fs::remove_file(&tmp);
        write_private(&tmp, &json)?;
        fs::rename(&tmp, self.file(&live.attempt))
    }

    /// Removes the attempt: from now on it isn't live.
    ///
    /// # Errors
    ///
    /// The file exists and can't be removed.
    pub fn withdraw(&self, attempt: &AttemptName) -> io::Result<()> {
        match fs::remove_file(self.file(attempt)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
}

impl AttemptLookup for FileRegistry {
    fn live(&self, attempt: &AttemptName) -> io::Result<Option<LiveAttempt>> {
        let path = self.file(attempt);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        check_private(&self.dir, &meta, &path)?;
        #[cfg(unix)]
        super::trust::check_chain(&path)?;
        let bytes = fs::read(&path)?;
        let live: LiveAttempt = serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if &live.attempt != attempt {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "attempt record names another attempt",
            ));
        }
        Ok(Some(live))
    }

    fn check_openclaw_slot(&self, attempt: &AttemptName) -> io::Result<()> {
        let recs = self.slot_records()?;
        let mine: Vec<&SlotRecord> = recs.iter().filter(|r| &r.attempt == attempt).collect();
        match mine.as_slice() {
            [r] if r.state == SlotRecordState::Bound => Ok(()),
            [r] => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "attempt {attempt} is not the current attempt of {} ({:?})",
                    r.slot, r.state
                ),
            )),
            [] => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("attempt {attempt} is not the current attempt of any OpenClaw slot"),
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("attempt {attempt} is named by more than one OpenClaw slot"),
            )),
        }
    }
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)
}

/// The record must be a regular file owned by this user and writable only by
/// it, in a directory that is the same.
#[cfg(unix)]
fn check_private(dir: &Path, meta: &fs::Metadata, path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let uid = rustix::process::geteuid().as_raw();
    let dmeta = fs::symlink_metadata(dir)?;
    let ok = meta.file_type().is_file()
        && meta.uid() == uid
        && meta.mode() & 0o022 == 0
        && dmeta.is_dir()
        && dmeta.uid() == uid
        && dmeta.mode().trailing_zeros() >= 6;
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unsafe attempt record {}", path.display()),
        ))
    }
}

#[cfg(not(unix))]
fn check_private(_dir: &Path, meta: &fs::Metadata, path: &Path) -> io::Result<()> {
    if meta.file_type().is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unsafe attempt record {}", path.display()),
        ))
    }
}

/// An in-memory [`AttemptLookup`] for tests. Every OpenClaw attempt it
/// holds counts as its slot's current one; the slot binding itself is
/// [`FileRegistry`]'s.
#[derive(Debug, Default, Clone)]
pub struct MemoryRegistry(pub Vec<LiveAttempt>);

impl AttemptLookup for MemoryRegistry {
    fn live(&self, attempt: &AttemptName) -> io::Result<Option<LiveAttempt>> {
        Ok(self.0.iter().find(|l| &l.attempt == attempt).cloned())
    }

    fn check_openclaw_slot(&self, attempt: &AttemptName) -> io::Result<()> {
        if self.0.iter().any(|l| &l.attempt == attempt) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("no OpenClaw slot binding for attempt {attempt}"),
            ))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample(attempt: &str) -> LiveAttempt {
        LiveAttempt {
            attempt: AttemptName::new(attempt).unwrap(),
            runtime: Mode3Runtime::Hermes,
            key_path: "/d/mode3/t/id_ed25519".into(),
            known_hosts_path: "/d/mode3/t/known_hosts".into(),
            socket_dir: "/tmp/bt-abcdefgh".into(),
            limits: CallLimits::DEFAULT,
            local_root: None,
        }
    }

    #[test]
    fn publish_lookup_withdraw() {
        let d = tempfile::tempdir().unwrap();
        let reg = FileRegistry::in_data_dir(d.path());
        let a = AttemptName::new("abc").unwrap();
        assert_eq!(reg.live(&a).unwrap(), None);
        let live = sample("abc");
        reg.publish(&live).unwrap();
        reg.publish(&live).unwrap();
        assert_eq!(reg.live(&a).unwrap(), Some(live.clone()));
        assert_eq!(live.control_path(), Path::new("/tmp/bt-abcdefgh/ctl"));
        assert_eq!(live.attach_socket(), Path::new("/tmp/bt-abcdefgh/att"));
        assert_eq!(reg.live(&AttemptName::new("other").unwrap()).unwrap(), None);
        reg.withdraw(&a).unwrap();
        reg.withdraw(&a).unwrap();
        assert_eq!(reg.live(&a).unwrap(), None);
    }

    #[test]
    fn a_record_for_another_attempt_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let reg = FileRegistry::new(d.path().join("r"));
        reg.publish(&sample("abc")).unwrap();
        fs::copy(reg.dir().join("abc.json"), reg.dir().join("xyz.json")).unwrap();
        assert!(reg.live(&AttemptName::new("xyz").unwrap()).is_err());
    }

    fn slot(slot: &str, attempt: &str, state: SlotRecordState) -> SlotRecord {
        SlotRecord {
            slot: slot.into(),
            attempt: AttemptName::new(attempt).unwrap(),
            context_id: format!("ctx-{attempt}"),
            state,
            turn_submitted: false,
            session_deleted: false,
        }
    }

    #[test]
    fn slot_names() {
        assert_eq!(slot_index("rh-slot-0"), Some(0));
        assert_eq!(slot_index("rh-slot-12"), Some(12));
        for bad in [
            "rh-slot-",
            "rh-slot-01",
            "rh-slot-a",
            "rh-slot--1",
            "rh-slot-64",
            "RH-slot-0",
            "rh-slot-0 ",
            "x",
        ] {
            assert_eq!(slot_index(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_slot_binding_serves_only_a_bound_slot_s_current_attempt() {
        let d = tempfile::tempdir().unwrap();
        let reg = FileRegistry::in_data_dir(d.path());
        let a = AttemptName::new("a1").unwrap();
        let b = AttemptName::new("b2").unwrap();
        // No records at all.
        assert!(reg.check_openclaw_slot(&a).is_err());
        assert_eq!(reg.slot_records().unwrap(), Vec::new());
        // Written ahead: not served yet.
        reg.write_slot(&slot("rh-slot-0", "a1", SlotRecordState::Assigning))
            .unwrap();
        assert!(reg.check_openclaw_slot(&a).is_err());
        reg.write_slot(&slot("rh-slot-0", "a1", SlotRecordState::Bound))
            .unwrap();
        reg.check_openclaw_slot(&a).unwrap();
        // Another attempt (stale, or another slot's) is refused.
        assert!(reg.check_openclaw_slot(&b).is_err());
        // The slot moves on to b2: a1 is stale now.
        reg.write_slot(&slot("rh-slot-0", "b2", SlotRecordState::Bound))
            .unwrap();
        assert!(reg.check_openclaw_slot(&a).is_err());
        reg.check_openclaw_slot(&b).unwrap();
        // Freeing or quarantined: no longer served.
        for st in [SlotRecordState::Freeing, SlotRecordState::Quarantined] {
            reg.write_slot(&slot("rh-slot-0", "b2", st)).unwrap();
            assert!(reg.check_openclaw_slot(&b).is_err(), "{st:?}");
        }
        // Two slots naming one attempt: refused.
        reg.write_slot(&slot("rh-slot-0", "b2", SlotRecordState::Bound))
            .unwrap();
        reg.write_slot(&slot("rh-slot-1", "b2", SlotRecordState::Bound))
            .unwrap();
        assert!(reg.check_openclaw_slot(&b).is_err());
        reg.remove_slot("rh-slot-1").unwrap();
        reg.remove_slot("rh-slot-1").unwrap();
        reg.check_openclaw_slot(&b).unwrap();
        assert_eq!(reg.slot_records().unwrap().len(), 1);
        reg.remove_slot("rh-slot-0").unwrap();
        assert!(reg.check_openclaw_slot(&b).is_err());
        // Bad names never reach the disk.
        assert!(
            reg.write_slot(&slot("../x", "b2", SlotRecordState::Bound))
                .is_err()
        );
        assert!(reg.remove_slot("rh-slot-01").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn slot_records_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let reg = FileRegistry::in_data_dir(d.path());
        let a = AttemptName::new("a1").unwrap();
        reg.write_slot(&slot("rh-slot-0", "a1", SlotRecordState::Bound))
            .unwrap();
        let f = reg.slots_dir().join("rh-slot-0.json");
        // Writable by others.
        fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(reg.check_openclaw_slot(&a).is_err());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        reg.check_openclaw_slot(&a).unwrap();
        // A record copied under another slot's name.
        fs::copy(&f, reg.slots_dir().join("rh-slot-1.json")).unwrap();
        assert!(reg.check_openclaw_slot(&a).is_err());
        fs::remove_file(reg.slots_dir().join("rh-slot-1.json")).unwrap();
        // A link in place of the record.
        fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &f).unwrap();
        assert!(reg.check_openclaw_slot(&a).is_err());
        fs::remove_file(&f).unwrap();
        // A group-writable slots directory.
        reg.write_slot(&slot("rh-slot-0", "a1", SlotRecordState::Bound))
            .unwrap();
        fs::set_permissions(reg.slots_dir(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(reg.check_openclaw_slot(&a).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_permissions_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let reg = FileRegistry::new(d.path().join("r"));
        reg.publish(&sample("abc")).unwrap();
        let a = AttemptName::new("abc").unwrap();
        let f = reg.dir().join("abc.json");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(reg.live(&a).is_err());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(reg.dir(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(reg.live(&a).is_err());
        fs::set_permissions(reg.dir(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_file(&f).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &f).unwrap();
        assert!(reg.live(&a).is_err());
    }
}
