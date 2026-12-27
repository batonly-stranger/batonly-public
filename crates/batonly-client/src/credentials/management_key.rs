//! A's OpenRouter management key at rest (#324, #285): a redacting
//! [`ManagementKey`], the [`ManagementKeyStore`] seam with the owner-only
//! file ([`FileKeyStore`], the file [`OpenRouterProvider::from_key_file`]
//! reads) and the data directory's store ([`DataDirKeyStore`]: the OS key
//! store once the device's secrets are there) behind it, and
//! [`check_key`], which asks OpenRouter whether a key works.
//!
//! The key can mint keys that spend money, so nothing here prints it:
//! [`ManagementKey`] has no `Display` and a redacted `Debug`, problems are
//! codes without the key ([`KeyProblem`], [`KeyCheckError`]), and the only
//! places it is sent are OpenRouter's `GET /key` and `GET /credits`
//! ([`check_key`]) and, to see whether it manages the keys of running
//! tasks, `GET /keys/{hash}` ([`sees_keys`]).

use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_core::types::Usd;
use batonly_proxy::Secret;
use http::{Method, StatusCode};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{CredentialError, OpenRouterProvider, usd_up};

/// Longest a key file may be. A key is a few dozen characters.
const MAX_FILE_BYTES: usize = 64 * 1024;
/// Most running keys [`sees_keys`] asks about; the rest are reported as
/// not checked. Far more than anyone has at once: a save is refused when
/// some couldn't be checked, so the bound must not be one a busy user
/// reaches.
const MAX_KEYS_LOOKED_UP: usize = 200;
/// How many of them are asked about at the same time.
const LOOKUPS_AT_ONCE: usize = 8;
/// How the store's temporary files end.
const TEMP_SUFFIX: &str = ".tmp";
/// Longest key accepted.
const MAX_KEY_CHARS: usize = 512;
/// Shortest key whose last four characters are shown: showing four of a
/// shorter one would give too much of it away.
const MIN_CHARS_FOR_TAIL: usize = 16;
/// Longest [`check_key`] waits for OpenRouter: someone is watching.
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest [`check_key`] then waits for the account's credit figures: the
/// key was already found to work, and a balance that can't be read is
/// only reported as unknown.
const CREDITS_TIMEOUT: Duration = Duration::from_secs(5);

/// An OpenRouter management key. `Debug` prints
/// `ManagementKey([redacted])`, there is no `Display` and no `Serialize`,
/// and the text is wiped from memory when dropped.
#[derive(Clone)]
pub struct ManagementKey(Zeroizing<String>);

impl ManagementKey {
    /// A key from what A pasted or a file held: surrounding whitespace and
    /// a leading byte-order mark (some editors write one, #324) are
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`KeyProblem::Empty`]; or [`KeyProblem::BadFormat`] for text that
    /// can't be a key (whitespace or control characters inside, non-ASCII,
    /// or too long). The error never holds the text.
    pub fn parse(text: &str) -> Result<Self, KeyProblem> {
        let key = text.trim().trim_start_matches('\u{feff}').trim();
        if key.is_empty() {
            return Err(KeyProblem::Empty);
        }
        if key.len() > MAX_KEY_CHARS || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(KeyProblem::BadFormat);
        }
        Ok(Self(Zeroizing::new(key.to_owned())))
    }

    /// The last four characters, to tell one key from another; empty for a
    /// key too short to show any of.
    #[must_use]
    pub fn last4(&self) -> String {
        if self.0.len() < MIN_CHARS_FOR_TAIL {
            return String::new();
        }
        // ASCII (checked in `parse`), so bytes are characters.
        self.0[self.0.len() - 4..].to_owned()
    }

    /// The key as the [`Secret`] a provider is built with.
    #[must_use]
    pub fn to_secret(&self) -> Secret {
        Secret::new(self.0.as_str())
    }
}

/// A short mark of a management key, to tell which key minted what
/// ([`super::CredentialProvider::fingerprint`]): the first 8 bytes of a
/// SHA-256 over a fixed label and the key, in hex. Says nothing usable
/// about the key. The hasher's block buffer and state, which hold the end
/// of the key, are wiped when dropped (sha2's `zeroize` feature). The
/// compression function's working copy of each block, on the stack, is
/// not: that is left to whatever next uses the stack (threat model R17).
pub(super) fn fingerprint(key: &str) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let mut h = sha2::Sha256::new();
    h.update(b"batonly management key fingerprint v1\0");
    h.update(key.as_bytes());
    h.finalize().iter().take(8).fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

impl std::fmt::Debug for ManagementKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagementKey([redacted])")
    }
}

/// Why the stored key can't be used, read or written. Never holds the key
/// or any of the file's contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyProblem {
    /// The key file is a symbolic link.
    #[error("the key file is a symbolic link")]
    Symlink,
    /// It is not a regular file (a folder, a device).
    #[error("the key file is not a regular file")]
    NotRegularFile,
    /// It belongs to another user (Unix).
    #[error("the key file belongs to another user")]
    WrongOwner,
    /// Other users can read it (Unix); `mode` is its permission bits.
    #[error("the key file can be read by other users (mode {mode:o})")]
    LoosePermissions {
        /// The permission bits (`0o644`).
        mode: u32,
    },
    /// It has another name too (a hard link, Unix): removing this one
    /// would leave the key on disk.
    #[error("the key file has a hard link")]
    HardLinked,
    /// The key file was a symbolic link: the link was removed, but the
    /// file it pointed to is not this store's to delete, and may still
    /// hold the key.
    #[error("the key file was a link; what it pointed to was left")]
    CopyLeft,
    /// No key in it.
    #[error("the key is empty")]
    Empty,
    /// Not text that can be a key.
    #[error("the key has characters a key can't have")]
    BadFormat,
    /// It couldn't be read.
    #[error("the key file couldn't be read: {0}")]
    Unreadable(io::ErrorKind),
    /// It couldn't be written or removed.
    #[error("the key file couldn't be written: {0}")]
    WriteFailed(io::ErrorKind),
    /// The OS key store, where the data directory keeps its secrets,
    /// couldn't be used (locked, not running, or it refused). The details
    /// were logged.
    #[error("the OS key store couldn't be used")]
    OsStore,
}

impl KeyProblem {
    /// A stable code for a user interface to put words to.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Symlink => "symlink",
            Self::NotRegularFile => "not_regular_file",
            Self::WrongOwner => "wrong_owner",
            Self::LoosePermissions { .. } => "loose_permissions",
            Self::HardLinked => "hard_linked",
            Self::CopyLeft => "copy_left",
            Self::Empty => "empty",
            Self::BadFormat => "bad_format",
            Self::Unreadable(_) => "unreadable",
            Self::WriteFailed(_) => "write_failed",
            Self::OsStore => "os_store",
        }
    }

    /// The problem as [`OpenRouterProvider::from_key_file`] reports it,
    /// naming `path`.
    #[must_use]
    pub fn for_file(self, path: &Path) -> CredentialError {
        let p = path.display();
        match self {
            Self::Symlink => CredentialError::Refused(format!(
                "the management key file {p} is a symbolic link; put the key in the file itself"
            )),
            Self::NotRegularFile => CredentialError::Refused(format!(
                "the management key file {p} is not a regular file"
            )),
            Self::WrongOwner => CredentialError::Refused(format!(
                "the management key file {p} belongs to another user; it must be yours"
            )),
            Self::LoosePermissions { mode } => CredentialError::Refused(format!(
                "the management key file {p} can be read by other users (mode {mode:o}); run `chmod 600 {p}`"
            )),
            Self::Empty => {
                CredentialError::Provider(format!("the management key file {p} is empty"))
            }
            Self::BadFormat => CredentialError::Provider(format!(
                "the management key file {p} does not hold a key"
            )),
            Self::HardLinked => CredentialError::Refused(format!(
                "the management key file {p} has a hard link (a second name); put the key in a file of its own"
            )),
            Self::CopyLeft => CredentialError::Refused(format!(
                "the management key file {p} was a symbolic link; what it pointed to was left as it is"
            )),
            Self::Unreadable(kind) => CredentialError::Provider(format!(
                "could not read the management key file {p}: {kind}"
            )),
            Self::WriteFailed(kind) => CredentialError::Provider(format!(
                "could not write the management key file {p}: {kind}"
            )),
            Self::OsStore => CredentialError::Provider(
                "could not use the OS key store that holds the management key".into(),
            ),
        }
    }
}

/// The user a key file must belong to: this process's effective user.
#[cfg(unix)]
fn this_user() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The first line of the key file `path`, trimmed (a leading byte-order
/// mark too), under the rules every reader of the file shares: a regular
/// file (not a symlink, opened without following one) and, on Unix, owned
/// by `owner`, readable by nobody else and with no second name (a hard
/// link), checked on the open file so what is checked is what is read.
/// Not checked: Windows ACLs, and ACLs beyond the mode bits on macOS
/// (residual risk R17).
///
/// The file is read into one buffer sized from the file's length, never
/// regrown, and wiped; only the key leaves it.
///
/// # Errors
///
/// The [`KeyProblem`]; a missing file is `Unreadable(NotFound)`.
pub(super) fn read_key_file(
    path: &Path,
    #[cfg(unix)] owner: u32,
) -> Result<Zeroizing<String>, KeyProblem> {
    let unreadable = |e: &io::Error| KeyProblem::Unreadable(e.kind());
    if std::fs::symlink_metadata(path)
        .map_err(|e| unreadable(&e))?
        .file_type()
        .is_symlink()
    {
        return Err(KeyProblem::Symlink);
    }
    let file = crate::localfs::open_regular(path).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidInput {
            KeyProblem::NotRegularFile
        } else {
            unreadable(&e)
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let meta = file.metadata().map_err(|e| unreadable(&e))?;
        if meta.uid() != owner {
            return Err(KeyProblem::WrongOwner);
        }
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(KeyProblem::LoosePermissions { mode: mode & 0o777 });
        }
        if meta.nlink() > 1 {
            return Err(KeyProblem::HardLinked);
        }
    }
    let len = file
        .metadata()
        .map_or(MAX_FILE_BYTES, |m| {
            usize::try_from(m.len()).unwrap_or(MAX_FILE_BYTES)
        })
        .min(MAX_FILE_BYTES);
    // One allocation, filled in place: no smaller buffer holding part of
    // the key is ever freed unwiped.
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    let mut filled = 0;
    let mut file = file;
    while filled < len {
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(unreadable(&e)),
        }
    }
    let text = std::str::from_utf8(&bytes[..filled])
        .map_err(|_| KeyProblem::Unreadable(io::ErrorKind::InvalidData))?;
    let key = text
        .trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or_default()
        .trim();
    if key.is_empty() {
        return Err(KeyProblem::Empty);
    }
    let mut out = Zeroizing::new(String::with_capacity(key.len()));
    out.push_str(key);
    Ok(out)
}

/// What tells one state of a file from another without reading it: for a
/// reader to notice that the key file changed (a same-length replacement
/// within one timestamp tick included: a replaced file is a new inode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    /// Regular file, symlink or other.
    kind: u8,
    /// Unix: device, inode, mode, owner, link count. Windows: nothing
    /// (std gives no file ID without `unsafe`). There only `modified`
    /// and `len` tell a replaced file from the old one, and a quick
    /// replacement can keep both (seen on CI), so a remembered status
    /// there also expires (`STATUS_FRESH`):
    /// NTFS keeps the creation time across a rename-over ("tunnelling"),
    /// so `created` adds nothing for that.
    #[cfg(unix)]
    id: (u64, u64, u32, u32, u64),
    created: Option<std::time::SystemTime>,
}

impl FileStamp {
    /// The stamp of `path`; `None` when nothing is there (or it can't be
    /// looked at). With `follow`, of what a symlink points to.
    #[must_use]
    pub fn of(path: &Path, follow: bool) -> Option<Self> {
        let m = if follow {
            std::fs::metadata(path)
        } else {
            std::fs::symlink_metadata(path)
        }
        .ok()?;
        Some(Self::from_metadata(&m))
    }

    fn from_metadata(m: &std::fs::Metadata) -> Self {
        let t = m.file_type();
        Self {
            modified: m.modified().ok(),
            len: m.len(),
            kind: if t.is_file() {
                0
            } else if t.is_symlink() {
                1
            } else {
                2
            },
            #[cfg(unix)]
            id: {
                use std::os::unix::fs::MetadataExt as _;
                (m.dev(), m.ino(), m.mode(), m.uid(), m.nlink())
            },
            created: m.created().ok(),
        }
    }
}

/// [`read_key_file`] for a file that must be this user's.
pub(super) fn read_own_key_file(path: &Path) -> Result<Zeroizing<String>, KeyProblem> {
    read_key_file(
        path,
        #[cfg(unix)]
        this_user(),
    )
}

/// What a user interface may show of the stored key: never the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStatus {
    /// No key is stored.
    NotSet,
    /// A key is stored and readable.
    Set {
        /// Its last four characters (empty for a very short key).
        last4: String,
    },
    /// Something is stored that can't be used.
    Unusable(KeyProblem),
}

/// Something that changes whenever the stored key may have changed
/// ([`ManagementKeyStore::revision`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRevision {
    /// The key file's stamp.
    File(FileStamp),
    /// A fingerprint of the stored key.
    Key(String),
    /// Something is stored that can't be used.
    Unusable(KeyProblem),
}

/// Where A's management key is kept: a file ([`FileKeyStore`]), or the
/// data directory's choice of the OS key store or that file
/// ([`DataDirKeyStore`], #285).
pub trait ManagementKeyStore: Send + Sync + 'static {
    /// The stored key; `None` when there is none.
    ///
    /// # Errors
    ///
    /// Something is stored that can't be used.
    fn get(&self) -> Result<Option<ManagementKey>, KeyProblem>;

    /// Store `key`, replacing any other. All or nothing: after an error the
    /// old key, if any, is still there.
    ///
    /// # Errors
    ///
    /// It couldn't be stored.
    fn set(&self, key: &ManagementKey) -> Result<(), KeyProblem>;

    /// Forget the key. `false` when there was none.
    ///
    /// # Errors
    ///
    /// It couldn't be removed.
    fn remove(&self) -> Result<bool, KeyProblem>;

    /// What to show: set or not, and at most the last four characters.
    fn status(&self) -> KeyStatus {
        match self.get() {
            Ok(None) => KeyStatus::NotSet,
            Ok(Some(key)) => KeyStatus::Set { last4: key.last4() },
            Err(problem) => KeyStatus::Unusable(problem),
        }
    }

    /// Changes whenever the stored key may have; `None` when nothing is
    /// stored. A reader compares it to know when to read the key again.
    fn revision(&self) -> Option<KeyRevision> {
        match self.get() {
            Ok(None) => None,
            Ok(Some(key)) => Some(KeyRevision::Key(fingerprint(&key.0))),
            Err(problem) => Some(KeyRevision::Unusable(problem)),
        }
    }
}

/// The name of the management key file in a data directory, and of its
/// entry in the data directory's key store.
pub const KEY_FILE_NAME: &str = "openrouter-mgmt";

/// The store for the key file `file` of the data directory `data_dir`:
/// [`DataDirKeyStore`] when it is the data directory's own
/// `openrouter-mgmt`, else the file itself, read and written in place (a
/// file A named is A's to keep where it is).
#[must_use]
pub fn store_for(data_dir: &Path, file: &Path) -> std::sync::Arc<dyn ManagementKeyStore> {
    if file == data_dir.join(KEY_FILE_NAME) {
        std::sync::Arc::new(DataDirKeyStore::new(data_dir))
    } else {
        std::sync::Arc::new(FileKeyStore::new(file))
    }
}

/// A's management key where its data directory keeps secrets (#285,
/// `docs/dev/key-storage.md`): in the OS key store once the directory's
/// secrets were moved there ([`batonly_core::crypto::DeviceKeyStore`], entry
/// [`KEY_FILE_NAME`]), else in the file `<data dir>/openrouter-mgmt`
/// ([`FileKeyStore`], as before).
///
/// While the OS key store is in use, a key file found in the data
/// directory (left from before the move, or put there by hand) is moved
/// in: read under the file's rules, stored, read back, then removed.
pub struct DataDirKeyStore {
    data_dir: PathBuf,
    file: FileKeyStore,
    keys: std::sync::Mutex<Option<std::sync::Arc<batonly_core::crypto::DeviceKeyStore>>>,
}

impl std::fmt::Debug for DataDirKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataDirKeyStore")
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

/// A key store failure: logged (never holds a secret), reported as
/// [`KeyProblem::OsStore`].
fn os_store_problem(e: &impl std::fmt::Display) -> KeyProblem {
    batonly_core::elog!("management key: {e}");
    KeyProblem::OsStore
}

impl DataDirKeyStore {
    /// The store of the data directory `data_dir`.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        Self {
            file: FileKeyStore::new(data_dir.join(KEY_FILE_NAME)),
            data_dir,
            keys: std::sync::Mutex::default(),
        }
    }

    /// The store of `data_dir`, with its key store already open (tests;
    /// a caller that holds the data directory's key store).
    #[must_use]
    pub fn with_key_store(
        data_dir: impl Into<PathBuf>,
        keys: std::sync::Arc<batonly_core::crypto::DeviceKeyStore>,
    ) -> Self {
        let s = Self::new(data_dir);
        *s.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(keys);
        s
    }

    /// The key file (where the key is when the OS key store isn't used,
    /// and where a key dropped in by hand is picked up from).
    #[must_use]
    pub fn file(&self) -> &FileKeyStore {
        &self.file
    }

    /// The data directory's key store when its secrets are in the OS key
    /// store; `None` when they are in files.
    fn os(
        &self,
    ) -> Result<Option<std::sync::Arc<batonly_core::crypto::DeviceKeyStore>>, KeyProblem> {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = if let Some(k) = keys.as_ref() {
            std::sync::Arc::clone(k)
        } else {
            let k = std::sync::Arc::new(
                batonly_relay_client::device_dir::DataDir::new(&self.data_dir)
                    .key_store()
                    .map_err(|e| os_store_problem(&e))?,
            );
            *keys = Some(std::sync::Arc::clone(&k));
            k
        };
        drop(keys);
        match store.location().map_err(|e| os_store_problem(&e))? {
            batonly_core::crypto::KeyLocation::OsStore => Ok(Some(store)),
            batonly_core::crypto::KeyLocation::Files => Ok(None),
        }
    }

    /// Store `key` in `keys` and check it reads back.
    fn put(
        keys: &batonly_core::crypto::DeviceKeyStore,
        key: &ManagementKey,
    ) -> Result<(), KeyProblem> {
        use batonly_core::crypto::KeyStore as _;
        keys.put(KEY_FILE_NAME, key.0.as_bytes())
            .map_err(|e| os_store_problem(&e))?;
        match keys.get(KEY_FILE_NAME) {
            Ok(Some(back)) if back.as_slice() == key.0.as_bytes() => Ok(()),
            Ok(_) => Err(os_store_problem(&"the key did not read back as written")),
            Err(e) => Err(os_store_problem(&e)),
        }
    }

    /// Move a key file into `keys`; the key it held, if there was one.
    fn import(
        &self,
        keys: &batonly_core::crypto::DeviceKeyStore,
    ) -> Result<Option<ManagementKey>, KeyProblem> {
        let Some(key) = self.file.get()? else {
            return Ok(None);
        };
        Self::put(keys, &key)?;
        self.file.shred()?;
        Ok(Some(key))
    }
}

impl ManagementKeyStore for DataDirKeyStore {
    fn get(&self) -> Result<Option<ManagementKey>, KeyProblem> {
        use batonly_core::crypto::KeyStore as _;
        let Some(keys) = self.os()? else {
            return self.file.get();
        };
        if let Some(key) = self.import(&keys)? {
            return Ok(Some(key));
        }
        let Some(bytes) = keys.get(KEY_FILE_NAME).map_err(|e| os_store_problem(&e))? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| KeyProblem::BadFormat)?;
        ManagementKey::parse(text).map(Some)
    }

    fn set(&self, key: &ManagementKey) -> Result<(), KeyProblem> {
        let Some(keys) = self.os()? else {
            return self.file.set(key);
        };
        // A key file must not come back over the new key later: moved in
        // first (so a failure below leaves the old key in place), or, if
        // it can't be used anyway, removed.
        match self.file.get() {
            Ok(None) => {}
            Ok(Some(old)) => {
                Self::put(&keys, &old)?;
                self.file.shred()?;
            }
            Err(_) => {
                self.file.remove()?;
            }
        }
        Self::put(&keys, key)
    }

    fn remove(&self) -> Result<bool, KeyProblem> {
        use batonly_core::crypto::KeyStore as _;
        let Some(keys) = self.os()? else {
            return self.file.remove();
        };
        let had = keys
            .get(KEY_FILE_NAME)
            .map_err(|e| os_store_problem(&e))?
            .is_some();
        keys.delete(KEY_FILE_NAME)
            .map_err(|e| os_store_problem(&e))?;
        let file_had = self.file.shred()?;
        Ok(had || file_had)
    }

    fn status(&self) -> KeyStatus {
        match self.os() {
            // Remembered until the file changes.
            Ok(None) => self.file.status(),
            Ok(Some(_)) => match self.get() {
                Ok(None) => KeyStatus::NotSet,
                Ok(Some(key)) => KeyStatus::Set { last4: key.last4() },
                Err(problem) => KeyStatus::Unusable(problem),
            },
            Err(problem) => KeyStatus::Unusable(problem),
        }
    }

    fn revision(&self) -> Option<KeyRevision> {
        // A file there is read next either way (as the key, or to move it
        // in): its stamp tells a change without reading the OS store.
        if FileStamp::of(self.file.path(), true).is_some() {
            return self.file.revision();
        }
        match self.os() {
            Ok(None) => None,
            Ok(Some(_)) => match self.get() {
                Ok(None) => None,
                Ok(Some(key)) => Some(KeyRevision::Key(fingerprint(&key.0))),
                Err(problem) => Some(KeyRevision::Unusable(problem)),
            },
            Err(problem) => Some(KeyRevision::Unusable(problem)),
        }
    }
}

/// A key kept in memory only, never on disk: for the simulated backend
/// (whatever is typed there must not reach, or stand in for, the real key
/// file) and for tests.
#[derive(Debug, Default)]
pub struct MemoryKeyStore(std::sync::Mutex<Option<ManagementKey>>);

impl MemoryKeyStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ManagementKeyStore for MemoryKeyStore {
    fn get(&self) -> Result<Option<ManagementKey>, KeyProblem> {
        Ok(self.0.lock().map_or(None, |k| k.clone()))
    }

    fn set(&self, key: &ManagementKey) -> Result<(), KeyProblem> {
        *self
            .0
            .lock()
            .map_err(|_| KeyProblem::WriteFailed(io::ErrorKind::Other))? = Some(key.clone());
        Ok(())
    }

    fn remove(&self) -> Result<bool, KeyProblem> {
        Ok(self
            .0
            .lock()
            .map_err(|_| KeyProblem::WriteFailed(io::ErrorKind::Other))?
            .take()
            .is_some())
    }
}

/// The management key in an owner-only file: `openrouter-mgmt` in the data
/// directory, the file [`OpenRouterProvider::from_key_file`] reads, under
/// the same rules ([`read_key_file`]).
///
/// **Windows:** the file gets no ACL of its own (this workspace forbids
/// the `unsafe` code that setting one needs): it inherits the data
/// directory's. When the data directory is under the user's profile
/// (the default), that lets in that user, SYSTEM and Administrators only;
/// anywhere else (`BATONLY_DATA_DIR=C:\\batonly`) it is whatever that
/// folder grants, often every local user. The owner and ACL are not
/// checked when reading or writing.
///
/// A key file with a second name (a hard link, Unix) is refused when read.
/// Saving over it, or removing it, empties the old file first, so the old
/// key doesn't live on under the other name. Removing a key "file" that
/// is a symbolic link removes the link and says so
/// ([`KeyProblem::CopyLeft`]): what it pointed to is left alone.
///
/// Also on Windows: a hard link to the key file isn't detected, and
/// [`Self::sweep`] can't check who owns a leftover temporary file, so in a
/// data directory several users share it deletes theirs too (they hold
/// nothing but a copy of a key that was never put in place).
///
/// **macOS:** only the mode bits are checked. An inheritable ACL on the
/// data directory (`chmod +a`) can grant another user access to the new
/// `0600` file; that isn't detected. (Linux: a default ACL's mask is
/// cleared by mode `0600`.) Both are residual risk R17 (#285).
///
/// Its status is remembered ([`ManagementKeyStore::status`]): the file is
/// read again when its [`FileStamp`] changes, after this store's own
/// writes, and on Windows also every few seconds (`STATUS_FRESH`).
pub struct FileKeyStore {
    path: PathBuf,
    #[cfg(unix)]
    owner: u32,
    /// The status last worked out, and the file's stamp then.
    cache: std::sync::Mutex<Option<(FileStamp, KeyStatus, std::time::Instant)>>,
    /// Bumped by every [`Self::forget_status`]: a status worked out across
    /// a forget (a write in between) is not remembered.
    generation: std::sync::atomic::AtomicU64,
    /// One write, removal or temp-file sweep at a time.
    writing: std::sync::Mutex<()>,
    /// How often the key file was read (tests).
    #[cfg(test)]
    reads: std::sync::atomic::AtomicUsize,
}

/// Only where the file is: nothing of the key, not even the remembered
/// status with its last four characters.
impl std::fmt::Debug for FileKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeyStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// How long a remembered status stands while the file's stamp is the same.
/// On Unix the stamp includes the file's ID, so a replacement is always
/// seen; on Windows it is only the modified time and length, which a
/// replacement by another process (the CLI while the app runs) may keep,
/// so the file is read again after a few seconds.
#[cfg(unix)]
const STATUS_FRESH: std::time::Duration = std::time::Duration::MAX;
#[cfg(not(unix))]
const STATUS_FRESH: std::time::Duration = std::time::Duration::from_secs(5);

impl FileKeyStore {
    fn forget_status(&self) {
        if let Ok(mut c) = self.cache.lock() {
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *c = None;
        }
    }

    /// The store at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            #[cfg(unix)]
            owner: this_user(),
            cache: std::sync::Mutex::default(),
            generation: std::sync::atomic::AtomicU64::new(0),
            writing: std::sync::Mutex::default(),
            #[cfg(test)]
            reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Delete temporary files an earlier write left behind (the app was
    /// killed, or the power went, between writing one and renaming it):
    /// each holds a whole key. Only regular files of this user's, in the
    /// key file's folder, named as [`Self::create_temp`] names them;
    /// links are never followed or removed. Run at startup, and by every
    /// [`ManagementKeyStore::set`] and [`ManagementKeyStore::remove`].
    /// Returns how many were deleted.
    pub fn sweep(&self) -> usize {
        let _one = self.writing.lock();
        self.sweep_locked()
    }

    fn temp_prefix(&self) -> String {
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        format!(".{name}.")
    }

    fn sweep_locked(&self) -> usize {
        let prefix = self.temp_prefix();
        let Ok(entries) = std::fs::read_dir(self.dir()) else {
            return 0;
        };
        let mut n = 0;
        for entry in entries.filter_map(std::result::Result::ok) {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !(name.starts_with(&prefix) && name.ends_with(TEMP_SUFFIX)) {
                continue;
            }
            let path = entry.path();
            // As it is, not what a link there points to.
            let Ok(m) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !m.file_type().is_file() {
                continue;
            }
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::uid(&m) != self.owner {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                n += 1;
            }
        }
        if n > 0 {
            self.sync_dir();
        }
        n
    }

    /// The file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// As if this process ran as user `owner`, to test the owner check
    /// without being root.
    #[cfg(all(test, unix))]
    fn owned_by(mut self, owner: u32) -> Self {
        self.owner = owner;
        self
    }

    fn dir(&self) -> &Path {
        match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    }

    /// Refuse to replace what isn't a key file of this user's: a symlink, a
    /// folder, another user's file. (Loose permissions are not refused:
    /// the new file replaces it with a private one.)
    fn check_replaceable(&self) -> Result<(), KeyProblem> {
        match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(KeyProblem::Unreadable(e.kind())),
            Ok(m) if m.file_type().is_symlink() => Err(KeyProblem::Symlink),
            Ok(m) if !m.file_type().is_file() => Err(KeyProblem::NotRegularFile),
            Ok(m) => {
                #[cfg(unix)]
                if std::os::unix::fs::MetadataExt::uid(&m) != self.owner {
                    return Err(KeyProblem::WrongOwner);
                }
                let _ = m;
                Ok(())
            }
        }
    }

    /// A new, empty, private file next to the key file: created here (never
    /// an existing file or a link), mode `0600` on Unix, named
    /// `.<key file>.<16 random hex digits>.tmp` ([`Self::sweep`] deletes
    /// the ones left behind).
    fn create_temp(&self) -> Result<(std::fs::File, PathBuf), KeyProblem> {
        let failed = |e: &io::Error| KeyProblem::WriteFailed(e.kind());
        let prefix = self.temp_prefix();
        for _ in 0..4 {
            // Not guessable, so nobody can put a file in its way.
            let mut r = [0u8; 8];
            getrandom::fill(&mut r).map_err(|_| KeyProblem::WriteFailed(io::ErrorKind::Other))?;
            let tmp = self.dir().join(format!(
                "{prefix}{:016x}{TEMP_SUFFIX}",
                u64::from_le_bytes(r)
            ));
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match o.open(&tmp) {
                Ok(f) => return Ok((f, tmp)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(failed(&e)),
            }
        }
        Err(KeyProblem::WriteFailed(io::ErrorKind::AlreadyExists))
    }

    /// Write `key` to a new private file and rename it over the key file.
    /// On failure the temporary file is deleted and the key file is as it
    /// was.
    fn write_new(&self, key: &ManagementKey) -> Result<(), KeyProblem> {
        let (file, tmp) = self.create_temp()?;
        let written = self.write_and_rename(key, file, &tmp);
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }

    fn write_and_rename(
        &self,
        key: &ManagementKey,
        mut file: std::fs::File,
        tmp: &Path,
    ) -> Result<(), KeyProblem> {
        let failed = |e: io::Error| KeyProblem::WriteFailed(e.kind());
        // Before the key goes in: the file is this user's and private,
        // whatever the umask or the folder did.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(failed)?;
            let meta = file.metadata().map_err(failed)?;
            if !meta.file_type().is_file() {
                return Err(KeyProblem::NotRegularFile);
            }
            if meta.uid() != self.owner {
                return Err(KeyProblem::WrongOwner);
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(KeyProblem::LoosePermissions { mode });
            }
        }
        let mut line = Zeroizing::new(String::with_capacity(key.0.len() + 1));
        line.push_str(&key.0);
        line.push('\n');
        file.write_all(line.as_bytes()).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        drop(file);
        // Replaces the old file in one step; a link put there meanwhile is
        // replaced itself, not followed.
        std::fs::rename(tmp, &self.path).map_err(failed)?;
        self.sync_dir();
        Ok(())
    }

    /// The key file, open for writing, if it is a regular file of this
    /// user's with more than one name (Unix; a hard link can't be seen on
    /// Windows without `unsafe` code). Never through a symlink.
    #[cfg_attr(not(unix), allow(clippy::unused_self))] // same signature as on Unix
    fn open_if_hard_linked(&self) -> Option<std::fs::File> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
            let file = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.path)
                .ok()?;
            let m = file.metadata().ok()?;
            (m.file_type().is_file() && m.uid() == self.owner && m.nlink() > 1).then_some(file)
        }
        #[cfg(not(unix))]
        None
    }

    /// Empty `file` (every name it has then holds nothing), and make that
    /// last.
    fn empty(file: &std::fs::File) -> io::Result<()> {
        file.set_len(0)?;
        file.sync_all()
    }

    /// Overwrite the key file with zeros and sync that, then
    /// [`ManagementKeyStore::remove`] it: for a key moved elsewhere, so its
    /// bytes don't stay in free blocks (best effort on SSDs, copy-on-write
    /// file systems and snapshots). Only a regular file of this user's
    /// with one name is overwritten, never through a link; a hard-linked
    /// one is refused ([`KeyProblem::HardLinked`]).
    ///
    /// # Errors
    ///
    /// As [`ManagementKeyStore::remove`], or the file couldn't be
    /// overwritten.
    pub fn shred(&self) -> Result<bool, KeyProblem> {
        let failed = |e: &io::Error| KeyProblem::WriteFailed(e.kind());
        {
            let _one = self.writing.lock();
            let mut o = std::fs::OpenOptions::new();
            o.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            // Missing, a link, a folder: left to `remove`.
            if let Ok(mut f) = o.open(&self.path) {
                let m = f.metadata().map_err(|e| failed(&e))?;
                #[cfg(unix)]
                let mine = std::os::unix::fs::MetadataExt::uid(&m) == self.owner;
                #[cfg(not(unix))]
                let mine = true;
                // A second name would keep the bytes (or lose them for its
                // owner): not this store's to overwrite.
                #[cfg(unix)]
                if m.file_type().is_file() && std::os::unix::fs::MetadataExt::nlink(&m) != 1 {
                    return Err(KeyProblem::HardLinked);
                }
                if m.file_type().is_file() && mine {
                    let len = usize::try_from(m.len())
                        .unwrap_or(MAX_FILE_BYTES)
                        .min(MAX_FILE_BYTES);
                    f.write_all(&vec![0u8; len]).map_err(|e| failed(&e))?;
                    f.sync_all().map_err(|e| failed(&e))?;
                }
            }
        }
        self.remove()
    }

    /// Make the rename or removal last through a crash, where a folder can
    /// be synced (not on Windows).
    #[cfg_attr(not(unix), allow(clippy::unused_self))] // same signature as on Unix
    fn sync_dir(&self) {
        #[cfg(unix)]
        if let Ok(d) = std::fs::File::open(self.dir()) {
            let _ = d.sync_all();
        }
    }
}

impl ManagementKeyStore for FileKeyStore {
    /// Unix: the file's stamp, which includes its ID, so any replacement
    /// changes it. Elsewhere the stamp is only the modified time and length,
    /// which a quick same-length replacement can keep: the key is read and
    /// its fingerprint compared instead (a small file, read once per check).
    fn revision(&self) -> Option<KeyRevision> {
        #[cfg(unix)]
        {
            FileStamp::of(&self.path, true).map(KeyRevision::File)
        }
        #[cfg(not(unix))]
        {
            match self.get() {
                Ok(None) => None,
                Ok(Some(key)) => Some(KeyRevision::Key(fingerprint(&key.0))),
                Err(problem) => Some(KeyRevision::Unusable(problem)),
            }
        }
    }

    fn get(&self) -> Result<Option<ManagementKey>, KeyProblem> {
        #[cfg(test)]
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let text = match read_key_file(
            &self.path,
            #[cfg(unix)]
            self.owner,
        ) {
            Ok(t) => t,
            Err(KeyProblem::Unreadable(io::ErrorKind::NotFound)) => return Ok(None),
            Err(e) => return Err(e),
        };
        ManagementKey::parse(&text).map(Some)
    }

    fn set(&self, key: &ManagementKey) -> Result<(), KeyProblem> {
        let failed = |e: &io::Error| KeyProblem::WriteFailed(e.kind());
        let dir = self.dir();
        if !dir.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            b.create(dir).map_err(|e| failed(&e))?;
        }
        let _one = self.writing.lock();
        // A copy of a key an earlier, interrupted write left behind.
        self.sweep_locked();
        self.check_replaceable()?;
        // The file being replaced, if it has a second name (a hard link):
        // the rename takes this name off it, and the old key would live on
        // under the other. Kept open, to be emptied once the new one is in
        // place.
        let old = self.open_if_hard_linked();
        // This store's own change is known without looking: a replacement
        // can keep the old stamp (Windows has no file ID, and the new file
        // may get the same modified time and length).
        self.forget_status();
        let written = self.write_new(key);
        self.forget_status();
        written?;
        if let Some(old) = old {
            Self::empty(&old).map_err(|e| failed(&e))?;
        }
        Ok(())
    }

    fn status(&self) -> KeyStatus {
        let forget = || self.forget_status();
        // "Not set" only when nothing is there. A file that is there but
        // can't be looked at (the folder's permissions, an I/O error) is
        // unreadable, not missing.
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let stamp = match std::fs::symlink_metadata(&self.path) {
            Ok(m) => FileStamp::from_metadata(&m),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                forget();
                return KeyStatus::NotSet;
            }
            Err(e) => {
                forget();
                return KeyStatus::Unusable(KeyProblem::Unreadable(e.kind()));
            }
        };
        if let Ok(c) = self.cache.lock()
            && let Some((at, status, when)) = c.as_ref()
            && *at == stamp
            && when.elapsed() < STATUS_FRESH
        {
            return status.clone();
        }
        // Changed (or first asked): read it once, remember the answer.
        let status = match self.get() {
            Ok(None) => KeyStatus::NotSet,
            Ok(Some(key)) => KeyStatus::Set { last4: key.last4() },
            Err(problem) => KeyStatus::Unusable(problem),
        };
        // A read that failed may work next time: asked again, not
        // remembered.
        if matches!(status, KeyStatus::Unusable(KeyProblem::Unreadable(_))) {
            forget();
        } else if let Ok(mut c) = self.cache.lock()
            && self.generation.load(std::sync::atomic::Ordering::SeqCst) == generation
        {
            *c = Some((stamp, status.clone(), std::time::Instant::now()));
        }
        status
    }

    fn remove(&self) -> Result<bool, KeyProblem> {
        let failed = |e: &io::Error| KeyProblem::WriteFailed(e.kind());
        let _one = self.writing.lock();
        self.forget_status();
        // Also the copies an interrupted write left: "removed" must mean
        // no key of this store's is left in the folder.
        self.sweep_locked();
        let link = match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(failed(&e)),
            // Never a folder, whatever is in it.
            Ok(m) if m.file_type().is_dir() => return Err(KeyProblem::NotRegularFile),
            Ok(m) => m.file_type().is_symlink(),
        };
        // A file with a second name (a hard link) would keep the key under
        // that name: emptied first, so that "removed" is true.
        if let Some(old) = self.open_if_hard_linked() {
            Self::empty(&old).map_err(|e| failed(&e))?;
        }
        // Removes the name: a link itself, never what it points to.
        let removed = std::fs::remove_file(&self.path);
        self.forget_status();
        match removed {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(failed(&e)),
        }
        self.sync_dir();
        if link {
            // Gone from here, but not "removed": the file the link pointed
            // to isn't this store's to touch, and may hold the key.
            return Err(KeyProblem::CopyLeft);
        }
        Ok(true)
    }
}

/// Whether the workspace a management key belongs to carries a budget at
/// the provider: a further limit OpenRouter holds every key of the
/// workspace to, whatever each key's own limit. It is not the firm limit:
/// whether OpenRouter enforces it with the same lag as a key's limit is
/// not confirmed (spike #6). The firm limit is the account's prepaid
/// balance, as long as auto top-up is off. Not having a budget is not a
/// fault: an account or key whose answer carries no budgets list reads
/// [`WorkspaceBudget::NotAvailable`]. (OpenRouter's public documentation,
/// as read on 2026-11-19, describes workspace budgets as an Enterprise
/// feature, but a live check on 2026-11-20 found one on an account that is
/// not on an Enterprise plan.)
///
/// Read from the `budgets` list of `GET /key` ([`read_budget`]).
/// **Confirmed live 2026-11-20** (read-only calls): asked with a
/// management key, `GET /key` carries `budgets[]` entries of the shape
/// `{scope: "workspace", limit_usd, spend_usd, remaining_usd,
/// reset_interval: "daily", resets_at, include_byok, budget_id,
/// guardrail_id}`, plus an `effective_budget` of the same shape. Still
/// open (spike #6): whether OpenRouter enforces a workspace budget with
/// the same lag as a key's limit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorkspaceBudget {
    /// The workspace has a budget.
    Set {
        /// Its amount, USD, when the answer gave one.
        #[serde(skip_serializing_if = "Option::is_none")]
        limit_usd: Option<Usd>,
        /// How often it starts again, as OpenRouter names it (`daily`,
        /// `weekly`, `monthly`); absent when it does not reset.
        #[serde(skip_serializing_if = "Option::is_none")]
        reset: Option<String>,
    },
    /// OpenRouter listed the budgets that apply, and none is the
    /// workspace's.
    None,
    /// The answer had no budgets list: the plan or the API doesn't offer
    /// one for this key.
    NotAvailable,
    /// The list was there but couldn't be read.
    Unknown,
}

/// Whether the account buys more credit by itself when it runs low. With
/// it on, the balance is no limit on what can be charged. As JSON: `true`,
/// `false` or `"unknown"`.
///
/// No field of OpenRouter's answers says this (checked live 2026-11-20:
/// neither `GET /key` nor `GET /credits` reports it), so every check
/// answers [`AutoTopup::Unknown`]; the other two exist so the app's side
/// is ready if a field appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoTopup {
    /// It is on.
    On,
    /// It is off: the balance is the most the account can be charged.
    Off,
    /// The provider didn't say.
    Unknown,
}

impl serde::Serialize for AutoTopup {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::On => s.serialize_bool(true),
            Self::Off => s.serialize_bool(false),
            Self::Unknown => s.serialize_str("unknown"),
        }
    }
}

/// What OpenRouter says about a management key that works.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KeyCheck {
    /// The key's own spending limit, if it has one.
    pub limit_usd: Option<Usd>,
    /// What is left of that limit, if it has one.
    pub limit_remaining_usd: Option<Usd>,
    /// When the key expires, as OpenRouter wrote it, if it does.
    pub expires_at: Option<String>,
    /// OpenRouter accepted the key but didn't say what kind it is (neither
    /// `is_management_key` nor `is_provisioning_key` in its answer): it
    /// may or may not be able to mint keys.
    pub kind_unknown: bool,
    /// Whether the key's workspace has a budget at OpenRouter (a further
    /// limit). With the two fields below, what limits what A can be
    /// charged: firmly, the balance with auto top-up off; each task key's
    /// own limit does not (usage.md § Mode 2 credential).
    pub workspace_budget: WorkspaceBudget,
    /// The account's credit that is left (bought minus used), USD, when
    /// `GET /credits` could be read with this key.
    pub balance_usd: Option<Usd>,
    /// Whether the account tops its credit up by itself.
    pub auto_topup: AutoTopup,
}

/// Why a key check failed. Never holds the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyCheckError {
    /// OpenRouter doesn't know the key (HTTP 401).
    #[error("OpenRouter does not accept the key")]
    Invalid,
    /// The key has expired (HTTP 401, "expired").
    #[error("the key has expired")]
    Expired,
    /// A working key that OpenRouter says is an ordinary API key: it
    /// can't mint keys.
    #[error("the key is not a management key")]
    NotManagementKey,
    /// The account is out of credit (HTTP 402).
    #[error("the OpenRouter account is out of credit")]
    OutOfCredit,
    /// The key is disabled or not allowed to do this (HTTP 403).
    #[error("OpenRouter does not allow this key")]
    Forbidden,
    /// Too many requests (HTTP 429).
    #[error("OpenRouter is rate limiting")]
    RateLimited,
    /// OpenRouter couldn't be reached, or didn't answer.
    #[error("OpenRouter could not be reached")]
    Network,
    /// Nothing was sent: the API address isn't one a key may go to (not
    /// `https`, and not this computer), or the request couldn't be built.
    #[error("the key was not sent")]
    NotSent,
    /// OpenRouter answered with something else.
    #[error("OpenRouter answered HTTP {status}")]
    Provider {
        /// The HTTP status; 0 when the answer had none to report.
        status: u16,
    },
}

impl KeyCheckError {
    /// A stable code for a user interface to put words to.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Expired => "expired",
            Self::NotManagementKey => "not_management_key",
            Self::OutOfCredit => "out_of_credit",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate_limited",
            Self::Network => "network",
            Self::NotSent => "not_sent",
            Self::Provider { .. } => "provider",
        }
    }

    /// Whether the check itself couldn't be made (so it says nothing
    /// about the key): the network, or OpenRouter being busy or failing.
    #[must_use]
    pub fn inconclusive(&self) -> bool {
        match self {
            Self::Network | Self::RateLimited => true,
            Self::Provider { status } => *status == 0 || *status >= 500,
            _ => false,
        }
    }
}

/// A provider to check `key` with, and nothing else.
fn checker(api_base: &str, key: &ManagementKey) -> Result<OpenRouterProvider, KeyCheckError> {
    let mut provider =
        OpenRouterProvider::new(api_base, key.to_secret()).map_err(|_| KeyCheckError::NotSent)?;
    provider.timeout = CHECK_TIMEOUT;
    Ok(provider)
}

/// A call that got no HTTP answer, as a check error.
fn unanswered(e: &CredentialError) -> KeyCheckError {
    match e {
        CredentialError::Unreachable(_)
        | CredentialError::NoAnswer(_)
        | CredentialError::Dropped(_) => KeyCheckError::Network,
        CredentialError::Refused(_) | CredentialError::Skipped(_) => KeyCheckError::NotSent,
        _ => KeyCheckError::Provider { status: 0 },
    }
}

/// Ask OpenRouter whether `key` works and is a management key: one
/// `GET {api_base}/key` ("get current key": the key's own record, with
/// `is_management_key`, `limit` and `limit_remaining`, and the budgets
/// that apply to it). For a key that passes, one `GET {api_base}/credits`
/// follows (the account's credit bought and used, for the balance); that
/// read failing, or taking over [`CREDITS_TIMEOUT`], leaves the balance
/// unknown and never fails the check. Nothing is minted, listed or
/// changed. `api_base` must be `https` (or `http` to this computer, for
/// tests).
///
/// # Errors
///
/// A [`KeyCheckError`]; it and its text never hold the key.
pub async fn check_key(api_base: &str, key: &ManagementKey) -> Result<KeyCheck, KeyCheckError> {
    let provider = checker(api_base, key)?;
    let (status, body) = provider
        .call(Method::GET, "/key", None)
        .await
        .map_err(|e| unanswered(&e))?;
    let mut check = read_check(status, &body)?;
    let credits = provider.call(Method::GET, "/credits", None);
    if let Ok(Ok((StatusCode::OK, body))) = tokio::time::timeout(CREDITS_TIMEOUT, credits).await {
        check.balance_usd = read_balance(&body);
    }
    Ok(check)
}

/// The workspace budget in `data`, the record `GET /key` answered
/// ([`WorkspaceBudget`], with the shape confirmed live).
fn read_budget(data: &Value) -> WorkspaceBudget {
    let all = match data.get("budgets") {
        None | Some(Value::Null) => return WorkspaceBudget::NotAvailable,
        Some(Value::Array(all)) => all,
        Some(_) => return WorkspaceBudget::Unknown,
    };
    let Some(b) = all
        .iter()
        .find(|b| b.get("scope").and_then(Value::as_str) == Some("workspace"))
    else {
        return WorkspaceBudget::None;
    };
    WorkspaceBudget::Set {
        limit_usd: b.get("limit_usd").and_then(Value::as_f64).and_then(usd_up),
        reset: b
            .get("reset_interval")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 16 && s.bytes().all(|c| c.is_ascii_lowercase()))
            .map(str::to_owned),
    }
}

/// The account's balance from OpenRouter's answer to `GET /credits`
/// (`data.total_credits` bought, `data.total_usage` used, in dollars;
/// read with a management key in spike #6 and again live on 2026-11-20):
/// what is left, to the micro-dollar, never below zero. `None` when either figure is missing.
fn read_balance(body: &Value) -> Option<Usd> {
    let figure = |name: &str| {
        body.pointer(&format!("/data/{name}"))
            .and_then(Value::as_f64)
            .filter(|f| f.is_finite() && *f >= 0.0)
    };
    let left = (figure("total_credits")? - figure("total_usage")?).max(0.0);
    let text = format!("{left:.6}");
    let text = text.trim_end_matches('0').trim_end_matches('.');
    text.parse().ok()
}

/// How many of A's running keys a management key can see
/// ([`sees_keys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RunningKeys {
    /// Keys it sees: they are in its account.
    pub seen: usize,
    /// Keys OpenRouter told it aren't there: in another account or
    /// workspace, or deleted on openrouter.ai.
    pub unseen: usize,
    /// Keys not asked about: beyond [`MAX_KEYS_LOOKED_UP`], or the time
    /// for the whole check ran out first.
    pub unchecked: usize,
}

/// Which of the keys `handles` (those of A's running tasks, newest first)
/// `key` can see: one `GET {api_base}/keys/{hash}` for each, reading
/// nothing but whether the key exists, [`LOOKUPS_AT_ONCE`] at a time, for
/// at most [`MAX_KEYS_LOOKED_UP`] of them and twice [`CHECK_TIMEOUT`] in
/// all. Every key is asked about, not only the first one seen: a ledger
/// can hold keys of two accounts, and a management key that sees some of
/// them can't switch the others off or read their spend. Keys that
/// couldn't be asked about in time are reported as `unchecked`, never
/// assumed either way.
///
/// # Errors
///
/// A [`KeyCheckError`]. An HTTP answer other than "found" or "not found"
/// is an answer about the key (401 [`KeyCheckError::Invalid`], 402, 403),
/// not a check that couldn't be made; only the network, a 429 and a 5xx
/// are [`KeyCheckError::inconclusive`]. The time running out before any
/// key was asked about is [`KeyCheckError::Network`].
pub async fn sees_keys(
    api_base: &str,
    key: &ManagementKey,
    handles: &[String],
) -> Result<RunningKeys, KeyCheckError> {
    let provider = std::sync::Arc::new(checker(api_base, key)?);
    // Into the path: nothing but letters and digits.
    if handles
        .iter()
        .any(|h| h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(KeyCheckError::NotSent);
    }
    let counts = std::sync::Mutex::new(RunningKeys::default());
    let look = async {
        // A sliding window: as one lookup ends the next starts, so one slow
        // answer doesn't hold the others back. Dropped (and the lookups
        // under way stopped) if the time runs out.
        let mut asked = handles.iter().take(MAX_KEYS_LOOKED_UP);
        let mut lookups = tokio::task::JoinSet::new();
        loop {
            while lookups.len() < LOOKUPS_AT_ONCE
                && let Some(h) = asked.next()
            {
                let provider = std::sync::Arc::clone(&provider);
                let path = format!("/keys/{h}");
                lookups.spawn(async move { provider.call(Method::GET, &path, None).await });
            }
            let Some(answer) = lookups.join_next().await else {
                break;
            };
            let (status, body) = answer
                .map_err(|_| KeyCheckError::NotSent)?
                .map_err(|e| unanswered(&e))?;
            let mut c = counts.lock().map_err(|_| KeyCheckError::NotSent)?;
            if status == StatusCode::NOT_FOUND {
                c.unseen += 1;
            } else if let Some(e) = refusal(status, &body) {
                return Err(e);
            } else if status.is_success() {
                c.seen += 1;
            } else {
                return Err(KeyCheckError::Provider {
                    status: status.as_u16(),
                });
            }
        }
        Ok(())
    };
    // Someone is watching: bounded as a whole, not per key.
    let cut = tokio::time::timeout(CHECK_TIMEOUT * 2, look).await;
    let mut c = counts.lock().map_or_else(|e| *e.into_inner(), |c| *c);
    match cut {
        Ok(Err(e)) => return Err(e),
        // Out of time before anything was learnt.
        Err(_) if c.seen + c.unseen == 0 && !handles.is_empty() => {
            return Err(KeyCheckError::Network);
        }
        _ => {}
    }
    c.unchecked = handles.len() - c.seen - c.unseen;
    Ok(c)
}

/// What an HTTP status that is an answer about the key itself says.
fn refusal(status: StatusCode, body: &Value) -> Option<KeyCheckError> {
    match status {
        StatusCode::UNAUTHORIZED => {
            let expired = body
                .pointer("/error/message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.to_ascii_lowercase().contains("expired"));
            Some(if expired {
                KeyCheckError::Expired
            } else {
                KeyCheckError::Invalid
            })
        }
        StatusCode::PAYMENT_REQUIRED => Some(KeyCheckError::OutOfCredit),
        StatusCode::FORBIDDEN => Some(KeyCheckError::Forbidden),
        StatusCode::TOO_MANY_REQUESTS => Some(KeyCheckError::RateLimited),
        _ => None,
    }
}

/// OpenRouter's answer to `GET /key` as a result.
fn read_check(status: StatusCode, body: &Value) -> Result<KeyCheck, KeyCheckError> {
    if let Some(e) = refusal(status, body) {
        return Err(e);
    }
    let Some(data) = body.get("data").filter(|_| status == StatusCode::OK) else {
        return Err(KeyCheckError::Provider {
            status: status.as_u16(),
        });
    };
    // `is_provisioning_key` is the older name of the same flag (a real
    // management key has both `true`, checked 2026-11-18). Only an answer
    // that says "no" makes it an ordinary key; one that doesn't say (the
    // flag renamed again) is accepted, and noted as unknown.
    let flag = |name: &str| data.get(name).and_then(Value::as_bool);
    let flags = [flag("is_management_key"), flag("is_provisioning_key")];
    let kind_unknown = if flags.contains(&Some(true)) {
        false
    } else if flags.contains(&Some(false)) {
        return Err(KeyCheckError::NotManagementKey);
    } else {
        true
    };
    let usd = |name: &str| data.get(name).and_then(Value::as_f64).and_then(usd_up);
    Ok(KeyCheck {
        limit_usd: usd("limit"),
        limit_remaining_usd: usd("limit_remaining"),
        expires_at: data
            .get("expires_at")
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 40 && s.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_owned),
        kind_unknown,
        workspace_budget: read_budget(data),
        // Filled in by `check_key`, from a second read.
        balance_usd: None,
        auto_topup: AutoTopup::Unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Not a real key: 30 characters, ending in `wxyz`.
    const KEY: &str = "sk-or-v1-test-0123456789abwxyz";

    fn key() -> ManagementKey {
        ManagementKey::parse(KEY).unwrap()
    }

    #[test]
    fn a_key_never_shows_in_debug_output() {
        let k = key();
        assert_eq!(format!("{k:?}"), "ManagementKey([redacted])");
        let nested = format!("{:?} {:#?}", Some(&k), vec![k.clone()]);
        assert!(!nested.contains("0123456789"), "{nested}");
        assert!(!nested.contains("wxyz"), "{nested}");
        // Nor in the Secret a provider gets, nor in the provider.
        let p = OpenRouterProvider::new("https://openrouter.ai/api/v1", k.to_secret()).unwrap();
        let shown = format!("{:?} {p:?}", k.to_secret());
        assert!(!shown.contains("0123456789"), "{shown}");
    }

    #[test]
    fn problems_and_check_errors_never_hold_the_text() {
        let bad = format!("{KEY} with spaces");
        let e = ManagementKey::parse(&bad).unwrap_err();
        assert_eq!(e, KeyProblem::BadFormat);
        let shown = format!("{e:?} {e} {}", e.code());
        assert!(!shown.contains("0123456789"), "{shown}");
        assert!(
            !format!("{:?}", e.for_file(Path::new("/x/openrouter-mgmt"))).contains("0123456789")
        );
    }

    #[test]
    fn a_pasted_key_is_trimmed_and_checked() {
        let k = ManagementKey::parse(&format!("\u{feff}  {KEY}\r\n")).unwrap();
        assert_eq!(k.to_secret().expose(), KEY);
        assert_eq!(ManagementKey::parse(" \n").unwrap_err(), KeyProblem::Empty);
        assert_eq!(
            ManagementKey::parse("\u{feff}").unwrap_err(),
            KeyProblem::Empty
        );
        for bad in ["sk or", "sk-or\u{0}x", "sk-ör-v1", &"k".repeat(513)] {
            assert_eq!(
                ManagementKey::parse(bad).unwrap_err(),
                KeyProblem::BadFormat
            );
        }
    }

    #[test]
    fn only_the_last_four_characters_are_shown() {
        assert_eq!(key().last4(), "wxyz");
        // Too short to show four of.
        assert_eq!(ManagementKey::parse("short-key-12345").unwrap().last4(), "");
        assert_eq!(
            ManagementKey::parse("short-key-123456").unwrap().last4(),
            "3456"
        );
    }

    #[test]
    fn the_file_store_keeps_one_key_and_shows_only_its_tail() {
        let dir = tempfile::tempdir().unwrap();
        // The data directory may not exist yet.
        let store = FileKeyStore::new(dir.path().join("data").join("openrouter-mgmt"));
        assert_eq!(store.status(), KeyStatus::NotSet);
        assert!(store.get().unwrap().is_none());
        assert!(!store.remove().unwrap());

        store.set(&key()).unwrap();
        assert_eq!(
            store.status(),
            KeyStatus::Set {
                last4: "wxyz".into()
            }
        );
        let shown = format!("{:?} {store:?}", store.status());
        assert!(!shown.contains("0123456789"), "{shown}");
        assert_eq!(store.get().unwrap().unwrap().to_secret().expose(), KEY);
        // The file is what `from_key_file` reads: the key and a newline.
        assert_eq!(
            std::fs::read_to_string(store.path()).unwrap(),
            format!("{KEY}\n")
        );
        assert!(
            OpenRouterProvider::from_key_file("https://openrouter.ai/api/v1", store.path()).is_ok()
        );

        // A second key replaces the first; no temporary file is left.
        let other = ManagementKey::parse("sk-or-v1-test-another-key-5678").unwrap();
        store.set(&other).unwrap();
        assert_eq!(
            store.status(),
            KeyStatus::Set {
                last4: "5678".into()
            }
        );
        let names: Vec<_> = std::fs::read_dir(store.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["openrouter-mgmt"]);

        assert!(store.remove().unwrap());
        assert_eq!(store.status(), KeyStatus::NotSet);
        assert!(!store.path().exists());
    }

    #[test]
    fn a_key_file_with_a_byte_order_mark_or_more_lines_reads_as_its_first_line() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
        store.set(&key()).unwrap();
        // Rewritten by hand in an editor, in place (keeps its permissions).
        std::fs::write(store.path(), format!("\u{feff}{KEY}\r\nnotes\n")).unwrap();
        assert_eq!(store.get().unwrap().unwrap().to_secret().expose(), KEY);
        std::fs::write(store.path(), "\n").unwrap();
        assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::Empty));
        std::fs::write(store.path(), "two words\n").unwrap();
        assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::BadFormat));
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::PermissionsExt as _;

        fn mode(p: &Path) -> u32 {
            std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
        }

        #[test]
        fn the_key_file_is_written_private_whatever_was_there() {
            let dir = tempfile::tempdir().unwrap();
            let store = FileKeyStore::new(dir.path().join("data").join("openrouter-mgmt"));
            store.set(&key()).unwrap();
            assert_eq!(mode(store.path()), 0o600);
            assert_eq!(mode(store.dir()), 0o700, "a data directory it made");

            // A hand-made file others can read is refused when read, and
            // replaced by a private one when a key is saved.
            std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                store.status(),
                KeyStatus::Unusable(KeyProblem::LoosePermissions { mode: 0o644 })
            );
            store.set(&key()).unwrap();
            assert_eq!(mode(store.path()), 0o600);
            assert_eq!(
                store.status(),
                KeyStatus::Set {
                    last4: "wxyz".into()
                }
            );
        }

        #[test]
        fn a_write_replaces_the_file_in_one_step() {
            use std::os::unix::fs::MetadataExt as _;
            let dir = tempfile::tempdir().unwrap();
            let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
            store.set(&key()).unwrap();
            // A reader that opened the old file keeps the old key, whole:
            // the new one is a new file renamed over it, not a rewrite.
            let mut old = std::fs::File::open(store.path()).unwrap();
            let before = std::fs::metadata(store.path()).unwrap().ino();
            let other = ManagementKey::parse("sk-or-v1-test-another-key-5678").unwrap();
            store.set(&other).unwrap();
            assert_ne!(std::fs::metadata(store.path()).unwrap().ino(), before);
            let mut text = String::new();
            old.read_to_string(&mut text).unwrap();
            assert_eq!(text, format!("{KEY}\n"));
        }

        #[test]
        fn a_failed_write_leaves_the_old_key_and_no_temporary_file() {
            let dir = tempfile::tempdir().unwrap();
            let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
            store.set(&key()).unwrap();
            // The folder can't be written to: no temporary file, no rename.
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
            let other = ManagementKey::parse("sk-or-v1-test-another-key-5678").unwrap();
            let r = store.set(&other);
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            // Root writes anywhere, so there the write goes through; the
            // next test fails a write for root too.
            if rustix::process::geteuid().is_root() {
                assert!(r.is_ok());
            } else {
                assert_eq!(
                    r.unwrap_err(),
                    KeyProblem::WriteFailed(io::ErrorKind::PermissionDenied)
                );
                assert_eq!(store.get().unwrap().unwrap().to_secret().expose(), KEY);
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }

        /// A write that fails at the last step, the rename (here: onto a
        /// folder, which fails for every user, root included): the
        /// temporary file, which held the key, is gone again.
        #[test]
        fn a_write_that_fails_at_the_rename_leaves_no_copy_of_the_key() {
            let dir = tempfile::tempdir().unwrap();
            let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
            std::fs::create_dir(store.path()).unwrap();
            let e = store.write_new(&key()).unwrap_err();
            assert!(matches!(e, KeyProblem::WriteFailed(_)), "{e:?}");
            let names: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, ["openrouter-mgmt"], "only the folder");
            assert!(store.path().is_dir());
        }

        /// Files an interrupted write left behind hold a whole key: the
        /// next save, a removal and a sweep each delete them. Nothing else
        /// in the folder is touched, and no link is followed.
        #[test]
        fn stale_temporary_files_are_deleted_and_nothing_else() {
            let stale = |dir: &Path, tag: &str| dir.join(format!(".openrouter-mgmt.{tag}.tmp"));
            for how in ["sweep", "set", "remove", "remove with no key"] {
                let dir = tempfile::tempdir().unwrap();
                let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
                if how != "remove with no key" {
                    store.set(&key()).unwrap();
                }
                // Two left by a crash between the write and the rename.
                for tag in ["00000000deadbeef", "1234.5678.9"] {
                    std::fs::write(stale(dir.path(), tag), format!("{KEY}\n")).unwrap();
                }
                // Not ours to delete: other names, a folder and a link
                // that are named like one.
                let others = [
                    dir.path().join(".openrouter-mgmt.tmp.keep"),
                    dir.path().join("openrouter-mgmt.0.tmp"),
                    dir.path().join(".other.0.tmp"),
                    dir.path().join("notes.txt"),
                ];
                for o in &others {
                    std::fs::write(o, "kept\n").unwrap();
                }
                let folder = stale(dir.path(), "folder");
                std::fs::create_dir(&folder).unwrap();
                let link = stale(dir.path(), "link");
                std::os::unix::fs::symlink(&others[3], &link).unwrap();

                match how {
                    "sweep" => assert_eq!(store.sweep(), 2),
                    "set" => store.set(&key()).unwrap(),
                    "remove" => assert!(store.remove().unwrap()),
                    _ => assert!(!store.remove().unwrap()),
                }
                for tag in ["00000000deadbeef", "1234.5678.9"] {
                    assert!(!stale(dir.path(), tag).exists(), "{how}: {tag} is left");
                }
                for o in &others {
                    assert_eq!(std::fs::read_to_string(o).unwrap(), "kept\n", "{how}");
                }
                assert!(folder.is_dir(), "{how}");
                assert!(
                    std::fs::symlink_metadata(&link).unwrap().is_symlink(),
                    "{how}"
                );
                // And no copy of the key is left anywhere but the key file.
                let with_key: Vec<_> = std::fs::read_dir(dir.path())
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .filter(|p| p.is_file())
                    .filter(|p| std::fs::read_to_string(p).unwrap().contains(KEY))
                    .collect();
                let want: Vec<PathBuf> = if how.starts_with("remove") {
                    Vec::new()
                } else {
                    vec![store.path().to_owned()]
                };
                assert_eq!(with_key, want, "{how}");
            }
        }

        /// Review R2-n3: a key file that is there but can't be looked at
        /// is "can't be read", not "not set"; and a failed read isn't
        /// remembered.
        #[test]
        fn a_key_file_that_cant_be_looked_at_is_unreadable_not_missing() {
            let dir = tempfile::tempdir().unwrap();
            let folder = dir.path().join("data");
            let store = FileKeyStore::new(folder.join("openrouter-mgmt"));
            store.set(&key()).unwrap();
            let set = KeyStatus::Set {
                last4: "wxyz".into(),
            };
            assert_eq!(store.status(), set);
            // The folder can't be searched: the file can't even be seen.
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
            let hidden = store.status();
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
            if !rustix::process::geteuid().is_root() {
                assert_eq!(
                    hidden,
                    KeyStatus::Unusable(KeyProblem::Unreadable(io::ErrorKind::PermissionDenied))
                );
            }
            // Readable again: the answer is the file's, not the failure's.
            assert_eq!(store.status(), set);
            // Nothing there at all is "not set".
            store.remove().unwrap();
            assert_eq!(store.status(), KeyStatus::NotSet);
        }

        /// A second name for the key file (a hard link) would keep the key
        /// on disk after Remove: such a file is refused.
        #[test]
        fn a_hard_linked_key_file_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
            store.set(&key()).unwrap();
            std::fs::hard_link(store.path(), dir.path().join("copy")).unwrap();
            assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::HardLinked));
            let e = OpenRouterProvider::from_key_file("https://openrouter.ai/api/v1", store.path())
                .unwrap_err();
            assert!(e.to_string().contains("hard link"), "{e}");
            // Saving again makes a file of its own, and the old key doesn't
            // live on under the other name: that file is emptied.
            let copy = dir.path().join("copy");
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), format!("{KEY}\n"));
            let other = ManagementKey::parse("sk-or-v1-test-another-key-5678").unwrap();
            store.set(&other).unwrap();
            assert_eq!(
                store.status(),
                KeyStatus::Set {
                    last4: "5678".into()
                }
            );
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), "");
            // The same on Remove: no name keeps the key.
            let again = dir.path().join("again");
            std::fs::hard_link(store.path(), &again).unwrap();
            assert!(store.remove().unwrap());
            assert!(!store.path().exists());
            assert_eq!(std::fs::read_to_string(&again).unwrap(), "");
        }

        #[test]
        fn a_symlink_is_refused_and_never_written_through() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("elsewhere");
            std::fs::write(&target, "untouched\n").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
            let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
            std::os::unix::fs::symlink(&target, store.path()).unwrap();

            assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::Symlink));
            assert_eq!(store.get().unwrap_err(), KeyProblem::Symlink);
            assert_eq!(store.set(&key()).unwrap_err(), KeyProblem::Symlink);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "no temp");

            // Removing takes the link away, not what it points to, and
            // doesn't call that "removed": the other file may hold the key.
            // Then a key can be saved.
            assert_eq!(store.remove().unwrap_err(), KeyProblem::CopyLeft);
            assert!(std::fs::symlink_metadata(store.path()).is_err());
            assert_eq!(store.status(), KeyStatus::NotSet);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
            store.set(&key()).unwrap();
            assert!(std::fs::symlink_metadata(store.path()).unwrap().is_file());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        }

        #[test]
        fn a_folder_is_refused_and_never_removed() {
            let dir = tempfile::tempdir().unwrap();
            let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
            std::fs::create_dir(store.path()).unwrap();
            assert_eq!(
                store.status(),
                KeyStatus::Unusable(KeyProblem::NotRegularFile)
            );
            assert_eq!(store.set(&key()).unwrap_err(), KeyProblem::NotRegularFile);
            assert_eq!(store.remove().unwrap_err(), KeyProblem::NotRegularFile);
            assert!(store.path().is_dir());
        }

        #[test]
        fn another_users_file_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("openrouter-mgmt");
            FileKeyStore::new(&path).set(&key()).unwrap();
            // The same file, seen by a process running as someone else.
            let other = FileKeyStore::new(&path).owned_by(this_user() + 1);
            assert_eq!(other.status(), KeyStatus::Unusable(KeyProblem::WrongOwner));
            assert_eq!(other.get().unwrap_err(), KeyProblem::WrongOwner);
            assert_eq!(other.set(&key()).unwrap_err(), KeyProblem::WrongOwner);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no temp");
            // And a new file that turns out not to be this user's gets no key.
            std::fs::remove_file(&path).unwrap();
            assert_eq!(other.set(&key()).unwrap_err(), KeyProblem::WrongOwner);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    /// The status is worked out once per state of the file: asking again
    /// doesn't read the key again, and every change is seen.
    #[test]
    fn the_status_is_remembered_until_the_file_changes() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
        assert_eq!(store.status(), KeyStatus::NotSet);
        assert_eq!(store.reads.load(SeqCst), 0, "no file, nothing read");
        store.set(&key()).unwrap();
        let set = KeyStatus::Set {
            last4: "wxyz".into(),
        };
        for _ in 0..5 {
            assert_eq!(store.status(), set);
        }
        assert_eq!(store.reads.load(SeqCst), 1, "read once for five answers");
        // Replaced by a key of the same length: a new file, so seen.
        let other = ManagementKey::parse("sk-or-v1-test-0123456789ab5678").unwrap();
        store.set(&other).unwrap();
        assert_eq!(
            store.status(),
            KeyStatus::Set {
                last4: "5678".into()
            }
        );
        assert_eq!(store.reads.load(SeqCst), 2);
        // Emptied in place, then removed.
        std::fs::write(store.path(), "").unwrap();
        assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::Empty));
        assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::Empty));
        assert_eq!(store.reads.load(SeqCst), 3);
        store.remove().unwrap();
        assert_eq!(store.status(), KeyStatus::NotSet);
        assert_eq!(store.reads.load(SeqCst), 3);
    }

    /// Review R2-n4: the store's `Debug` shows where the file is, and
    /// nothing of the key: not the status it remembers, with its last
    /// four characters.
    #[test]
    fn the_stores_debug_output_has_nothing_of_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
        store.set(&key()).unwrap();
        assert_eq!(
            store.status(),
            KeyStatus::Set {
                last4: "wxyz".into()
            }
        );
        let shown = format!("{store:?} {store:#?}");
        assert!(shown.contains("openrouter-mgmt"), "{shown}");
        assert!(!shown.contains("wxyz"), "{shown}");
        assert!(!shown.contains("last4"), "{shown}");
    }

    #[test]
    fn the_memory_store_keeps_a_key_off_the_disk() {
        let store = MemoryKeyStore::new();
        assert_eq!(store.status(), KeyStatus::NotSet);
        assert!(!store.remove().unwrap());
        store.set(&key()).unwrap();
        assert_eq!(
            store.status(),
            KeyStatus::Set {
                last4: "wxyz".into()
            }
        );
        assert!(!format!("{store:?}").contains("0123456789"));
        assert!(store.remove().unwrap());
        assert!(store.get().unwrap().is_none());
    }

    #[test]
    fn a_fingerprint_tells_keys_apart_and_gives_nothing_away() {
        use crate::credentials::CredentialProvider as _;
        let a = fingerprint(KEY);
        assert_eq!(a, fingerprint(KEY));
        assert_ne!(a, fingerprint("sk-or-v1-test-0123456789abwxyy"));
        assert_eq!(a.len(), 16);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        for part in ["wxyz", "0123", "sk-or"] {
            assert!(!a.contains(part), "{a}");
        }
        let p = OpenRouterProvider::new("https://openrouter.ai/api/v1", key().to_secret()).unwrap();
        assert_eq!(p.fingerprint(), Some(a));
    }

    /// The app, the CLI and the backend read the file by the same rules:
    /// what the app calls not a key, `from_key_file` refuses too.
    #[test]
    fn every_reader_refuses_text_that_cant_be_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileKeyStore::new(dir.path().join("openrouter-mgmt"));
        store.set(&key()).unwrap();
        for bad in ["sk-or\tv1\n", "sk-ör-v1\n", "two words\n"] {
            std::fs::write(store.path(), bad).unwrap();
            assert_eq!(store.status(), KeyStatus::Unusable(KeyProblem::BadFormat));
            let e = OpenRouterProvider::from_key_file("https://openrouter.ai/api/v1", store.path())
                .unwrap_err();
            assert!(e.to_string().contains("does not hold a key"), "{e}");
        }
        // The wording for a write that failed says "write".
        let e = KeyProblem::WriteFailed(io::ErrorKind::PermissionDenied).for_file(store.path());
        assert!(e.to_string().contains("could not write"), "{e}");
    }

    #[test]
    fn the_workspace_budget_is_read_from_the_keys_record() {
        let budget = |data: Value| {
            let check = read_check(StatusCode::OK, &json!({ "data": data })).unwrap();
            serde_json::to_value(check.workspace_budget).unwrap()
        };
        let with = |budgets: Value| budget(json!({"is_management_key": true, "budgets": budgets}));
        // As spike #6 saw it on a key of the owner's workspace.
        assert_eq!(
            with(json!([
                {"scope": "key_limit", "limit_usd": 0.005, "reset_interval": null},
                {"scope": "workspace", "limit_usd": 2, "spend_usd": 0.25,
                 "reset_interval": "daily", "resets_at": "2026-11-13T00:00:00.000Z"},
            ])),
            json!({"state": "set", "limit_usd": "2", "reset": "daily"})
        );
        // One that never resets, and one whose amount isn't where expected.
        assert_eq!(
            with(json!([{"scope": "workspace", "limit_usd": 50.5, "reset_interval": null}])),
            json!({"state": "set", "limit_usd": "50.5"})
        );
        assert_eq!(
            with(json!([{"scope": "workspace", "limit": "a lot", "reset_interval": "DAILY!"}])),
            json!({"state": "set"})
        );
        // Budgets are listed, none for the workspace: not an error.
        assert_eq!(with(json!([])), json!({"state": "none"}));
        assert_eq!(
            with(json!([{"scope": "key_limit", "limit_usd": 1}])),
            json!({"state": "none"})
        );
        // No list at all: the plan or the API doesn't offer one.
        assert_eq!(
            budget(json!({"is_management_key": true})),
            json!({"state": "not_available"})
        );
        assert_eq!(with(Value::Null), json!({"state": "not_available"}));
        // Something else where the list should be.
        assert_eq!(with(json!("soon")), json!({"state": "unknown"}));
        assert_eq!(with(json!({"workspace": 2})), json!({"state": "unknown"}));
    }

    #[test]
    fn the_balance_is_what_is_left_of_the_credit() {
        let left = |body: Value| read_balance(&body).map(|u| u.to_string());
        let credits = |bought: Value, used: Value| {
            left(json!({"data": {"total_credits": bought, "total_usage": used}}))
        };
        assert_eq!(credits(json!(25), json!(4.5)).as_deref(), Some("20.5"));
        // To the micro-dollar, without the noise of the subtraction.
        assert_eq!(credits(json!(10), json!(0.0426)).as_deref(), Some("9.9574"));
        assert_eq!(credits(json!(5), json!(5)).as_deref(), Some("0"));
        // Used more than bought (it happens: usage is booked late): none left.
        assert_eq!(credits(json!(5), json!(5.25)).as_deref(), Some("0"));
        // A figure missing or not a number: unknown, not zero.
        assert_eq!(credits(json!(25), Value::Null), None);
        assert_eq!(credits(json!("25"), json!(1)), None);
        assert_eq!(credits(json!(-1), json!(0)), None);
        assert_eq!(left(json!({"error": {"code": 403}})), None);
    }

    #[test]
    fn auto_top_up_crosses_as_true_false_or_unknown() {
        let wire = |a: AutoTopup| serde_json::to_value(a).unwrap();
        assert_eq!(wire(AutoTopup::On), json!(true));
        assert_eq!(wire(AutoTopup::Off), json!(false));
        assert_eq!(wire(AutoTopup::Unknown), json!("unknown"));
        // Nothing in OpenRouter's answers is read as saying either way yet.
        let check = read_check(
            StatusCode::OK,
            &json!({"data": {"is_management_key": true, "auto_topup": true}}),
        )
        .unwrap();
        assert_eq!(check.auto_topup, AutoTopup::Unknown);
        assert_eq!(check.balance_usd, None, "read by a second call");
    }

    #[test]
    fn openrouters_answers_map_to_codes() {
        let check = |status: u16, body: Value| {
            read_check(StatusCode::from_u16(status).unwrap(), &body).map_err(|e| e.code())
        };
        let ok = check(
            200,
            json!({"data": {"label": "sk-or-v1-abc...xyz", "is_management_key": true,
                "limit": 25.0, "limit_remaining": 12.5, "usage": 12.5,
                "expires_at": "2027-01-01T00:00:00.000Z"}}),
        )
        .unwrap();
        assert_eq!(ok.limit_usd.unwrap().to_string(), "25");
        assert_eq!(ok.limit_remaining_usd.unwrap().to_string(), "12.5");
        assert_eq!(ok.expires_at.as_deref(), Some("2027-01-01T00:00:00.000Z"));
        // No limit: nothing to show. The older flag name counts too.
        let ok = check(
            200,
            json!({"data": {"is_provisioning_key": true, "limit": null, "limit_remaining": null}}),
        )
        .unwrap();
        assert_eq!(
            (ok.limit_usd, ok.limit_remaining_usd, ok.expires_at),
            (None, None, None)
        );
        assert!(!ok.kind_unknown);
        // What a real management key answers (both flags, no limit).
        let ok = check(
            200,
            json!({"data": {"is_management_key": true, "is_provisioning_key": true,
                "limit": null, "limit_remaining": null}}),
        )
        .unwrap();
        assert!(!ok.kind_unknown);
        // Accepted, but OpenRouter doesn't say what kind of key it is (the
        // flag renamed again): not called an ordinary key; noted instead.
        let ok = check(200, json!({"data": {"limit": 1.0}})).unwrap();
        assert!(ok.kind_unknown);
        assert_eq!(ok.limit_usd.unwrap().to_string(), "1");

        let err = |status: u16, body: Value| check(status, body).unwrap_err();
        assert_eq!(
            err(
                200,
                json!({"data": {"is_management_key": false, "is_provisioning_key": false}})
            ),
            "not_management_key"
        );
        // One flag saying "no" is enough, whatever its name.
        assert_eq!(
            err(200, json!({"data": {"is_management_key": false}})),
            "not_management_key"
        );
        assert_eq!(
            err(200, json!({"data": {"is_provisioning_key": false}})),
            "not_management_key"
        );
        assert_eq!(
            err(
                401,
                json!({"error": {"message": "User not found.", "code": 401}})
            ),
            "invalid"
        );
        assert_eq!(err(401, Value::Null), "invalid");
        assert_eq!(
            err(
                401,
                json!({"error": {"message": "API key expired.", "code": 401}})
            ),
            "expired"
        );
        assert_eq!(err(429, Value::Null), "rate_limited");
        assert_eq!(err(500, json!({"error": {"message": "oops"}})), "provider");
        assert_eq!(err(403, Value::Null), "forbidden");
        assert_eq!(
            err(402, json!({"error": {"message": "Insufficient credits"}})),
            "out_of_credit"
        );
        assert_eq!(err(404, Value::Null), "provider");
        // Which failures say nothing about the key itself.
        for (e, inconclusive) in [
            (KeyCheckError::Network, true),
            (KeyCheckError::RateLimited, true),
            (KeyCheckError::Provider { status: 503 }, true),
            (KeyCheckError::Provider { status: 0 }, true),
            (KeyCheckError::Provider { status: 404 }, false),
            (KeyCheckError::Invalid, false),
            (KeyCheckError::Expired, false),
            (KeyCheckError::NotManagementKey, false),
            (KeyCheckError::OutOfCredit, false),
            (KeyCheckError::Forbidden, false),
            (KeyCheckError::NotSent, false),
        ] {
            assert_eq!(e.inconclusive(), inconclusive, "{e:?}");
        }
        // 200 without the record.
        assert_eq!(err(200, Value::Null), "provider");
        assert_eq!(
            read_check(StatusCode::BAD_GATEWAY, &Value::Null).unwrap_err(),
            KeyCheckError::Provider { status: 502 }
        );
    }

    mod data_dir_store {
        use std::sync::Arc;

        use batonly_core::crypto::{
            BackendSource, DeviceKeyStore, KeyStorePreference, MemorySecretBackend, SecretBackend,
        };

        use super::*;

        fn keys(
            data: &Path,
            b: &Arc<MemorySecretBackend>,
            p: KeyStorePreference,
        ) -> Arc<DeviceKeyStore> {
            let b = Arc::clone(b);
            let source: BackendSource =
                Arc::new(move |_| Ok(Arc::clone(&b) as Arc<dyn SecretBackend>));
            Arc::new(DeviceKeyStore::open(data.join("keys"), "batonly-test", source, p).unwrap())
        }

        fn os_store(data: &Path, b: &Arc<MemorySecretBackend>) -> DataDirKeyStore {
            DataDirKeyStore::with_key_store(data, keys(data, b, KeyStorePreference::Auto))
        }

        fn in_os(b: &MemorySecretBackend) -> bool {
            b.accounts().iter().any(|a| a.ends_with(".openrouter-mgmt"))
        }

        #[test]
        fn with_files_it_is_the_key_file() {
            let dir = tempfile::tempdir().unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let s = DataDirKeyStore::with_key_store(
                dir.path(),
                keys(dir.path(), &b, KeyStorePreference::Files),
            );
            assert!(s.get().unwrap().is_none());
            assert_eq!(s.revision(), None);
            s.set(&key()).unwrap();
            assert!(dir.path().join(KEY_FILE_NAME).exists());
            assert_eq!(
                s.status(),
                KeyStatus::Set {
                    last4: key().last4()
                }
            );
            #[cfg(unix)]
            assert!(matches!(s.revision(), Some(KeyRevision::File(_))));
            #[cfg(not(unix))]
            assert!(matches!(s.revision(), Some(KeyRevision::Key(_))));
            assert_eq!(b.accounts(), Vec::<String>::new());
            assert!(s.remove().unwrap());
            assert!(!dir.path().join(KEY_FILE_NAME).exists());
        }

        #[test]
        fn a_key_file_moves_into_the_os_store() {
            let dir = tempfile::tempdir().unwrap();
            FileKeyStore::new(dir.path().join(KEY_FILE_NAME))
                .set(&key())
                .unwrap();
            // Held open, to see what becomes of the file's bytes.
            let mut held = std::fs::File::open(dir.path().join(KEY_FILE_NAME)).unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let s = os_store(dir.path(), &b);
            // The file's stamp on Unix; elsewhere the key's fingerprint.
            #[cfg(unix)]
            assert!(matches!(s.revision(), Some(KeyRevision::File(_))));
            #[cfg(not(unix))]
            assert!(matches!(s.revision(), Some(KeyRevision::Key(_))));
            assert_eq!(s.get().unwrap().unwrap().last4(), key().last4());
            assert!(!dir.path().join(KEY_FILE_NAME).exists());
            // Overwritten before it was removed.
            let mut left = Vec::new();
            held.read_to_end(&mut left).unwrap();
            assert!(!left.is_empty() && left.iter().all(|&x| x == 0), "{left:?}");
            assert!(in_os(&b));
            assert_eq!(s.get().unwrap().unwrap().0.as_str(), KEY);
            assert!(matches!(s.revision(), Some(KeyRevision::Key(_))));
            assert_eq!(
                s.status(),
                KeyStatus::Set {
                    last4: key().last4()
                }
            );
        }

        #[cfg(unix)]
        #[test]
        fn a_hard_linked_key_file_is_not_shredded() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(KEY_FILE_NAME);
            let store = FileKeyStore::new(&file);
            store.set(&key()).unwrap();
            std::fs::hard_link(&file, dir.path().join("other-name")).unwrap();
            assert!(matches!(store.shred(), Err(KeyProblem::HardLinked)));
            // Neither name was overwritten.
            let other = std::fs::read_to_string(dir.path().join("other-name")).unwrap();
            assert_eq!(other.trim(), KEY);
        }

        #[test]
        fn set_and_remove_use_the_os_store_only() {
            let dir = tempfile::tempdir().unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let s = os_store(dir.path(), &b);
            assert_eq!(s.status(), KeyStatus::NotSet);
            s.set(&key()).unwrap();
            assert!(!dir.path().join(KEY_FILE_NAME).exists());
            let first = s.revision();
            let other = ManagementKey::parse("sk-or-v1-another-key-00000000009876").unwrap();
            s.set(&other).unwrap();
            assert_ne!(s.revision(), first);
            assert_eq!(s.get().unwrap().unwrap().last4(), "9876");
            assert!(s.remove().unwrap());
            assert!(!in_os(&b));
            assert!(!s.remove().unwrap());
            assert_eq!(s.revision(), None);
        }

        #[test]
        fn a_new_key_is_not_overwritten_by_an_old_file() {
            let dir = tempfile::tempdir().unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let s = os_store(dir.path(), &b);
            // A key dropped in by hand, not yet read.
            FileKeyStore::new(dir.path().join(KEY_FILE_NAME))
                .set(&key())
                .unwrap();
            let other = ManagementKey::parse("sk-or-v1-another-key-00000000009876").unwrap();
            s.set(&other).unwrap();
            assert!(!dir.path().join(KEY_FILE_NAME).exists());
            assert_eq!(s.get().unwrap().unwrap().last4(), "9876");
        }

        #[cfg(unix)]
        #[test]
        fn an_unusable_key_file_is_not_moved() {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(KEY_FILE_NAME);
            std::fs::write(&file, format!("{KEY}\n")).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let s = os_store(dir.path(), &b);
            assert!(matches!(
                s.get(),
                Err(KeyProblem::LoosePermissions { mode: 0o644 })
            ));
            assert!(!in_os(&b));
            // Saving replaces it.
            s.set(&key()).unwrap();
            assert!(!file.exists());
            assert!(in_os(&b));
        }

        #[test]
        fn an_os_store_that_cant_be_reached_is_an_error_not_a_file() {
            let dir = tempfile::tempdir().unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let s = os_store(dir.path(), &b);
            s.set(&key()).unwrap();
            b.set_available(false);
            assert!(matches!(s.get(), Err(KeyProblem::OsStore)));
            assert_eq!(s.set(&key()), Err(KeyProblem::OsStore));
            assert_eq!(s.status(), KeyStatus::Unusable(KeyProblem::OsStore));
            assert!(!dir.path().join(KEY_FILE_NAME).exists());
            b.set_available(true);
            assert_eq!(s.get().unwrap().unwrap().last4(), key().last4());
        }
    }
}
