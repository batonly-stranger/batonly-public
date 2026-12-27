//! Secret storage behind a trait
//! ([pairing.md § Device identity](../../../../docs/protocol/pairing.md#device-identity)).
//!
//! [`MemoryKeyStore`] (tests, ephemeral devices), [`FileKeyStore`], one
//! `0600` file per entry in a `0700` directory, which the spec allows "only
//! when none exists", and [`DeviceKeyStore`](super::DeviceKeyStore), which
//! keeps a device's entries in the OS key store when it can (#285,
//! `docs/dev/key-storage.md`).

use std::collections::HashMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

/// Why a key store operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyStoreError {
    /// The entry name is not `[a-z0-9][a-z0-9._-]{0,63}`.
    #[error("invalid key store entry name {0:?}")]
    BadName(String),
    /// A key file or the directory is a symlink, is not owned by this user,
    /// or is accessible to other users.
    #[error(
        "{0} is a symlink, not owned by this user, or accessible to other users; expected a real file with mode 0600 (directory 0700)"
    )]
    Permissions(PathBuf),
    /// An I/O error.
    #[error("key store I/O error: {0}")]
    Io(String),
    /// The OS key store failed or can't be reached. Never holds a secret.
    #[error("OS key store: {0}")]
    OsStore(String),
    /// A secret written to the OS key store did not read back the same.
    #[error("OS key store: {0} did not read back as written")]
    Mismatch(String),
    /// The OS key store already holds a different secret under the name a
    /// file is being moved to: neither is overwritten.
    #[error("OS key store: it already holds a different {0}; nothing was overwritten")]
    Conflict(String),
    /// The OS key store held this device's identity and no longer does
    /// (the keychain was reset, the item deleted). Never answered with a new
    /// identity.
    #[error(
        "the OS key store no longer holds this device's identity; restore the key store from a backup. Do not delete keys/key-location.key or the data folder: that makes a new identity, and every pairing is lost (docs/dev/key-storage.md)"
    )]
    IdentityMissing,
    /// The record of where a device's secrets are kept
    /// (`key-location.key`) is unreadable or from a newer build.
    #[error("{0}: not a key location record this build understands")]
    BadLocation(PathBuf),
}

/// The words that open the [`KeyStoreError::IdentityMissing`] message, so a screen can tell it from the text
/// (C89, #1777). A test keeps the message and this in step.
pub const IDENTITY_MISSING_CAUSE: &str = "the OS key store no longer holds this device's identity";

/// Whether a start error's text is [`KeyStoreError::IdentityMissing`].
#[must_use]
pub fn is_identity_missing(text: &str) -> bool {
    text.contains(IDENTITY_MISSING_CAUSE)
}

impl KeyStoreError {
    /// Whether the OS key store failed (rather than a file, a name or a
    /// record).
    #[must_use]
    pub fn in_os_store(&self) -> bool {
        matches!(self, Self::OsStore(_))
    }

    /// Whether the OS key store refused access: a locked macOS keychain,
    /// for one.
    #[must_use]
    pub fn refused_access(&self) -> bool {
        matches!(self, Self::OsStore(s) if s.starts_with(super::os_store::NO_ACCESS))
    }
}

impl From<std::io::Error> for KeyStoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

trait Held {}
impl<T> Held for T {}

/// An exclusive lock on a key store, held until dropped. Read-modify-write
/// sequences (load, rotate, save) run under it, so two processes using the
/// same store cannot interleave.
pub struct StoreLock<'a> {
    _held: Box<dyn Held + 'a>,
}

impl<'a> StoreLock<'a> {
    /// A lock held by `guard` (a mutex guard, a locked file, ...) until the
    /// returned value is dropped.
    pub fn new<T: 'a>(guard: T) -> Self {
        Self {
            _held: Box::new(guard),
        }
    }
}

impl std::fmt::Debug for StoreLock<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreLock")
    }
}

/// Named secret entries. Implementations must keep secrets away from other
/// users and should zeroise copies they hold.
pub trait KeyStore: Send + Sync {
    /// The secret stored under `name`, if any.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`].
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError>;

    /// Store `secret` under `name`, replacing any previous value atomically.
    /// Concurrent writers of the same entry should hold [`lock`](Self::lock).
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`].
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError>;

    /// Delete `name`. Deleting a missing entry is not an error.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`].
    fn delete(&self, name: &str) -> Result<(), KeyStoreError>;

    /// Remove `name` from the key store, overwriting it first where that is
    /// possible: like [`delete`](Self::delete), and where the store keeps
    /// the secret in a file, the file is overwritten with zeros before it
    /// is unlinked ([`FileKeyStore::shred`]). The overwrite is best effort:
    /// it reaches only the file as it is now, not copies an earlier write
    /// left (a write replaces the file by rename, without zeroing the one
    /// it replaces), nor blocks an SSD, a copy-on-write file system, a
    /// snapshot or a backup kept. Used for a secret that must not outlive
    /// its use, such as a device key replaced by a rotation. Removing a
    /// missing entry is not an error.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`].
    fn shred(&self, name: &str) -> Result<(), KeyStoreError> {
        self.delete(name)
    }

    /// Overwrite and remove the temporary files an interrupted
    /// [`put`](Self::put) left, where the store writes files
    /// ([`FileKeyStore::shred_temp_files`]); nothing elsewhere (a store
    /// that writes no temporary files has none to leave, so the default
    /// returns 0). Call it under [`lock`](Self::lock). Returns how many
    /// were removed.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`] reading the store's directory, or when a temporary
    /// file is left that could not be overwritten and removed (X1): a
    /// caller that needs them gone keeps what it would otherwise drop and
    /// tries again later.
    fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
        Ok(0)
    }

    /// Take the store's exclusive lock, blocking until it is free. It must
    /// exclude other processes as well as other threads, and is not
    /// re-entrant.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`].
    fn lock(&self) -> Result<StoreLock<'_>, KeyStoreError>;
}

pub(super) fn check_name(name: &str) -> Result<(), KeyStoreError> {
    let b = name.as_bytes();
    let first = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let ok = !b.is_empty()
        && b.len() <= 64
        && first(b[0])
        && b[1..]
            .iter()
            .all(|&c| first(c) || matches!(c, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(KeyStoreError::BadName(name.to_owned()))
    }
}

/// An in-memory key store. Values are zeroised when replaced, deleted or
/// dropped.
#[derive(Default)]
pub struct MemoryKeyStore {
    entries: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    lock: Mutex<()>,
}

impl std::fmt::Debug for MemoryKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryKeyStore { .. }")
    }
}

impl MemoryKeyStore {
    fn entries(&self) -> MutexGuard<'_, HashMap<String, Zeroizing<Vec<u8>>>> {
        // A panic while holding the lock cannot leave a half-written entry.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl KeyStore for MemoryKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        check_name(name)?;
        Ok(self.entries().get(name).cloned())
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_name(name)?;
        self.entries()
            .insert(name.to_owned(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), KeyStoreError> {
        check_name(name)?;
        self.entries().remove(name);
        Ok(())
    }

    fn lock(&self) -> Result<StoreLock<'_>, KeyStoreError> {
        Ok(StoreLock::new(
            self.lock.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }
}

/// A key store of one file per entry in a directory.
///
/// On Unix the directory is created `0700` and files are written `0600`.
/// The directory and every key file must be real (not symlinks), owned by
/// the current user and closed to group and others; files are opened with
/// `O_NOFOLLOW` and checked on the open descriptor. Writes go to a uniquely
/// named temporary file in the same directory, are synced, then renamed
/// over the old file. [`lock`](KeyStore::lock) takes an OS file lock on
/// `.lock` in the directory.
///
/// On Windows the files inherit the directory's ACL; the caller should put
/// the directory under the user's profile. (The OS key store replaces this
/// there.)
#[derive(Debug)]
pub struct FileKeyStore {
    dir: PathBuf,
    #[cfg(unix)]
    uid: u32,
}

impl FileKeyStore {
    /// Open (creating if needed) a key store in `dir`.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::Io`], or [`KeyStoreError::Permissions`] when the
    /// directory is a symlink, not owned by this user, or accessible to
    /// other users.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, KeyStoreError> {
        let dir = dir.as_ref().to_path_buf();
        if fs::symlink_metadata(&dir).is_err() {
            let mut b = fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                b.mode(0o700);
            }
            b.create(&dir)?;
        }
        Self::checked(dir)
    }

    /// Open the key store in `dir` only if the directory is there; never
    /// creates it. A directory that is not there (also one that goes
    /// between the look and the open) is `Ok(None)`; any other failure to
    /// look at it is an error, not "no keys".
    ///
    /// # Errors
    ///
    /// As [`FileKeyStore::open`], and [`KeyStoreError::Io`] when the
    /// directory can't be looked at for a reason other than not being there.
    pub fn open_existing(dir: impl AsRef<Path>) -> Result<Option<Self>, KeyStoreError> {
        let dir = dir.as_ref().to_path_buf();
        match fs::symlink_metadata(&dir) {
            Ok(_) => match Self::checked(dir.clone()) {
                Ok(store) => Ok(Some(store)),
                // It went between the look and the open: nothing to read.
                Err(e) => match fs::symlink_metadata(&dir) {
                    Err(m) if m.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    _ => Err(e),
                },
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The store in `dir`, which is there: its owner and mode checked.
    #[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))] // the Unix path can fail
    fn checked(dir: PathBuf) -> Result<Self, KeyStoreError> {
        #[cfg(unix)]
        {
            let uid = effective_uid(&dir)?;
            let store = Self { dir, uid };
            store.check_dir()?;
            Ok(store)
        }
        #[cfg(not(unix))]
        {
            Ok(Self { dir })
        }
    }

    fn path(&self, name: &str) -> Result<PathBuf, KeyStoreError> {
        check_name(name)?;
        Ok(self.dir.join(format!("{name}.key")))
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The names of the entries in the store, sorted: the regular files
    /// named `<entry>.key` with a valid entry name. Links, folders and
    /// temporary files are not entries.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`].
    pub fn entries(&self) -> Result<Vec<String>, KeyStoreError> {
        self.check_dir()?;
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str().and_then(|n| n.strip_suffix(".key")) else {
                continue;
            };
            if check_name(name).is_err() || !entry.file_type()?.is_file() {
                continue;
            }
            names.push(name.to_owned());
        }
        names.sort();
        Ok(names)
    }

    /// Overwrite with zeros and delete the temporary files an interrupted
    /// [`KeyStore::put`] left (`.<entry>.<16 hex>.tmp`, each a copy of a
    /// secret): regular files only, never through a link. Call it under
    /// [`KeyStore::lock`] when nothing else writes files here. Returns how
    /// many were removed. A file that is gone by the time it is opened (or
    /// unlinked) counts as removed, not as left (Y2).
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`] reading the directory, or once every temporary
    /// file was tried, when one could not be overwritten and removed (X1;
    /// the others are removed all the same).
    pub fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
        self.check_dir()?;
        let mut n = 0;
        let mut left = 0usize;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(middle) = file_name
                .to_str()
                .and_then(|n| n.strip_prefix('.'))
                .and_then(|n| n.strip_suffix(".tmp"))
            else {
                continue;
            };
            let Some((name, suffix)) = middle.rsplit_once('.') else {
                continue;
            };
            if check_name(name).is_err()
                || suffix.len() != 16
                || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
                || !entry.file_type()?.is_file()
            {
                continue;
            }
            let path = entry.path();
            match Self::zero_and_remove(&path, |f| self.check_file(f, &path)) {
                Ok(true) => n += 1,
                // Y2: gone since the directory was read; nothing is left.
                Ok(false) => {}
                Err(_) => left += 1,
            }
        }
        if left > 0 {
            return Err(KeyStoreError::Io(format!(
                "{left} temporary key file(s) in {} could not be overwritten and removed",
                self.dir.display()
            )));
        }
        Ok(n)
    }

    /// Overwrite `path` with zeros (once `check` accepts the open file)
    /// and remove it. `Ok(true)` when this removed it; `Ok(false)` when it
    /// was already gone, at the open or at the unlink (Y2: another process
    /// removed it meanwhile, so nothing is left).
    fn zero_and_remove(
        path: &Path,
        check: impl FnOnce(&fs::File) -> Result<(), KeyStoreError>,
    ) -> Result<bool, KeyStoreError> {
        let mut o = fs::OpenOptions::new();
        o.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = match o.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        check(&f)?;
        let len = usize::try_from(f.metadata()?.len())
            .map_err(|_| KeyStoreError::Io("key file too large".into()))?;
        f.write_all(&vec![0u8; len])?;
        f.sync_all()?;
        drop(f);
        match crate::fsretry::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete `name` after overwriting its contents with zeros and syncing
    /// them. Best effort against recovery: SSDs, copy-on-write file systems
    /// (APFS, btrfs) and snapshots can keep the old blocks. Deleting a
    /// missing entry is not an error.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`]; the entry is left in place if it couldn't be
    /// overwritten.
    pub fn shred(&self, name: &str) -> Result<(), KeyStoreError> {
        let path = self.path(name)?;
        self.check_dir()?;
        let mut o = fs::OpenOptions::new();
        o.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = match o.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(self.denied(&path)),
            Err(e) => return Err(e.into()),
        };
        self.check_file(&f, &path)?;
        let len = usize::try_from(f.metadata()?.len())
            .map_err(|_| KeyStoreError::Io("key file too large".into()))?;
        f.write_all(&vec![0u8; len])?;
        f.sync_all()?;
        drop(f);
        self.delete(name)?;
        if let Ok(d) = fs::File::open(&self.dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    #[cfg(unix)]
    fn denied(&self, path: &Path) -> KeyStoreError {
        let _ = self;
        KeyStoreError::Permissions(path.to_path_buf())
    }

    #[cfg(unix)]
    fn check_dir(&self) -> Result<(), KeyStoreError> {
        use std::os::unix::fs::MetadataExt as _;
        let m = fs::symlink_metadata(&self.dir)?;
        if !m.file_type().is_dir() || m.uid() != self.uid || m.mode() & 0o077 != 0 {
            return Err(self.denied(&self.dir));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)] // same signature as on Unix
    fn check_dir(&self) -> Result<(), KeyStoreError> {
        Ok(())
    }

    /// Check an opened key file through its descriptor (`fstat`).
    #[cfg(unix)]
    fn check_file(&self, f: &fs::File, path: &Path) -> Result<(), KeyStoreError> {
        use std::os::unix::fs::MetadataExt as _;
        let m = f.metadata()?;
        if !m.file_type().is_file() || m.uid() != self.uid || m.mode() & 0o077 != 0 {
            return Err(self.denied(path));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps, clippy::unused_self)] // same signature as on Unix
    fn check_file(&self, _f: &fs::File, _path: &Path) -> Result<(), KeyStoreError> {
        Ok(())
    }

    /// For writing a new file, or for reading (a read handle never blocks
    /// a rename or remove on Windows: [`crate::fsretry::read_options`]).
    fn options(write: bool) -> fs::OpenOptions {
        let o = if write {
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            o
        } else {
            crate::fsretry::read_options()
        };
        #[cfg(unix)]
        let o = {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut o = o;
            o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            o
        };
        o
    }
}

/// The effective user ID, read safely: the owner of a file this process
/// just created in `dir`.
#[cfg(unix)]
fn effective_uid(dir: &Path) -> Result<u32, KeyStoreError> {
    use std::os::unix::fs::MetadataExt as _;
    let probe = dir.join(format!(".probe-{}.tmp", random_suffix()?));
    let f = FileKeyStore::options(true).open(&probe)?;
    let uid = f.metadata().map(|m| m.uid());
    drop(f);
    fs::remove_file(&probe)?;
    Ok(uid?)
}

fn random_suffix() -> Result<String, KeyStoreError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| KeyStoreError::Io(e.to_string()))?;
    Ok(b.iter().fold(String::with_capacity(16), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    }))
}

impl KeyStore for FileKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        let path = self.path(name)?;
        self.check_dir()?;
        // Retried while a file being removed or replaced on Windows
        // refuses the open (#521).
        let opened = crate::fsretry::retry("open", &path, || Self::options(false).open(&path));
        let mut f = match opened {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // O_NOFOLLOW on a symlink fails with ELOOP.
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(self.denied(&path)),
            Err(e) => return Err(e.into()),
        };
        self.check_file(&f, &path)?;
        let mut buf = Zeroizing::new(Vec::new());
        f.read_to_end(&mut buf)?;
        Ok(Some(buf))
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        let path = self.path(name)?;
        self.check_dir()?;
        let tmp = self.dir.join(format!(".{name}.{}.tmp", random_suffix()?));
        let written = (|| {
            let mut f = Self::options(true).open(&tmp)?;
            self.check_file(&f, &tmp)?;
            f.write_all(secret)?;
            f.sync_all()?;
            drop(f);
            crate::fsretry::rename(&tmp, &path)?;
            Ok::<_, KeyStoreError>(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written?;
        if let Ok(d) = fs::File::open(&self.dir) {
            // Persist the rename where the platform allows syncing a directory.
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), KeyStoreError> {
        let path = self.path(name)?;
        self.check_dir()?;
        match crate::fsretry::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn shred(&self, name: &str) -> Result<(), KeyStoreError> {
        FileKeyStore::shred(self, name)
    }

    fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
        FileKeyStore::shred_temp_files(self)
    }

    fn lock(&self) -> Result<StoreLock<'_>, KeyStoreError> {
        self.check_dir()?;
        let path = self.dir.join(".lock");
        let mut o = fs::OpenOptions::new();
        o.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let f = o.open(&path)?;
        self.check_file(&f, &path)?;
        f.lock()?;
        // Dropping the file closes it, which releases the lock.
        Ok(StoreLock::new(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(store: &dyn KeyStore) {
        assert_eq!(store.get("device-key").unwrap(), None);
        store.put("device-key", b"one").unwrap();
        assert_eq!(store.get("device-key").unwrap().unwrap().as_slice(), b"one");
        store.put("device-key", b"two").unwrap();
        assert_eq!(store.get("device-key").unwrap().unwrap().as_slice(), b"two");
        store.delete("device-key").unwrap();
        store.delete("device-key").unwrap();
        assert_eq!(store.get("device-key").unwrap(), None);
        for bad in ["", "../x", "A", ".hidden", "a/b"] {
            assert!(matches!(
                store.put(bad, b"x"),
                Err(KeyStoreError::BadName(_))
            ));
        }
        drop(store.lock().unwrap());
    }

    #[test]
    fn memory_store() {
        exercise(&MemoryKeyStore::default());
    }

    #[test]
    fn file_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileKeyStore::open(dir.path().join("keys")).unwrap();
        exercise(&store);
    }

    /// Y2: a temporary file that is gone by the time it is opened counts
    /// as removed (`Ok(false)`, nothing left), not as an error; one that is
    /// there is overwritten and removed (`Ok(true)`).
    #[test]
    fn zero_and_remove_takes_a_missing_file_as_removed() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join(".identity.0123456789abcdef.tmp");
        let mut checked = false;
        let removed = FileKeyStore::zero_and_remove(&gone, |_| {
            checked = true;
            Ok(())
        })
        .unwrap();
        assert!(!removed);
        assert!(!checked, "nothing to check once the file is gone");

        let there = dir.path().join(".identity.fedcba9876543210.tmp");
        fs::write(&there, [0u8; 8]).unwrap();
        assert!(FileKeyStore::zero_and_remove(&there, |_| Ok(())).unwrap());
        assert!(!there.exists());
    }

    // Unix only: on Windows, concurrent renames over the same file can fail
    // with "access denied"; writers there are serialised by `lock`.
    #[cfg(unix)]
    #[test]
    fn concurrent_puts_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        FileKeyStore::open(&keys).unwrap();
        std::thread::scope(|s| {
            for i in 0..8u8 {
                let keys = &keys;
                s.spawn(move || {
                    let store = FileKeyStore::open(keys).unwrap();
                    for _ in 0..20 {
                        store.put("entry", &[i; 64]).unwrap();
                    }
                });
            }
        });
        let store = FileKeyStore::open(&keys).unwrap();
        let v = store.get("entry").unwrap().unwrap();
        // One writer's value, whole.
        assert!(v.len() == 64 && v.iter().all(|&b| b == v[0]));
        // No temporary files left behind.
        let leftovers: Vec<_> = fs::read_dir(&keys)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn lock_excludes_other_handles() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let a = FileKeyStore::open(&keys).unwrap();
        let b = FileKeyStore::open(&keys).unwrap();
        let held = a.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let _g = b.lock().unwrap();
                tx.send(()).unwrap();
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(rx.try_recv().is_err(), "second lock taken while first held");
            drop(held);
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn file_store_modes() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let store = FileKeyStore::open(&keys).unwrap();
        store.put("enc-keys", b"secret").unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&keys), 0o700);
        assert_eq!(mode(&keys.join("enc-keys.key")), 0o600);

        fs::set_permissions(keys.join("enc-keys.key"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            store.get("enc-keys"),
            Err(KeyStoreError::Permissions(_))
        ));
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            FileKeyStore::open(&keys),
            Err(KeyStoreError::Permissions(_))
        ));
        // The directory is re-checked on every operation, not only on open.
        assert!(matches!(
            store.put("enc-keys", b"x"),
            Err(KeyStoreError::Permissions(_))
        ));
    }

    #[test]
    fn open_existing_never_creates_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        assert!(FileKeyStore::open_existing(&keys).unwrap().is_none());
        assert!(!keys.exists());
        FileKeyStore::open(&keys)
            .unwrap()
            .put("identity", b"s")
            .unwrap();
        let store = FileKeyStore::open_existing(&keys).unwrap().unwrap();
        assert_eq!(store.get("identity").unwrap().unwrap().as_slice(), b"s");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let store = FileKeyStore::open(&real).unwrap();
        store.put("identity", b"secret").unwrap();

        // A symlinked key directory
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            FileKeyStore::open(&link),
            Err(KeyStoreError::Permissions(_))
        ));

        // A key file that is a symlink to another file
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, b"planted").unwrap();
        std::os::unix::fs::symlink(&elsewhere, real.join("planted.key")).unwrap();
        assert!(matches!(
            store.get("planted"),
            Err(KeyStoreError::Permissions(_))
        ));
    }
}

/// Windows: another handle on a key file that doesn't share deleting (an
/// antivirus scan, say) only delays a replace or delete (#521).
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::time::Duration;

    /// Open `path` sharing reading only, then close it after `ms`.
    fn hold_for(path: &Path, ms: u64) -> std::thread::JoinHandle<()> {
        let f = fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1)
            .open(path)
            .unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            drop(f);
        })
    }

    #[test]
    fn a_replace_and_a_delete_wait_out_a_reader_that_lets_go() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileKeyStore::open(dir.path()).unwrap();
        store.put("device-key", b"one").unwrap();
        let path = dir.path().join("device-key.key");
        let t = hold_for(&path, 150);
        store.put("device-key", b"two").unwrap();
        t.join().unwrap();
        assert_eq!(store.get("device-key").unwrap().unwrap().as_slice(), b"two");
        let t = hold_for(&path, 150);
        store.delete("device-key").unwrap();
        t.join().unwrap();
        assert_eq!(store.get("device-key").unwrap(), None);
    }
}
