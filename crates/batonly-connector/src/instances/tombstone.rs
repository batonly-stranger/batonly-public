//! The keyed context tombstone (#786 item 3; instances.md § 2.3).
//!
//! A purged copy keeps A's `context_id` only as an HMAC-SHA-256 under a
//! per-install 32-byte key, written `hmac1:<keyid>:<hex>`, so the store can
//! still tell A that "the conversation starts over" without keeping A's
//! text, and a copy of the database file on its own (a backup, a support
//! bundle) cannot be used to test guesses of a context ID.
//!
//! The key is in its own file, `tombstone.key`, next to the task store
//! (mode `0600` on Unix), never in the database. It sits in the same folder
//! as the store: it protects a copy of the database taken alone, not a copy
//! of the whole connector folder. Deleting the file rotates the key: a
//! tombstone the current key cannot check (another key ID, an old
//! `sha256:` row, or a key file recreated after it was lost) is answered as
//! "the conversation starts over" on the first use of a context, so a lost
//! or replaced key never silently drops that signal.
//!
//! Windows: the file's mode is not checked (copies are refused on Windows
//! until the data folder is owner-only, #668).

use std::fmt;
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::store::StoreError;

/// The key file's name, in the connector's folder.
pub const KEY_FILE: &str = "tombstone.key";
const KEY_LEN: usize = 32;
const MAC_DOMAIN: &[u8] = b"batonly-context-tombstone\0";
const KEYID_DOMAIN: &[u8] = b"batonly-context-tombstone-keyid\0";
/// How many hex digits of the key's hash name it.
const KEYID_DIGITS: usize = 8;

/// The key, in memory only (zeroized when dropped; never printed).
#[derive(Clone)]
pub(crate) struct TombstoneKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
    id: String,
}

impl fmt::Debug for TombstoneKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TombstoneKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

impl TombstoneKey {
    fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let mut h = Sha256::new();
        h.update(KEYID_DOMAIN);
        h.update(bytes);
        let id = hex(&h.finalize())[..KEYID_DIGITS].to_owned();
        Self {
            bytes: Zeroizing::new(bytes),
            id,
        }
    }

    fn random() -> Result<Self, StoreError> {
        let mut b = [0_u8; KEY_LEN];
        getrandom::fill(&mut b).map_err(|e| fault(format!("no randomness ({e})")))?;
        let k = Self::from_bytes(b);
        zeroize::Zeroize::zeroize(&mut b);
        Ok(k)
    }

    /// `hmac1:<keyid>:`: what every row this key wrote starts with.
    pub(crate) fn prefix(&self) -> String {
        format!("hmac1:{}:", self.id)
    }

    /// The tombstone of A's `context_id`.
    pub(crate) fn mac(&self, context_id: &str) -> String {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.bytes[..])
            .expect("HMAC takes a key of any length");
        m.update(MAC_DOMAIN);
        m.update(context_id.as_bytes());
        format!("{}{}", self.prefix(), hex(&m.finalize().into_bytes()))
    }
}

fn fault(what: impl fmt::Display) -> StoreError {
    StoreError::Corrupt(format!("context tombstone key: {what}"))
}

/// Where a store gets its key.
#[derive(Debug)]
pub(crate) enum Tombstones {
    /// A file beside the database, read at each use (so a replaced or
    /// deleted file is noticed at once) and created when absent.
    File(PathBuf),
    /// A key for this process only (an in-memory store).
    Memory(TombstoneKey),
    /// A read-only store never writes a key: it checks nothing.
    Unavailable,
}

impl Tombstones {
    /// The key file for the database at `db`.
    pub(crate) fn beside(db: &Path) -> Self {
        Self::File(db.with_file_name(KEY_FILE))
    }

    pub(crate) fn in_memory() -> Self {
        Self::Memory(TombstoneKey::random().expect("OS random number generator"))
    }

    /// The current key: read from its file, or made when there is none.
    pub(crate) fn key(&self) -> Result<TombstoneKey, StoreError> {
        match self {
            Self::File(p) => load_or_create(p),
            Self::Memory(k) => Ok(k.clone()),
            Self::Unavailable => Err(fault("this store is read-only")),
        }
    }
}

/// Delete the key file beside `connector_dir` (`connector relay erase`; also
/// how the key is rotated by hand). A missing file is fine.
///
/// # Errors
///
/// The file exists and could not be removed.
pub fn erase_key(connector_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(connector_dir.join(KEY_FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn load_or_create(p: &Path) -> Result<TombstoneKey, StoreError> {
    match std::fs::symlink_metadata(p) {
        Ok(m) => read_key(p, &m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create(p),
        Err(e) => Err(fault(format!("{} can't be checked ({e})", p.display()))),
    }
}

fn read_key(p: &Path, m: &std::fs::Metadata) -> Result<TombstoneKey, StoreError> {
    use std::io::Read as _;
    if !m.file_type().is_file() {
        return Err(fault(format!(
            "{} is not a regular file (a symlink is refused)",
            p.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if m.permissions().mode() & 0o077 != 0 {
            return Err(fault(format!(
                "{} is accessible to other users",
                p.display()
            )));
        }
        let owner = p
            .parent()
            .and_then(|d| std::fs::metadata(d).ok())
            .map(|d| d.uid());
        if owner.is_some_and(|o| o != m.uid()) {
            return Err(fault(format!(
                "{} is owned by another user than its folder",
                p.display()
            )));
        }
    }
    if m.len() != KEY_LEN as u64 {
        return Err(fault(format!(
            "{} is not {KEY_LEN} bytes; delete it to start a new key",
            p.display()
        )));
    }
    let mut b = Zeroizing::new([0_u8; KEY_LEN]);
    let mut f = std::fs::File::open(p).map_err(|e| fault(format!("{} ({e})", p.display())))?;
    // Read back as exactly the bytes the metadata promised: a file that
    // grew or shrank meanwhile is refused.
    f.read_exact(&mut b[..])
        .map_err(|e| fault(format!("{} can't be read ({e})", p.display())))?;
    let mut extra = [0_u8; 1];
    if f.read(&mut extra).unwrap_or(1) != 0 {
        return Err(fault(format!("{} changed while it was read", p.display())));
    }
    Ok(TombstoneKey::from_bytes(*b))
}

/// A new key file: written to a temporary file created `0600` (never
/// written then chmod-ed), synced, then moved into place, so a crash never
/// leaves a short file under the real name.
fn create(p: &Path) -> Result<TombstoneKey, StoreError> {
    use std::io::Write as _;
    let key = TombstoneKey::random()?;
    let tmp = p.with_file_name(format!(".{KEY_FILE}.{}.tmp", crate::ids::new_id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let done = o.open(&tmp).and_then(|mut f| {
        f.write_all(&key.bytes[..])?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)
    });
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        return Err(fault(format!("{} can't be created ({e})", p.display())));
    }
    Ok(key)
}
