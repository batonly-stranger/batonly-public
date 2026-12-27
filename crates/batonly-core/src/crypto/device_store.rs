//! [`DeviceKeyStore`]: a device's secret entries in the OS key store when
//! it can, else in `0600` files, and the move from one to the other (#285;
//! the design is `docs/dev/key-storage.md`).

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::keystore::check_name;
use super::os_store::SecretBackend;
use super::{FileKeyStore, IDENTITY_ENTRY, KeyStore, KeyStoreError, LEGACY_ENTRIES, StoreLock};

/// How long the OS key store gets to answer the probe before a move: a
/// store waiting on an unlock prompt nobody can see (SSH) counts as
/// unusable.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The OS key store service name of device secrets.
pub const KEY_STORE_SERVICE: &str = "batonly-keys";

/// The file entry recording where the entries are (not secret). Callers
/// can't use this name.
pub const LOCATION_ENTRY: &str = "key-location";

/// What is written under [`LEGACY_ENTRIES`]`[0]` once the entries are in
/// the OS key store. Not secret. Builds before #285 find it, take the
/// store for an old layout and refuse to start
/// ([`CryptoError::LegacyStore`](super::CryptoError::LegacyStore)) instead
/// of making a new identity in place of the one they can't see.
pub const OLD_BUILD_MARKER: &[u8] = b"batonly: this device's secret keys were moved to the OS key store (see key-location.key). This build is too old to read them: use a newer Batonly.\n";

/// Whether a process moves a data directory's secrets into the OS key
/// store. Every process follows a store that was moved already.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyStorePreference {
    /// Leave files where they are and make new entries as files.
    #[default]
    Files,
    /// Move into the OS key store if it works; otherwise keep the files and
    /// say why ([`DeviceKeyStore::notice`]).
    Auto,
    /// Move into the OS key store; an OS store that doesn't work is an
    /// error.
    Os,
}

/// Where a [`DeviceKeyStore`]'s entries are now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLocation {
    /// `0600` files in the key directory.
    Files,
    /// The OS key store.
    OsStore,
}

/// Opens the OS key store for a service name ([`super::native_backend`],
/// or a fake in tests).
pub type BackendSource =
    Arc<dyn Fn(&str) -> Result<Arc<dyn SecretBackend>, KeyStoreError> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    /// Being copied: the files are still the truth.
    Moving,
    /// In the OS key store.
    Os,
}

/// `key-location.key`. Unknown fields are ignored, so a later build can
/// add some without locking this one out; `v` changes when the meaning of
/// these does.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Location {
    v: u8,
    state: State,
    /// The OS key store service name.
    service: String,
    /// Prefix of this store's accounts: random, so two data directories of
    /// one user never share entries.
    id: String,
    /// The OS key store holds this device's identity ([`IDENTITY_ENTRY`]):
    /// set when it is moved or first saved there. While set, a missing
    /// identity is an error, never "no identity yet".
    #[serde(default)]
    identity: bool,
}

impl Location {
    fn account(&self, name: &str) -> String {
        format!("{}.{name}", self.id)
    }
}

/// A device's secret entries: in the OS key store once moved there, else
/// `0600` files in a [`FileKeyStore`] directory.
///
/// Where they are is recorded in the directory ([`LOCATION_ENTRY`]) and
/// read on every operation, so a process that opened the store before
/// another moved it follows. [`lock`](KeyStore::lock) is the directory's
/// file lock in both cases.
///
/// Once the record says the OS key store, every operation goes there, and
/// fails if it can't be reached: a key in the OS store is never quietly
/// replaced by a file, and no new identity is made in its place.
pub struct DeviceKeyStore {
    files: FileKeyStore,
    source: BackendSource,
    backend: Mutex<Option<(String, Arc<dyn SecretBackend>)>>,
    notice: Option<String>,
}

impl std::fmt::Debug for DeviceKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeyStore")
            .field("dir", &self.files.dir())
            .finish_non_exhaustive()
    }
}

fn random_id() -> Result<String, KeyStoreError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| KeyStoreError::Io(e.to_string()))?;
    Ok(b.iter().fold(String::with_capacity(32), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    }))
}

fn read_record(files: &FileKeyStore) -> Result<Option<Location>, KeyStoreError> {
    let Some(bytes) = files.get(LOCATION_ENTRY)? else {
        return Ok(None);
    };
    let bad = || KeyStoreError::BadLocation(files.dir().join("key-location.key"));
    let r: Location = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if r.v != 1 || check_name(&r.id).is_err() || r.service.is_empty() {
        return Err(bad());
    }
    Ok(Some(r))
}

impl DeviceKeyStore {
    /// Open the store in `dir` (creating the directory as
    /// [`FileKeyStore::open`] does), and under its lock finish or start
    /// moving its entries into the OS key store:
    ///
    /// - already moved: finish removing files a crash left (always);
    /// - `preference` is [`Auto`](KeyStorePreference::Auto) or
    ///   [`Os`](KeyStorePreference::Os): move the files into the OS key store
    ///   `source` opens for `service`, if it works.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError`]: the directory, an OS key store the entries are in
    /// (or must go to, with [`KeyStorePreference::Os`]) that can't be
    /// reached, or a copy that didn't read back.
    pub fn open(
        dir: impl AsRef<Path>,
        service: &str,
        source: BackendSource,
        preference: KeyStorePreference,
    ) -> Result<Self, KeyStoreError> {
        let mut store = Self {
            files: FileKeyStore::open(dir)?,
            source,
            backend: Mutex::new(None),
            notice: None,
        };
        let notice = {
            let _lock = store.files.lock()?;
            store.settle(service, preference)?
        };
        store.notice = notice;
        Ok(store)
    }

    /// Something the user should be told about from opening: the OS key
    /// store couldn't be used and the secrets stay in files, or a file
    /// older than the OS copy was left in place. Never holds a secret.
    #[must_use]
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// The key directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.files.dir()
    }

    /// Where the entries are now.
    ///
    /// # Errors
    ///
    /// The record can't be read.
    pub fn location(&self) -> Result<KeyLocation, KeyStoreError> {
        Ok(match self.record()? {
            Some(r) if r.state == State::Os => KeyLocation::OsStore,
            _ => KeyLocation::Files,
        })
    }

    /// What the OS key store is called ("the macOS login keychain"), when
    /// the entries are there.
    ///
    /// # Errors
    ///
    /// The record can't be read, or the OS store can't be opened.
    pub fn os_store_name(&self) -> Result<Option<String>, KeyStoreError> {
        match self.record()? {
            Some(r) if r.state == State::Os => {
                Ok(Some(self.backend(&r.service)?.name().to_owned()))
            }
            _ => Ok(None),
        }
    }

    /// Where the entries of the key directory `dir` are, from its record
    /// alone: nothing is created, locked, moved or read from the OS key
    /// store, so a read-only report (the connector doctor) can say it. A
    /// directory that isn't there holds no keys: `Ok(None)`.
    ///
    /// # Errors
    ///
    /// The directory is unsafe ([`FileKeyStore::open`]'s checks), it can't
    /// be looked at for a reason other than not being there, or the record
    /// can't be read.
    pub fn recorded_location(dir: impl AsRef<Path>) -> Result<Option<KeyLocation>, KeyStoreError> {
        let Some(files) = FileKeyStore::open_existing(dir)? else {
            return Ok(None);
        };
        Ok(Some(match read_record(&files)? {
            Some(r) if r.state == State::Os => KeyLocation::OsStore,
            _ => KeyLocation::Files,
        }))
    }

    fn record(&self) -> Result<Option<Location>, KeyStoreError> {
        read_record(&self.files)
    }

    fn write_record(&self, r: &Location) -> Result<(), KeyStoreError> {
        let bytes = serde_json::to_vec(r).map_err(|e| KeyStoreError::Io(e.to_string()))?;
        self.files.put(LOCATION_ENTRY, &bytes)
    }

    fn backend(&self, service: &str) -> Result<Arc<dyn SecretBackend>, KeyStoreError> {
        let mut cached = self.backend.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((s, b)) = cached.as_ref()
            && s == service
        {
            return Ok(Arc::clone(b));
        }
        let b = (self.source)(service)?;
        *cached = Some((service.to_owned(), Arc::clone(&b)));
        Ok(b)
    }

    /// The entry files, without the record.
    fn file_entries(&self) -> Result<Vec<String>, KeyStoreError> {
        let mut names = self.files.entries()?;
        names.retain(|n| n != LOCATION_ENTRY);
        Ok(names)
    }

    /// The OS store, checked by writing, reading back and deleting a probe
    /// within [`PROBE_TIMEOUT`]; a store that timed out once is unusable for
    /// the rest of the process. Only the probe is timed: the copies of a
    /// move that follows are not (a store that answered the probe answers
    /// them).
    fn usable_backend(&self, r: &Location) -> Result<Arc<dyn SecretBackend>, KeyStoreError> {
        static TIMED_OUT: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let timed_out = |service: &str| {
            TIMED_OUT
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|s| s == service)
        };
        let b = self.backend(&r.service)?;
        let name = b.name().to_owned();
        let too_slow = || {
            KeyStoreError::OsStore(format!(
                "{name} did not answer within {} s (waiting to be unlocked?)",
                PROBE_TIMEOUT.as_secs()
            ))
        };
        // Once per process: later opens don't wait again.
        if timed_out(&r.service) {
            return Err(too_slow());
        }
        let account = r.account("probe");
        let probe = Zeroizing::new(random_id()?.into_bytes());
        let (tx, rx) = std::sync::mpsc::channel();
        let prober = Arc::clone(&b);
        // A store blocked on a prompt keeps this thread; it holds no lock.
        std::thread::spawn(move || {
            let checked = (|| {
                prober.put(&account, &probe)?;
                let back = prober.get(&account);
                let _ = prober.delete(&account);
                if back?.as_deref().map(Vec::as_slice) != Some(probe.as_slice()) {
                    return Err(KeyStoreError::Mismatch("a test entry".into()));
                }
                Ok(())
            })();
            let _ = tx.send(checked);
        });
        if let Ok(checked) = rx.recv_timeout(PROBE_TIMEOUT) {
            return checked.map(|()| b);
        }
        TIMED_OUT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(r.service.clone());
        Err(too_slow())
    }

    /// Put `bytes` under `name` in the OS store and check it reads back.
    /// An item already there with the same bytes is left as it is; one with
    /// other bytes is never overwritten ([`KeyStoreError::Conflict`]), so a
    /// planted record or file can't replace a stored identity.
    fn copy_in(
        b: &dyn SecretBackend,
        r: &Location,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), KeyStoreError> {
        let account = r.account(name);
        match b.get(&account)? {
            Some(there) if there.as_slice() == bytes => return Ok(()),
            Some(_) => return Err(KeyStoreError::Conflict(format!("entry {name:?}"))),
            None => {}
        }
        b.put(&account, bytes)?;
        match b.get(&account)? {
            Some(back) if back.as_slice() == bytes => Ok(()),
            _ => Err(KeyStoreError::Mismatch(format!("entry {name:?}"))),
        }
    }

    /// Under the lock: see [`Self::open`].
    fn settle(
        &self,
        service: &str,
        preference: KeyStorePreference,
    ) -> Result<Option<String>, KeyStoreError> {
        match self.record()? {
            Some(r) if r.state == State::Os => Ok(self.finish_or_say(&r)),
            // Moving and not asked to: the files are still the truth.
            Some(_) | None if preference == KeyStorePreference::Files => Ok(None),
            // A move a crash or an unusable OS store interrupted: same id.
            Some(r) => self.start_moving(r, preference),
            None => self.start_moving(
                Location {
                    v: 1,
                    state: State::Moving,
                    service: service.to_owned(),
                    id: random_id()?,
                    identity: false,
                },
                preference,
            ),
        }
    }

    /// The move didn't happen: an error with [`KeyStorePreference::Os`],
    /// else a notice (the files stay the truth).
    fn stay_in_files(
        &self,
        preference: KeyStorePreference,
        e: KeyStoreError,
    ) -> Result<Option<String>, KeyStoreError> {
        if preference == KeyStorePreference::Os {
            return Err(e);
        }
        Ok(Some(format!(
            "the OS key store can't be used ({e}); secret keys stay in owner-only files in {}",
            self.files.dir().display()
        )))
    }

    fn start_moving(
        &self,
        mut r: Location,
        preference: KeyStorePreference,
    ) -> Result<Option<String>, KeyStoreError> {
        if preference == KeyStorePreference::Auto
            && no_graphical_session()
            && self
                .backend(&r.service)
                .is_ok_and(|b| b.needs_graphical_session())
        {
            return Ok(Some(format!(
                "no graphical session (neither DISPLAY nor WAYLAND_DISPLAY is set), so the Secret Service is not asked; secret keys stay in owner-only files in {} (BATONLY_KEY_STORE=os moves them anyway)",
                self.files.dir().display()
            )));
        }
        let b = match self.usable_backend(&r) {
            Ok(b) => b,
            Err(e) => return self.stay_in_files(preference, e),
        };
        // The OS items this attempt made or found equal: removed again if
        // the move stops before its commit.
        let mut ours = Vec::new();
        let moved = (|| {
            // Before anything is copied, so a retry after a crash reuses
            // the id instead of leaving orphans.
            self.write_record(&r)?;
            for name in self.file_entries()? {
                let Some(bytes) = self.files.get(&name)? else {
                    continue;
                };
                if name == LEGACY_ENTRIES[0] && bytes.as_slice() == OLD_BUILD_MARKER {
                    continue;
                }
                Self::copy_in(&*b, &r, &name, &bytes)?;
                ours.push(r.account(&name));
                if name == IDENTITY_ENTRY {
                    r.identity = true;
                }
            }
            // The commit point: from here the OS store is the truth.
            r.state = State::Os;
            self.write_record(&r)
        })();
        if let Err(e) = moved {
            // Back to files: they were not touched. What this attempt
            // copied is deleted again.
            let mut all_deleted = true;
            for account in &ours {
                all_deleted &= b.delete(account).is_ok();
            }
            if let KeyStoreError::Conflict(what) = &e {
                // The OS store holds something else under this id (perhaps
                // the real identity, with a planted record and file here):
                // the record, and its id, stay, so a later start never
                // moves these files in under a new id beside it.
                let e = KeyStoreError::Conflict(format!(
                    "{what} (store id {}, kept; the files are used for now)",
                    r.id
                ));
                return self.stay_in_files(preference, e);
            }
            if all_deleted {
                let _ = self.files.delete(LOCATION_ENTRY);
            }
            // Else the record (moving, same id) stays: the next attempt
            // overwrites those copies instead of leaving them orphaned.
            return self.stay_in_files(preference, e);
        }
        Ok(self.finish_or_say(&r))
    }

    /// [`Self::finish`]; a failure there leaves the entries usable in the OS
    /// store, so it is a notice (retried at the next open), not an error.
    fn finish_or_say(&self, r: &Location) -> Option<String> {
        self.finish(r).unwrap_or_else(|e| {
            Some(format!(
                "secret keys are in the OS key store, but tidying {} failed ({e}); it is tried again next time",
                self.files.dir().display()
            ))
        })
    }

    /// The entries are in the OS store: copy in any file it lacks, write
    /// the marker for older builds, and remove the files the OS store has
    /// the same. A file that differs from the OS copy is left, and named in
    /// the returned notice.
    fn finish(&self, r: &Location) -> Result<Option<String>, KeyStoreError> {
        // Copies of secrets an interrupted write left. One that can't be
        // removed (X1) does not stop the rest of the tidy; it is reported
        // at the end, and tried again next time.
        let temp = self.files.shred_temp_files().err();
        let names = self.file_entries()?;
        let marker = LEGACY_ENTRIES[0];
        let mut copied = Vec::new();
        let mut differ = Vec::new();
        let mut marker_ok = false;
        // A record without the flag while the OS store holds the identity
        // (a crash between saving it and noting it): noted now.
        let mut flag = !r.identity
            && self
                .backend(&r.service)?
                .get(&r.account(IDENTITY_ENTRY))?
                .is_some();
        // Only an older build, or a crash before the files were removed,
        // leaves entry files here; the OS store is opened only for them.
        for name in &names {
            let Some(bytes) = self.files.get(name)? else {
                continue;
            };
            if name == marker && bytes.as_slice() == OLD_BUILD_MARKER {
                marker_ok = true;
                continue;
            }
            // What an interrupted shred left: nothing to keep.
            if bytes.iter().all(|&x| x == 0) {
                self.files.delete(name)?;
                continue;
            }
            let b = self.backend(&r.service)?;
            match b.get(&r.account(name))? {
                None => {
                    Self::copy_in(&*b, r, name, &bytes)?;
                    copied.push(name.clone());
                }
                Some(os) if os.as_slice() == bytes.as_slice() => copied.push(name.clone()),
                Some(_) => differ.push(name.clone()),
            }
        }
        // The identity is in the OS store now: from here a missing one is
        // an error. Before any file is removed.
        flag |= !r.identity && copied.iter().any(|n| n == IDENTITY_ENTRY);
        if flag {
            let mut flagged = r.clone();
            flagged.identity = true;
            self.write_record(&flagged)?;
        }
        if !marker_ok {
            if names.iter().any(|n| n == marker) && !differ.iter().any(|n| n == marker) {
                // A real old-layout entry, now copied: wiped before the
                // marker takes its name.
                self.files.shred(marker)?;
            }
            if !differ.iter().any(|n| n == marker) {
                self.files.put(marker, OLD_BUILD_MARKER)?;
            }
        }
        for name in copied.iter().filter(|n| *n != marker) {
            self.files.shred(name)?;
        }
        if differ.is_empty() {
            return temp.map_or(Ok(None), Err);
        }
        let temp_note = temp.map_or(String::new(), |e| {
            format!("; tidying temporary files failed ({e}); it is tried again next time")
        });
        Ok(Some(format!(
            "secret keys are in the OS key store, but {} also has files that differ from it ({}); they were left in place and are not used{temp_note}",
            self.files.dir().display(),
            differ.join(", ")
        )))
    }
}

impl KeyStore for DeviceKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        check_caller_name(name)?;
        match self.record()? {
            Some(r) if r.state == State::Os => {
                let v = self.backend(&r.service)?.get(&r.account(name))?;
                if v.is_none() && name == IDENTITY_ENTRY && r.identity {
                    return Err(KeyStoreError::IdentityMissing);
                }
                Ok(v)
            }
            _ => self.files.get(name),
        }
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_caller_name(name)?;
        match self.record()? {
            Some(mut r) if r.state == State::Os => {
                self.backend(&r.service)?.put(&r.account(name), secret)?;
                // After the item exists: a crash between the two leaves an
                // identity the flag doesn't know of, never the reverse.
                if name == IDENTITY_ENTRY && !r.identity {
                    r.identity = true;
                    self.write_record(&r)?;
                }
                Ok(())
            }
            _ => self.files.put(name, secret),
        }
    }

    fn delete(&self, name: &str) -> Result<(), KeyStoreError> {
        check_caller_name(name)?;
        match self.record()? {
            Some(mut r) if r.state == State::Os => {
                // Deleting the identity on purpose clears the flag first,
                // so a crash can't leave a flag for an item deleted.
                if name == IDENTITY_ENTRY && r.identity {
                    r.identity = false;
                    self.write_record(&r)?;
                }
                self.backend(&r.service)?.delete(&r.account(name))
            }
            _ => self.files.delete(name),
        }
    }

    fn shred(&self, name: &str) -> Result<(), KeyStoreError> {
        check_caller_name(name)?;
        match self.record()? {
            // The OS key store removes its own item. Files there are not
            // the store's (a differing file is reported, never used).
            Some(r) if r.state == State::Os => self.delete(name),
            _ => self.files.shred(name),
        }
    }

    fn shred_temp_files(&self) -> Result<usize, KeyStoreError> {
        // The files folder exists in both modes; in the OS mode it holds
        // only what an older build or an interrupted move left.
        self.files.shred_temp_files()
    }

    fn lock(&self) -> Result<StoreLock<'_>, KeyStoreError> {
        self.files.lock()
    }
}

/// Linux and other Unix desktops: no graphical session, where the Secret
/// Service may block on an unlock prompt nobody sees.
fn no_graphical_session() -> bool {
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    {
        std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none()
    }
    #[cfg(not(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )))]
    {
        false
    }
}

fn check_caller_name(name: &str) -> Result<(), KeyStoreError> {
    check_name(name)?;
    if name == LOCATION_ENTRY {
        return Err(KeyStoreError::BadName(name.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{DeviceIdentity, MemoryKeyStore, MemorySecretBackend};
    use super::*;
    use crate::types::Timestamp;

    const SERVICE: &str = "batonly-test";

    fn now() -> Timestamp {
        "2026-11-19T00:00:00Z".parse().unwrap()
    }

    fn source(b: &Arc<MemorySecretBackend>) -> BackendSource {
        let b = Arc::clone(b);
        Arc::new(move |service| {
            assert_eq!(service, SERVICE);
            Ok(Arc::clone(&b) as Arc<dyn SecretBackend>)
        })
    }

    fn open(
        dir: &Path,
        b: &Arc<MemorySecretBackend>,
        p: KeyStorePreference,
    ) -> Result<DeviceKeyStore, KeyStoreError> {
        DeviceKeyStore::open(dir, SERVICE, source(b), p)
    }

    fn files_in(dir: &Path) -> Vec<String> {
        FileKeyStore::open(dir).unwrap().entries().unwrap()
    }

    fn os_entries(b: &MemorySecretBackend) -> Vec<String> {
        b.accounts()
            .into_iter()
            .map(|a| a.split_once('.').unwrap().1.to_owned())
            .collect()
    }

    /// An identity saved as files, the way earlier builds left it.
    fn old_identity(dir: &Path) -> Zeroizing<Vec<u8>> {
        let files = FileKeyStore::open(dir).unwrap();
        let (_id, _) = DeviceIdentity::load_or_create(&files, now()).unwrap();
        files.get(IDENTITY_ENTRY).unwrap().unwrap()
    }

    #[test]
    fn the_recorded_location_is_read_without_changing_anything() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        // No folder: no keys, and none is made.
        assert_eq!(DeviceKeyStore::recorded_location(&keys).unwrap(), None);
        assert!(!keys.exists());
        // Files, with or without an identity.
        let saved = old_identity(&keys);
        assert_eq!(
            DeviceKeyStore::recorded_location(&keys).unwrap(),
            Some(KeyLocation::Files)
        );
        assert_eq!(files_in(&keys), vec![IDENTITY_ENTRY]);
        // Moved: it says so, and the files stay as the move left them.
        let b = Arc::new(MemorySecretBackend::new());
        drop(open(&keys, &b, KeyStorePreference::Auto).unwrap());
        let (files, writes) = (files_in(&keys), b.writes());
        assert_eq!(
            DeviceKeyStore::recorded_location(&keys).unwrap(),
            Some(KeyLocation::OsStore)
        );
        assert_eq!(files_in(&keys), files);
        assert_eq!(b.writes(), writes);
        assert_eq!(
            open(&keys, &b, KeyStorePreference::Files)
                .unwrap()
                .get(IDENTITY_ENTRY)
                .unwrap()
                .unwrap(),
            saved
        );
    }

    /// Only "not there" means no keys: a folder that can't be looked at is
    /// an error, and a missing one is not made by the look (SF-01).
    #[cfg(unix)]
    #[test]
    fn only_a_missing_folder_means_no_keys() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let parent = d.path().join("locked");
        let keys = parent.join("keys");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();
        let got = DeviceKeyStore::recorded_location(&keys);
        let cant_look = std::fs::symlink_metadata(&keys)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Running as root, the folder can be looked at anyway.
        if cant_look {
            assert!(matches!(got, Err(KeyStoreError::Io(_))), "{got:?}");
        }
        assert!(!keys.exists());
    }

    #[test]
    fn a_damaged_record_is_an_error_not_files() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        FileKeyStore::open(&keys)
            .unwrap()
            .put(LOCATION_ENTRY, b"{\"v\":9}")
            .unwrap();
        assert!(matches!(
            DeviceKeyStore::recorded_location(&keys),
            Err(KeyStoreError::BadLocation(_))
        ));
    }

    #[test]
    fn files_preference_never_touches_the_os_store() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        let never: BackendSource = Arc::new(|_| panic!("OS store opened"));
        let s = DeviceKeyStore::open(&keys, SERVICE, never, KeyStorePreference::Files).unwrap();
        let (id, _) = DeviceIdentity::load_or_create(&s, now()).unwrap();
        assert_eq!(s.location().unwrap(), KeyLocation::Files);
        assert_eq!(files_in(&keys), vec![IDENTITY_ENTRY]);
        assert_eq!(b.accounts(), Vec::<String>::new());
        let again = DeviceIdentity::load_or_create(&s, now()).unwrap().0;
        assert_eq!(again.device.device_id(), id.device.device_id());
    }

    #[test]
    fn a_new_device_goes_straight_to_the_os_store() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        assert_eq!(s.notice(), None);
        assert_eq!(s.location().unwrap(), KeyLocation::OsStore);
        let (id, _) = DeviceIdentity::load_or_create(&s, now()).unwrap();
        assert_eq!(os_entries(&b), vec![IDENTITY_ENTRY]);
        // Only the record and the marker for older builds are files.
        assert_eq!(files_in(&keys), vec!["device-key", LOCATION_ENTRY]);
        // Another process, not asking to move, follows.
        let other = open(&keys, &b, KeyStorePreference::Files).unwrap();
        let (again, _) = DeviceIdentity::load_or_create(&other, now()).unwrap();
        assert_eq!(again.device.device_id(), id.device.device_id());
    }

    #[test]
    fn existing_files_move_byte_for_byte_and_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        FileKeyStore::open(&keys)
            .unwrap()
            .put("tunnel-1", b"stream")
            .unwrap();
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        assert_eq!(s.notice(), None);
        assert_eq!(os_entries(&b), vec![IDENTITY_ENTRY, "tunnel-1"]);
        // The same bytes: the identity's format is unchanged.
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
        assert_eq!(s.get("tunnel-1").unwrap().unwrap().as_slice(), b"stream");
        assert_eq!(files_in(&keys), vec!["device-key", LOCATION_ENTRY]);
        assert!(!keys.join("identity.key").exists());
        // Idempotent: opening again changes nothing.
        let writes = b.writes();
        drop(open(&keys, &b, KeyStorePreference::Auto).unwrap());
        assert_eq!(b.writes(), writes);
    }

    #[test]
    fn an_older_build_refuses_instead_of_making_a_new_identity() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        drop(open(&keys, &b, KeyStorePreference::Auto).unwrap());
        // What a build before #285 does: a plain FileKeyStore.
        let old = FileKeyStore::open(&keys).unwrap();
        let e = DeviceIdentity::load_or_create(&old, now()).unwrap_err();
        assert!(
            matches!(e, super::super::CryptoError::LegacyStore("device-key")),
            "{e:?}"
        );
        assert!(old.get(IDENTITY_ENTRY).unwrap().is_none());
    }

    #[test]
    fn an_unusable_os_store_keeps_the_files_and_says_so() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        b.set_available(false);
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        assert!(
            s.notice().unwrap().contains("stay in owner-only files"),
            "{:?}",
            s.notice()
        );
        assert_eq!(s.location().unwrap(), KeyLocation::Files);
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
        // `Os` makes it an error.
        assert!(matches!(
            open(&keys, &b, KeyStorePreference::Os),
            Err(KeyStoreError::OsStore(_))
        ));
        // Once it works, the move happens.
        b.set_available(true);
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        assert_eq!(s.location().unwrap(), KeyLocation::OsStore);
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
    }

    #[test]
    fn a_moved_store_never_falls_back_to_files() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        b.set_available(false);
        // Neither opening nor using it falls back, whatever is preferred.
        for p in [KeyStorePreference::Files, KeyStorePreference::Auto] {
            // Opening succeeds (no files to finish), using it doesn't.
            let o = open(&keys, &b, p).unwrap();
            assert!(matches!(
                o.get(IDENTITY_ENTRY),
                Err(KeyStoreError::OsStore(_))
            ));
            assert!(DeviceIdentity::load_or_create(&o, now()).is_err());
        }
        assert!(matches!(
            s.get(IDENTITY_ENTRY),
            Err(KeyStoreError::OsStore(_))
        ));
        assert!(!keys.join("identity.key").exists());
        b.set_available(true);
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
    }

    #[test]
    fn a_copy_that_reads_back_wrong_stops_the_move() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        b.set_garble_reads(true);
        // The probe reads back wrong too: not usable, files kept.
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        assert!(s.notice().is_some());
        assert_eq!(s.location().unwrap(), KeyLocation::Files);
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
        assert!(matches!(
            open(&keys, &b, KeyStorePreference::Os),
            Err(KeyStoreError::Mismatch(_))
        ));
        assert_eq!(files_in(&keys), vec![IDENTITY_ENTRY]);
    }

    /// The states a crash can leave, built directly, each resumed.
    #[test]
    fn a_move_interrupted_at_any_step_resumes() {
        for step in 0..4 {
            let d = tempfile::tempdir().unwrap();
            let keys = d.path().join("keys");
            let saved = old_identity(&keys);
            let files = FileKeyStore::open(&keys).unwrap();
            let b = Arc::new(MemorySecretBackend::new());
            let mut r = Location {
                v: 1,
                state: State::Moving,
                service: SERVICE.into(),
                id: "0123456789abcdef".into(),
                identity: false,
            };
            let write = |r: &Location| {
                files
                    .put(LOCATION_ENTRY, &serde_json::to_vec(r).unwrap())
                    .unwrap();
            };
            // 0: record written, nothing copied.
            write(&r);
            if step >= 1 {
                // 1: copied.
                b.put(&r.account(IDENTITY_ENTRY), &saved).unwrap();
            }
            if step >= 2 {
                // 2: committed.
                r.state = State::Os;
                write(&r);
            }
            if step >= 3 {
                // 3: marker written, file not yet removed.
                files.put("device-key", OLD_BUILD_MARKER).unwrap();
            }
            // A process that doesn't ask to move: the files are still the
            // truth before the commit, the OS store after.
            let follower = open(&keys, &b, KeyStorePreference::Files).unwrap();
            assert_eq!(
                follower.get(IDENTITY_ENTRY).unwrap().unwrap(),
                saved,
                "step {step}"
            );
            let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
            assert_eq!(s.notice(), None, "step {step}");
            assert_eq!(
                s.get(IDENTITY_ENTRY).unwrap().unwrap(),
                saved,
                "step {step}"
            );
            assert_eq!(
                files_in(&keys),
                vec!["device-key", LOCATION_ENTRY],
                "step {step}"
            );
            // The same id throughout: nothing orphaned.
            assert_eq!(
                b.accounts(),
                vec![format!("0123456789abcdef.{IDENTITY_ENTRY}")],
                "step {step}"
            );
        }
    }

    #[test]
    fn a_file_that_differs_from_the_os_copy_is_kept_and_reported() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        let in_os = s.get(IDENTITY_ENTRY).unwrap().unwrap();
        // Something (an older build, by hand) writes a different file.
        FileKeyStore::open(&keys)
            .unwrap()
            .put(IDENTITY_ENTRY, b"other")
            .unwrap();
        let s = open(&keys, &b, KeyStorePreference::Files).unwrap();
        assert!(s.notice().unwrap().contains("identity"), "{:?}", s.notice());
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), in_os);
        assert!(keys.join("identity.key").exists());
    }

    #[test]
    fn a_real_old_layout_entry_moves_before_the_marker_takes_its_name() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        FileKeyStore::open(&keys)
            .unwrap()
            .put("device-key", b"old seed")
            .unwrap();
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        assert_eq!(
            s.get("device-key").unwrap().unwrap().as_slice(),
            b"old seed"
        );
        // Still refused as an old layout, now through the OS store.
        assert!(matches!(
            DeviceIdentity::load_or_create(&s, now()),
            Err(super::super::CryptoError::LegacyStore("device-key"))
        ));
        let files = FileKeyStore::open(&keys).unwrap();
        assert_eq!(
            files.get("device-key").unwrap().unwrap().as_slice(),
            OLD_BUILD_MARKER
        );
    }

    #[test]
    fn the_record_is_not_an_entry_and_a_bad_one_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Files).unwrap();
        assert!(matches!(
            s.get(LOCATION_ENTRY),
            Err(KeyStoreError::BadName(_))
        ));
        assert!(matches!(
            s.put(LOCATION_ENTRY, b"x"),
            Err(KeyStoreError::BadName(_))
        ));
        FileKeyStore::open(&keys)
            .unwrap()
            .put(LOCATION_ENTRY, b"{\"v\":2}")
            .unwrap();
        assert!(matches!(
            open(&keys, &b, KeyStorePreference::Files),
            Err(KeyStoreError::BadLocation(_))
        ));
    }

    #[test]
    fn concurrent_opens_move_once() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        std::thread::scope(|sc| {
            for _ in 0..6 {
                sc.spawn(|| {
                    let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
                    assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
                });
            }
        });
        assert_eq!(os_entries(&b), vec![IDENTITY_ENTRY]);
    }

    /// The OS store refuses one entry (too large, say); everything else
    /// works.
    struct RefusesIdentity(MemorySecretBackend, std::sync::atomic::AtomicBool);

    impl RefusesIdentity {
        /// Deletes fail too (except the probe's), as when the store goes
        /// away mid-move.
        fn new(deletes_fail: bool) -> Self {
            Self(
                MemorySecretBackend::new(),
                std::sync::atomic::AtomicBool::new(deletes_fail),
            )
        }
    }

    fn record_of(keys: &Path) -> Option<Location> {
        FileKeyStore::open(keys)
            .unwrap()
            .get(LOCATION_ENTRY)
            .unwrap()
            .map(|b| serde_json::from_slice(&b).unwrap())
    }

    impl SecretBackend for RefusesIdentity {
        fn name(&self) -> &'static str {
            "a store that refuses the identity"
        }
        fn get(&self, a: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            self.0.get(a)
        }
        fn put(&self, a: &str, s: &[u8]) -> Result<(), KeyStoreError> {
            if a.ends_with(".identity") {
                return Err(KeyStoreError::OsStore("too long".into()));
            }
            self.0.put(a, s)
        }
        fn delete(&self, a: &str) -> Result<(), KeyStoreError> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst)
                && a.rsplit_once('.').is_none_or(|(_, entry)| entry != "probe")
            {
                return Err(KeyStoreError::OsStore("gone".into()));
            }
            self.0.delete(a)
        }
    }

    #[test]
    fn a_rollback_whose_deletes_fail_keeps_the_record_and_its_id() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        FileKeyStore::open(&keys)
            .unwrap()
            .put("a-first", b"copied first")
            .unwrap();
        let b = Arc::new(RefusesIdentity::new(true));
        let src: BackendSource = {
            let b = Arc::clone(&b);
            Arc::new(move |_| Ok(Arc::clone(&b) as Arc<dyn SecretBackend>))
        };
        let mut id = None;
        for _ in 0..3 {
            let s =
                DeviceKeyStore::open(&keys, SERVICE, Arc::clone(&src), KeyStorePreference::Auto)
                    .unwrap();
            assert!(s.notice().is_some());
            assert_eq!(s.location().unwrap(), KeyLocation::Files);
            assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
            let r = record_of(&keys).expect("record kept");
            assert_eq!(r.state, State::Moving);
            // The same id every time: one copy, overwritten, not a pile.
            assert_eq!(*id.get_or_insert_with(|| r.id.clone()), r.id);
            assert_eq!(b.0.accounts(), vec![format!("{}.a-first", r.id)]);
        }
    }

    #[test]
    fn a_copy_that_fails_under_auto_keeps_the_files_and_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        FileKeyStore::open(&keys)
            .unwrap()
            .put("a-first", b"copied first")
            .unwrap();
        let b = Arc::new(RefusesIdentity::new(false));
        let src: BackendSource = {
            let b = Arc::clone(&b);
            Arc::new(move |_| Ok(Arc::clone(&b) as Arc<dyn SecretBackend>))
        };
        for _ in 0..2 {
            let s =
                DeviceKeyStore::open(&keys, SERVICE, Arc::clone(&src), KeyStorePreference::Auto)
                    .unwrap();
            assert!(s.notice().unwrap().contains("too long"), "{:?}", s.notice());
            assert_eq!(s.location().unwrap(), KeyLocation::Files);
            assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
            // What was copied before the failure is gone again, and so is
            // the record: as if never tried.
            assert_eq!(b.0.accounts(), Vec::<String>::new());
            assert_eq!(files_in(&keys), vec!["a-first", IDENTITY_ENTRY]);
            let (id, _) = DeviceIdentity::load_or_create(&s, now()).unwrap();
            assert_eq!(saved, s.get(IDENTITY_ENTRY).unwrap().unwrap(), "{id:?}");
        }
        let e = DeviceKeyStore::open(&keys, SERVICE, src, KeyStorePreference::Os).unwrap_err();
        assert!(matches!(e, KeyStoreError::OsStore(_)), "{e:?}");
        assert_eq!(files_in(&keys), vec!["a-first", IDENTITY_ENTRY]);
    }

    #[test]
    fn a_missing_os_identity_is_an_error_not_a_new_identity() {
        // Moved from files, and made in the OS store from the start.
        for moved in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let keys = d.path().join("keys");
            if moved {
                old_identity(&keys);
            }
            let b = Arc::new(MemorySecretBackend::new());
            let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
            let id = DeviceIdentity::load_or_create(&s, now()).unwrap().0;
            assert_eq!(s.location().unwrap(), KeyLocation::OsStore);
            // The keychain is reset.
            for a in b.accounts() {
                b.delete(&a).unwrap();
            }
            let e = DeviceIdentity::load_or_create(&s, now()).unwrap_err();
            assert!(
                matches!(
                    e,
                    super::super::CryptoError::Store(KeyStoreError::IdentityMissing)
                ),
                "{e:?}"
            );
            assert!(
                e.to_string()
                    .contains("restore the key store from a backup"),
                "{e}"
            );
            assert_eq!(b.accounts(), Vec::<String>::new(), "nothing new was made");
            // Restored, it works again.
            let again = open(&keys, &b, KeyStorePreference::Files).unwrap();
            id.save(&again).unwrap();
            assert_eq!(
                DeviceIdentity::load_or_create(&again, now())
                    .unwrap()
                    .0
                    .device
                    .device_id(),
                id.device.device_id()
            );
        }
    }

    #[test]
    fn a_planted_record_and_file_cannot_replace_the_os_identity() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        let _ = DeviceIdentity::load_or_create(&s, now()).unwrap();
        let real = s.get(IDENTITY_ENTRY).unwrap().unwrap();
        drop(s);
        // The record set back to "moving", and another identity as a file.
        let files = FileKeyStore::open(&keys).unwrap();
        let rec = String::from_utf8(files.get(LOCATION_ENTRY).unwrap().unwrap().to_vec()).unwrap();
        files
            .put(
                LOCATION_ENTRY,
                rec.replace("\"os\"", "\"moving\"").as_bytes(),
            )
            .unwrap();
        let planted = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&planted, now()).unwrap();
        files
            .put(
                IDENTITY_ENTRY,
                &planted.get(IDENTITY_ENTRY).unwrap().unwrap(),
            )
            .unwrap();
        let id = record_of(&keys).unwrap().id;
        let accounts = b.accounts();
        for _ in 0..2 {
            let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
            let notice = s.notice().unwrap();
            assert!(notice.contains("already holds a different"), "{notice}");
            assert!(notice.contains(&id), "{notice}");
            // The files, for this run; the record and its id stay.
            assert_eq!(s.location().unwrap(), KeyLocation::Files);
            let r = record_of(&keys).unwrap();
            assert_eq!((r.state, &r.id), (State::Moving, &id));
            // The stored identity was not overwritten, nor deleted, and the
            // planted one was not moved in beside it under a new id.
            assert_eq!(b.accounts(), accounts);
            assert_eq!(b.get(&format!("{id}.identity")).unwrap().unwrap(), real);
        }
    }

    #[test]
    fn a_record_that_lost_the_identity_flag_gets_it_back() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        let s = open(&keys, &b, KeyStorePreference::Auto).unwrap();
        let id = DeviceIdentity::load_or_create(&s, now()).unwrap().0;
        drop(s);
        // A crash between saving the identity and noting it, or a record
        // from before the flag.
        let files = FileKeyStore::open(&keys).unwrap();
        let mut rec = record_of(&keys).unwrap();
        assert!(rec.identity);
        rec.identity = false;
        files
            .put(LOCATION_ENTRY, &serde_json::to_vec(&rec).unwrap())
            .unwrap();
        let s = open(&keys, &b, KeyStorePreference::Files).unwrap();
        assert!(record_of(&keys).unwrap().identity);
        let again = DeviceIdentity::load_or_create(&s, now()).unwrap().0;
        assert_eq!(again.device.device_id(), id.device.device_id());
        for a in b.accounts() {
            b.delete(&a).unwrap();
        }
        let e = DeviceIdentity::load_or_create(&s, now()).unwrap_err();
        assert!(
            matches!(
                e,
                super::super::CryptoError::Store(KeyStoreError::IdentityMissing)
            ),
            "{e:?}"
        );
        assert!(e.to_string().contains("key-location.key"), "{e}");
    }

    #[test]
    fn leftovers_of_an_interrupted_write_or_shred_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let saved = old_identity(&keys);
        let b = Arc::new(MemorySecretBackend::new());
        drop(open(&keys, &b, KeyStorePreference::Auto).unwrap());
        // A crash mid-shred (zeros, not yet unlinked), and a temp file of a
        // write that never got renamed.
        std::fs::write(keys.join("identity.key"), vec![0u8; saved.len()]).unwrap();
        std::fs::write(keys.join(".identity.0123456789abcdef.tmp"), &*saved).unwrap();
        #[cfg(unix)]
        for f in ["identity.key", ".identity.0123456789abcdef.tmp"] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(keys.join(f), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let s = open(&keys, &b, KeyStorePreference::Files).unwrap();
        assert_eq!(s.notice(), None);
        assert!(!keys.join("identity.key").exists());
        assert!(!keys.join(".identity.0123456789abcdef.tmp").exists());
        assert_eq!(s.get(IDENTITY_ENTRY).unwrap().unwrap(), saved);
    }

    #[test]
    fn a_record_with_a_field_from_a_later_build_is_read() {
        let d = tempfile::tempdir().unwrap();
        let keys = d.path().join("keys");
        let b = Arc::new(MemorySecretBackend::new());
        drop(open(&keys, &b, KeyStorePreference::Auto).unwrap());
        let files = FileKeyStore::open(&keys).unwrap();
        let rec = String::from_utf8(files.get(LOCATION_ENTRY).unwrap().unwrap().to_vec()).unwrap();
        files
            .put(
                LOCATION_ENTRY,
                rec.replacen('{', "{\"later\":[1,2],", 1).as_bytes(),
            )
            .unwrap();
        let s = open(&keys, &b, KeyStorePreference::Files).unwrap();
        assert_eq!(s.location().unwrap(), KeyLocation::OsStore);
    }

    /// Windows Credential Manager holds 2560 bytes. The most keys an
    /// identity keeps: the current one and two retired (a 30-day lifetime,
    /// held 45 days at most).
    #[test]
    fn the_largest_identity_fits_windows_credential_manager() {
        let m = MemoryKeyStore::default();
        let t0 = now();
        let (mut id, _) = DeviceIdentity::load_or_create(&m, t0).unwrap();
        for n in 1..=2 {
            let secret = super::super::EncryptionSecret::generate().unwrap();
            id.enc_keys
                .rotate_to(&id.device, secret, t0.plus_seconds(n * 30 * 86_400))
                .unwrap();
        }
        id.save(&m).unwrap();
        let len = m.get(IDENTITY_ENTRY).unwrap().unwrap().len();
        assert!(len <= 2560 * 3 / 4, "{len} bytes");
    }
}
