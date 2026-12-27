//! The OS key store as a [`SecretBackend`]: macOS login keychain, Windows
//! Credential Manager, Linux Secret Service (#285,
//! `docs/dev/key-storage.md`). [`DeviceKeyStore`](super::DeviceKeyStore)
//! puts a device's entries there.
//!
//! [`native_backend`] needs the `os-key-store` feature; without it, it
//! reports the OS store as unavailable. [`MemorySecretBackend`] stands in
//! for it in tests.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::KeyStoreError;

/// How an [`KeyStoreError::OsStore`] message starts when the OS key store
/// refused access (a locked macOS keychain, for one):
/// [`KeyStoreError::refused_access`] reads it.
pub(crate) const NO_ACCESS: &str = "no access (is it locked?)";

/// C106 (#1853; Tess, Mac, 17 Dec): the code an [`KeyStoreError::OsStore`]
/// message starts with when the owner denied the macOS keychain prompt
/// (`errSecUserCanceled`). Only that: a locked keychain ([`NO_ACCESS`]) and
/// every other failure keep their own text. The connector stops on it and
/// does not start again until sharing is turned on
/// (`batonly_connector::daemon::keychain_denied`).
pub const KEY_STORE_CANCELED: &str = "key_store_canceled";

/// `errSecUserCanceled`: the person pressed Deny (or Cancel) at the
/// keychain prompt.
#[cfg_attr(
    not(all(target_os = "macos", feature = "os-key-store")),
    allow(dead_code)
)]
pub(crate) const ERR_SEC_USER_CANCELED: i32 = -128;

/// Whether an OS status code is a denied prompt ([`ERR_SEC_USER_CANCELED`]).
#[must_use]
#[cfg_attr(
    not(all(target_os = "macos", feature = "os-key-store")),
    allow(dead_code)
)]
pub(crate) fn canceled_code(code: i32) -> bool {
    code == ERR_SEC_USER_CANCELED
}

/// The text of a denied keychain prompt ([`KEY_STORE_CANCELED`] first).
#[cfg_attr(not(feature = "os-key-store"), allow(dead_code))]
pub(crate) fn canceled_text() -> String {
    format!("{KEY_STORE_CANCELED}: the keychain prompt was denied")
}

/// Whether a start error's text is a denied keychain prompt: it holds
/// [`KEY_STORE_CANCELED`], which only [`canceled_text`] writes.
#[must_use]
pub fn is_key_store_canceled(text: &str) -> bool {
    text.contains(KEY_STORE_CANCELED)
}

/// Named secrets kept by the operating system, under one service name.
/// Implementations never put a secret into an error or a log line.
pub trait SecretBackend: Send + Sync {
    /// What it is, for messages ("the macOS login keychain").
    fn name(&self) -> &str;

    /// The secret stored under `account`, if any.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::OsStore`].
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError>;

    /// Store `secret` under `account`, replacing any other.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::OsStore`].
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError>;

    /// Delete `account`. Deleting a missing one is not an error.
    ///
    /// # Errors
    ///
    /// [`KeyStoreError::OsStore`].
    fn delete(&self, account: &str) -> Result<(), KeyStoreError>;

    /// Whether using it may need someone at a graphical session (an unlock
    /// prompt): only the Linux Secret Service. A store that says so is not
    /// moved into automatically without one.
    fn needs_graphical_session(&self) -> bool {
        false
    }
}

/// An in-memory [`SecretBackend`] for tests: it can be made unavailable,
/// or to read back something other than what was written.
#[derive(Default)]
pub struct MemorySecretBackend {
    items: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    unavailable: AtomicBool,
    garble_reads: AtomicBool,
    writes: AtomicUsize,
}

impl std::fmt::Debug for MemorySecretBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemorySecretBackend { .. }")
    }
}

impl MemorySecretBackend {
    /// An empty, working store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Make every call fail (`false`), as a locked keychain or a missing
    /// Secret Service does, or work again (`true`).
    pub fn set_available(&self, available: bool) {
        self.unavailable.store(!available, Ordering::SeqCst);
    }

    /// Make reads return the secret with its first byte flipped.
    pub fn set_garble_reads(&self, garble: bool) {
        self.garble_reads.store(garble, Ordering::SeqCst);
    }

    /// The accounts stored, sorted.
    #[must_use]
    pub fn accounts(&self) -> Vec<String> {
        let mut a: Vec<_> = self.items().keys().cloned().collect();
        a.sort();
        a
    }

    /// How many writes succeeded.
    #[must_use]
    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    fn items(&self) -> MutexGuard<'_, HashMap<String, Zeroizing<Vec<u8>>>> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn check(&self) -> Result<(), KeyStoreError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(KeyStoreError::OsStore("the test store is locked".into()));
        }
        Ok(())
    }
}

impl SecretBackend for MemorySecretBackend {
    fn name(&self) -> &'static str {
        "the test key store"
    }

    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
        self.check()?;
        let mut v = self.items().get(account).cloned();
        if self.garble_reads.load(Ordering::SeqCst)
            && let Some(first) = v.as_mut().and_then(|v| v.first_mut())
        {
            *first ^= 1;
        }
        Ok(v)
    }

    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.check()?;
        self.items()
            .insert(account.to_owned(), Zeroizing::new(secret.to_vec()));
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        self.check()?;
        self.items().remove(account);
        Ok(())
    }
}

/// The OS key store for `service`, shared by every caller in this process
/// (opening one can mean a D-Bus connection on Linux).
///
/// # Errors
///
/// [`KeyStoreError::OsStore`] when this platform has no supported store,
/// it can't be opened (no Secret Service on the session bus), or this
/// build lacks the `os-key-store` feature.
pub fn native_backend(service: &str) -> Result<Arc<dyn SecretBackend>, KeyStoreError> {
    static OPEN: Mutex<Vec<(String, Arc<dyn SecretBackend>)>> = Mutex::new(Vec::new());
    let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, b)) = open.iter().find(|(s, _)| s == service) {
        return Ok(Arc::clone(b));
    }
    let b = native::open(service)?;
    open.push((service.to_owned(), Arc::clone(&b)));
    Ok(b)
}

#[cfg(feature = "os-key-store")]
mod native {
    use std::sync::Arc;

    use keyring_core::{CredentialStore, Error};
    use zeroize::Zeroizing;

    use super::{KeyStoreError, SecretBackend};

    pub(super) struct Native {
        service: String,
        store: Arc<CredentialStore>,
        name: &'static str,
    }

    /// The error as text that never holds a secret: `BadEncoding` and
    /// `BadDataFormat` carry the stored bytes, `Ambiguous` the entries.
    fn describe(e: &Error) -> String {
        match e {
            Error::PlatformFailure(p) => format!("platform failure: {p}"),
            Error::NoStorageAccess(p) => format!("{}: {p}", super::NO_ACCESS),
            Error::NoEntry => "no such entry".into(),
            Error::BadEncoding(_) | Error::BadDataFormat(..) => {
                "an entry is not in the expected format".into()
            }
            Error::BadStoreFormat(s) => format!("the store is not in the expected format: {s}"),
            Error::TooLong(what, max) => format!("{what} is longer than the limit of {max}"),
            Error::Invalid(what, why) => format!("invalid {what}: {why}"),
            Error::Ambiguous(found) => format!("{} entries match one name", found.len()),
            Error::NoDefaultStore => "no store".into(),
            Error::NotSupportedByStore(s) => format!("not supported: {s}"),
            _ => "unknown error".into(),
        }
    }

    /// What to do about a store that can't be used.
    #[cfg(target_os = "macos")]
    const HINT: &str = "if the keychain is locked, run `security unlock-keychain`, and from a GUI session click \"Always Allow\" once when asked; to keep secrets that were not moved yet in files, set BATONLY_KEY_STORE=file";
    #[cfg(not(target_os = "macos"))]
    const HINT: &str = "if the key store is locked, unlock it; to keep secrets that were not moved yet in files, set BATONLY_KEY_STORE=file";

    fn os(e: &Error) -> KeyStoreError {
        // C106: a denied prompt has its own code; a locked keychain and
        // every other failure are said as before.
        if canceled(e) {
            return KeyStoreError::OsStore(super::canceled_text());
        }
        KeyStoreError::OsStore(format!("{} ({HINT})", describe(e)))
    }

    /// Whether `e` is the macOS keychain's `errSecUserCanceled`: the
    /// keychain store passes that status on as a platform failure holding
    /// the Security framework's error.
    #[cfg(target_os = "macos")]
    pub(super) fn canceled(e: &Error) -> bool {
        match e {
            Error::PlatformFailure(p) => p
                .downcast_ref::<security_framework::base::Error>()
                .is_some_and(|s| super::canceled_code(s.code())),
            _ => false,
        }
    }

    /// Only the macOS keychain asks the person.
    #[cfg(not(target_os = "macos"))]
    pub(super) fn canceled(_e: &Error) -> bool {
        false
    }

    /// Windows Credential Manager's limit on a credential's secret.
    #[cfg(windows)]
    const MAX_SECRET_BYTES: usize = 2560;

    #[cfg(target_os = "macos")]
    fn store() -> Result<(Arc<CredentialStore>, &'static str), Error> {
        let s: Arc<CredentialStore> = apple_native_keyring_store::keychain::Store::new()?;
        Ok((s, "the macOS login keychain"))
    }

    #[cfg(windows)]
    fn store() -> Result<(Arc<CredentialStore>, &'static str), Error> {
        let s: Arc<CredentialStore> = windows_native_keyring_store::Store::new()?;
        Ok((s, "Windows Credential Manager"))
    }

    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    fn store() -> Result<(Arc<CredentialStore>, &'static str), Error> {
        let s: Arc<CredentialStore> = zbus_secret_service_keyring_store::Store::new()?;
        Ok((s, "the Secret Service"))
    }

    #[cfg(not(any(windows, all(unix, not(any(target_os = "ios", target_os = "android"))))))]
    fn store() -> Result<(Arc<CredentialStore>, &'static str), Error> {
        Err(Error::NotSupportedByStore("this platform".into()))
    }

    pub(super) fn open(service: &str) -> Result<Arc<dyn SecretBackend>, KeyStoreError> {
        let (store, name) = store().map_err(|e| os(&e))?;
        Ok(Arc::new(Native {
            service: service.to_owned(),
            store,
            name,
        }))
    }

    impl Native {
        fn entry(&self, account: &str) -> Result<keyring_core::Entry, KeyStoreError> {
            self.store
                .build(&self.service, account, None)
                .map_err(|e| os(&e))
        }
    }

    impl SecretBackend for Native {
        fn name(&self) -> &str {
            self.name
        }

        fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
            match self.entry(account)?.get_secret() {
                Ok(v) => Ok(Some(Zeroizing::new(v))),
                Err(Error::NoEntry) => Ok(None),
                Err(e) => Err(os(&e)),
            }
        }

        fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            #[cfg(windows)]
            if secret.len() > MAX_SECRET_BYTES {
                return Err(KeyStoreError::OsStore(format!(
                    "a secret of {} bytes is more than Windows Credential Manager holds ({MAX_SECRET_BYTES} bytes)",
                    secret.len()
                )));
            }
            self.entry(account)?.set_secret(secret).map_err(|e| os(&e))
        }

        fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
            match self.entry(account)?.delete_credential() {
                Ok(()) | Err(Error::NoEntry) => Ok(()),
                Err(e) => Err(os(&e)),
            }
        }

        fn needs_graphical_session(&self) -> bool {
            cfg!(all(
                unix,
                not(any(
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "android"
                ))
            ))
        }
    }
}

#[cfg(not(feature = "os-key-store"))]
mod native {
    use std::sync::Arc;

    use super::{KeyStoreError, SecretBackend};

    #[allow(clippy::unnecessary_wraps)] // same signature as with the feature
    pub(super) fn open(_service: &str) -> Result<Arc<dyn SecretBackend>, KeyStoreError> {
        Err(KeyStoreError::OsStore(
            "this build has no OS key store support".into(),
        ))
    }
}

#[cfg(test)]
#[path = "os_store_canceled_tests.rs"]
mod canceled_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Against the real OS key store, only when `BATONLY_LIVE_KEYSTORE=1`
    /// (never in CI). Uses its own random service name, never
    /// `batonly-keys`, and deletes what it wrote.
    #[test]
    fn live_os_store_round_trip() {
        if std::env::var("BATONLY_LIVE_KEYSTORE").as_deref() != Ok("1") {
            return;
        }
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let service = format!("batonly-test-{:016x}", u64::from_le_bytes(r));
        let b = native_backend(&service).expect("OS key store");
        let account = "t.identity";
        let secret: Vec<u8> = (0..=255u8).cycle().take(1500).collect();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(b.get(account).unwrap(), None);
            b.put(account, &secret).unwrap();
            assert_eq!(b.get(account).unwrap().unwrap().as_slice(), &secret[..]);
            b.put(account, b"second").unwrap();
            assert_eq!(b.get(account).unwrap().unwrap().as_slice(), b"second");
            b.delete(account).unwrap();
            b.delete(account).unwrap();
            assert_eq!(b.get(account).unwrap(), None);
        }));
        let _ = b.delete(account);
        result.unwrap();
    }

    #[test]
    fn memory_backend_fails_when_unavailable() {
        let b = MemorySecretBackend::new();
        b.put("a", b"x").unwrap();
        b.set_available(false);
        assert!(matches!(b.get("a"), Err(KeyStoreError::OsStore(_))));
        b.set_available(true);
        b.set_garble_reads(true);
        assert_eq!(b.get("a").unwrap().unwrap().as_slice(), b"y");
    }
}
