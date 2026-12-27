//! Where A keeps each attempt's `stream_secret` (mode3.md § 2.2, § 11): the
//! key store, under [`super::record::secret_ref`], and nowhere else.
//!
//! The key store is the data directory's ([`DataDir::key_store`]): today
//! `0600` files, and once #461 lands the OS key store with the same file
//! fallback the device keys use. The secret never goes into a record, the
//! task view, an event, an outbox row in plaintext or a log line;
//! [`StreamSecret`]'s `Debug` redacts it, and so does [`StreamSecrets`]'s.
//! A record holds only the entry's name ([`secret_ref`]).
//!
//! [`DataDir::key_store`]: batonly_relay_client::device_dir::DataDir::key_store

use std::sync::Arc;

use batonly_core::crypto::{KeyStore, KeyStoreError};
use batonly_core::mode3::StreamSecret;

use super::record::secret_ref;

/// The attempts' stream secrets.
#[derive(Clone)]
pub struct StreamSecrets(Arc<dyn KeyStore>);

impl std::fmt::Debug for StreamSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamSecrets")
    }
}

impl StreamSecrets {
    /// Over `store`.
    #[must_use]
    pub fn new(store: Arc<dyn KeyStore>) -> Self {
        Self(store)
    }

    /// A new secret for `tunnel_id`, stored before it is returned. A
    /// secret already stored for the tunnel is never replaced: the secret
    /// of an offer in flight must not change under it (F8).
    ///
    /// # Errors
    ///
    /// The key store fails, no randomness, or the tunnel already has one.
    pub fn create(&self, tunnel_id: &str) -> Result<StreamSecret, KeyStoreError> {
        let name = secret_ref(tunnel_id);
        let s = StreamSecret::generate().map_err(|e| KeyStoreError::Io(e.to_string()))?;
        // Looked at and written under the store's lock, so two creators
        // of one tunnel don't both succeed.
        let _lock = self.0.lock()?;
        if self.0.get(&name)?.is_some() {
            return Err(KeyStoreError::Io(
                "a stream secret is already stored for this tunnel".into(),
            ));
        }
        self.0.put(&name, s.as_bytes())?;
        Ok(s)
    }

    /// Removes the temporary copies an interrupted [`Self::create`] left
    /// in a file key store (`.m3ss-<tunnel_id>.<random>.tmp`), overwriting
    /// them first. Returns how many went. Safe at any time: it takes the
    /// store's lock.
    ///
    /// # Errors
    ///
    /// The store's directory can't be read, or a temporary file could not
    /// be overwritten and removed (it is then tried again later).
    pub fn sweep_temp(&self) -> Result<usize, KeyStoreError> {
        let _lock = self.0.lock()?;
        self.0.shred_temp_files()
    }

    /// The secret of `tunnel_id`, if stored.
    ///
    /// # Errors
    ///
    /// The key store fails.
    pub fn get(&self, tunnel_id: &str) -> Result<Option<StreamSecret>, KeyStoreError> {
        let Some(bytes) = self.0.get(&secret_ref(tunnel_id))? else {
            return Ok(None);
        };
        let mut arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| KeyStoreError::Io("stored stream secret isn't 32 bytes".into()))?;
        let secret = StreamSecret::from_bytes(arr);
        // The stack copy goes (#686 F9); the key store's own buffer is
        // zeroised when `bytes` drops.
        zeroize::Zeroize::zeroize(&mut arr);
        Ok(Some(secret))
    }

    /// Removes the secret of `tunnel_id`, overwriting it first where the
    /// store keeps it in a file (a missing one is fine), and checks that it
    /// is gone: a store that reports success and still returns the secret
    /// (the OS key store refusing a delete quietly, say) is an error, so the
    /// caller keeps its record and tries again (F8).
    ///
    /// # Errors
    ///
    /// The key store fails, or the secret is still there afterwards.
    pub fn delete(&self, tunnel_id: &str) -> Result<(), KeyStoreError> {
        let name = secret_ref(tunnel_id);
        self.0.shred(&name)?;
        if self.0.get(&name)?.is_some() {
            return Err(KeyStoreError::Io(
                "the stream secret is still stored after its removal".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::MemoryKeyStore;

    #[test]
    fn secrets_round_trip_and_are_deleted() {
        let s = StreamSecrets::new(Arc::new(MemoryKeyStore::default()));
        let t = "019a7a3e-7400-7000-8000-0000000000f1";
        assert!(s.get(t).unwrap().is_none());
        let made = s.create(t).unwrap();
        assert_eq!(s.get(t).unwrap(), Some(made.clone()));
        assert!(
            !format!("{made:?}").contains(&*made.to_b64u()),
            "Debug redacts"
        );
        s.delete(t).unwrap();
        assert!(s.get(t).unwrap().is_none());
        s.delete(t).unwrap();
    }

    /// The secret in no encoding appears in what A stores or prints about
    /// an attempt: the record, its JSON, and every `Debug`.
    #[test]
    fn the_secret_is_in_no_record_or_debug_text() {
        use crate::mode3::record::{AttemptRecord, AttemptState};
        use base64::Engine as _;
        let store = Arc::new(MemoryKeyStore::default());
        let s = StreamSecrets::new(store);
        let t = "019a7a3e-7400-7000-8000-0000000000f1";
        let secret = s.create(t).unwrap();
        let bytes = *secret.as_bytes();
        let hex = bytes.iter().fold(String::new(), |mut h, b| {
            use std::fmt::Write as _;
            let _ = write!(h, "{b:02x}");
            h
        });
        let forms = [
            hex.clone(),
            hex.to_uppercase(),
            base64::engine::general_purpose::STANDARD.encode(bytes),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
            base64::engine::general_purpose::URL_SAFE.encode(bytes),
            format!("{:?}", bytes.to_vec()),
        ];
        let rec: AttemptRecord = serde_json::from_value(serde_json::json!({
            "tunnel_id": t, "local_id": "l", "task_id": "t", "peer": "p",
            "sandbox": "bt-0123456789", "state": AttemptState::Offered,
            "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
            "secret_ref": crate::mode3::record::secret_ref(t),
            "requested_at": "2026-11-19T00:00:00Z"
        }))
        .unwrap();
        let text = format!(
            "{rec:?} {} {s:?} {secret:?} {:?}",
            serde_json::to_string(&rec).unwrap(),
            secret.to_b64u().len()
        );
        for f in &forms {
            assert!(!text.contains(f.as_str()), "found {f}");
        }
    }

    /// Deleting goes through `shred` (the file is overwritten before it is
    /// unlinked), never plain `delete`.
    #[test]
    fn delete_shreds_and_a_file_store_keeps_nothing() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Spy {
            inner: MemoryKeyStore,
            shreds: AtomicUsize,
            deletes: AtomicUsize,
        }
        impl KeyStore for Spy {
            fn get(&self, n: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, KeyStoreError> {
                self.inner.get(n)
            }
            fn put(&self, n: &str, v: &[u8]) -> Result<(), KeyStoreError> {
                self.inner.put(n, v)
            }
            fn delete(&self, n: &str) -> Result<(), KeyStoreError> {
                self.deletes.fetch_add(1, Ordering::SeqCst);
                self.inner.delete(n)
            }
            fn shred(&self, n: &str) -> Result<(), KeyStoreError> {
                self.shreds.fetch_add(1, Ordering::SeqCst);
                self.inner.delete(n)
            }
            fn lock(&self) -> Result<batonly_core::crypto::StoreLock<'_>, KeyStoreError> {
                self.inner.lock()
            }
        }
        let spy = Arc::new(Spy {
            inner: MemoryKeyStore::default(),
            shreds: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
        });
        let s = StreamSecrets::new(spy.clone());
        let t = "019a7a3e-7400-7000-8000-0000000000f1";
        s.create(t).unwrap();
        s.delete(t).unwrap();
        assert_eq!(spy.shreds.load(Ordering::SeqCst), 1);
        assert_eq!(spy.deletes.load(Ordering::SeqCst), 0);

        // In a real file store, no file keeps the secret afterwards.
        let d = tempfile::tempdir().unwrap();
        let fs = Arc::new(batonly_core::crypto::FileKeyStore::open(d.path().join("keys")).unwrap());
        let s = StreamSecrets::new(fs);
        let made = s.create(t).unwrap();
        s.delete(t).unwrap();
        assert!(s.get(t).unwrap().is_none());
        for e in std::fs::read_dir(d.path().join("keys")).unwrap() {
            let e = e.unwrap();
            if e.path().is_file() {
                let bytes = std::fs::read(e.path()).unwrap();
                assert!(
                    !bytes.windows(32).any(|w| w == made.as_bytes()),
                    "{:?} still holds the secret",
                    e.path()
                );
            }
        }
    }

    /// `create` never replaces a stored secret, even two at once.
    #[test]
    fn create_does_not_replace_a_stored_secret() {
        let s = StreamSecrets::new(Arc::new(MemoryKeyStore::default()));
        let t = "019a7a3e-7400-7000-8000-0000000000f1";
        let first = s.create(t).unwrap();
        assert!(s.create(t).is_err());
        assert_eq!(s.get(t).unwrap(), Some(first));
        s.delete(t).unwrap();
        s.create(t).unwrap();
    }

    /// A store that says it removed the secret and still has it is an
    /// error, not a success.
    #[test]
    fn a_delete_that_leaves_the_secret_is_an_error() {
        struct Stuck(MemoryKeyStore);
        impl KeyStore for Stuck {
            fn get(&self, n: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, KeyStoreError> {
                self.0.get(n)
            }
            fn put(&self, n: &str, v: &[u8]) -> Result<(), KeyStoreError> {
                self.0.put(n, v)
            }
            fn delete(&self, _n: &str) -> Result<(), KeyStoreError> {
                Ok(())
            }
            fn lock(&self) -> Result<batonly_core::crypto::StoreLock<'_>, KeyStoreError> {
                self.0.lock()
            }
        }
        let s = StreamSecrets::new(Arc::new(Stuck(MemoryKeyStore::default())));
        let t = "019a7a3e-7400-7000-8000-0000000000f1";
        s.create(t).unwrap();
        assert!(s.delete(t).is_err());
    }

    /// An interrupted `create` leaves a temporary copy in a file store;
    /// the sweep overwrites and removes it, and leaves real entries.
    #[test]
    fn the_sweep_removes_a_temporary_copy_of_a_secret() {
        let d = tempfile::tempdir().unwrap();
        let fs = Arc::new(batonly_core::crypto::FileKeyStore::open(d.path().join("keys")).unwrap());
        let s = StreamSecrets::new(fs);
        let t = "019a7a3e-7400-7000-8000-0000000000f1";
        let kept = s.create(t).unwrap();
        let tmp = d.path().join("keys").join(format!(
            ".{}.abcd1234abcd1234.tmp",
            secret_ref("019a7a3e-7400-7000-8000-0000000000f2")
        ));
        {
            use std::io::Write as _;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            o.open(&tmp).unwrap().write_all(&[7u8; 32]).unwrap();
        }
        assert_eq!(s.sweep_temp().unwrap(), 1);
        assert!(!tmp.exists());
        assert_eq!(s.get(t).unwrap(), Some(kept));
    }
}
