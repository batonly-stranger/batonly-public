//! The blob boundary ([envelope.md § Large payloads and
//! blobs](../../../docs/protocol/envelope.md#large-payloads-and-blobs)).
//!
//! The real store (#12) encrypts with `batonly_core::blob` (chunked
//! XChaCha20-Poly1305), uploads through the relay's pre-signed URLs and
//! checks every chunk, `size` and `sha256` on download
//! (`batonly_relay_client::blob::RelayBlobs`); the daemon wires it in as
//! `daemon::blobs::RelayBlobStore`. The connector core only needs
//! [`BlobStore`]; [`MemoryBlobStore`] keeps plaintext in memory for tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use batonly_core::types::{DeviceId, Timestamp, b64u_encode};
use sha2::{Digest, Sha256};

pub use batonly_core::blob::BlobRef;

/// A blob operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlobError {
    /// Unknown, expired or deleted blob (`relay.not_found`).
    #[error("blob not found")]
    NotFound,
    /// Size, hash or decryption check failed.
    #[error("blob integrity check failed")]
    Integrity,
    /// Upload or download failed.
    #[error("blob transfer failed: {0}")]
    Transfer(String),
}

/// Upload, download and delete blobs for the connector.
#[async_trait]
pub trait BlobStore: Send + Sync + 'static {
    /// Encrypt and upload `bytes`, readable by A, and return the reference.
    /// A store that must know A (the relay store) refuses this; the core
    /// uploads through [`ForReader`], which calls [`Self::put_for`].
    async fn put(&self, bytes: Vec<u8>) -> Result<BlobRef, BlobError>;

    /// [`Self::put`], readable by `reader` (the task's requester).
    async fn put_for(&self, bytes: Vec<u8>, reader: &DeviceId) -> Result<BlobRef, BlobError> {
        let _ = reader;
        self.put(bytes).await
    }

    /// Download, decrypt and check a blob.
    async fn get(&self, blob: &BlobRef) -> Result<Vec<u8>, BlobError>;

    /// Delete a blob this connector uploaded.
    async fn delete(&self, blob: &BlobRef) -> Result<(), BlobError>;

    /// Make sure A can still fetch `blob`, uploading it again if it expired
    /// at the relay (task-lifecycle.md § Retention); returns the reference
    /// to send.
    async fn refresh(&self, blob: &BlobRef) -> Result<BlobRef, BlobError> {
        Ok(blob.clone())
    }
}

/// A [`BlobStore`] whose uploads are readable by one device, the task's
/// requester. Downloads, deletes and refreshes go to the inner store.
pub struct ForReader {
    inner: Arc<dyn BlobStore>,
    reader: DeviceId,
}

impl ForReader {
    /// Uploads through `inner`, readable by `reader`.
    #[must_use]
    pub fn new(inner: Arc<dyn BlobStore>, reader: DeviceId) -> Self {
        Self { inner, reader }
    }
}

#[async_trait]
impl BlobStore for ForReader {
    async fn put(&self, bytes: Vec<u8>) -> Result<BlobRef, BlobError> {
        self.inner.put_for(bytes, &self.reader).await
    }

    async fn put_for(&self, bytes: Vec<u8>, reader: &DeviceId) -> Result<BlobRef, BlobError> {
        self.inner.put_for(bytes, reader).await
    }

    async fn get(&self, blob: &BlobRef) -> Result<Vec<u8>, BlobError> {
        self.inner.get(blob).await
    }

    async fn delete(&self, blob: &BlobRef) -> Result<(), BlobError> {
        self.inner.delete(blob).await
    }

    async fn refresh(&self, blob: &BlobRef) -> Result<BlobRef, BlobError> {
        self.inner.refresh(blob).await
    }
}

/// SHA-256 of `bytes`, base64url.
#[must_use]
pub fn sha256_b64u(bytes: &[u8]) -> String {
    b64u_encode(Sha256::digest(bytes))
}

/// An in-memory blob store: no encryption, no expiry. For tests.
#[derive(Default)]
pub struct MemoryBlobStore {
    blobs: Mutex<HashMap<String, Vec<u8>>>,
    /// Tests: run at every upload, before it is stored (something that
    /// happens while a result is being uploaded).
    on_put: Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>,
    /// Tests: `refresh` waits for a permit of this before it answers (a
    /// slow upload), and then answers with a reference that expires later.
    refresh_gate: Mutex<Option<std::sync::Arc<tokio::sync::Semaphore>>>,
}

impl std::fmt::Debug for MemoryBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryBlobStore").finish_non_exhaustive()
    }
}

impl MemoryBlobStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Store `bytes` as if A had uploaded them, and return the reference.
    #[must_use]
    pub fn insert(&self, bytes: &[u8]) -> BlobRef {
        let r = BlobRef {
            id: crate::ids::new_id(),
            size: bytes.len() as u64,
            sha256: sha256_b64u(bytes),
            key: b64u_encode([0u8; 32]),
            alg: batonly_core::blob::ALG.into(),
            chunk: batonly_core::blob::CHUNK as u64,
            expires_at: Timestamp::now().plus_seconds(7 * 86_400),
        };
        self.lock().insert(r.id.clone(), bytes.to_vec());
        r
    }

    /// Tests: run `f` at every upload (through [`BlobStore::put`]), before
    /// the blob is stored.
    pub fn on_put(&self, f: impl Fn() + Send + Sync + 'static) {
        *self
            .on_put
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(f));
    }

    /// Tests: make [`BlobStore::refresh`] wait for a permit of `gate`, then
    /// answer with the reference expiring a day later (`None`: refresh
    /// answers at once with the reference it was given, as before).
    pub fn set_refresh_gate(&self, gate: Option<std::sync::Arc<tokio::sync::Semaphore>>) {
        *self
            .refresh_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = gate;
    }

    /// Number of blobs held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// The plaintext of a blob, if held.
    #[must_use]
    pub fn contents(&self, id: &str) -> Option<Vec<u8>> {
        self.lock().get(id).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<u8>>> {
        self.blobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl BlobStore for MemoryBlobStore {
    async fn put(&self, bytes: Vec<u8>) -> Result<BlobRef, BlobError> {
        let hook = self
            .on_put
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(f) = hook {
            f();
        }
        Ok(self.insert(&bytes))
    }

    async fn get(&self, blob: &BlobRef) -> Result<Vec<u8>, BlobError> {
        let bytes = self
            .lock()
            .get(&blob.id)
            .cloned()
            .ok_or(BlobError::NotFound)?;
        if bytes.len() as u64 != blob.size || sha256_b64u(&bytes) != blob.sha256 {
            return Err(BlobError::Integrity);
        }
        Ok(bytes)
    }

    async fn delete(&self, blob: &BlobRef) -> Result<(), BlobError> {
        self.lock().remove(&blob.id);
        Ok(())
    }

    async fn refresh(&self, blob: &BlobRef) -> Result<BlobRef, BlobError> {
        let gate = self
            .refresh_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(gate) = gate else {
            return Ok(blob.clone());
        };
        if let Ok(p) = gate.acquire().await {
            p.forget();
        }
        let mut fresh = blob.clone();
        fresh.expires_at = blob.expires_at.plus_seconds(86_400);
        Ok(fresh)
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;
    use batonly_core::a2a::BLOB_SCHEME;

    #[tokio::test]
    async fn part_round_trip_and_integrity() {
        let s = MemoryBlobStore::new();
        let r = s.put(b"hello".to_vec()).await.unwrap();
        let p = r.to_part(Some("a.txt".into()), Some("text/plain".into()));
        assert!(p.is_blob_ref());
        assert_eq!(BlobRef::from_part(&p), Some(r.clone()));
        assert_eq!(s.get(&r).await.unwrap(), b"hello");
        let mut bad = r.clone();
        bad.sha256 = sha256_b64u(b"other");
        assert_eq!(s.get(&bad).await, Err(BlobError::Integrity));
        s.delete(&r).await.unwrap();
        assert_eq!(s.get(&r).await, Err(BlobError::NotFound));
    }

    #[test]
    fn debug_never_prints_the_key() {
        let s = MemoryBlobStore::new();
        let mut r = s.insert(b"x");
        r.key = "SECRET-CONTENT-KEY".into();
        assert!(!format!("{r:?}").contains("SECRET-CONTENT-KEY"));
    }

    #[test]
    fn mismatched_part_is_not_a_ref() {
        let s = MemoryBlobStore::new();
        let r = s.insert(b"x");
        let mut p = r.to_part(None, None);
        p.url = Some(format!("{BLOB_SCHEME}other"));
        assert_eq!(BlobRef::from_part(&p), None);
    }
}
