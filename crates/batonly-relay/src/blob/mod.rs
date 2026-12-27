//! The blob store (#12): encrypted files and large results, kept out of the
//! message path ([envelope.md § Large payloads and blobs](../../../../docs/protocol/envelope.md#large-payloads-and-blobs),
//! [relay.md § Blobs](../../../../docs/protocol/relay.md#blobs)).
//!
//! Devices never hold storage credentials. An authenticated device asks the
//! relay for an upload slot (`blob.put`); the relay checks size, readers and
//! the device's quota, records the blob in its [`BlobIndex`] and answers
//! with a short-lived pre-signed URL from an [`ObjectStore`]. Readers ask
//! for a download URL (`blob.get`). The relay never sees the content key,
//! which travels inside the sealed envelope ([`batonly_core::blob`]).
//!
//! Relay side:
//! - [`ObjectStore`] is the storage seam, with [`S3Store`] (S3-compatible:
//!   Cloudflare R2, `MinIO`, AWS S3; `SigV4` query-string pre-signing) and
//!   [`MemoryObjectStore`] (in the relay process, served under
//!   `/v1/blobs/`; tests and trying the relay out).
//! - [`BlobIndex`] keeps the records; the sweeper dooms expired blobs and
//!   deletes them from storage.
//!
//! Device side: [`batonly_relay_client::blob`]:
//! - [`RelayBlobs`](batonly_relay_client::blob::RelayBlobs) seals and
//!   uploads, downloads and opens, and deletes blobs, over any
//!   [`BlobSlots`](batonly_relay_client::blob::BlobSlots) (the relay
//!   `blob.*` operations; implemented for `tokio::sync::Mutex<Client>`) and
//!   a [`BlobHttp`](batonly_relay_client::blob::BlobHttp) client that only
//!   fetches URLs its [`UrlPolicy`](batonly_relay_client::blob::UrlPolicy)
//!   allows.

mod index;
mod memory;
mod s3;

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

pub use index::{BlobIndex, BlobQuota, BlobRecord, Reserve};
pub use memory::MemoryObjectStore;
pub(crate) use memory::{serve_get, serve_preflight, serve_put, store_signed};
pub use s3::S3Store;

use crate::config::{BlobBackend, Config};

/// What a pre-signed URL allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Upload the object.
    Put,
    /// Download the object.
    Get,
    /// Delete the object (the relay itself, never handed to devices).
    Delete,
}

impl Method {
    /// The HTTP method.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Get => "GET",
            Self::Delete => "DELETE",
        }
    }
}

/// A request for a pre-signed URL.
#[derive(Debug, Clone, Copy)]
pub struct Presign<'a> {
    /// What the URL allows.
    pub method: Method,
    /// Object key (the blob ID).
    pub key: &'a str,
    /// For uploads: the exact `Content-Length` the URL accepts.
    pub content_length: Option<u64>,
    /// Relay time, ms.
    pub now_ms: i64,
    /// Seconds the URL is valid (at least 1).
    pub expires_secs: u64,
    /// The device the URL is handed to. The memory backend signs a tag of
    /// it into the URL to bound that device's transfers in flight (#200);
    /// S3 ignores it.
    pub holder: Option<&'a str>,
}

/// A storage failure. Its text never holds a URL or a credential.
#[derive(Debug, thiserror::Error)]
#[error("blob storage: {0}")]
pub struct StoreError(pub String);

/// Where blob ciphertext lives.
#[async_trait]
pub trait ObjectStore: Send + Sync + 'static {
    /// A URL that lets its holder do `p.method` on `p.key` for
    /// `p.expires_secs` seconds, and nothing else.
    ///
    /// # Errors
    ///
    /// The store cannot sign.
    fn presign(&self, p: &Presign<'_>) -> Result<String, StoreError>;

    /// Delete an object. Deleting a missing object is not an error.
    ///
    /// # Errors
    ///
    /// Storage failure.
    async fn delete(&self, key: &str, now_ms: i64) -> Result<(), StoreError>;
}

/// A fresh `UUIDv7` at `now_ms`, for blob IDs (and so object keys). 74
/// random bits, so IDs cannot be guessed.
///
/// # Panics
///
/// If the operating system's random number generator fails.
#[must_use]
pub fn new_blob_id(now_ms: i64) -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b[6..]).expect("system randomness");
    let ms = u64::try_from(now_ms).unwrap_or(0).to_be_bytes();
    b[..6].copy_from_slice(&ms[2..]);
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    let h = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The relay's blob service: records, storage and (for the memory backend)
/// the store the relay serves itself.
pub(crate) struct Blobs {
    pub index: Arc<BlobIndex>,
    pub store: Arc<dyn ObjectStore>,
    pub memory: Option<Arc<MemoryObjectStore>>,
}

impl Blobs {
    /// Build the blob service the configuration asks for, or `None` when
    /// blobs are off. `addr` is the address the relay listens on, for the
    /// memory backend's default URL.
    pub(crate) fn build(config: &Config, addr: SocketAddr) -> std::io::Result<Option<Self>> {
        let b = &config.blobs;
        if b.backend == BlobBackend::Off {
            return Ok(None);
        }
        let index = match &b.db {
            Some(p) => BlobIndex::open(p),
            None => BlobIndex::open_in_memory(),
        }
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        let (store, memory): (Arc<dyn ObjectStore>, _) = match b.backend {
            BlobBackend::Off => unreachable!("handled above"),
            BlobBackend::Memory => {
                let base = b.public_url.clone().unwrap_or_else(|| {
                    let scheme = if config.tls.is_some() {
                        "https"
                    } else {
                        "http"
                    };
                    format!("{scheme}://{addr}")
                });
                let m = Arc::new(MemoryObjectStore::new(&base, b.memory_max_bytes)?);
                (Arc::clone(&m) as Arc<dyn ObjectStore>, Some(m))
            }
            BlobBackend::S3 => (Arc::new(S3Store::new(&b.s3)?) as Arc<dyn ObjectStore>, None),
        };
        if memory.is_some() {
            // The objects went with the previous process: doom their
            // records, so the sweeper frees their quota instead of letting
            // them count until they expire, and blob.get answers not_found
            // at once (#145).
            let n = index
                .doom_all()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if n > 0 {
                tracing::info!("memory blob backend: {n} blobs from before the restart doomed");
            }
        }
        Ok(Some(Self {
            index: Arc::new(index),
            store,
            memory,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_ids_are_uuid7() {
        let a = new_blob_id(1_762_956_120_400);
        let b = new_blob_id(1_762_956_120_400);
        assert_ne!(a, b);
        a.parse::<batonly_core::types::Uuid7>().unwrap();
        assert!(a.starts_with("019a785f-9150-7"), "{a}");
    }

    #[test]
    fn hmac_rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
