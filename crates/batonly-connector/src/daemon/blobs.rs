//! The daemon's blob store (#12): [`RelayBlobs`] over the daemon's own
//! relay connection.
//!
//! The relay keeps one connection per device, and the daemon's is owned by
//! its relay loop. [`DaemonSlots`] therefore sends each `blob.*` request to
//! that loop over a channel and waits for the answer; the loop runs it
//! between deliveries. The blob bytes themselves go straight to the
//! pre-signed URLs ([`BlobHttp`], with [`UrlPolicy::for_relay`] for the
//! relay the daemon is connected to).
//!
//! [`RelayBlobStore`] is the orchestrator's [`BlobStore`]:
//!
//! - A's files are downloaded, decrypted and checked ([`RelayBlobs::get`])
//!   before the adapter hands them to the runtime.
//! - Results are uploaded readable by the task's requester only
//!   ([`BlobStore::put_for`]). The connector keeps the plaintext of each
//!   result blob in `<data dir>/connector/blobs/` (owner-only), because it
//!   keeps results for 30 days (O17) while the relay keeps a blob for at most
//!   7: [`BlobStore::refresh`] uploads it again, under a new ID and key,
//!   when A asks with `GetTask` and the current upload is gone or about to
//!   go. The local copy is deleted with the task's blobs at the end of
//!   retention.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::types::DeviceId;
use batonly_relay_client::blob::{BlobHttp, BlobSlots, RelayBlobs, TransferError, UrlPolicy};
use batonly_relay_client::client::{Client, ClientError, DisconnectCause};
use batonly_relay_client::device_dir;
use batonly_relay_client::frames::{BlobGetOk, BlobPutOk};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::blob::{BlobError, BlobRef, BlobStore};
use crate::clock::Clock;

/// One `blob.*` operation for the relay loop.
#[derive(Debug)]
pub(super) enum SlotOp {
    Put {
        size: u64,
        readers: Vec<DeviceId>,
        expires_at: i64,
    },
    Get(String),
    Delete(String),
    /// `device.purge` (B's erase of its relay data, #561).
    Purge,
}

/// The relay's answer to a [`SlotOp`].
#[derive(Debug)]
pub(super) enum SlotAnswer {
    Put(BlobPutOk),
    Get(BlobGetOk),
    Deleted,
    Purged,
}

/// A [`SlotOp`] and where its answer goes.
#[derive(Debug)]
pub(super) struct SlotRequest {
    op: SlotOp,
    reply: oneshot::Sender<Result<SlotAnswer, TransferError>>,
}

impl SlotRequest {
    /// Run it on the daemon's connection and send the answer back. Returns
    /// why, when the connection failed or the call was given up by
    /// `within` (the session must end).
    pub(super) async fn run(
        self,
        client: &mut Client,
        limit: std::time::Duration,
    ) -> Result<(), DisconnectCause> {
        // Whoever asked gave up waiting: do not create a slot nobody uses.
        if self.reply.is_closed() {
            return Ok(());
        }
        let op = self.op;
        let r: Result<SlotAnswer, ClientError> =
            batonly_relay_client::client::within(client, limit, async |c| match op {
                SlotOp::Put {
                    size,
                    readers,
                    expires_at,
                } => c
                    .blob_put(size, &readers, expires_at)
                    .await
                    .map(SlotAnswer::Put),
                SlotOp::Get(id) => c.blob_get(&id).await.map(SlotAnswer::Get),
                SlotOp::Delete(id) => c.blob_delete(&id).await.map(|()| SlotAnswer::Deleted),
                SlotOp::Purge => c.purge_in_place().await.map(|()| SlotAnswer::Purged),
            })
            .await;
        // A relay refusal is an answer; anything else is the connection.
        let dead = r
            .as_ref()
            .err()
            .filter(|e| e.code().is_none())
            .map(|e| client.disconnect_cause(e));
        let _ = self.reply.send(r.map_err(TransferError::from));
        dead.map_or(Ok(()), Err)
    }
}

/// [`BlobSlots`] through the daemon's relay connection.
#[derive(Debug, Clone)]
pub struct DaemonSlots {
    tx: mpsc::Sender<SlotRequest>,
    wait: Duration,
}

impl DaemonSlots {
    /// Slots served by the relay loop that reads `rx`; a request waits at
    /// most `wait` for the connection.
    pub(super) fn new(wait: Duration) -> (Self, mpsc::Receiver<SlotRequest>) {
        let (tx, rx) = mpsc::channel(64);
        (Self { tx, wait }, rx)
    }

    /// `device.purge` on the daemon's connection (B's erase, #561). The
    /// relay closes the connection after it answers ok.
    pub(super) async fn purge(&self) -> Result<(), TransferError> {
        match self.call(SlotOp::Purge).await? {
            SlotAnswer::Purged => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn call(&self, op: SlotOp) -> Result<SlotAnswer, TransferError> {
        let (reply, rx) = oneshot::channel();
        let closed = || TransferError::Network("the connector's relay connection is closed".into());
        let deadline = tokio::time::Instant::now() + self.wait;
        match tokio::time::timeout_at(deadline, self.tx.send(SlotRequest { op, reply })).await {
            Err(_) => {
                return Err(TransferError::Network(
                    "the connector is not connected to the relay".into(),
                ));
            }
            Ok(Err(_)) => return Err(closed()),
            Ok(Ok(())) => {}
        }
        match tokio::time::timeout_at(deadline, rx).await {
            Err(_) => Err(TransferError::Network(
                "the connector is not connected to the relay".into(),
            )),
            Ok(Err(_)) => Err(closed()),
            Ok(Ok(r)) => r,
        }
    }
}

fn unexpected() -> TransferError {
    TransferError::Network("unexpected answer from the relay loop".into())
}

#[async_trait]
impl BlobSlots for DaemonSlots {
    async fn blob_put(
        &self,
        size: u64,
        readers: &[DeviceId],
        expires_at: i64,
    ) -> Result<BlobPutOk, TransferError> {
        match self
            .call(SlotOp::Put {
                size,
                readers: readers.to_vec(),
                expires_at,
            })
            .await?
        {
            SlotAnswer::Put(ok) => Ok(ok),
            _ => Err(unexpected()),
        }
    }

    async fn blob_get(&self, blob_id: &str) -> Result<BlobGetOk, TransferError> {
        match self.call(SlotOp::Get(blob_id.to_owned())).await? {
            SlotAnswer::Get(ok) => Ok(ok),
            _ => Err(unexpected()),
        }
    }

    async fn blob_delete(&self, blob_id: &str) -> Result<(), TransferError> {
        match self.call(SlotOp::Delete(blob_id.to_owned())).await? {
            SlotAnswer::Deleted => Ok(()),
            _ => Err(unexpected()),
        }
    }
}

/// What the store keeps next to a result blob's plaintext.
#[derive(Serialize, Deserialize)]
struct Kept {
    /// The device the blob is for.
    reader: DeviceId,
    /// The latest upload of it (the first one, or a refresh).
    current: BlobRef,
}

/// The relay blob store, as the orchestrator's [`BlobStore`].
pub struct RelayBlobStore {
    slots: DaemonSlots,
    relay_url: Arc<RwLock<Option<String>>>,
    http: Mutex<Option<(String, BlobHttp)>>,
    dir: PathBuf,
    max_size: u64,
    ttl_secs: u64,
    refresh_margin_s: i64,
    clock: Arc<dyn Clock>,
    /// Storage origins blob URLs must be on; empty: unpinned (RL-09).
    origins: Vec<String>,
}

impl std::fmt::Debug for RelayBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayBlobStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// How long a result blob lives at the relay (the relay clamps it to its
/// `blob_max_ttl`, 7 days by default).
const BLOB_TTL_SECS: u64 = 7 * 86_400;
/// `refresh` uploads again when the current upload has less than this left.
const REFRESH_MARGIN_S: i64 = 3600;

impl RelayBlobStore {
    /// A store over `slots`, keeping result plaintext in `dir` (created
    /// owner-only). `relay_url` is the relay the daemon is connected to,
    /// set by the relay loop; `max_size` bounds a blob either way.
    ///
    /// # Errors
    ///
    /// `dir` cannot be created owner-only.
    pub(super) fn new(
        slots: DaemonSlots,
        relay_url: Arc<RwLock<Option<String>>>,
        dir: PathBuf,
        max_size: u64,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        device_dir::private_dir(&dir).map_err(|e| e.to_string())?;
        Ok(Self {
            slots,
            relay_url,
            http: Mutex::new(None),
            dir,
            max_size,
            ttl_secs: BLOB_TTL_SECS,
            refresh_margin_s: REFRESH_MARGIN_S,
            clock,
            origins: Vec::new(),
        })
    }

    /// Fetch and upload only on `origins` (`connector.toml` `blob_origins`),
    /// kept as [`batonly_relay_client::blob::storage_origin`] normalises
    /// them; empty leaves the relay's URLs unpinned (RL-09).
    ///
    /// # Errors
    ///
    /// An entry that is not a storage origin: the store is not built,
    /// rather than run with that entry skipped.
    pub(super) fn with_storage_origins(mut self, origins: &[String]) -> Result<Self, String> {
        self.origins = UrlPolicy::default()
            .with_storage_origins(origins)
            .map_err(|e| format!("blob_origins {e}"))?
            .allowed_origins;
        Ok(self)
    }

    /// Refresh a result blob when its upload has less than `margin` left
    /// (default one hour).
    #[must_use]
    pub(super) fn with_refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin_s = i64::try_from(margin.as_secs()).unwrap_or(i64::MAX / 4);
        self
    }

    /// Which blob URLs the relay at `relay_url` may send this store to.
    fn url_policy(&self, relay_url: &str) -> Result<UrlPolicy, BlobError> {
        UrlPolicy::for_relay(relay_url)
            .with_storage_origins(&self.origins)
            .map_err(|e| BlobError::Transfer(format!("blob_origins {e}")))
    }

    /// `RelayBlobs` for the relay the daemon is connected to.
    fn blobs(&self) -> Result<RelayBlobs<&DaemonSlots>, BlobError> {
        let url = self
            .relay_url
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| BlobError::Transfer("the connector has no relay yet".into()))?;
        let mut cached = self
            .http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let http = match cached.as_ref() {
            Some((u, h)) if *u == url => h.clone(),
            _ => {
                let h = BlobHttp::new(self.url_policy(&url)?)
                    .map_err(|e| BlobError::Transfer(e.to_string()))?;
                *cached = Some((url, h.clone()));
                h
            }
        };
        Ok(RelayBlobs::new(&self.slots, http, self.max_size))
    }

    fn data_path(&self, id: &str) -> Option<PathBuf> {
        // Blob IDs are UUIDs; anything else never names a file here.
        id.parse::<batonly_core::types::Uuid7>()
            .ok()
            .map(|_| self.dir.join(id))
    }

    fn kept_path(&self, id: &str) -> Option<PathBuf> {
        self.data_path(id).map(|p| p.with_extension("json"))
    }

    fn read_kept(&self, id: &str) -> Option<Kept> {
        let p = self.kept_path(id)?;
        serde_json::from_slice(&std::fs::read(p).ok()?).ok()
    }

    fn write_kept(&self, id: &str, k: &Kept) -> Result<(), BlobError> {
        let p = self
            .kept_path(id)
            .ok_or_else(|| BlobError::Transfer("bad blob id".into()))?;
        let json = serde_json::to_vec(k).map_err(|e| BlobError::Transfer(e.to_string()))?;
        write_private(&p, &json)
    }

    /// Remove local copies no task references any more: plaintext whose blob
    /// ID is not in `referenced` (every task's `result_blobs` in the store),
    /// with its record; a record or a plaintext whose partner is gone; and
    /// stray temporary files. Only files older than `settled` are touched,
    /// so an upload whose task record is not written yet is safe.
    /// Retention normally deletes copies through [`BlobStore::delete`] when it
    /// purges a task; this catches what a crash or a failed delete left.
    /// Returns how many files were removed.
    pub(super) fn sweep(
        &self,
        referenced: &std::collections::HashSet<String>,
        settled: Duration,
    ) -> usize {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let now = std::time::SystemTime::now();
        let older_than = |p: &Path, d: Duration| {
            std::fs::symlink_metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age >= d)
        };
        let mut removed = 0;
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            #[allow(clippy::case_sensitive_file_extension_comparisons)] // our own names
            let gone = if name.starts_with('.') && name.ends_with(".tmp") {
                older_than(&p, settled)
            } else if let Some(id) = name.strip_suffix(".json") {
                self.data_path(id).is_none_or(|d| !d.exists()) && older_than(&p, settled)
            } else if self.data_path(&name).is_some() {
                older_than(&p, settled)
                    && (!referenced.contains(&name) || !p.with_extension("json").exists())
            } else {
                false
            };
            if gone && std::fs::remove_file(&p).is_ok() {
                removed += 1;
                if self.data_path(&name).is_some() {
                    let _ = std::fs::remove_file(p.with_extension("json"));
                }
            }
        }
        removed
    }

    async fn upload(&self, bytes: Vec<u8>, reader: &DeviceId) -> Result<BlobRef, BlobError> {
        self.blobs()?
            .put(bytes, std::slice::from_ref(reader), self.ttl_secs)
            .await
            .map_err(blob_error)
    }
}

/// Write `bytes` to `p` owner-only: a new temporary file (created `0600`,
/// never through an existing file or symlink), synced, then renamed over
/// `p`, so a crash never leaves a half-written copy under the real name.
fn write_private(p: &Path, bytes: &[u8]) -> Result<(), BlobError> {
    use std::io::Write as _;
    let err = |e: std::io::Error| BlobError::Transfer(e.to_string());
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("blob");
    let tmp = p.with_file_name(format!(".{name}.{}.tmp", crate::ids::new_id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let written = o.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    let done = written.and_then(|()| std::fs::rename(&tmp, p));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done.map_err(err)
}

fn blob_error(e: TransferError) -> BlobError {
    match e {
        TransferError::NotFound => BlobError::NotFound,
        TransferError::Integrity | TransferError::Malformed(_) => BlobError::Integrity,
        other => BlobError::Transfer(other.to_string()),
    }
}

#[async_trait]
impl BlobStore for RelayBlobStore {
    async fn put(&self, _bytes: Vec<u8>) -> Result<BlobRef, BlobError> {
        Err(BlobError::Transfer(
            "a relay blob needs a reader; upload with put_for".into(),
        ))
    }

    async fn put_for(&self, bytes: Vec<u8>, reader: &DeviceId) -> Result<BlobRef, BlobError> {
        let r = self.upload(bytes.clone(), reader).await?;
        let kept = (|| {
            let p = self
                .data_path(&r.id)
                .ok_or_else(|| BlobError::Transfer("bad blob id".into()))?;
            write_private(&p, &bytes)?;
            self.write_kept(
                &r.id,
                &Kept {
                    reader: reader.clone(),
                    current: r.clone(),
                },
            )
        })();
        if let Err(e) = kept {
            // Without the local copy the result could not be refreshed.
            let _ = self.blobs()?.delete(&r.id).await;
            return Err(e);
        }
        Ok(r)
    }

    async fn get(&self, blob: &BlobRef) -> Result<Vec<u8>, BlobError> {
        self.blobs()?.get(blob).await.map_err(blob_error)
    }

    async fn delete(&self, blob: &BlobRef) -> Result<(), BlobError> {
        let kept = self.read_kept(&blob.id);
        // The local copy goes first, whatever the relay says: retention is
        // over, and the relay deletes its copy at expiry anyway.
        for p in [self.data_path(&blob.id), self.kept_path(&blob.id)]
            .into_iter()
            .flatten()
        {
            let _ = std::fs::remove_file(p);
        }
        let blobs = self.blobs()?;
        if let Some(k) = kept
            && k.current.id != blob.id
        {
            blobs.delete(&k.current.id).await.map_err(blob_error)?;
        }
        blobs.delete(&blob.id).await.map_err(blob_error)
    }

    async fn refresh(&self, blob: &BlobRef) -> Result<BlobRef, BlobError> {
        // A's own blobs (files it sent) are not kept here: nothing to do.
        let Some(mut kept) = self.read_kept(&blob.id) else {
            return Ok(blob.clone());
        };
        let now = self.clock.now();
        if now.plus_seconds(self.refresh_margin_s) < kept.current.expires_at {
            return Ok(kept.current);
        }
        let p = self.data_path(&blob.id).ok_or(BlobError::NotFound)?;
        let bytes = std::fs::read(&p).map_err(|_| BlobError::NotFound)?;
        // Only the bytes the original reference describes go out again.
        if bytes.len() as u64 != blob.size || crate::blob::sha256_b64u(&bytes) != blob.sha256 {
            return Err(BlobError::Integrity);
        }
        let fresh = self.upload(bytes, &kept.reader).await?;
        let old = std::mem::replace(&mut kept.current, fresh.clone());
        self.write_kept(&blob.id, &kept)?;
        if old.id != blob.id {
            let _ = self.blobs()?.delete(&old.id).await;
        }
        Ok(fresh)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &Path) -> RelayBlobStore {
        let (slots, _rx) = DaemonSlots::new(Duration::from_millis(10));
        RelayBlobStore::new(
            slots,
            Arc::new(RwLock::new(None)),
            dir.join("blobs"),
            1024,
            Arc::new(crate::clock::SystemClock),
        )
        .unwrap()
    }

    #[test]
    fn sweep_removes_only_unreferenced_copies() {
        use std::collections::HashSet;
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let (kept, gone) = (crate::ids::new_id(), crate::ids::new_id());
        for id in [&kept, &gone] {
            write_private(&s.dir.join(id), b"result").unwrap();
            write_private(&s.dir.join(format!("{id}.json")), b"{}").unwrap();
        }
        std::fs::write(s.dir.join("not-a-blob"), b"x").unwrap();
        let referenced: HashSet<String> = [kept.clone()].into_iter().collect();
        // Nothing young is touched, referenced or not.
        assert_eq!(s.sweep(&HashSet::new(), Duration::from_secs(3600)), 0);
        // Settled: the copy no task references goes with its record; a
        // referenced one stays however old (retention counts from the
        // task's end, not from the write).
        assert_eq!(s.sweep(&referenced, Duration::ZERO), 1);
        assert!(!s.dir.join(&gone).exists());
        assert!(!s.dir.join(format!("{gone}.json")).exists());
        assert!(s.dir.join(&kept).exists());
        assert!(s.dir.join(format!("{kept}.json")).exists());
        assert!(s.dir.join("not-a-blob").exists());
    }

    /// RL-09: with `blob_origins` set, a blob URL from the relay on any
    /// other origin is refused; without, the relay's URLs are unpinned.
    #[test]
    fn storage_origins_pin_the_relays_blob_urls() {
        let dir = tempfile::tempdir().unwrap();
        let relay = "wss://relay.example/v1/ws";
        let open = store(dir.path());
        open.url_policy(relay)
            .unwrap()
            .check("https://elsewhere.example/k")
            .unwrap();
        // A padded entry pins in its normalised form.
        for origin in ["https://bucket.example", " https://Bucket.example:443\n"] {
            let pinned = store(dir.path())
                .with_storage_origins(&[origin.to_owned()])
                .unwrap();
            assert_eq!(pinned.origins, vec!["https://bucket.example".to_owned()]);
            let policy = pinned.url_policy(relay).unwrap();
            policy.check("https://bucket.example/k").unwrap();
            for hostile in [
                "https://elsewhere.example/k",
                "https://relay.example/k",
                "https://bucket.example:8443/k",
            ] {
                assert!(policy.check(hostile).is_err(), "{origin:?} {hostile}");
            }
        }
        // An invalid entry fails the store, never leaves it unpinned.
        for bad in [
            "bucket.example",
            "https://*.bucket.example",
            "https://b.example:0",
        ] {
            assert!(
                store(dir.path())
                    .with_storage_origins(&["https://ok.example".to_owned(), bad.to_owned()])
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn local_copies_are_owner_only_and_never_half_written() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let p = s.dir.join(crate::ids::new_id());
        write_private(&p, b"one").unwrap();
        write_private(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&s.dir).unwrap().count(), 1);
    }
}
