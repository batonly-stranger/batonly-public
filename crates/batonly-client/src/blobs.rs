//! A's file transfers through the relay's blob store (#12): files A sends
//! with a task, and result files B sends back.
//!
//! Both borrow A's relay connection for a few `blob.*` calls
//! ([`batonly_relay_client::blob::RelayBlobs`] over a `Mutex<Client>`) and hand it
//! back. Meanwhile the connection is pinged, and the caller's
//! [`Alongside`] rounds use it between those calls. The URLs come only from the relay A is connected to
//! ([`UrlPolicy::for_relay`]), and only from the storage origins in
//! [`BLOB_ORIGINS_ENV`] when it is set; every download is checked chunk by chunk and
//! against the reference's size and SHA-256 before anything is written.

use std::path::{Path, PathBuf};

use batonly_core::blob::BlobRef;
use batonly_core::types::DeviceId;
use batonly_relay_client::blob::{BlobHttp, RelayBlobs, TransferError, UrlPolicy};
use batonly_relay_client::client::Client;
use serde::{Deserialize, Serialize};

use crate::model::Attachment;

/// How long a file A sends lives at the relay (the relay clamps it to its
/// `blob_max_ttl`, 7 days by default).
pub const SEND_TTL_SECS: u64 = 7 * 86_400;

/// Largest blob A downloads (the relay's default `blob_max_size` is 128 MiB
/// of ciphertext).
pub const MAX_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

/// Most result files A takes for one task. Each file is one blob B
/// uploaded, and the relay holds at most `blob_items` (1,000 by default) of
/// one device's blobs at a time; 256 is far more than an agent returns for
/// one task, and keeps what one task can make A store and fetch bounded.
pub const MAX_RESULT_FILES: usize = 256;

/// Most result bytes A takes for one task, all its files together: the
/// relay's default `blob_bytes`, 1 GiB, which is all B can hold at the
/// relay at once anyway (relay.md § Blobs).
pub const MAX_RESULT_BYTES: u64 = 1024 * 1024 * 1024;

/// Free space A keeps on the disk it saves results to: a file that would
/// leave less than this waits (it is tried again later), so results never
/// fill A's disk.
pub const MIN_FREE_DISK_BYTES: u64 = 1024 * 1024 * 1024;

/// Why A doesn't take a result file B sent (ui-contract.md § 2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Over [`MAX_DOWNLOAD_BYTES`] (`too_large`).
    TooLarge,
    /// The task already has [`MAX_RESULT_FILES`] files (`too_many_files`).
    TooManyFiles,
    /// The task's files would be over [`MAX_RESULT_BYTES`] together
    /// (`over_budget`).
    OverBudget,
    /// The same blob as another of the task's files (`duplicate`): it is
    /// fetched once.
    Duplicate,
}

impl Refusal {
    /// The `download_error` code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::TooManyFiles => "too_many_files",
            Self::OverBudget => "over_budget",
            Self::Duplicate => "duplicate",
        }
    }
}

/// Which of `new` result files a task that already holds `held` takes,
/// within [`MAX_RESULT_FILES`], [`MAX_RESULT_BYTES`] and
/// [`MAX_DOWNLOAD_BYTES`], one file per blob. A file whose `key` is held
/// already replaces it (a fresh reference after the relay dropped the
/// blob). Returns the files taken and the ones refused, each in order.
#[must_use]
pub fn admit(
    held: &[ResultFile],
    new: Vec<ResultFile>,
) -> (Vec<ResultFile>, Vec<(ResultFile, Refusal)>) {
    let mut taken: Vec<ResultFile> = held.to_vec();
    let mut ok = Vec::new();
    let mut refused = Vec::new();
    for f in new {
        let others = || taken.iter().filter(|t| t.key != f.key);
        let replaces = taken.iter().position(|t| t.key == f.key);
        let why = if f.blob.size > MAX_DOWNLOAD_BYTES {
            Some(Refusal::TooLarge)
        } else if others().any(|t| t.blob.id == f.blob.id) {
            Some(Refusal::Duplicate)
        } else if replaces.is_none() && taken.len() >= MAX_RESULT_FILES {
            Some(Refusal::TooManyFiles)
        } else if others()
            .map(|t| t.blob.size)
            .fold(f.blob.size, u64::saturating_add)
            > MAX_RESULT_BYTES
        {
            Some(Refusal::OverBudget)
        } else {
            None
        };
        if let Some(why) = why {
            refused.push((f, why));
            continue;
        }
        match replaces {
            Some(i) => taken[i] = f.clone(),
            None => taken.push(f.clone()),
        }
        ok.push(f);
    }
    (ok, refused)
}

/// A file uploaded for a task, ready to go in the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentFile {
    /// The reference (with its content key).
    pub blob: BlobRef,
    /// The file's name.
    pub filename: String,
    /// Its media type, from the extension.
    pub media_type: String,
}

/// A result file B sent, as A stores its reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultFile {
    /// Which artifact part it is (`<artifact id>/<part index>`); stays the
    /// same when B sends a fresh reference.
    #[serde(default)]
    pub key: String,
    /// The artifact's display name in the task view.
    pub name: String,
    /// Media type.
    pub media_type: String,
    /// The reference.
    pub blob: BlobRef,
}

/// The media type for a file name, by extension (one place for it:
/// `batonly_core::file`).
pub use batonly_core::file::media_type_for;

/// Whether `media` is in `accepted` (`text/*` style; empty accepts any).
#[must_use]
pub fn media_type_accepted(media: &str, accepted: &[String]) -> bool {
    // Parameters (`; charset=utf-8`) and case do not matter.
    let media = media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let media = media.as_str();
    accepted.is_empty()
        || accepted.iter().any(|a| {
            a == media
                || a.strip_suffix("/*")
                    .is_some_and(|top| media.split('/').next() == Some(top))
        })
}

fn transfer(e: &TransferError) -> String {
    match e {
        TransferError::NotAllowed => {
            "the relay refused the file: that device is not on this device's allowlist".into()
        }
        other => other.to_string(),
    }
}

/// How often to ping the relay while a file's bytes travel over HTTP: the
/// relay closes a WebSocket that sent nothing for 90 s (relay.md §
/// Connection), and a large file can take longer than that.
const KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(30);

/// Work done every so often while a transfer runs, over the same relay
/// connection (#270): the desktop app reads the relay's deliveries and
/// disables finished Mode 2 keys ([`crate::settle::KeyWatch`]), so a task
/// that ends during a long transfer doesn't keep its key live until the
/// transfer is over.
pub trait Alongside {
    /// When the next round is due (now or past: at once); `None`: never.
    /// A round moves it on; one dropped midway is due again at once.
    fn due(&self) -> Option<tokio::time::Instant>;

    /// One round. `relay` is A's connection: a round locks it only for
    /// short calls (the transfer's own `blob.*` calls wait meanwhile),
    /// never while it waits on anything else. It is dropped midway when
    /// the transfer ends first.
    fn round(&mut self, relay: &tokio::sync::Mutex<Client>) -> impl Future<Output = ()>;
}

/// Nothing alongside (the CLI).
impl Alongside for () {
    fn due(&self) -> Option<tokio::time::Instant> {
        None
    }

    fn round(&mut self, _relay: &tokio::sync::Mutex<Client>) -> impl Future<Output = ()> {
        std::future::ready(())
    }
}

/// Run `work` (a whole transfer: every file, delete or download of it)
/// while pinging the relay through `blobs`' connection, and running
/// `during`'s rounds when they are due. The connection is locked only for
/// its short `blob.*` calls, not during the HTTP transfer, so the pings
/// and rounds go out meanwhile. A round under way when `work` ends is
/// dropped (and is due again at once, [`Alongside::due`]).
async fn keeping_alive<T>(
    blobs: &RelayBlobs<tokio::sync::Mutex<Client>>,
    during: &mut impl Alongside,
    work: impl std::future::Future<Output = T>,
) -> T {
    let pinger = async {
        let start = tokio::time::Instant::now() + KEEPALIVE;
        let mut tick = tokio::time::interval_at(start, KEEPALIVE);
        loop {
            tick.tick().await;
            let _ = blobs.slots().lock().await.ping().await;
        }
    };
    let rounds = async {
        loop {
            match during.due() {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
            during.round(blobs.slots()).await;
        }
    };
    tokio::select! {
        r = work => r,
        never = pinger => never,
        never = rounds => never,
    }
}

/// The environment variable that pins A's blob transfers to storage
/// origins (RL-09): origins separated by commas or spaces, such as
/// `https://bucket.s3.ca-west-1.amazonaws.com`. Unset, empty or white
/// space only: any public `https` host the relay names, as before. Once
/// set, a blob URL on any other origin is refused, so a relay that serves
/// blobs itself must be listed too; a value with commas but no origin in
/// it (`","`) refuses every transfer, as a bad entry does.
pub const BLOB_ORIGINS_ENV: &str = "BATONLY_BLOB_ORIGINS";

/// The URL policy for the relay at `relay_url`, pinned to the origins in
/// `origins` ([`BLOB_ORIGINS_ENV`]'s value) when there are any.
///
/// # Errors
///
/// An origin in `origins` that is not one: the transfer is refused rather
/// than run unpinned.
pub fn url_policy(relay_url: &str, origins: Option<&str>) -> Result<UrlPolicy, String> {
    let pinned = match origins {
        Some(list) => batonly_relay_client::blob::storage_origins(list)
            .map_err(|e| format!("{BLOB_ORIGINS_ENV} can't be used: {e}"))?,
        None => Vec::new(),
    };
    UrlPolicy::for_relay(relay_url)
        .with_storage_origins(&pinned)
        .map_err(|e| format!("{BLOB_ORIGINS_ENV} can't be used: {e}"))
}

fn lend(
    client: Client,
    relay_url: &str,
    max: u64,
) -> Result<RelayBlobs<tokio::sync::Mutex<Client>>, Box<(Client, String)>> {
    let origins = std::env::var_os(BLOB_ORIGINS_ENV).map(|v| v.to_string_lossy().into_owned());
    let policy = match url_policy(relay_url, origins.as_deref()) {
        Ok(p) => p,
        Err(e) => return Err(Box::new((client, e))),
    };
    match BlobHttp::new(policy) {
        Ok(http) => Ok(RelayBlobs::new(tokio::sync::Mutex::new(client), http, max)),
        Err(e) => Err(Box::new((client, e.to_string()))),
    }
}

/// Encrypt and upload `files`, readable by `reader`, over A's connection
/// `client` to the relay at `relay_url`. Returns the connection and the
/// uploaded files, or the first failure (files uploaded before it are
/// deleted again).
pub async fn upload(
    client: Client,
    relay_url: &str,
    reader: &DeviceId,
    files: &[Attachment],
    max_size: u64,
) -> (Client, Result<Vec<SentFile>, String>) {
    upload_with(client, relay_url, reader, files, max_size, &mut ()).await
}

/// [`upload`], running `during`'s rounds meanwhile.
pub async fn upload_with(
    client: Client,
    relay_url: &str,
    reader: &DeviceId,
    files: &[Attachment],
    max_size: u64,
    during: &mut impl Alongside,
) -> (Client, Result<Vec<SentFile>, String>) {
    let blobs = match lend(client, relay_url, max_size) {
        Ok(b) => b,
        Err(b) => return (b.0, Err(b.1)),
    };
    let (sent, failure) = keeping_alive(&blobs, during, async {
        let mut sent: Vec<SentFile> = Vec::new();
        let mut failure = None;
        for f in files {
            match upload_one(&blobs, reader, f, max_size).await {
                Ok(s) => sent.push(s),
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if failure.is_some() {
            for s in &sent {
                let _ = blobs.delete(&s.blob.id).await;
            }
        }
        (sent, failure)
    })
    .await;
    let client = blobs.into_slots().into_inner();
    match failure {
        Some(e) => (client, Err(e)),
        None => (client, Ok(sent)),
    }
}

/// Read, encrypt and upload one file `f`.
async fn upload_one(
    blobs: &RelayBlobs<tokio::sync::Mutex<Client>>,
    reader: &DeviceId,
    f: &Attachment,
    max_size: u64,
) -> Result<SentFile, String> {
    // Never through a symlink: one swapped in after the file was picked
    // would upload whatever it points to (#143).
    let bytes = crate::localfs::read_regular(std::path::Path::new(&f.path), max_size)
        .map_err(|e| format!("{}: {e}", f.path))?;
    if bytes.len() as u64 != f.size && bytes.len() as u64 <= max_size {
        return Err(format!(
            "{} changed after it was picked; pick it again",
            f.name
        ));
    }
    if bytes.len() as u64 > max_size {
        return Err(format!(
            "{} is {} bytes; that agent takes files up to {max_size} bytes",
            f.name,
            bytes.len()
        ));
    }
    match blobs
        .put(bytes, std::slice::from_ref(reader), SEND_TTL_SECS)
        .await
    {
        Ok(blob) => Ok(SentFile {
            blob,
            filename: f.name.clone(),
            media_type: media_type_for(&f.name).to_owned(),
        }),
        Err(e) => Err(format!("uploading {}: {}", f.name, transfer(&e))),
    }
}

/// Delete blobs this device uploaded (best effort).
pub async fn delete(client: Client, relay_url: &str, ids: &[String]) -> Client {
    delete_with(client, relay_url, ids, &mut ()).await
}

/// [`delete`], running `during`'s rounds meanwhile.
pub async fn delete_with(
    client: Client,
    relay_url: &str,
    ids: &[String],
    during: &mut impl Alongside,
) -> Client {
    match lend(client, relay_url, MAX_DOWNLOAD_BYTES) {
        Ok(blobs) => {
            keeping_alive(&blobs, during, async {
                for id in ids {
                    let _ = blobs.delete(id).await;
                }
            })
            .await;
            blobs.into_slots().into_inner()
        }
        Err(b) => b.0,
    }
}

/// Why a download did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadError {
    /// The blob expired or was deleted at the relay: ask B again
    /// (`GetTask`), which uploads it anew.
    Expired,
    /// Saving it would leave less than [`MIN_FREE_DISK_BYTES`] free on the
    /// disk; nothing more is fetched. It may pass: try again later.
    DiskLow,
    /// Anything else (also a file not tried because an earlier one
    /// couldn't be written: the disk may be full).
    Failed(String),
}

/// Whether a file of `size` bytes may be saved where `free` bytes are free
/// (`None`: unknown, then the write itself is the check).
fn room_for(size: u64, free: Option<u64>) -> bool {
    free.is_none_or(|f| {
        size.checked_add(MIN_FREE_DISK_BYTES)
            .is_some_and(|need| f >= need)
    })
}

/// Free bytes on the disk that holds `p` (or its nearest existing
/// ancestor); `None` where A can't tell.
#[cfg(unix)]
#[must_use]
pub fn free_bytes(p: &Path) -> Option<u64> {
    let dir = p.ancestors().find(|d| d.exists())?;
    let s = rustix::fs::statvfs(dir).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Free bytes on the disk that holds `p`: not known on this platform (a
/// full disk shows as a failed write, which stops the downloads).
#[cfg(not(unix))]
#[must_use]
pub fn free_bytes(_p: &Path) -> Option<u64> {
    None
}

/// Download, decrypt and check each of `files`, writing the ones that pass
/// into `dir` (created) under `file_name(file)`. Returns the connection and,
/// per file, where it was written or why not.
pub async fn download(
    client: Client,
    relay_url: &str,
    files: &[ResultFile],
    dir: &Path,
    file_name: impl Fn(&ResultFile) -> String,
) -> (Client, Vec<Result<PathBuf, DownloadError>>) {
    download_with(client, relay_url, files, dir, file_name, &mut ()).await
}

/// [`download`], running `during`'s rounds meanwhile.
pub async fn download_with(
    client: Client,
    relay_url: &str,
    files: &[ResultFile],
    dir: &Path,
    file_name: impl Fn(&ResultFile) -> String,
    during: &mut impl Alongside,
) -> (Client, Vec<Result<PathBuf, DownloadError>>) {
    let blobs = match lend(client, relay_url, MAX_DOWNLOAD_BYTES) {
        Ok(b) => b,
        Err(b) => {
            let (c, e) = *b;
            return (
                c,
                files
                    .iter()
                    .map(|_| Err(DownloadError::Failed(e.clone())))
                    .collect(),
            );
        }
    };
    let out = keeping_alive(
        &blobs,
        during,
        fetch_each(files, dir, file_name, free_bytes, |f| blobs.get(&f.blob)),
    )
    .await;
    (blobs.into_slots().into_inner(), out)
}

/// The download loop of [`download_with`], over `get` (one blob's bytes)
/// and `free` (free bytes on `dir`'s disk). Before each file, the disk must
/// keep [`MIN_FREE_DISK_BYTES`] free after it; once a file doesn't fit or
/// can't be written, the rest aren't fetched (it may pass: a later try).
async fn fetch_each<'f, Fut>(
    files: &'f [ResultFile],
    dir: &Path,
    file_name: impl Fn(&ResultFile) -> String,
    free: impl Fn(&Path) -> Option<u64>,
    get: impl Fn(&'f ResultFile) -> Fut,
) -> Vec<Result<PathBuf, DownloadError>>
where
    Fut: Future<Output = Result<Vec<u8>, TransferError>>,
{
    let mut out = Vec::with_capacity(files.len());
    let mut stop: Option<DownloadError> = None;
    for f in files {
        if let Some(e) = &stop {
            out.push(Err(e.clone()));
            continue;
        }
        if !room_for(f.blob.size, free(dir)) {
            stop = Some(DownloadError::DiskLow);
            out.push(Err(DownloadError::DiskLow));
            continue;
        }
        let r = match get(f).await {
            // The folder itself must be this user's alone, made now or
            // owner-only already: never one another user left there.
            Ok(bytes) => dir
                .parent()
                .map_or(Ok(()), crate::localfs::create_private_dir_all)
                .and_then(|()| crate::localfs::own_private_dir(dir))
                .and_then(|()| {
                    let p = dir.join(file_name(f));
                    write_new(&p, &bytes).map(|()| p)
                })
                .map_err(|e| {
                    stop = Some(DownloadError::Failed(format!(
                        "not fetched: an earlier file couldn't be written ({e})"
                    )));
                    DownloadError::Failed(e.to_string())
                }),
            Err(TransferError::NotFound) => Err(DownloadError::Expired),
            Err(e) => Err(DownloadError::Failed(transfer(&e))),
        };
        out.push(r);
    }
    out
}

/// Write `bytes` to a new file at `p` (never through an existing file or
/// symlink).
fn write_new(p: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(p)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    /// RL-09: with origins set, A refuses blob URLs elsewhere; a value
    /// that is not a list of origins refuses every transfer instead of
    /// leaving them unpinned.
    #[test]
    fn blob_origins_pin_as_transfers_or_refuse_them() {
        let relay = "wss://relay.example/v1/ws";
        let open = super::url_policy(relay, None).unwrap();
        open.check("https://elsewhere.example/k").unwrap();
        let open = super::url_policy(relay, Some(" ")).unwrap();
        open.check("https://elsewhere.example/k").unwrap();

        let pinned = super::url_policy(relay, Some("https://bucket.example")).unwrap();
        pinned.check("https://bucket.example/k").unwrap();
        assert!(pinned.check("https://elsewhere.example/k").is_err());
        assert!(pinned.check("https://relay.example/k").is_err());

        // Separators only (`"$A,$B"` with both unset) or empty entries
        // only: refused, never unpinned.
        for only in [",", ",,\n ,"] {
            let e = super::url_policy(relay, Some(only)).unwrap_err();
            assert_eq!(
                e, "BATONLY_BLOB_ORIGINS can't be used: no origin in it",
                "{only:?}"
            );
        }
        assert!(super::url_policy(relay, Some("")).is_ok());

        let e =
            super::url_policy(relay, Some("https://bucket.example,bucket2.example")).unwrap_err();
        assert_eq!(e, "BATONLY_BLOB_ORIGINS can't be used: entry 2: scheme");

        // Padded, as a shell or a settings file might leave it: pinned in
        // the normalised form.
        for padded in [
            " https://bucket.example",
            "https://Bucket.example:443\n",
            "\thttps://bucket.example ",
        ] {
            let p = super::url_policy(relay, Some(padded)).unwrap();
            assert_eq!(p.allowed_origins, vec!["https://bucket.example".to_owned()]);
            assert!(
                p.check("https://elsewhere.example/k").is_err(),
                "{padded:?}"
            );
        }
        for bad in [
            "https://*.bucket.example",
            "https://bucket.example:",
            "https://bucket.example:0",
        ] {
            assert!(super::url_policy(relay, Some(bad)).is_err(), "{bad}");
        }
    }

    use super::*;

    fn file(key: &str, blob: &str, size: u64) -> ResultFile {
        ResultFile {
            key: key.into(),
            name: format!("{key}.bin"),
            media_type: "application/octet-stream".into(),
            blob: BlobRef {
                id: blob.into(),
                size,
                sha256: String::new(),
                key: String::new(),
                alg: batonly_core::blob::ALG.into(),
                chunk: batonly_core::blob::CHUNK as u64,
                expires_at: batonly_core::types::Timestamp::from_unix_millis(0),
            },
        }
    }

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn a_task_takes_result_files_within_its_count_and_bytes() {
        // Many files: the first MAX_RESULT_FILES are taken.
        let many: Vec<_> = (0..MAX_RESULT_FILES + 5)
            .map(|i| file(&format!("a/{i}"), &format!("b{i}"), 1))
            .collect();
        let (ok, refused) = admit(&[], many);
        assert_eq!(ok.len(), MAX_RESULT_FILES);
        assert_eq!(refused.len(), 5);
        assert!(refused.iter().all(|(_, w)| *w == Refusal::TooManyFiles));
        // At the count limit, a fresh reference for a held file still
        // replaces it.
        let (ok2, refused2) = admit(&ok, vec![file("a/0", "fresh", 1)]);
        assert_eq!((ok2.len(), refused2.len()), (1, 0));

        // Bytes: 128 MiB files fill 1 GiB at the eighth.
        let big: Vec<_> = (0..10)
            .map(|i| file(&format!("f/{i}"), &format!("big{i}"), 128 * MIB))
            .collect();
        let (ok, refused) = admit(&[], big);
        assert_eq!(ok.len(), 8);
        assert!(refused.iter().all(|(_, w)| *w == Refusal::OverBudget));
        let total: u64 = ok.iter().map(|f| f.blob.size).sum();
        assert!(total <= MAX_RESULT_BYTES);
        // Small ones may still fit beside them? No: the budget is full.
        let (_, r) = admit(&ok, vec![file("g/0", "small", 1)]);
        assert_eq!(r[0].1, Refusal::OverBudget);
        // A replacement of the same size fits.
        let (ok3, _) = admit(&ok, vec![file("f/0", "big0-again", 128 * MIB)]);
        assert_eq!(ok3.len(), 1);
    }

    #[test]
    fn one_blob_is_one_result_file_and_an_oversized_one_is_refused() {
        let (ok, refused) = admit(
            &[],
            vec![
                file("a/0", "same", 5),
                file("a/1", "same", 5),
                file("b/0", "same", 5),
                file("c/0", "huge", MAX_DOWNLOAD_BYTES + 1),
            ],
        );
        assert_eq!(ok.len(), 1);
        let why: Vec<_> = refused.iter().map(|(_, w)| w.code()).collect();
        assert_eq!(why, ["duplicate", "duplicate", "too_large"]);
        // The same reference again (a redelivery) is no duplicate.
        let (ok2, refused2) = admit(&ok, vec![file("a/0", "same", 5)]);
        assert_eq!((ok2.len(), refused2.len()), (1, 0));
        // Nor is it one held under another key.
        let (_, refused3) = admit(&ok, vec![file("z/9", "same", 5)]);
        assert_eq!(refused3[0].1, Refusal::Duplicate);
    }

    #[test]
    fn a_file_waits_unless_the_disk_keeps_its_margin() {
        assert!(room_for(10, None), "unknown: the write is the check");
        assert!(room_for(10, Some(MIN_FREE_DISK_BYTES + 10)));
        assert!(!room_for(10, Some(MIN_FREE_DISK_BYTES + 9)));
        assert!(!room_for(u64::MAX, Some(u64::MAX)));
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// Make `dir` a folder of this user's alone, as downloads require.
    fn private(dir: &std::path::Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = dir;
    }

    #[test]
    fn downloads_stop_when_the_disk_is_low_and_fetch_nothing_more() {
        let dir = tempfile::tempdir().unwrap();
        private(dir.path());
        let files: Vec<_> = (0..4)
            .map(|i| file(&format!("a/{i}"), &format!("b{i}"), 3))
            .collect();
        let fetched = std::cell::Cell::new(0);
        // Room for the first file only.
        let free = std::cell::Cell::new(MIN_FREE_DISK_BYTES + 5);
        let out = run(fetch_each(
            &files,
            dir.path(),
            |f| f.key.replace('/', "-"),
            |_| Some(free.get()),
            |_| {
                fetched.set(fetched.get() + 1);
                free.set(free.get() - 3);
                std::future::ready(Ok(b"abc".to_vec()))
            },
        ));
        assert_eq!(fetched.get(), 1, "nothing fetched past the low disk");
        assert!(out[0].is_ok());
        // The file is for this user only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(out[0].as_ref().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(out[1..].iter().all(|r| *r == Err(DownloadError::DiskLow)));
    }

    /// The folder downloads wait in is made for this user only, with any
    /// missing parent (the results folder, on a first download).
    #[cfg(unix)]
    #[test]
    fn the_download_folder_is_made_for_this_user_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Tasks").join(".incoming-x");
        let files = vec![file("a/0", "b0", 3)];
        let out = run(fetch_each(
            &files,
            &dir,
            |f| f.key.replace('/', "-"),
            |_| None,
            |_| std::future::ready(Ok(b"abc".to_vec())),
        ));
        assert!(out[0].is_ok(), "{out:?}");
        for folder in [dir.as_path(), dir.parent().unwrap()] {
            let mode = std::fs::metadata(folder).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", folder.display());
        }
    }

    #[test]
    fn downloads_stop_after_a_file_cant_be_written() {
        let dir = tempfile::tempdir().unwrap();
        private(dir.path());
        let files: Vec<_> = (0..3)
            .map(|i| file(&format!("a/{i}"), &format!("b{i}"), 3))
            .collect();
        // The first file's name is taken already: its write fails.
        std::fs::write(dir.path().join("a-0"), b"x").unwrap();
        let fetched = std::cell::Cell::new(0);
        let out = run(fetch_each(
            &files,
            dir.path(),
            |f| f.key.replace('/', "-"),
            |_| None,
            |_| {
                fetched.set(fetched.get() + 1);
                std::future::ready(Ok(b"abc".to_vec()))
            },
        ));
        assert_eq!(fetched.get(), 1);
        assert!(matches!(&out[0], Err(DownloadError::Failed(_))));
        assert!(
            out[1..].iter().all(
                |r| matches!(r, Err(DownloadError::Failed(e)) if e.starts_with("not fetched"))
            )
        );
        // A blob the relay no longer has doesn't stop the others.
        let out = run(fetch_each(
            &files,
            &dir.path().join("next"),
            |f| f.key.replace('/', "-"),
            |_| None,
            |f| {
                std::future::ready(if f.key == "a/0" {
                    Err(TransferError::NotFound)
                } else {
                    Ok(b"abc".to_vec())
                })
            },
        ));
        assert_eq!(out[0], Err(DownloadError::Expired));
        assert!(out[1].is_ok() && out[2].is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn free_space_is_read_from_the_nearest_existing_folder() {
        let dir = tempfile::tempdir().unwrap();
        let free = free_bytes(&dir.path().join("not/yet/made")).unwrap();
        assert!(free > 0);
    }

    #[test]
    fn media_types() {
        assert_eq!(media_type_for("notes.MD"), "text/markdown");
        assert_eq!(media_type_for("a.pdf"), "application/pdf");
        assert_eq!(media_type_for("blob"), "application/octet-stream");
        let text = vec!["text/*".to_owned(), "application/json".to_owned()];
        assert!(media_type_accepted("text/plain", &text));
        assert!(media_type_accepted("application/json", &text));
        assert!(media_type_accepted(
            "Application/JSON; charset=utf-8",
            &text
        ));
        assert!(!media_type_accepted("application/pdf", &text));
        assert!(media_type_accepted("application/pdf", &[]));
    }
}
