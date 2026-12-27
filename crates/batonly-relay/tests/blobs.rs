//! Blob store (#12): upload slots, quotas, expiry and the device-side
//! round trip through the relay's in-process (memory) backend.
//!
//! The S3 tests at the bottom are `#[ignore]`d and need a real endpoint in
//! environment variables; CI's `blob-s3` job runs them against versitygw.

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use batonly_core::blob::{self as core_blob, BlobRef};
use batonly_relay::blob::{ObjectStore, Presign, StoreError};
use batonly_relay::config::{BlobBackend, Config};
use batonly_relay_client::blob::{BlobHttp, RelayBlobs, TransferError, UrlPolicy};
use batonly_relay_client::client::Client;
use batonly_relay_client::frames::{ErrorCode, Mode};
use common::{Relay, id_of, key, test_config};
use ed25519_dalek::SigningKey;
use tokio::sync::Mutex;

const MAX: u64 = 16 * 1024 * 1024;
/// The default upload grace (960 s): how long after an upload URL dies an
/// upload may still be arriving.
const GRACE_MS: i64 = 960_000;
/// The default upload URL lifetime (900 s) plus the grace: when a doomed
/// blob's object is first deleted.
const PUT_WINDOW_MS: i64 = 900_000 + GRACE_MS;

/// Let the sweeper finish a doomed blob: first delete after the put window,
/// second delete (and forget) one grace later.
async fn sweep_out(relay: &Relay) {
    relay.clock.advance_ms(PUT_WINDOW_MS);
    relay.running.sweep().await.unwrap();
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
}

fn blob_config() -> Config {
    let mut c = test_config();
    c.blobs.backend = BlobBackend::Memory;
    c
}

type Blobs = RelayBlobs<Arc<Mutex<Client>>>;

async fn device(relay: &Relay, k: &SigningKey) -> (Arc<Mutex<Client>>, Blobs) {
    let c = Arc::new(Mutex::new(relay.connect(k, Mode::Pull).await));
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    (Arc::clone(&c), RelayBlobs::new(c, http, MAX))
}

/// A and B, paired (each on the other's allowlist).
async fn pair(relay: &Relay) -> (Blobs, Blobs, SigningKey, SigningKey) {
    let (ka, kb) = (key("blob A"), key("blob B"));
    let (ca, a) = device(relay, &ka).await;
    let (cb, b) = device(relay, &kb).await;
    ca.lock().await.peers_allow(&id_of(&kb)).await.unwrap();
    cb.lock().await.peers_allow(&id_of(&ka)).await.unwrap();
    (a, b, ka, kb)
}

fn data(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from(i * 31 % 253).unwrap())
        .collect()
}

#[tokio::test]
async fn round_trip_through_upload_slots() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, b, ka, kb) = pair(&relay).await;
    for len in [0, 1, 65_536, 200_000] {
        let plain = data(len);
        let r = a.put(plain.clone(), &[id_of(&kb)], 3600).await.unwrap();
        assert_eq!(r.size, len as u64);
        assert_eq!(r.alg, core_blob::ALG);
        // The reference goes inside the envelope as an A2A part.
        let part = r.to_part(Some("report.pdf".into()), Some("application/pdf".into()));
        let r2 = BlobRef::from_part(&part).unwrap();
        assert_eq!(b.get(&r2).await.unwrap(), plain, "len {len}");
        // The uploader can read its own blob too.
        assert_eq!(a.get(&r2).await.unwrap(), plain);
    }
    assert_eq!(relay.running.memory_blob_objects(), Some(4));
    let (n, bytes) = relay
        .running
        .blob_usage(&id_of(&ka))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 4);
    assert_eq!(
        bytes,
        [0u64, 1, 65_536, 200_000]
            .iter()
            .map(|&s| core_blob::ciphertext_len(s).unwrap())
            .sum::<u64>()
    );
}

#[tokio::test]
async fn wrong_hash_or_key_is_refused_before_handing_on() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, b, _, kb) = pair(&relay).await;
    let r = a.put(data(1000), &[id_of(&kb)], 3600).await.unwrap();
    let mut bad = r.clone();
    bad.sha256 = batonly_core::types::b64u_encode([0u8; 32]);
    assert_eq!(b.get(&bad).await, Err(TransferError::Integrity));
    let mut bad = r.clone();
    bad.key = batonly_core::types::b64u_encode([1u8; 32]);
    assert_eq!(b.get(&bad).await, Err(TransferError::Integrity));
    // A reference claiming another size does not match the stored object.
    let mut bad = r.clone();
    bad.size += 1;
    assert_eq!(b.get(&bad).await, Err(TransferError::Integrity));
    let mut bad = r;
    bad.alg = "secretstream-xchacha20poly1305".into();
    assert_eq!(b.get(&bad).await, Err(TransferError::Malformed("alg")));
}

#[tokio::test]
async fn only_uploader_and_readers_get_urls() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, reader, ka, kb) = pair(&relay).await;
    let kc = key("blob C");
    let (cc, c) = device(&relay, &kc).await;
    let r = a.put(data(10), &[id_of(&kb)], 3600).await.unwrap();
    // #145 L6: a device that may not read the blob cannot tell it exists.
    assert_eq!(c.get(&r).await, Err(TransferError::NotFound));
    let mut missing = r.clone();
    missing.id = "019a7a3e-5c00-7000-8000-00000000beef".into();
    assert_eq!(c.get(&missing).await, Err(TransferError::NotFound));
    // C may not delete A's blob either, and gets the same answer as for a
    // missing one (which `delete` treats as done); the blob stays.
    let e = cc.lock().await.blob_delete(&r.id).await.unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::NotFound));
    assert_eq!(reader.get(&r).await.unwrap(), data(10));
    // A listed reader may not delete it either, and knows it exists.
    let e = reader
        .slots()
        .lock()
        .await
        .blob_delete(&r.id)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::Forbidden));
    // A reader must be on the uploader's allowlist.
    assert_eq!(
        a.put(data(10), &[id_of(&kc)], 3600).await,
        Err(TransferError::NotAllowed)
    );
    // Raw requests: unknown blob, malformed ID.
    let mut cc = cc.lock().await;
    let unknown = cc.blob_get("019a7a3e-6000-7000-8000-0000000000ff").await;
    assert_eq!(unknown.unwrap_err().code(), Some(ErrorCode::NotFound));
    let bad = cc.blob_get("nope").await;
    assert_eq!(bad.unwrap_err().code(), Some(ErrorCode::BadRequest));
    let none = cc.blob_put(10, &[], relay.now() + 60_000).await;
    assert_eq!(none.unwrap_err().code(), Some(ErrorCode::BadRequest));
    let past = cc.blob_put(10, &[id_of(&ka)], relay.now() - 1).await;
    assert_eq!(past.unwrap_err().code(), Some(ErrorCode::BadRequest));
}

#[tokio::test]
async fn size_and_quota_are_enforced() {
    let mut cfg = blob_config();
    cfg.limits.blob_max_size = 10_000;
    cfg.limits.blob_bytes = 25_000;
    cfg.limits.blob_items = 3;
    let relay = Relay::with_config(cfg).await;
    let (a, _b, _ka, kb) = pair(&relay).await;
    let readers = [id_of(&kb)];
    // Over the per-blob maximum (ciphertext 10,040 bytes).
    assert_eq!(
        a.put(data(10_000), &readers, 3600).await,
        Err(TransferError::TooLarge)
    );
    let r1 = a.put(data(9_000), &readers, 3600).await.unwrap();
    a.put(data(9_000), &readers, 3600).await.unwrap();
    // 2 × 9,040 + 9,040 > 25,000 bytes.
    assert_eq!(
        a.put(data(9_000), &readers, 3600).await,
        Err(TransferError::QuotaExceeded)
    );
    a.put(data(10), &readers, 3600).await.unwrap();
    // Three blobs: the item quota.
    assert_eq!(
        a.put(data(10), &readers, 3600).await,
        Err(TransferError::QuotaExceeded)
    );
    // A deleted blob counts until its upload URL is dead and the sweeper
    // has removed it.
    a.delete(&r1.id).await.unwrap();
    assert_eq!(
        a.put(data(9_000), &readers, 3600).await,
        Err(TransferError::QuotaExceeded)
    );
    sweep_out(&relay).await;
    a.put(data(9_000), &readers, 3600).await.unwrap();
    // A client-side limit is enforced before anything is uploaded.
    let small = RelayBlobs::new(
        Arc::clone(a.slots()),
        BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap(),
        5,
    );
    assert_eq!(
        small.put(data(6), &readers, 3600).await,
        Err(TransferError::TooLarge)
    );
}

#[tokio::test]
async fn expiry_sweep_deletes_objects_and_records() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, b, ka, kb) = pair(&relay).await;
    let short = a.put(data(100), &[id_of(&kb)], 120).await.unwrap();
    let long = a.put(data(100), &[id_of(&kb)], 7200).await.unwrap();
    // Asking for more than limits.blob_max_ttl (7 days) is clamped.
    let clamped = a.put(data(1), &[id_of(&kb)], 30 * 86_400).await.unwrap();
    let max = relay.now() + 7 * 86_400 * 1000;
    assert!(clamped.expires_at.unix_millis() <= max);
    assert!(clamped.expires_at.unix_millis() > max - 60_000);
    assert_eq!(relay.running.memory_blob_objects(), Some(3));

    // RelayBlobs asks for its TTL from the system clock; the relay's
    // manual clock stopped when it started.
    relay
        .clock
        .advance_ms(short.expires_at.unix_millis() - relay.now());
    // Expired: refused at once, before any sweep.
    assert_eq!(b.get(&short).await, Err(TransferError::NotFound));
    assert_eq!(b.get(&long).await.unwrap(), data(100));
    // An upload may still be arriving for the grace after the URL died.
    relay.running.sweep().await.unwrap();
    assert_eq!(relay.running.memory_blob_objects(), Some(3));
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(relay.running.memory_blob_objects(), Some(2));
    // A tombstone, still counted, until the second delete a grace later.
    assert_eq!(usage(&relay, &ka).await, 3);
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(usage(&relay, &ka).await, 2);
    assert_eq!(b.get(&short).await, Err(TransferError::NotFound));
    // Deleting an expired blob is not an error for the uploader.
    a.delete(&short.id).await.unwrap();
}

#[tokio::test]
async fn presigned_urls_expire_and_bind_method_and_length() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, _b, _ka, kb) = pair(&relay).await;
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    let (ct, secret) = core_blob::seal(&data(500)).unwrap();
    let slot = {
        let c = a.slots();
        c.lock()
            .await
            .blob_put(ct.len() as u64, &[id_of(&kb)], relay.now() + 3_600_000)
            .await
            .unwrap()
    };
    assert_eq!(slot.method, "PUT");
    assert!(slot.url_expires_at <= relay.now() + 900_000);
    assert!(
        !format!("{slot:?}").contains(&slot.url),
        "Debug shows the URL"
    );
    // Another length than the slot's is refused.
    let mut longer = ct.clone();
    longer.push(0);
    assert_eq!(
        http.put(&slot.url, longer).await,
        Err(TransferError::Http(403))
    );
    // The upload URL is not a download URL.
    assert_eq!(
        http.get(&slot.url, ct.len() as u64).await,
        Err(TransferError::Http(403))
    );
    http.put(&slot.url, ct.clone()).await.unwrap();
    let get = a
        .slots()
        .lock()
        .await
        .blob_get(&slot.blob_id)
        .await
        .unwrap();
    assert_eq!(get.size, ct.len() as u64);
    assert!(get.url_expires_at <= relay.now() + 300_000);
    // Tampered query: the signature no longer matches.
    let forged = get.url.replace("&e=", "&e=9");
    assert_eq!(
        http.get(&forged, ct.len() as u64).await,
        Err(TransferError::Http(403))
    );
    let body = http.get(&get.url, ct.len() as u64).await.unwrap();
    let r = secret.to_ref(
        &slot.blob_id.parse().unwrap(),
        batonly_core::types::Timestamp::now(),
    );
    assert_eq!(core_blob::open(&body, &r, MAX).unwrap(), data(500));
    // After the URL's lifetime it stops working, even though the blob lives.
    relay.clock.advance_ms(301_000);
    assert_eq!(
        http.get(&get.url, ct.len() as u64).await,
        Err(TransferError::Http(403))
    );
    // A download of the wrong length is refused.
    let get = a
        .slots()
        .lock()
        .await
        .blob_get(&slot.blob_id)
        .await
        .unwrap();
    assert_eq!(
        http.get(&get.url, ct.len() as u64 - 1).await,
        Err(TransferError::Integrity)
    );
}

#[tokio::test]
async fn purge_dooms_the_devices_blobs() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, b, ka, kb) = pair(&relay).await;
    let r = a.put(data(10), &[id_of(&kb)], 3600).await.unwrap();
    let ca = relay.connect(&ka, Mode::Pull).await;
    ca.purge().await.unwrap();
    assert_eq!(b.get(&r).await, Err(TransferError::NotFound));
    relay.running.sweep().await.unwrap();
    assert_eq!(
        relay.running.memory_blob_objects(),
        Some(1),
        "kept until the upload URL is dead"
    );
    relay.clock.advance_ms(PUT_WINDOW_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(relay.running.memory_blob_objects(), Some(0));
}

// #279 S-9: B wiped its old ID (`device.purge`); a thief that registers the
// old ID again cannot read a blob A uploaded for it, because the purge took
// the old ID off A's allowlist (the same answer as for a missing blob). A
// blob it uploaded itself is gone with the purge.
#[tokio::test]
async fn a_purged_id_that_registers_again_cannot_read_what_a_peer_uploaded() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, b, ka, kb) = pair(&relay).await;
    let from_a = a.put(data(10), &[id_of(&kb)], 3600).await.unwrap();
    let from_b = b.put(data(12), &[id_of(&ka)], 3600).await.unwrap();
    assert_eq!(b.get(&from_a).await.unwrap(), data(10));
    assert_eq!(a.get(&from_b).await.unwrap(), data(12));
    let cb = relay.connect(&kb, Mode::Pull).await;
    cb.purge().await.unwrap();
    // The old ID registers again: it is on nobody's allowlist.
    let (_c, again) = device(&relay, &kb).await;
    assert_eq!(again.get(&from_a).await, Err(TransferError::NotFound));
    // What it uploaded before is lost, and A, who had it, no longer reads it.
    assert_eq!(a.get(&from_b).await, Err(TransferError::NotFound));
    // A's own blob is still there.
    assert_eq!(a.get(&from_a).await.unwrap(), data(10));
}

#[tokio::test]
async fn blobs_off_answers_bad_request() {
    let relay = Relay::start().await;
    let (a, _b, _ka, kb) = pair(&relay).await;
    assert_eq!(
        a.put(data(10), &[id_of(&kb)], 3600).await,
        Err(TransferError::Relay(ErrorCode::BadRequest))
    );
}

#[tokio::test]
async fn blob_ops_are_rate_limited() {
    let mut cfg = blob_config();
    cfg.limits.blob_ops_per_min = 2; // burst 4
    let relay = Relay::with_config(cfg).await;
    let (a, _b, _ka, _kb) = pair(&relay).await;
    let mut c = a.slots().lock().await;
    for _ in 0..4 {
        let e = c.blob_get("019a7a3e-6000-7000-8000-0000000000ff").await;
        assert_eq!(e.unwrap_err().code(), Some(ErrorCode::NotFound));
    }
    let e = c.blob_get("019a7a3e-6000-7000-8000-0000000000ff").await;
    assert_eq!(e.unwrap_err().code(), Some(ErrorCode::RateLimited));
}

/// A slot from `a`'s relay connection for `ct`, readable by `reader`.
async fn slot(
    a: &Blobs,
    relay: &Relay,
    ct: &[u8],
    reader: &SigningKey,
) -> batonly_relay_client::frames::BlobPutOk {
    a.slots()
        .lock()
        .await
        .blob_put(ct.len() as u64, &[id_of(reader)], relay.now() + 3_600_000)
        .await
        .unwrap()
}

#[tokio::test]
async fn upload_urls_are_dead_after_delete_and_single_use() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, _b, ka, kb) = pair(&relay).await;
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    let (ct, _) = core_blob::seal(&data(500)).unwrap();

    // Delete before uploading, then replay the URL: refused, nothing stored.
    let s1 = slot(&a, &relay, &ct, &kb).await;
    a.delete(&s1.blob_id).await.unwrap();
    assert_eq!(
        http.put(&s1.url, ct.clone()).await,
        Err(TransferError::Http(403))
    );
    assert_eq!(relay.running.memory_blob_objects(), Some(0));

    // Upload, then replay the same URL: the same bytes again succeed (a
    // client retrying an upload whose answer it lost, #200), other bytes
    // are refused and the stored object stays.
    let s2 = slot(&a, &relay, &ct, &kb).await;
    http.put(&s2.url, ct.clone()).await.unwrap();
    http.put(&s2.url, ct.clone()).await.unwrap();
    let mut other = ct.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    assert_eq!(
        http.put(&s2.url, other).await,
        Err(TransferError::Http(409))
    );
    assert_eq!(relay.running.memory_blob_objects(), Some(1));
    let get = a.slots().lock().await.blob_get(&s2.blob_id).await.unwrap();

    // Delete after uploading: a download URL issued before the delete stops
    // working at once, and the record keeps counting until it is swept.
    a.delete(&s2.blob_id).await.unwrap();
    assert_eq!(
        http.get(&get.url, ct.len() as u64).await,
        Err(TransferError::NotFound)
    );
    assert_eq!(
        http.put(&s2.url, ct.clone()).await,
        Err(TransferError::Http(403))
    );
    let (n, _) = relay
        .running
        .blob_usage(&id_of(&ka))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 2, "doomed blobs still count");
    relay.running.sweep().await.unwrap();
    assert_eq!(
        relay.running.memory_blob_objects(),
        Some(1),
        "inside the put window"
    );
    sweep_out(&relay).await;
    assert_eq!(relay.running.memory_blob_objects(), Some(0));
    let (n, _) = relay
        .running
        .blob_usage(&id_of(&ka))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn concurrent_uploads_reserve_space_and_replays_conflict() {
    let mut cfg = blob_config();
    cfg.limits.blob_max_size = 10_000;
    cfg.blobs.memory_max_bytes = 10_000;
    let relay = Relay::with_config(cfg).await;
    let (a, _b, _ka, kb) = pair(&relay).await;
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    let (ct, _) = core_blob::seal(&data(9_000)).unwrap();

    // Eight concurrent replays of one URL: exactly one is stored. The
    // others are refused while it is in flight, or succeed once it is
    // stored (the same bytes, #200).
    let s = slot(&a, &relay, &ct, &kb).await;
    let tries = (0..8).map(|_| http.put(&s.url, ct.clone()));
    let results = futures_util::future::join_all(tries).await;
    assert!(results.iter().any(Result::is_ok), "{results:?}");
    assert_eq!(relay.running.memory_blob_objects(), Some(1));
    assert!(
        results
            .iter()
            .all(|r| r.is_ok() || *r == Err(TransferError::Http(409))),
        "{results:?}"
    );

    // Two different uploads that together exceed the store: one fits.
    a.delete(&s.blob_id).await.unwrap();
    relay.clock.advance_ms(PUT_WINDOW_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(relay.running.memory_blob_objects(), Some(0));
    let s2 = slot(&a, &relay, &ct, &kb).await;
    let s3 = slot(&a, &relay, &ct, &kb).await;
    let (r2, r3) = tokio::join!(http.put(&s2.url, ct.clone()), http.put(&s3.url, ct.clone()));
    let ok = [&r2, &r3].iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok, 1, "{r2:?} {r3:?}");
    assert!([r2, r3].contains(&Err(TransferError::Http(507))));
}

#[tokio::test]
async fn unpairing_revokes_read_access() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, b, _ka, kb) = pair(&relay).await;
    let r = a.put(data(10), &[id_of(&kb)], 3600).await.unwrap();
    assert_eq!(b.get(&r).await.unwrap(), data(10));
    a.slots()
        .lock()
        .await
        .peers_remove(&id_of(&kb))
        .await
        .unwrap();
    // No longer a reader: the same answer as for a missing blob (#145 L6).
    assert_eq!(b.get(&r).await, Err(TransferError::NotFound));
    // Nor does blob.delete tell a former reader that the blob exists.
    let e = b.slots().lock().await.blob_delete(&r.id).await.unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::NotFound));
    // The uploader still can read it: the delete did nothing.
    assert_eq!(a.get(&r).await.unwrap(), data(10));
}

#[tokio::test]
async fn memory_blobs_from_before_a_restart_are_doomed_at_start() {
    // #145: the memory backend loses its objects on restart, but blobs.db
    // keeps their records. They are doomed at start, so they stop counting
    // toward the quotas once the sweeper is through, and blob.get answers
    // not_found at once instead of handing out a URL to nothing.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = blob_config();
    cfg.blobs.db = Some(dir.path().join("blobs.db"));
    let mailbox: Arc<dyn batonly_relay::mailbox::Mailbox> =
        Arc::new(batonly_relay::mailbox::MemoryMailbox::new());
    let first = Relay::with(cfg.clone(), Arc::clone(&mailbox)).await;
    let (a, b, ka, kb) = pair(&first).await;
    let r = a.put(data(10), &[id_of(&kb)], 3600).await.unwrap();
    drop((a, b));
    assert_eq!(usage(&first, &ka).await, 1);
    first.running.shutdown().await.unwrap();

    let relay = Relay::with(cfg, mailbox).await;
    let (_a, b) = device(&relay, &kb).await;
    assert_eq!(b.get(&r).await, Err(TransferError::NotFound));
    assert_eq!(usage(&relay, &ka).await, 1, "counted until swept");
    sweep_out(&relay).await;
    assert_eq!(usage(&relay, &ka).await, 0);
}

#[tokio::test]
async fn blob_put_refuses_self_duplicate_readers_and_tiny_sizes() {
    let relay = Relay::with_config(blob_config()).await;
    let (a, _b, ka, kb) = pair(&relay).await;
    let mut c = a.slots().lock().await;
    let later = relay.now() + 60_000;
    for (size, readers) in [
        (100, vec![id_of(&ka)]),
        (100, vec![id_of(&kb), id_of(&kb)]),
        (39, vec![id_of(&kb)]),
    ] {
        let e = c.blob_put(size, &readers, later).await.unwrap_err();
        assert_eq!(e.code(), Some(ErrorCode::BadRequest), "{size} {readers:?}");
    }
    c.blob_put(40, &[id_of(&kb)], later).await.unwrap();
}

async fn usage(r: &Relay, k: &SigningKey) -> u64 {
    r.running.blob_usage(&id_of(k)).await.unwrap().unwrap().0
}

/// A store whose deletes fail while `failing` is set, never finish while
/// `hanging` is set, and are counted.
#[derive(Default)]
struct FlakyStore {
    failing: std::sync::atomic::AtomicBool,
    hanging: std::sync::atomic::AtomicBool,
    attempts: AtomicUsize,
    deleted: std::sync::Mutex<HashSet<String>>,
}

#[async_trait::async_trait]
impl ObjectStore for FlakyStore {
    fn presign(&self, p: &Presign<'_>) -> Result<String, StoreError> {
        Ok(format!("https://store.invalid/{}", p.key))
    }

    async fn delete(&self, key: &str, _now_ms: i64) -> Result<(), StoreError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.hanging.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(StoreError("injected failure".into()));
        }
        self.deleted.lock().unwrap().insert(key.to_owned());
        Ok(())
    }
}

async fn relay_with_store(cfg: Config, store: &Arc<FlakyStore>) -> Relay {
    let clock = batonly_relay_client::clock::ManualClock::at_system_time();
    let mailbox: Arc<dyn batonly_relay::mailbox::Mailbox> =
        Arc::new(batonly_relay::mailbox::MemoryMailbox::new());
    let running = batonly_relay::start_with_store(
        cfg,
        Arc::clone(&mailbox),
        Arc::new(clock.clone()),
        Arc::clone(store) as Arc<dyn ObjectStore>,
    )
    .await
    .unwrap();
    Relay {
        running,
        clock,
        mailbox,
    }
}

#[tokio::test]
async fn sweep_stops_at_a_storage_failure_and_backs_off() {
    let store = Arc::new(FlakyStore::default());
    let relay = relay_with_store(blob_config(), &store).await;
    let (a, _b, ka, kb) = pair(&relay).await;
    {
        let mut c = a.slots().lock().await;
        for _ in 0..10 {
            let s = c
                .blob_put(100, &[id_of(&kb)], relay.now() + 3_600_000)
                .await
                .unwrap();
            c.blob_delete(&s.blob_id).await.unwrap();
        }
    }
    relay.clock.advance_ms(PUT_WINDOW_MS);
    store.failing.store(true, Ordering::SeqCst);
    relay.running.sweep().await.unwrap();
    // One batch of eight was tried, then the sweep stopped.
    assert_eq!(store.attempts.load(Ordering::SeqCst), 8);
    store.failing.store(false, Ordering::SeqCst);
    // The two untried blobs go first; the eight failures wait their backoff.
    relay.running.sweep().await.unwrap();
    assert_eq!(store.deleted.lock().unwrap().len(), 2);
    assert_eq!(usage(&relay, &ka).await, 10, "tombstones still count");
    relay.clock.advance_ms(61_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.deleted.lock().unwrap().len(), 10);
    assert_eq!(usage(&relay, &ka).await, 10);
    // One grace later each object is deleted a second time and forgotten.
    let before = store.attempts.load(Ordering::SeqCst);
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.attempts.load(Ordering::SeqCst), before + 10);
    assert_eq!(usage(&relay, &ka).await, 0);
}

#[tokio::test]
async fn a_delete_cut_off_by_the_sweep_budget_backs_off_so_the_backlog_moves_on() {
    let store = Arc::new(FlakyStore::default());
    let mut cfg = blob_config();
    cfg.timeouts.blob_sweep_budget_ms = 300;
    let relay = relay_with_store(cfg, &store).await;
    let (a, _b, ka, kb) = pair(&relay).await;
    let (first, second) = {
        let mut c = a.slots().lock().await;
        let f = c
            .blob_put(100, &[id_of(&kb)], relay.now() + 3_600_000)
            .await
            .unwrap();
        let s = c
            .blob_put(100, &[id_of(&kb)], relay.now() + 3_600_000)
            .await
            .unwrap();
        c.blob_delete(&f.blob_id).await.unwrap();
        (f.blob_id, s.blob_id)
    };
    relay.clock.advance_ms(PUT_WINDOW_MS);
    store.hanging.store(true, Ordering::SeqCst);
    let t = std::time::Instant::now();
    relay.running.sweep().await.unwrap();
    assert!(
        t.elapsed() < std::time::Duration::from_secs(10),
        "budget held"
    );
    assert_eq!(store.attempts.load(Ordering::SeqCst), 1);
    assert!(store.deleted.lock().unwrap().is_empty());
    // A second blob falls due behind the cut-off one; the store works again.
    {
        let mut c = a.slots().lock().await;
        c.blob_delete(&second).await.unwrap();
    }
    store.hanging.store(false, Ordering::SeqCst);
    relay.running.sweep().await.unwrap();
    // The first is backed off (not tried again); the second is deleted.
    assert_eq!(store.attempts.load(Ordering::SeqCst), 2, "only the second");
    assert_eq!(
        *store.deleted.lock().unwrap(),
        HashSet::from([second.clone()])
    );
    // After the first backoff step (one minute) the first is tried again.
    relay.clock.advance_ms(60_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.attempts.load(Ordering::SeqCst), 3);
    assert!(store.deleted.lock().unwrap().contains(&first));
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(usage(&relay, &ka).await, 0);
}

#[tokio::test]
async fn a_slow_replayed_upload_cannot_outlive_the_sweeper() {
    // S3 checks a URL's expiry when a request starts: an upload begun at the
    // last moment may land long after. The sweeper waits the whole grace
    // after the URL died, then deletes again a grace later.
    let store = Arc::new(FlakyStore::default());
    let relay = relay_with_store(blob_config(), &store).await;
    let (a, _b, ka, kb) = pair(&relay).await;
    let id = {
        let mut c = a.slots().lock().await;
        let s = c
            .blob_put(100, &[id_of(&kb)], relay.now() + 3_600_000)
            .await
            .unwrap();
        c.blob_delete(&s.blob_id).await.unwrap();
        s.blob_id
    };
    // The URL dies at 15 min; a slow upload started at 14:59 is still
    // arriving at 16:00, so nothing is deleted yet.
    relay.clock.advance_ms(16 * 60_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.attempts.load(Ordering::SeqCst), 0);
    relay.clock.advance_ms(PUT_WINDOW_MS - 16 * 60_000 - 1);
    relay.running.sweep().await.unwrap();
    assert_eq!(
        store.attempts.load(Ordering::SeqCst),
        0,
        "one ms before the window"
    );
    relay.clock.advance_ms(1);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.attempts.load(Ordering::SeqCst), 1, "first delete");
    assert_eq!(usage(&relay, &ka).await, 1, "tombstone still counts");
    // Even later uploads are caught by the second delete.
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.attempts.load(Ordering::SeqCst), 2, "second delete");
    assert_eq!(usage(&relay, &ka).await, 0);
    assert!(store.deleted.lock().unwrap().contains(&id));

    // An expired blob gets the same grace: its URL died at expiry.
    let short = {
        let mut c = a.slots().lock().await;
        c.blob_put(100, &[id_of(&kb)], relay.now() + 120_000)
            .await
            .unwrap()
    };
    relay.clock.advance_ms(120_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(
        store.attempts.load(Ordering::SeqCst),
        2,
        "expired, inside the grace"
    );
    relay.clock.advance_ms(GRACE_MS);
    relay.running.sweep().await.unwrap();
    assert_eq!(store.attempts.load(Ordering::SeqCst), 3);
    assert!(store.deleted.lock().unwrap().contains(&short.blob_id));
}

#[tokio::test]
async fn relay_wide_quota_stops_one_pair_filling_the_store() {
    // #145 M3 / BL-4: each device is within its own quota, but together
    // they may not hold more than blobs.max_total_bytes.
    let mut cfg = blob_config();
    cfg.limits.blob_max_size = 10_000;
    cfg.limits.blob_bytes = 20_000;
    cfg.blobs.max_total_bytes = Some(25_000);
    let relay = Relay::with_config(cfg).await;
    let (a, b, ka, kb) = pair(&relay).await;
    a.put(data(9_000), &[id_of(&kb)], 3600).await.unwrap();
    a.put(data(9_000), &[id_of(&kb)], 3600).await.unwrap();
    // B has used none of its own quota, but the store has only
    // 25,000 - 18,080 bytes left.
    let e = b
        .slots()
        .lock()
        .await
        .blob_put(9_040, &[id_of(&ka)], relay.now() + 60_000)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::QuotaExceeded));
    // What fits still goes in.
    b.put(data(5_000), &[id_of(&ka)], 3600).await.unwrap();
}

#[tokio::test]
async fn a_stalled_upload_body_times_out() {
    // #145 L7: the memory backend stops waiting for a body after the
    // upload grace.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut cfg = blob_config();
    cfg.blobs.upload_grace_secs = 1;
    let relay = Relay::with_config(cfg).await;
    let (a, _b, _ka, kb) = pair(&relay).await;
    let slot = a
        .slots()
        .lock()
        .await
        .blob_put(1000, &[id_of(&kb)], relay.now() + 60_000)
        .await
        .unwrap();
    let uri: http::Uri = slot.url.parse().unwrap();
    let mut s = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let head = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 1000\r\n\r\n",
        uri.path_and_query().unwrap(),
        uri.authority().unwrap()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&[0u8; 100]).await.unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("the relay answers before the test gives up")
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.starts_with("HTTP/1.1 408"), "{text}");
    // Nothing was stored, and the reservation is given back.
    assert_eq!(relay.running.memory_blob_objects(), Some(0));
}

/// The relay's config for the S3-compatible store named by the
/// `BATONLY_TEST_S3_*` variables.
fn s3_config() -> Config {
    let var = |k: &str| std::env::var(format!("BATONLY_TEST_S3_{k}")).ok();
    let (Some(endpoint), Some(bucket), Some(id), Some(secret)) = (
        var("ENDPOINT"),
        var("BUCKET"),
        var("ACCESS_KEY_ID"),
        var("SECRET_ACCESS_KEY"),
    ) else {
        panic!("set BATONLY_TEST_S3_ENDPOINT, _BUCKET, _ACCESS_KEY_ID and _SECRET_ACCESS_KEY");
    };
    let mut cfg = test_config();
    cfg.blobs.backend = BlobBackend::S3;
    // Long enough for a slow machine: the manual clock stops when the relay starts.
    cfg.blobs.put_url_ttl_secs = 120;
    // A short grace, so the sweeper's DELETEs stay within S3's clock skew
    // allowance after the manual clock moves.
    cfg.blobs.upload_grace_secs = 10;
    cfg.blobs.s3.endpoint = endpoint;
    cfg.blobs.s3.bucket = bucket;
    cfg.blobs.s3.region = var("REGION").unwrap_or_else(|| "us-east-1".into());
    cfg.blobs.s3.access_key_id = id;
    cfg.blobs.s3.secret_access_key = batonly_relay::config::Secret::new(secret);
    cfg
}

/// Round trip through a real S3-compatible store; CI's `blob-s3` job runs
/// it against versitygw. Locally:
///
/// ```text
/// BATONLY_TEST_S3_ENDPOINT=http://127.0.0.1:9000 BATONLY_TEST_S3_BUCKET=batonly-test \
/// BATONLY_TEST_S3_REGION=us-east-1 BATONLY_TEST_S3_ACCESS_KEY_ID=… \
/// BATONLY_TEST_S3_SECRET_ACCESS_KEY=… cargo test -p batonly-relay --test blobs -- --ignored s3_round_trip
/// ```
///
/// Covers: an upload through a URL that signs `content-length`, the store
/// refusing a body of another length, a download, and the relay's own
/// pre-signed `DELETE` from the sweeper (the object is then gone from the
/// store, not only from the relay's index).
#[tokio::test]
#[ignore = "needs an S3-compatible endpoint (BATONLY_TEST_S3_*)"]
async fn s3_round_trip() {
    let relay = Relay::with_config(s3_config()).await;
    let (a, b, ka, kb) = pair(&relay).await;

    // Through RelayBlobs: PUT (signed length), GET, open.
    let r = a.put(data(300_000), &[id_of(&kb)], 3600).await.unwrap();
    assert_eq!(b.get(&r).await.unwrap(), data(300_000));

    // A body of another length than the slot's is refused by the store.
    let http = BlobHttp::new(UrlPolicy::for_relay(&relay.url())).unwrap();
    let (ct, _) = core_blob::seal(&data(1000)).unwrap();
    let s = slot(&a, &relay, &ct, &kb).await;
    let mut longer = ct.clone();
    longer.push(0);
    match http.put(&s.url, longer).await {
        Err(TransferError::Http(code)) => assert!((400..500).contains(&code), "{code}"),
        other => panic!("a wrong-length PUT was not refused: {other:?}"),
    }
    let mut shorter = ct.clone();
    shorter.pop();
    assert!(http.put(&s.url, shorter).await.is_err());
    http.put(&s.url, ct.clone()).await.unwrap();

    // Delete: refused by the relay at once; the sweeper's pre-signed DELETE
    // removes the object once the upload URL is dead.
    let get = a.slots().lock().await.blob_get(&r.id).await.unwrap();
    let want = r.ciphertext_len().unwrap();
    assert_eq!(http.get(&get.url, want).await.unwrap().len() as u64, want);
    a.delete(&r.id).await.unwrap();
    assert_eq!(b.get(&r).await, Err(TransferError::NotFound));
    relay.clock.advance_ms(131_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(
        http.get(&get.url, want).await,
        Err(TransferError::NotFound),
        "the object is gone from the store"
    );
    // The tombstone's second DELETE, and the second blob's two.
    a.delete(&s.blob_id).await.unwrap();
    relay.clock.advance_ms(131_000);
    relay.running.sweep().await.unwrap();
    relay.clock.advance_ms(11_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(usage(&relay, &ka).await, 0);
}

/// A download through the store is a file to save, whatever the upload
/// said it was: the uploader sends `Content-Type: text/html` and
/// `Content-Disposition: inline`, and the store answers the download URL
/// with `application/octet-stream` and `attachment` (the URL signs
/// `response-content-type` and `response-content-disposition`). CI's
/// `blob-s3` job runs it against versitygw; the store a relay runs in
/// production must be checked to honour the same parameters.
#[tokio::test]
#[ignore = "needs an S3-compatible endpoint (BATONLY_TEST_S3_*)"]
async fn s3_downloads_are_files_whatever_the_upload_said() {
    let relay = Relay::with_config(s3_config()).await;
    let (a, b, _ka, kb) = pair(&relay).await;
    let (ct, _) = core_blob::seal(&data(1000)).unwrap();
    let s = slot(&a, &relay, &ct, &kb).await;
    let (status, _, _) = raw_http(
        http::Method::PUT,
        &s.url,
        &[
            ("content-type", "text/html"),
            ("content-disposition", "inline"),
        ],
        ct.clone(),
    )
    .await;
    assert!(status.is_success(), "upload: {status}");

    let get = b.slots().lock().await.blob_get(&s.blob_id).await.unwrap();
    let (status, headers, body) = raw_http(http::Method::GET, &get.url, &[], Vec::new()).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body, ct);
    let header = |name: http::header::HeaderName| {
        headers
            .get(&name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(
        header(http::header::CONTENT_TYPE),
        "application/octet-stream"
    );
    assert!(
        header(http::header::CONTENT_DISPOSITION).starts_with("attachment"),
        "{headers:?}"
    );
}

/// One plain HTTP request with extra headers; the answer's status, headers
/// and body. For the S3 tests only (their endpoint is plain HTTP).
async fn raw_http(
    method: http::Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (http::StatusCode, http::HeaderMap, Vec<u8>) {
    use http_body_util::BodyExt as _;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<http_body_util::Full<bytes::Bytes>>();
    let mut req = http::Request::builder().method(method).uri(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .unwrap();
    let res = client.request(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let body = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, parts.headers, body)
}

#[tokio::test]
async fn hello_lists_the_blobs_feature_only_with_a_blob_backend() {
    use batonly_relay_client::client::connect_raw;
    // Additive: "stream" stays, "blobs" follows it.
    let relay = Relay::with_config(blob_config()).await;
    let (_c, hello) = connect_raw(&relay.url()).await.unwrap();
    assert_eq!(
        hello.features,
        vec!["stream".to_owned(), "blobs".to_owned()]
    );
    // Off (the default): the feature is absent, as for an older relay.
    let relay = Relay::start().await;
    let (_c, hello) = connect_raw(&relay.url()).await.unwrap();
    assert_eq!(hello.features, vec!["stream".to_owned()]);
    // Blobs without streams.
    let mut c = blob_config();
    c.stream.enabled = false;
    let relay = Relay::with_config(c).await;
    let (_c, hello) = connect_raw(&relay.url()).await.unwrap();
    assert_eq!(hello.features, vec!["blobs".to_owned()]);
    assert!(hello.stream_url.is_none());
}
