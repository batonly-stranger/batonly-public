//! The relay's blob records: who uploaded each blob, who may read it, its
//! ciphertext size and when it expires. Quotas are checked and the record
//! written in one transaction, so concurrent `blob.put`s cannot overrun a
//! device's quota.
//!
//! A record is *doomed* when it expires, its uploader deletes it, or its
//! uploader purges. A doomed record stays, and counts toward the uploader's
//! quota, until no upload through its URL can still be running: the URL
//! dies at `created_at` plus the URL lifetime, or at the blob's expiry if
//! sooner, but S3 checks a URL's expiry when a request starts, so an upload
//! that started just before may keep arriving for the whole upload grace
//! after that. Only then does the sweeper delete the object; it then keeps
//! the record as a tombstone for one more grace period and deletes the
//! object a second time (in case an even slower upload landed after the
//! first delete) before it forgets the record. So a storage outage never
//! leaks an object the relay no longer knows about, and an upload URL
//! replayed after a delete lands in an object the sweeper still removes. A
//! failed storage delete is retried with backoff, so one bad object cannot
//! hold up the rest.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use batonly_core::types::DeviceId;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::mailbox::{MailboxError, Result};

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS blobs (
    id         TEXT PRIMARY KEY,
    uploader   TEXT NOT NULL,
    size       INTEGER NOT NULL,   -- ciphertext bytes
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    doomed     INTEGER NOT NULL DEFAULT 0,
    attempts   INTEGER NOT NULL DEFAULT 0,  -- failed storage deletes
    deletes    INTEGER NOT NULL DEFAULT 0,  -- successful storage deletes (1: tombstone)
    retry_at   INTEGER NOT NULL DEFAULT 0   -- no delete attempt before this, ms
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS blobs_uploader ON blobs (uploader);
CREATE INDEX IF NOT EXISTS blobs_expiry ON blobs (doomed, expires_at);
CREATE INDEX IF NOT EXISTS blobs_retry ON blobs (doomed, retry_at);
CREATE TABLE IF NOT EXISTS blob_readers (
    blob   TEXT NOT NULL,
    reader TEXT NOT NULL,
    PRIMARY KEY (blob, reader)
) WITHOUT ROWID;
";

/// A blob the relay has handed out an upload URL for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRecord {
    /// Blob ID (`UUIDv7`), also the object key.
    pub id: String,
    /// The device that asked for the upload slot.
    pub uploader: DeviceId,
    /// Devices that may download it, besides the uploader.
    pub readers: Vec<DeviceId>,
    /// Ciphertext bytes.
    pub size: u64,
    /// When the slot was issued, ms.
    pub created_at: i64,
    /// When the relay deletes it, ms.
    pub expires_at: i64,
    /// Expired or deleted; waiting for the sweeper to remove the object.
    pub doomed: bool,
}

/// Blob quotas: per device, and optionally for the whole relay.
#[derive(Debug, Clone, Copy)]
pub struct BlobQuota {
    /// Ciphertext bytes one device may hold.
    pub bytes: u64,
    /// Blobs one device may hold.
    pub items: u64,
    /// Ciphertext bytes all devices together may hold (#145); `None`: no
    /// relay-wide quota.
    pub total_bytes: Option<u64>,
}

/// What [`BlobIndex::reserve`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// Recorded.
    Reserved,
    /// The uploader would exceed its quota.
    QuotaExceeded,
    /// The relay-wide quota would be exceeded.
    StoreFull,
}

/// The blob records, in SQLite (a file, or memory for tests).
#[derive(Debug)]
pub struct BlobIndex {
    conn: Mutex<Connection>,
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn device(s: &str) -> Result<DeviceId> {
    s.parse()
        .map_err(|_| MailboxError("stored device ID is invalid".to_owned()))
}

impl BlobIndex {
    /// Open or create the database at `path`. A new file is owner-only
    /// ([`crate::mailbox::create_owner_only`]).
    ///
    /// # Errors
    ///
    /// The file cannot be opened, or holds a schema this relay does not know.
    pub fn open(path: &Path) -> Result<Self> {
        crate::mailbox::create_owner_only(path)?;
        Self::init(Connection::open(path)?)
    }

    /// A private in-memory database.
    ///
    /// # Errors
    ///
    /// SQLite failure.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let has_tables: i64 =
            conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))?;
        if has_tables > 0 && version != SCHEMA_VERSION {
            return Err(MailboxError(format!(
                "blob database schema version {version} is not {SCHEMA_VERSION}"
            )));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a new blob if its uploader, and the relay as a whole, stay
    /// within `quota`, counting every record that storage may still hold.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn reserve(&self, rec: &BlobRecord, quota: &BlobQuota) -> Result<Reserve> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (items, bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE uploader = ?1",
            params![rec.uploader.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let items = u64::try_from(items).unwrap_or(u64::MAX);
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        if items >= quota.items || bytes.saturating_add(rec.size) > quota.bytes {
            return Ok(Reserve::QuotaExceeded);
        }
        if let Some(total) = quota.total_bytes {
            let all: i64 =
                tx.query_row("SELECT COALESCE(SUM(size), 0) FROM blobs", [], |r| r.get(0))?;
            if u64::try_from(all)
                .unwrap_or(u64::MAX)
                .saturating_add(rec.size)
                > total
            {
                return Ok(Reserve::StoreFull);
            }
        }
        tx.execute(
            "INSERT INTO blobs (id, uploader, size, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.id,
                rec.uploader.as_str(),
                to_i64(rec.size),
                rec.created_at,
                rec.expires_at
            ],
        )?;
        for r in &rec.readers {
            tx.execute(
                "INSERT OR IGNORE INTO blob_readers (blob, reader) VALUES (?1, ?2)",
                params![rec.id, r.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(Reserve::Reserved)
    }

    /// The record of `id`, doomed or not.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn get(&self, id: &str) -> Result<Option<BlobRecord>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                "SELECT uploader, size, created_at, expires_at, doomed FROM blobs WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((uploader, size, created_at, expires_at, doomed)) = row else {
            return Ok(None);
        };
        let mut stmt =
            conn.prepare_cached("SELECT reader FROM blob_readers WHERE blob = ?1 ORDER BY reader")?;
        let readers = stmt
            .query_map(params![id], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .map(|s| device(s))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(BlobRecord {
            id: id.to_owned(),
            uploader: device(&uploader)?,
            readers,
            size: u64::try_from(size).unwrap_or(0),
            created_at,
            expires_at,
            doomed: doomed != 0,
        }))
    }

    /// Doom one blob. Returns whether it was live.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn doom(&self, id: &str) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE blobs SET doomed = 1 WHERE id = ?1 AND doomed = 0",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// Doom every blob `uploader` uploaded (`device.purge`). Returns how many.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn doom_uploader(&self, uploader: &DeviceId) -> Result<u64> {
        let n = self.lock().execute(
            "UPDATE blobs SET doomed = 1 WHERE uploader = ?1 AND doomed = 0",
            params![uploader.as_str()],
        )?;
        Ok(n as u64)
    }

    /// Doom every live blob (the memory backend at start: the objects
    /// went with the previous process, #145). Returns how many.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn doom_all(&self) -> Result<u64> {
        let n = self
            .lock()
            .execute("UPDATE blobs SET doomed = 1 WHERE doomed = 0", [])?;
        Ok(n as u64)
    }

    /// Doom every blob whose time is up. Returns how many.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn expire(&self, now: i64) -> Result<u64> {
        let n = self.lock().execute(
            "UPDATE blobs SET doomed = 1 WHERE doomed = 0 AND expires_at <= ?1",
            params![now],
        )?;
        Ok(n as u64)
    }

    /// Up to `limit` doomed blob IDs whose objects may be deleted now: no
    /// upload through the blob's URL can still be running (the URL died at
    /// `created_at + put_ttl_ms`, or at expiry if sooner, at least
    /// `grace_ms` ago), and no retry or tombstone wait is pending. Oldest
    /// retry first, then earliest expiry.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn doomed(
        &self,
        now: i64,
        put_ttl_ms: i64,
        grace_ms: i64,
        limit: u32,
    ) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id FROM blobs WHERE doomed = 1 AND retry_at <= ?1 \
             AND MIN(created_at + ?2, expires_at) + ?3 <= ?1 \
             ORDER BY retry_at, expires_at LIMIT ?4",
        )?;
        let ids = stmt
            .query_map(params![now, put_ttl_ms, grace_ms, limit], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    /// Record a successful storage delete. The first one leaves a tombstone
    /// that comes up again after `grace_ms`, for a second delete; the
    /// second forgets the record. Returns whether it was forgotten.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn deleted(&self, id: &str, now: i64, grace_ms: i64) -> Result<bool> {
        let first = self.lock().execute(
            "UPDATE blobs SET deletes = 1, attempts = 0, retry_at = ?2 + ?3 \
             WHERE id = ?1 AND deletes = 0",
            params![id, now, grace_ms],
        )?;
        if first > 0 {
            return Ok(false);
        }
        self.forget(id)?;
        Ok(true)
    }

    /// Record a failed storage delete: retry after a backoff that doubles
    /// from one minute up to an hour.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn delete_failed(&self, id: &str, now: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE blobs SET attempts = attempts + 1, \
             retry_at = ?2 + MIN(3600000, 60000 * (1 << MIN(attempts, 6))) WHERE id = ?1",
            params![id, now],
        )?;
        Ok(())
    }

    /// Forget a blob whose object is gone from storage.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn forget(&self, id: &str) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM blob_readers WHERE blob = ?1", params![id])?;
        tx.execute("DELETE FROM blobs WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    /// Blob records held for `uploader` (count, ciphertext bytes), doomed
    /// ones included. For operators and tests.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn usage(&self, uploader: &DeviceId) -> Result<(u64, u64)> {
        let (n, b): (i64, i64) = self.lock().query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE uploader = ?1",
            params![uploader.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((u64::try_from(n).unwrap_or(0), u64::try_from(b).unwrap_or(0)))
    }

    /// Blob records held for all devices (count, ciphertext bytes), doomed
    /// ones included, for metrics (#38).
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn totals(&self) -> Result<(u64, u64)> {
        let (n, b): (i64, i64) = self.lock().query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((u64::try_from(n).unwrap_or(0), u64::try_from(b).unwrap_or(0)))
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;

    fn dev(n: u8) -> DeviceId {
        DeviceId::from_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key(),
        )
    }

    fn rec(id: &str, size: u64, expires_at: i64) -> BlobRecord {
        BlobRecord {
            id: id.to_owned(),
            uploader: dev(1),
            readers: vec![dev(2), dev(3)],
            size,
            created_at: 0,
            expires_at,
            doomed: false,
        }
    }

    #[test]
    fn quota_expiry_and_forget() {
        let ix = BlobIndex::open_in_memory().unwrap();
        let q = BlobQuota {
            bytes: 100,
            items: 2,
            total_bytes: None,
        };
        assert_eq!(
            ix.reserve(&rec("a", 60, 10), &q).unwrap(),
            Reserve::Reserved
        );
        assert_eq!(
            ix.reserve(&rec("b", 41, 10), &q).unwrap(),
            Reserve::QuotaExceeded,
            "bytes"
        );
        assert_eq!(
            ix.reserve(&rec("b", 40, 20), &q).unwrap(),
            Reserve::Reserved
        );
        assert_eq!(
            ix.reserve(&rec("c", 0, 20), &q).unwrap(),
            Reserve::QuotaExceeded,
            "items"
        );
        let a = ix.get("a").unwrap().unwrap();
        assert_eq!(a.readers, {
            let mut v = vec![dev(2), dev(3)];
            v.sort_by(|x, y| x.as_str().cmp(y.as_str()));
            v
        });
        assert_eq!(ix.expire(10).unwrap(), 1);
        assert!(ix.get("a").unwrap().unwrap().doomed);
        assert_eq!(ix.doomed(10, 0, 0, 10).unwrap(), vec!["a".to_owned()]);
        // Expired: its upload URL is dead even inside the put window.
        assert_eq!(ix.doomed(10, 1_000, 0, 10).unwrap(), vec!["a".to_owned()]);
        ix.delete_failed("a", 10).unwrap();
        assert!(ix.doomed(10, 0, 0, 10).unwrap().is_empty(), "backing off");
        assert_eq!(ix.doomed(60_010, 0, 0, 10).unwrap(), vec!["a".to_owned()]);
        ix.delete_failed("a", 60_010).unwrap();
        assert!(ix.doomed(120_010, 0, 0, 10).unwrap().is_empty(), "doubled");
        assert_eq!(ix.doomed(180_010, 0, 0, 10).unwrap(), vec!["a".to_owned()]);
        // Doomed but not yet deleted from storage: still counts.
        assert_eq!(
            ix.reserve(&rec("c", 1, 20), &q).unwrap(),
            Reserve::QuotaExceeded
        );
        ix.forget("a").unwrap();
        assert_eq!(ix.get("a").unwrap(), None);
        assert_eq!(ix.reserve(&rec("c", 1, 20), &q).unwrap(), Reserve::Reserved);
        assert_eq!(ix.doom_uploader(&dev(1)).unwrap(), 2);
        assert!(!ix.doom("b").unwrap(), "already doomed");
        assert_eq!(ix.usage(&dev(1)).unwrap(), (2, 41));
    }

    #[test]
    fn deleted_blobs_wait_out_the_put_window() {
        let ix = BlobIndex::open_in_memory().unwrap();
        let q = BlobQuota {
            bytes: 100,
            items: 10,
            total_bytes: None,
        };
        let mut r = rec("a", 10, 1_000_000);
        r.created_at = 1000;
        ix.reserve(&r, &q).unwrap();
        assert!(ix.doom("a").unwrap());
        // URL dies at 61,000; uploads may run 30,000 more.
        assert!(ix.doomed(90_999, 60_000, 30_000, 10).unwrap().is_empty());
        assert_eq!(
            ix.doomed(91_000, 60_000, 30_000, 10).unwrap(),
            vec!["a".to_owned()]
        );
        assert_eq!(ix.usage(&dev(1)).unwrap(), (1, 10), "still counted");
        // First delete: a tombstone, still counted, back after the grace.
        assert!(!ix.deleted("a", 91_000, 30_000).unwrap());
        assert!(ix.doomed(120_999, 60_000, 30_000, 10).unwrap().is_empty());
        assert_eq!(ix.usage(&dev(1)).unwrap(), (1, 10));
        assert_eq!(
            ix.doomed(121_000, 60_000, 30_000, 10).unwrap(),
            vec!["a".to_owned()]
        );
        // Second delete forgets it.
        assert!(ix.deleted("a", 121_000, 30_000).unwrap());
        assert_eq!(ix.get("a").unwrap(), None);
    }

    #[test]
    fn expired_blobs_get_the_grace_too() {
        let ix = BlobIndex::open_in_memory().unwrap();
        let mut r = rec("e", 10, 5_000);
        r.created_at = 1000;
        ix.reserve(
            &r,
            &BlobQuota {
                bytes: 100,
                items: 10,
                total_bytes: None,
            },
        )
        .unwrap();
        assert_eq!(ix.expire(5_000).unwrap(), 1);
        // The URL died at expiry (5,000), before created_at + TTL.
        assert!(ix.doomed(5_000, 900_000, 960_000, 10).unwrap().is_empty());
        assert!(ix.doomed(964_999, 900_000, 960_000, 10).unwrap().is_empty());
        assert_eq!(
            ix.doomed(965_000, 900_000, 960_000, 10).unwrap(),
            vec!["e".to_owned()]
        );
    }

    #[test]
    fn survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("blobs.db");
        {
            let ix = BlobIndex::open(&p).unwrap();
            ix.reserve(
                &rec("a", 5, 99),
                &BlobQuota {
                    bytes: 10,
                    items: 10,
                    total_bytes: None,
                },
            )
            .unwrap();
        }
        let ix = BlobIndex::open(&p).unwrap();
        assert_eq!(ix.get("a").unwrap().unwrap().size, 5);
        // Made for the relay's user only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn relay_wide_quota_counts_every_uploader() {
        let ix = BlobIndex::open_in_memory().unwrap();
        let q = BlobQuota {
            bytes: 100,
            items: 10,
            total_bytes: Some(150),
        };
        assert_eq!(
            ix.reserve(&rec("a", 100, 10), &q).unwrap(),
            Reserve::Reserved
        );
        let mut other = rec("b", 60, 10);
        other.uploader = dev(9);
        assert_eq!(ix.reserve(&other, &q).unwrap(), Reserve::StoreFull);
        other.size = 50;
        assert_eq!(ix.reserve(&other, &q).unwrap(), Reserve::Reserved);
        // Doomed records still count until forgotten.
        assert!(ix.doom("a").unwrap());
        let mut third = rec("c", 1, 10);
        third.uploader = dev(8);
        assert_eq!(ix.reserve(&third, &q).unwrap(), Reserve::StoreFull);
        ix.forget("a").unwrap();
        assert_eq!(ix.reserve(&third, &q).unwrap(), Reserve::Reserved);
        // The per-device quota is checked first.
        let mut big = rec("d", 101, 10);
        big.uploader = dev(7);
        assert_eq!(ix.reserve(&big, &q).unwrap(), Reserve::QuotaExceeded);
    }
}
