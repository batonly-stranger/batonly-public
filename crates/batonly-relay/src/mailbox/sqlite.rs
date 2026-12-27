//! SQLite mailbox: one file, WAL journal, `synchronous = FULL`, so an `ok`
//! to `push` means the envelope is on disk.
//!
//! Quotas are checked against counters kept in the same transactions that
//! add and delete items (`devices.items`/`bytes`, `sender_usage`), so a push
//! never scans a mailbox. Bodies live in their own table, so the item index
//! stays small however large the envelopes are.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use batonly_core::types::DeviceId;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    ACKED_DEDUP_KEEP_MS, Acked, AllowOutcome, Body, BrowserCleanup, Expired, Item, Mailbox,
    MailboxError, MailboxTotals, NewEnvelope, OldDedupPass, OpenOutcome, Quota, Result,
    SilentAppDevice, StaleBrowserDevice, StoreOutcome, TokenKind, TokenOpen, dedup_end,
    expired_notice,
};

const SCHEMA_VERSION: i64 = 2;

/// Columns added within [`SCHEMA_VERSION`]: each has a default, so a relay
/// from before it still opens the file, ignores the column and inserts
/// rows that get the default (the version changes only for a change an
/// older relay cannot live with). Added at start when missing.
/// `pair_tokens.kind` (Phase 2D, C7): the link a token is for; a token
/// stored without one is a six-word token.
///
/// Phase 2D, C11 (N12), on `devices`: `browser`, 1 when the device's first
/// `auth` came over a browser connection; `signed_in_at`, its last
/// sign-in, ms; `unallowed_since`, since when it is on no other device's
/// allowlist, ms, or NULL. A row from before them is an app's device
/// (`browser` 0), which the browser cleanup never touches; its
/// `signed_in_at` of 0 means no sign-in on record, which the 12-month
/// rule for the apps' devices (C77) counts from the first sweep that finds
/// it.
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    ("pair_tokens", "kind", "TEXT NOT NULL DEFAULT 'pair'"),
    ("devices", "browser", "INTEGER NOT NULL DEFAULT 0"),
    ("devices", "signed_in_at", "INTEGER NOT NULL DEFAULT 0"),
    ("devices", "unallowed_since", "INTEGER"),
];

/// Indexes on [`ADDED_COLUMNS`], created once the columns exist: the
/// browser devices' two times, and the apps' devices' last sign-in (C77).
const ADDED_INDEXES: &str = "
CREATE INDEX IF NOT EXISTS devices_browser_signed_in
    ON devices (signed_in_at) WHERE browser = 1;
CREATE INDEX IF NOT EXISTS devices_app_signed_in
    ON devices (signed_in_at) WHERE browser = 0;
CREATE INDEX IF NOT EXISTS devices_browser_unallowed
    ON devices (unallowed_since) WHERE browser = 1;
";

/// On another device's allowlist (`?1` is the device's ID). A device never
/// counts for itself (`peers.allow` refuses that anyway).
const ALLOWED_BY_OTHER: &str =
    "EXISTS (SELECT 1 FROM peers WHERE peers.peer = ?1 AND peers.device <> ?1)";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS devices (
    id          TEXT PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    next_cursor INTEGER NOT NULL DEFAULT 1,
    items       INTEGER NOT NULL DEFAULT 0,  -- items in this mailbox
    bytes       INTEGER NOT NULL DEFAULT 0,  -- body bytes in this mailbox
    dedup_rows  INTEGER NOT NULL DEFAULT 0   -- de-dup entries of envelopes this device sent
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS items (
    id         INTEGER PRIMARY KEY,
    device     TEXT NOT NULL,
    cursor     INTEGER NOT NULL,
    sender     TEXT,             -- NULL for notices
    env_id     TEXT,             -- NULL for notices
    size       INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS items_cursor ON items (device, cursor);
CREATE INDEX IF NOT EXISTS items_expiry ON items (expires_at);
CREATE TABLE IF NOT EXISTS bodies (
    item_id INTEGER PRIMARY KEY,     -- items.id
    body    TEXT NOT NULL            -- envelope JSON as pushed, or notice JSON
);
CREATE TABLE IF NOT EXISTS sender_usage (
    device TEXT NOT NULL,
    sender TEXT NOT NULL,
    items  INTEGER NOT NULL,
    bytes  INTEGER NOT NULL,
    PRIMARY KEY (device, sender)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dedup (
    sender     TEXT NOT NULL,
    env_id     TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    keep_until INTEGER NOT NULL,
    PRIMARY KEY (sender, env_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dedup_keep ON dedup (keep_until);
CREATE TABLE IF NOT EXISTS peers (
    device TEXT NOT NULL,
    peer   TEXT NOT NULL,
    PRIMARY KEY (device, peer)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS peers_peer ON peers (peer);
CREATE TABLE IF NOT EXISTS pair_tokens (
    device     TEXT NOT NULL,
    token      TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    uses_left  INTEGER NOT NULL,
    kind       TEXT NOT NULL DEFAULT 'pair',  -- 'pair' (six-word) or 'invite'
    PRIMARY KEY (device, token)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS conn_log (
    id              INTEGER PRIMARY KEY,
    device          TEXT NOT NULL,
    ip              TEXT NOT NULL,
    connected_at    INTEGER NOT NULL,
    disconnected_at INTEGER
);
CREATE INDEX IF NOT EXISTS conn_log_time ON conn_log (connected_at);
CREATE INDEX IF NOT EXISTS conn_log_device ON conn_log (device);
";

/// The SQLite mailbox.
#[derive(Debug)]
pub struct SqliteMailbox {
    conn: Mutex<Connection>,
    /// Unreadable stored items `fetch` has dropped since start.
    dropped: AtomicU64,
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn len_i64(s: &str) -> i64 {
    i64::try_from(s.len()).unwrap_or(i64::MAX)
}

fn device(s: &str) -> Result<DeviceId> {
    s.parse()
        .map_err(|_| MailboxError("stored device ID is invalid".to_owned()))
}

impl SqliteMailbox {
    /// Open or create the database at `path`. A new file is owner-only
    /// ([`super::create_owner_only`]).
    ///
    /// # Errors
    ///
    /// The file cannot be opened, or holds a schema this relay does not know.
    pub fn open(path: &Path) -> Result<Self> {
        super::create_owner_only(path)?;
        Self::init(Connection::open(path)?)
    }

    /// A private in-memory database (nothing survives the process).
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
                "database schema version {version} is not {SCHEMA_VERSION}; \
                 this relay only adds columns that have a default within a schema version and has no other migrations, so start from a new file"
            )));
        }
        // Must be set before the first table exists to take effect.
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        for &(table, column, decl) in ADDED_COLUMNS {
            let has: bool = conn
                .query_row(
                    "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2",
                    params![table, column],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !has {
                conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl};"))?;
            }
        }
        conn.execute_batch(ADDED_INDEXES)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self {
            conn: Mutex::new(conn),
            dropped: AtomicU64::new(0),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves SQLite consistent (the
        // transaction rolls back on drop), so a poisoned lock is still usable.
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Column names of a table. For tests of what the relay stores.
    ///
    /// # Errors
    ///
    /// SQLite failure.
    pub fn columns(&self, table: &str) -> Result<Vec<String>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
        let rows = st.query_map(params![table], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Add `d_items` and `d_bytes` to the device's and the sender's usage.
fn account(
    tx: &Transaction<'_>,
    dev: &str,
    sender: Option<&str>,
    d_items: i64,
    d_bytes: i64,
) -> Result<()> {
    tx.execute(
        "UPDATE devices SET items = items + ?2, bytes = bytes + ?3 WHERE id = ?1",
        params![dev, d_items, d_bytes],
    )?;
    if let Some(s) = sender {
        tx.execute(
            "INSERT INTO sender_usage (device, sender, items, bytes) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (device, sender) DO UPDATE SET
                 items = items + excluded.items, bytes = bytes + excluded.bytes",
            params![dev, s, d_items, d_bytes],
        )?;
        tx.execute(
            "DELETE FROM sender_usage WHERE device = ?1 AND sender = ?2 AND items <= 0",
            params![dev, s],
        )?;
    }
    Ok(())
}

fn insert_item(
    tx: &Transaction<'_>,
    dev: &str,
    sender: Option<&str>,
    env_id: Option<&str>,
    body: &str,
    expires_at: i64,
) -> Result<u64> {
    let cursor: i64 = tx.query_row(
        "UPDATE devices SET next_cursor = next_cursor + 1 WHERE id = ?1 RETURNING next_cursor - 1",
        params![dev],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO items (device, cursor, sender, env_id, size, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![dev, cursor, sender, env_id, len_i64(body), expires_at],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO bodies (item_id, body) VALUES (?1, ?2)",
        params![id, body],
    )?;
    account(tx, dev, sender, 1, len_i64(body))?;
    Ok(to_u64(cursor))
}

/// A deleted item: its mailbox, sender, envelope ID and expiry.
struct Deleted {
    device: String,
    sender: Option<String>,
    env_id: Option<String>,
    expires_at: i64,
}

/// Delete one item by row ID, keeping the counters right.
fn delete_item(tx: &Transaction<'_>, id: i64) -> Result<Option<Deleted>> {
    #[allow(clippy::type_complexity)]
    let row: Option<(String, Option<String>, Option<String>, i64, i64)> = tx
        .query_row(
            "DELETE FROM items WHERE id = ?1 RETURNING device, sender, env_id, size, expires_at",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((dev, sender, env_id, size, expires_at)) = row else {
        return Ok(None);
    };
    tx.execute("DELETE FROM bodies WHERE item_id = ?1", params![id])?;
    account(tx, &dev, sender.as_deref(), -1, -size)?;
    Ok(Some(Deleted {
        device: dev,
        sender,
        env_id,
        expires_at,
    }))
}

/// Up to `limit` live items after `after`, at most `max_bytes` of bodies
/// (always at least one item), and the row IDs of stored notices that do not
/// parse, which are left out.
fn read_items(
    conn: &Connection,
    dev: &DeviceId,
    after: u64,
    limit: u32,
    max_bytes: usize,
    now: i64,
) -> Result<(Vec<Item>, Vec<i64>)> {
    let mut st = conn.prepare(
        "SELECT i.cursor, i.sender, i.env_id, i.size, b.body, i.id
         FROM items i JOIN bodies b ON b.item_id = i.id
         WHERE i.device = ?1 AND i.cursor > ?2 AND i.expires_at > ?3
         ORDER BY i.cursor LIMIT ?4",
    )?;
    let mut rows = st.query(params![dev.as_str(), to_i64(after), now, limit])?;
    let mut out = Vec::new();
    let mut unreadable = Vec::new();
    let mut used = 0usize;
    while let Some(r) = rows.next()? {
        let size = usize::try_from(r.get::<_, i64>(3)?).unwrap_or(usize::MAX);
        if !out.is_empty() && used.saturating_add(size) > max_bytes {
            break;
        }
        let cursor = to_u64(r.get(0)?);
        let sender: Option<String> = r.get(1)?;
        let env_id: Option<String> = r.get(2)?;
        let body: String = r.get(4)?;
        let item = if let (Some(s), Some(id)) = (sender, env_id) {
            Item {
                cursor,
                // An unreadable stored sender only costs the receipts.
                origin: device(&s).ok().map(|d| (d, id)),
                body: Body::Envelope(body),
            }
        } else {
            let Ok(n) = serde_json::from_str(&body) else {
                unreadable.push(r.get(5)?);
                continue;
            };
            Item {
                cursor,
                origin: None,
                body: Body::Notice(n),
            }
        };
        used = used.saturating_add(size);
        out.push(item);
    }
    Ok((out, unreadable))
}

/// pairing-NEW-3: the envelope left its mailbox at `now` by an ack, a purge
/// or an expiry, so its de-dup entry now only answers a late re-push and is
/// kept until [`dedup_end`] at the latest, not for the rest of the lifetime.
/// `MIN` never extends an entry. The expiry match leaves alone a newer entry
/// for the same `(from, id)` (stored after this item's own entry ran out).
fn shorten_dedup(
    tx: &Transaction<'_>,
    sender: &str,
    env_id: &str,
    expires_at: i64,
    now: i64,
) -> Result<()> {
    let keep_until = dedup_end(now, expires_at);
    tx.execute(
        "UPDATE dedup SET keep_until = MIN(keep_until, ?3)
         WHERE sender = ?1 AND env_id = ?2 AND expires_at = ?4",
        params![sender, env_id, keep_until, expires_at],
    )?;
    Ok(())
}

/// Create `device`'s row if it has none. A new device has signed in now,
/// and is on no other device's allowlist since now unless one already lists
/// it. Returns whether it was created.
fn register(conn: &Connection, device: &DeviceId, now: i64, browser: bool) -> Result<bool> {
    let n = conn.execute(
        &format!(
            "INSERT OR IGNORE INTO devices (id, created_at, browser, signed_in_at, unallowed_since)
             VALUES (?1, ?2, ?3, ?2, CASE WHEN {ALLOWED_BY_OTHER} THEN NULL ELSE ?2 END)"
        ),
        params![device.as_str(), now, i64::from(browser)],
    )?;
    Ok(n == 1)
}

fn exists(tx: &Transaction<'_>, sql: &str, p: impl rusqlite::Params) -> Result<bool> {
    Ok(tx.query_row(sql, p, |_| Ok(())).optional()?.is_some())
}

/// Everything of device `d` (`device.purge`, the browser cleanup and the
/// apps' 12-month rule):
/// [`Mailbox::purge_device`].
fn purge_in(tx: &Transaction<'_>, d: &str, now: i64) -> Result<()> {
    // The envelopes waiting here leave unacked, and their entries are
    // shortened as an ack would. One keyed update per item (a mailbox
    // holds at most `mailbox_items`), never a scan of the de-dup set.
    let waiting: Vec<(String, String, i64)> = {
        let mut st = tx.prepare(
            "SELECT sender, env_id, expires_at FROM items
                 WHERE device = ?1 AND sender IS NOT NULL AND env_id IS NOT NULL",
        )?;
        st.query_map(params![d], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    for (sender, env_id, expires_at) in &waiting {
        shorten_dedup(tx, sender, env_id, *expires_at, now)?;
    }
    tx.execute(
        "DELETE FROM bodies WHERE item_id IN (SELECT id FROM items WHERE device = ?1)",
        params![d],
    )?;
    tx.execute("DELETE FROM items WHERE device = ?1", params![d])?;
    tx.execute("DELETE FROM sender_usage WHERE device = ?1", params![d])?;
    tx.execute("DELETE FROM peers WHERE device = ?1", params![d])?;
    // Its entries on other devices' allowlists: nothing can be pushed
    // to a device that is gone. The relay keeps no record of the pair;
    // the owners' connectors keep theirs and allow the key again if it
    // comes back (housekeeping, not an end to access).
    tx.execute("DELETE FROM peers WHERE peer = ?1", params![d])?;
    tx.execute("DELETE FROM pair_tokens WHERE device = ?1", params![d])?;
    tx.execute("DELETE FROM dedup WHERE sender = ?1", params![d])?;
    tx.execute("DELETE FROM devices WHERE id = ?1", params![d])?;
    Ok(())
}

impl Mailbox for SqliteMailbox {
    fn register_device(&self, device: &DeviceId, now: i64) -> Result<bool> {
        register(&self.lock(), device, now, false)
    }

    fn register_browser_device(&self, device: &DeviceId, now: i64) -> Result<bool> {
        register(&self.lock(), device, now, true)
    }

    fn sign_in(&self, device: &DeviceId, now: i64) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE devices SET signed_in_at = ?2 WHERE id = ?1",
            params![device.as_str(), now],
        )?;
        Ok(n == 1)
    }

    fn stale_browser_devices(
        &self,
        rules: &BrowserCleanup,
        after: Option<&DeviceId>,
        limit: u32,
        now: i64,
    ) -> Result<Vec<StaleBrowserDevice>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Taken off its last allowlist since the last call: on none from now.
        tx.execute(
            &format!(
                "UPDATE devices SET unallowed_since = ?1
                 WHERE browser = 1 AND unallowed_since IS NULL
                   AND NOT {}",
                ALLOWED_BY_OTHER.replace("?1", "devices.id")
            ),
            params![now],
        )?;
        // On one again (allow_peer clears it at once; this catches the rest).
        tx.execute(
            &format!(
                "UPDATE devices SET unallowed_since = NULL
                 WHERE browser = 1 AND unallowed_since IS NOT NULL AND {}",
                ALLOWED_BY_OTHER.replace("?1", "devices.id")
            ),
            [],
        )?;
        let out = {
            let mut st = tx.prepare(
                "SELECT id, signed_in_at FROM devices
                 WHERE browser = 1 AND id > ?1
                   AND (signed_in_at <= ?2
                        OR (unallowed_since IS NOT NULL AND unallowed_since <= ?3))
                 ORDER BY id LIMIT ?4",
            )?;
            let rows = st.query_map(
                params![
                    after.map_or("", DeviceId::as_str),
                    rules.signed_in_before,
                    rules.unallowed_since,
                    limit
                ],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?;
            let mut out = Vec::new();
            for r in rows {
                let (id, signed_in_at) = r?;
                out.push(StaleBrowserDevice {
                    device: self::device(&id)?,
                    signed_in_at,
                });
            }
            out
        };
        tx.commit()?;
        Ok(out)
    }

    fn remove_stale_browser_device(
        &self,
        stale: &StaleBrowserDevice,
        rules: &BrowserCleanup,
        now: i64,
    ) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let d = stale.device.as_str();
        let still = exists(
            &tx,
            &format!(
                "SELECT 1 FROM devices
                 WHERE id = ?1 AND browser = 1 AND signed_in_at = ?2
                   AND (signed_in_at <= ?3
                        OR (unallowed_since IS NOT NULL AND unallowed_since <= ?4
                            AND NOT {ALLOWED_BY_OTHER}))"
            ),
            params![
                d,
                stale.signed_in_at,
                rules.signed_in_before,
                rules.unallowed_since
            ],
        )?;
        if !still {
            return Ok(false);
        }
        purge_in(&tx, d, now)?;
        tx.commit()?;
        Ok(true)
    }

    fn silent_app_devices(
        &self,
        signed_in_before: i64,
        after: Option<&DeviceId>,
        limit: u32,
        now: i64,
    ) -> Result<Vec<SilentAppDevice>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // No sign-in on record: counts from now, never from earlier.
        tx.execute(
            "UPDATE devices SET signed_in_at = ?1 WHERE browser = 0 AND signed_in_at = 0",
            params![now],
        )?;
        let out = {
            let mut st = tx.prepare(
                "SELECT id, signed_in_at FROM devices
                 WHERE browser = 0 AND id > ?1 AND signed_in_at <= ?2
                 ORDER BY id LIMIT ?3",
            )?;
            let rows = st.query_map(
                params![after.map_or("", DeviceId::as_str), signed_in_before, limit],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?;
            let mut out = Vec::new();
            for r in rows {
                let (id, signed_in_at) = r?;
                out.push(SilentAppDevice {
                    device: self::device(&id)?,
                    signed_in_at,
                });
            }
            out
        };
        tx.commit()?;
        Ok(out)
    }

    fn remove_silent_app_device(
        &self,
        silent: &SilentAppDevice,
        signed_in_before: i64,
        now: i64,
    ) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let d = silent.device.as_str();
        let still = exists(
            &tx,
            "SELECT 1 FROM devices
             WHERE id = ?1 AND browser = 0 AND signed_in_at = ?2 AND signed_in_at <= ?3",
            params![d, silent.signed_in_at, signed_in_before],
        )?;
        if !still {
            return Ok(false);
        }
        purge_in(&tx, d, now)?;
        tx.commit()?;
        Ok(true)
    }

    fn device_exists(&self, device: &DeviceId) -> Result<bool> {
        Ok(self
            .lock()
            .query_row(
                "SELECT 1 FROM devices WHERE id = ?1",
                params![device.as_str()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    fn purge_device(&self, device: &DeviceId, now: i64) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        purge_in(&tx, device.as_str(), now)?;
        tx.commit()?;
        Ok(())
    }

    fn allow_peer(&self, device: &DeviceId, peer: &DeviceId, max: u32) -> Result<AllowOutcome> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let d = device.as_str();
        if exists(
            &tx,
            "SELECT 1 FROM peers WHERE device = ?1 AND peer = ?2",
            params![d, peer.as_str()],
        )? {
            return Ok(AllowOutcome::Allowed);
        }
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM peers WHERE device = ?1",
            params![d],
            |r| r.get(0),
        )?;
        if to_u64(n) >= u64::from(max) {
            return Ok(AllowOutcome::Full);
        }
        tx.execute(
            "INSERT INTO peers (device, peer) VALUES (?1, ?2)",
            params![d, peer.as_str()],
        )?;
        // N12: it is on another device's allowlist now.
        tx.execute(
            "UPDATE devices SET unallowed_since = NULL WHERE id = ?1 AND ?1 <> ?2",
            params![peer.as_str(), d],
        )?;
        tx.commit()?;
        Ok(AllowOutcome::Allowed)
    }

    fn remove_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<()> {
        self.lock().execute(
            "DELETE FROM peers WHERE device = ?1 AND peer = ?2",
            params![device.as_str(), peer.as_str()],
        )?;
        Ok(())
    }

    fn peers(&self, device: &DeviceId) -> Result<Vec<DeviceId>> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT peer FROM peers WHERE device = ?1 ORDER BY peer")?;
        let rows = st.query_map(params![device.as_str()], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(self::device(&r?)?);
        }
        Ok(out)
    }

    fn is_peer(&self, device: &DeviceId, peer: &DeviceId) -> Result<bool> {
        Ok(self
            .lock()
            .query_row(
                "SELECT 1 FROM peers WHERE device = ?1 AND peer = ?2",
                params![device.as_str(), peer.as_str()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    fn open_pair_token(
        &self,
        device: &DeviceId,
        token: &str,
        open: &TokenOpen,
    ) -> Result<OpenOutcome> {
        let &TokenOpen {
            kind,
            expires_at,
            max_uses,
            max_live_invites,
            now,
        } = open;
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let d = device.as_str();
        // A token that no longer admits anything (expired or used up, not
        // swept yet) is gone: opening it again is a new token.
        tx.execute(
            "DELETE FROM pair_tokens
             WHERE device = ?1 AND token = ?2 AND (expires_at <= ?3 OR uses_left <= 0)",
            params![d, token, now],
        )?;
        let known = exists(
            &tx,
            "SELECT 1 FROM pair_tokens WHERE device = ?1 AND token = ?2",
            params![d, token],
        )?;
        if !known && kind == TokenKind::Invite {
            let live: i64 = tx.query_row(
                "SELECT COUNT(*) FROM pair_tokens
                 WHERE device = ?1 AND kind = ?2 AND expires_at > ?3 AND uses_left > 0",
                params![d, TokenKind::Invite.as_str(), now],
                |r| r.get(0),
            )?;
            if to_u64(live) >= u64::from(max_live_invites) {
                return Ok(OpenOutcome::TooMany);
            }
        }
        // Re-opening keeps the kind the token was opened with.
        tx.execute(
            "INSERT INTO pair_tokens (device, token, expires_at, uses_left, kind)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (device, token) DO UPDATE SET
                 expires_at = MIN(expires_at, excluded.expires_at),
                 uses_left = MIN(uses_left, excluded.uses_left)",
            params![d, token, expires_at, max_uses, kind.as_str()],
        )?;
        tx.commit()?;
        Ok(OpenOutcome::Opened)
    }

    fn close_pair_token(&self, device: &DeviceId, token: &str) -> Result<()> {
        self.lock().execute(
            "DELETE FROM pair_tokens WHERE device = ?1 AND token = ?2",
            params![device.as_str(), token],
        )?;
        Ok(())
    }

    fn store(
        &self,
        env: &NewEnvelope<'_>,
        pair_token: Option<&str>,
        quota: &Quota,
        now: i64,
    ) -> Result<StoreOutcome> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (to, from) = (env.to.as_str(), env.from.as_str());

        let dup: Option<i64> = tx
            .query_row(
                "SELECT expires_at FROM dedup WHERE sender = ?1 AND env_id = ?2 AND keep_until > ?3",
                params![from, env.id, now],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(expires_at) = dup {
            return Ok(StoreOutcome::Duplicate { expires_at });
        }

        // The recipient's counters; None when it does not exist.
        let usage: Option<(i64, i64)> = tx
            .query_row(
                "SELECT items, bytes FROM devices WHERE id = ?1",
                params![to],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((items, bytes)) = usage else {
            return Ok(StoreOutcome::NotAllowed);
        };
        let allowlisted = exists(
            &tx,
            "SELECT 1 FROM peers WHERE device = ?1 AND peer = ?2",
            params![to, from],
        )?;
        let use_token = match pair_token {
            Some(t) if !allowlisted => exists(
                &tx,
                "SELECT 1 FROM pair_tokens
                 WHERE device = ?1 AND token = ?2 AND uses_left > 0 AND expires_at > ?3",
                params![to, t, now],
            )?
            .then_some(t),
            _ => None,
        };
        if !allowlisted && use_token.is_none() {
            return Ok(StoreOutcome::NotAllowed);
        }

        let size = env.raw.len() as u64;
        let (s_items, s_bytes): (i64, i64) = tx
            .query_row(
                "SELECT items, bytes FROM sender_usage WHERE device = ?1 AND sender = ?2",
                params![to, from],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, 0));
        if to_u64(items) + 1 > quota.items
            || to_u64(bytes) + size > quota.bytes
            || to_u64(s_items) + 1 > quota.sender_items
            || to_u64(s_bytes) + size > quota.sender_bytes
        {
            return Ok(StoreOutcome::MailboxFull);
        }
        let dedup_rows: i64 = tx
            .query_row(
                "SELECT dedup_rows FROM devices WHERE id = ?1",
                params![from],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if to_u64(dedup_rows) >= quota.dedup_per_sender {
            return Ok(StoreOutcome::SenderBusy);
        }

        let cursor = insert_item(&tx, to, Some(from), Some(env.id), env.raw, env.expires_at)?;
        // An expired entry for the same (from, id) may still be in the table
        // until the next sweep; replacing it keeps the counter exact.
        let replaced = tx.execute(
            "DELETE FROM dedup WHERE sender = ?1 AND env_id = ?2",
            params![from, env.id],
        )?;
        tx.execute(
            "INSERT INTO dedup (sender, env_id, expires_at, keep_until) VALUES (?1, ?2, ?3, ?4)",
            params![from, env.id, env.expires_at, env.dedup_until],
        )?;
        if replaced == 0 {
            tx.execute(
                "UPDATE devices SET dedup_rows = dedup_rows + 1 WHERE id = ?1",
                params![from],
            )?;
        }
        if let Some(t) = use_token {
            tx.execute(
                "UPDATE pair_tokens SET uses_left = uses_left - 1 WHERE device = ?1 AND token = ?2",
                params![to, t],
            )?;
            tx.execute(
                "DELETE FROM pair_tokens WHERE device = ?1 AND token = ?2 AND uses_left <= 0",
                params![to, t],
            )?;
        }
        tx.commit()?;
        Ok(StoreOutcome::Stored {
            cursor,
            expires_at: env.expires_at,
            allowlisted,
        })
    }

    fn fetch(
        &self,
        device: &DeviceId,
        after: u64,
        limit: u32,
        max_bytes: usize,
        now: i64,
    ) -> Result<Vec<Item>> {
        let mut conn = self.lock();
        loop {
            let (out, unreadable) = read_items(&conn, device, after, limit, max_bytes, now)?;
            if unreadable.is_empty() {
                return Ok(out);
            }
            // A stored notice that no longer parses can never be delivered.
            // Drop it, so it does not hold up the items behind it (#242).
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for id in &unreadable {
                delete_item(&tx, *id)?;
            }
            tx.commit()?;
            self.dropped
                .fetch_add(unreadable.len() as u64, Ordering::Relaxed);
            tracing::warn!(
                "dropped {} stored notice(s) that could not be read",
                unreadable.len()
            );
            if !out.is_empty() {
                return Ok(out);
            }
            // Everything read was dropped: read again past it.
        }
    }

    fn count_after(&self, device: &DeviceId, after: u64, now: i64) -> Result<u64> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM (SELECT 1 FROM items
                 WHERE device = ?1 AND cursor > ?2 AND expires_at > ?3 LIMIT 1)",
            params![device.as_str(), to_i64(after), now],
            |r| r.get(0),
        )?;
        Ok(to_u64(n))
    }

    fn count(&self, device: &DeviceId, now: i64) -> Result<u64> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM items WHERE device = ?1 AND expires_at > ?2",
            params![device.as_str(), now],
            |r| r.get(0),
        )?;
        Ok(to_u64(n))
    }

    fn ack(&self, device: &DeviceId, cursors: &[u64], now: i64) -> Result<Vec<Acked>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut out = Vec::new();
        for &c in cursors {
            let id: Option<i64> = tx
                .query_row(
                    "SELECT id FROM items WHERE device = ?1 AND cursor = ?2",
                    params![device.as_str(), to_i64(c)],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(Deleted {
                sender: Some(s),
                env_id: Some(env_id),
                expires_at,
                ..
            }) = (match id {
                Some(id) => delete_item(&tx, id)?,
                None => None,
            })
            else {
                continue;
            };
            shorten_dedup(&tx, &s, &env_id, expires_at, now)?;
            // An unreadable stored sender only costs the receipt.
            if let Ok(from) = self::device(&s) {
                out.push(Acked { from, id: env_id });
            }
        }
        tx.commit()?;
        Ok(out)
    }

    fn expire(&self, now: i64, notice_ttl_ms: i64) -> Result<Vec<Expired>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<i64> = {
            let mut st = tx.prepare("SELECT id FROM items WHERE expires_at <= ?1 ORDER BY id")?;
            st.query_map(params![now], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut out = Vec::new();
        for id in ids {
            let Some(Deleted {
                device: to,
                sender: Some(from),
                env_id: Some(env_id),
                expires_at: expired_at,
            }) = delete_item(&tx, id)?
            else {
                continue; // a notice: dropped silently
            };
            // pairing-NEW-3: an entry ends at most an hour after the relay
            // expiry of its envelope, however late the sweep runs.
            shorten_dedup(&tx, &from, &env_id, expired_at, now)?;
            let (Ok(from_id), Ok(to_id)) = (device(&from), device(&to)) else {
                // An unreadable stored device ID: the item goes, without a
                // notice, rather than failing every sweep.
                continue;
            };
            let sender_exists = exists(&tx, "SELECT 1 FROM devices WHERE id = ?1", params![from])?;
            if sender_exists {
                let notice = expired_notice(&env_id, &to_id, expired_at);
                let body = serde_json::to_string(&notice).expect("notices serialise");
                insert_item(&tx, &from, None, None, &body, now + notice_ttl_ms)?;
            }
            out.push(Expired {
                from: from_id,
                to: to_id,
                id: env_id,
                noticed: sender_exists,
            });
        }
        tx.execute(
            "UPDATE devices SET dedup_rows = dedup_rows - (
                 SELECT COUNT(*) FROM dedup WHERE dedup.sender = devices.id AND keep_until <= ?1)
             WHERE id IN (SELECT sender FROM dedup WHERE keep_until <= ?1)",
            params![now],
        )?;
        tx.execute("DELETE FROM dedup WHERE keep_until <= ?1", params![now])?;
        tx.execute(
            "DELETE FROM pair_tokens WHERE expires_at <= ?1 OR uses_left <= 0",
            params![now],
        )?;
        tx.commit()?;
        conn.execute_batch("PRAGMA incremental_vacuum(256)")?;
        Ok(out)
    }

    fn log_connect(&self, device: &DeviceId, ip: &str, at: i64) -> Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO conn_log (device, ip, connected_at) VALUES (?1, ?2, ?3)",
            params![device.as_str(), ip, at],
        )?;
        Ok(conn.last_insert_rowid())
    }

    fn log_disconnect(&self, log_id: i64, at: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE conn_log SET disconnected_at = ?2 WHERE id = ?1",
            params![log_id, at],
        )?;
        Ok(())
    }

    fn prune_connection_logs(&self, before: i64) -> Result<u64> {
        let n = self.lock().execute(
            "DELETE FROM conn_log WHERE connected_at < ?1",
            params![before],
        )?;
        Ok(n as u64)
    }

    fn connection_logs(&self, device: &DeviceId) -> Result<Vec<(String, i64, Option<i64>)>> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT ip, connected_at, disconnected_at FROM conn_log WHERE device = ?1 ORDER BY id",
        )?;
        let rows = st.query_map(params![device.as_str()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn shorten_old_dedup_entries(&self, now: i64) -> Result<OldDedupPass> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A clock behind the times already recorded would set the end times
        // from a wrong `now`, so the pass is skipped. The connection log is
        // read through its time index, and the device table once.
        let newest: Option<i64> = tx.query_row(
            "SELECT MAX(t) FROM (SELECT MAX(connected_at) AS t FROM conn_log
                                 UNION ALL SELECT MAX(created_at) FROM devices)",
            [],
            |r| r.get(0),
        )?;
        if let Some(newest) = newest.filter(|&t| now < t) {
            return Ok(OldDedupPass::ClockBehind { newest });
        }
        // An entry with no item any more: its envelope left the mailbox.
        // If the relay would not have expired it yet (`expires_at > now`),
        // it was acked or purged and ends at most an hour from now; else it
        // ends at most an hour after `expires_at`, the latest it could have
        // left. One rule covers both: `MIN(now, expires_at)` plus the hour.
        // `MIN` never extends an entry, so entries that already follow the
        // rule are left alone. No schema change, and an older relay reads
        // the result as it is.
        //
        // Cost: the de-dup set and the envelope items are each read once
        // for the EXCEPT (the items sorted), and the de-dup set once more
        // to update the entries found. No step compares every entry with
        // every item, as a row-value NOT IN would.
        let n = tx.execute(
            "UPDATE dedup SET keep_until = MIN(keep_until, MIN(?1, expires_at) + ?2)
             WHERE (sender, env_id, expires_at) IN (
                 SELECT sender, env_id, expires_at FROM dedup
                 WHERE keep_until > MIN(?1, expires_at) + ?2
                 EXCEPT
                 SELECT sender, env_id, expires_at FROM items
                 WHERE sender IS NOT NULL AND env_id IS NOT NULL)",
            params![now, ACKED_DEDUP_KEEP_MS],
        )?;
        tx.commit()?;
        Ok(OldDedupPass::Shortened(n as u64))
    }

    fn dropped_unreadable(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn totals(&self) -> Result<MailboxTotals> {
        let (devices, items, bytes, max_items, max_bytes): (i64, i64, i64, i64, i64) =
            self.lock().query_row(
                "SELECT COUNT(*), COALESCE(SUM(items), 0), COALESCE(SUM(bytes), 0),
                        COALESCE(MAX(items), 0), COALESCE(MAX(bytes), 0) FROM devices",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
        Ok(MailboxTotals {
            devices: to_u64(devices),
            items: to_u64(items),
            bytes: to_u64(bytes),
            max_items: to_u64(max_items),
            max_bytes: to_u64(max_bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::assert_is_empty)]

    use super::OldDedupPass::{ClockBehind, Shortened};
    use super::*;

    #[test]
    fn dedup_set_does_not_record_recipients() {
        // Review M5: (sender, id, times) only, never who received it.
        let mb = SqliteMailbox::open_in_memory().unwrap();
        let cols = mb.columns("dedup").unwrap();
        assert_eq!(cols, ["sender", "env_id", "expires_at", "keep_until"]);
    }

    #[test]
    fn old_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("old.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch("CREATE TABLE devices (id TEXT); PRAGMA user_version = 1;")
                .unwrap();
        }
        assert!(SqliteMailbox::open(&p).is_err());
        drop(SqliteMailbox::open(&dir.path().join("new.db")).unwrap());
        SqliteMailbox::open(&dir.path().join("new.db")).unwrap();
    }

    /// Phase 2D (C7): a file from before `pair_tokens.kind` gains it at
    /// start, and every token it held is a six-word one that still works.
    /// The schema version stays, so an older relay still opens the file:
    /// its rows, without the column, get the default.
    #[test]
    fn a_file_from_before_token_kinds_gains_the_column() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("old.db");
        let (a, b) = (dev(1), dev(2));
        let open = |kind| TokenOpen {
            kind,
            expires_at: NOW + 60_000,
            max_uses: 5,
            max_live_invites: 1,
            now: NOW,
        };
        {
            let mb = SqliteMailbox::open(&p).unwrap();
            mb.register_device(&a, NOW).unwrap();
            mb.register_device(&b, NOW).unwrap();
            mb.open_pair_token(&b, "tok", &open(TokenKind::Pair))
                .unwrap();
            mb.lock()
                .execute_batch("ALTER TABLE pair_tokens DROP COLUMN kind;")
                .unwrap();
        }
        let mb = SqliteMailbox::open(&p).unwrap();
        assert!(
            mb.columns("pair_tokens")
                .unwrap()
                .contains(&"kind".to_owned())
        );
        let v: i64 = mb
            .lock()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        let kind: String = mb
            .lock()
            .query_row("SELECT kind FROM pair_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kind, "pair");
        assert!(matches!(
            mb.store(&env(&a, &b, "1"), Some("tok"), &BIG, NOW).unwrap(),
            StoreOutcome::Stored { .. }
        ));
        // An older relay's insert, which names no kind, is a six-word token
        // and does not count toward the invite limit.
        mb.lock()
            .execute(
                "INSERT INTO pair_tokens (device, token, expires_at, uses_left)
                 VALUES (?1, 'old', ?2, 5)",
                params![b.as_str(), NOW + 60_000],
            )
            .unwrap();
        assert_eq!(
            mb.open_pair_token(&b, "inv", &open(TokenKind::Invite))
                .unwrap(),
            OpenOutcome::Opened
        );
        assert_eq!(
            mb.open_pair_token(&b, "inv2", &open(TokenKind::Invite))
                .unwrap(),
            OpenOutcome::TooMany
        );
        drop(mb);
        // Opening again changes nothing.
        drop(SqliteMailbox::open(&p).unwrap());
    }

    /// A new database file, and the files SQLite keeps beside it, are for
    /// the relay's user only; a file that was there keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_new_database_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("relay.db");
        let mb = SqliteMailbox::open(&p).unwrap();
        mb.register_device(&dev(1), NOW).unwrap();
        assert_eq!(mode(&p), 0o600);
        for beside in ["relay.db-wal", "relay.db-shm"] {
            assert_eq!(mode(&dir.path().join(beside)), 0o600, "{beside}");
        }
        drop(mb);

        let shared = dir.path().join("shared.db");
        std::fs::write(&shared, b"").unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o640)).unwrap();
        drop(SqliteMailbox::open(&shared).unwrap());
        assert_eq!(mode(&shared), 0o640);
    }

    const NOW: i64 = 1_794_492_150_000;
    const BIG: Quota = Quota {
        items: 100,
        bytes: 1 << 20,
        sender_items: 100,
        sender_bytes: 1 << 20,
        dedup_per_sender: 1000,
    };

    fn dev(n: u8) -> DeviceId {
        batonly_core::types::b64u_encode([n; 32]).parse().unwrap()
    }

    fn env<'a>(from: &'a DeviceId, to: &'a DeviceId, id: &'a str) -> NewEnvelope<'a> {
        NewEnvelope {
            to,
            from,
            id,
            raw: r#"{"h":{},"ct":"x","sig":"y"}"#,
            expires_at: NOW + 60_000,
            dedup_until: NOW + 120_000,
        }
    }

    /// A mailbox where `b` allows `a`.
    fn paired() -> (SqliteMailbox, DeviceId, DeviceId) {
        let mb = SqliteMailbox::open_in_memory().unwrap();
        let (a, b) = (dev(1), dev(2));
        mb.register_device(&a, NOW).unwrap();
        mb.register_device(&b, NOW).unwrap();
        mb.allow_peer(&b, &a, 10).unwrap();
        (mb, a, b)
    }

    /// Store a notice for `to` whose stored JSON is `body`.
    fn raw_notice(mb: &SqliteMailbox, to: &DeviceId, body: &str) -> u64 {
        let mut conn = mb.lock();
        let tx = conn.transaction().unwrap();
        let c = insert_item(&tx, to.as_str(), None, None, body, NOW + 60_000).unwrap();
        tx.commit().unwrap();
        c
    }

    #[test]
    fn an_unreadable_notice_is_dropped_and_does_not_block_the_rest() {
        // #242: one bad row used to fail every fetch until it expired.
        let (mb, a, b) = paired();
        let bad = raw_notice(&mb, &b, "not json");
        let bad2 = raw_notice(&mb, &b, "{}");
        mb.store(&env(&a, &b, "after"), None, &BIG, NOW).unwrap();
        // A limit of 2 covers only the bad rows: the read goes past them.
        let items = mb.fetch(&b, 0, 2, usize::MAX, NOW).unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].cursor > bad2 && bad2 > bad);
        assert!(matches!(items[0].body, Body::Envelope(_)));
        assert_eq!(mb.count(&b, NOW).unwrap(), 1, "the bad rows are gone");
        assert_eq!(mb.count_after(&b, items[0].cursor, NOW).unwrap(), 0);
        assert_eq!(mb.totals().unwrap().items, 1, "counters kept right");
        // Only bad rows: an empty answer, not an error.
        raw_notice(&mb, &b, "not json");
        assert!(
            mb.fetch(&b, items[0].cursor, 10, usize::MAX, NOW)
                .unwrap()
                .is_empty()
        );
        assert_eq!(mb.count(&b, NOW).unwrap(), 1);
        assert_eq!(mb.dropped_unreadable(), 3, "counted for metrics");
    }

    /// A notice as this relay stores it today. If this stops parsing, an
    /// upgrade would drop every notice already stored (see `Notice`).
    const STORED_NOTICE: &str = r#"{"type":"expired","id":"019a7a3e-5c00-7000-8000-000000000001","to":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI","expired_at":1794492150000}"#;

    #[test]
    fn todays_stored_notice_still_reads() {
        let (mb, _a, b) = paired();
        // The fixture is what the relay writes now...
        let written = expired_notice("019a7a3e-5c00-7000-8000-000000000001", &b, NOW);
        assert_eq!(serde_json::to_string(&written).unwrap(), STORED_NOTICE);
        // ...and a stored one is delivered, not dropped.
        let cursor = raw_notice(&mb, &b, STORED_NOTICE);
        let items = mb.fetch(&b, 0, 10, usize::MAX, NOW).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cursor, cursor);
        assert!(matches!(&items[0].body, Body::Notice(n) if *n == written));
        assert_eq!(mb.dropped_unreadable(), 0);
    }

    #[test]
    fn an_unreadable_sender_costs_only_receipts() {
        let (mb, a, b) = paired();
        mb.store(&env(&a, &b, "1"), None, &BIG, NOW).unwrap();
        mb.store(&env(&a, &b, "2"), None, &BIG, NOW).unwrap();
        mb.lock()
            .execute(
                "UPDATE items SET sender = 'not a device' WHERE env_id = '1'",
                [],
            )
            .unwrap();
        let items = mb.fetch(&b, 0, 10, usize::MAX, NOW).unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].origin.is_none());
        assert!(items[1].origin.is_some());
        // Ack still removes it, without a receipt.
        assert!(mb.ack(&b, &[items[0].cursor], NOW).unwrap().is_empty());
        assert_eq!(mb.count(&b, NOW).unwrap(), 1);
        // So does expiry, without a notice and without failing the sweep.
        mb.lock()
            .execute("UPDATE items SET sender = 'not a device'", [])
            .unwrap();
        assert!(mb.expire(NOW + 60_000, 60_000).unwrap().is_empty());
        assert_eq!(mb.count(&a, NOW + 60_000).unwrap(), 0, "no notice");
        assert_eq!(mb.totals().unwrap().items, 0);
    }

    fn keep_until(mb: &SqliteMailbox, id: &str) -> i64 {
        mb.lock()
            .query_row(
                "SELECT keep_until FROM dedup WHERE env_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn entries_an_older_relay_left_at_full_length_are_shortened_once() {
        // pairing-NEW-3: entries of envelopes that left their mailbox (acked,
        // purged or expired) but still run at full length, as a relay from
        // before the rule left them, are shortened by the pass at start.
        const DAY: i64 = 24 * 3_600_000;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.db");
        let (a, b, c) = (dev(1), dev(2), dev(3));
        let long = |to, id| NewEnvelope {
            expires_at: NOW + 14 * DAY,
            dedup_until: NOW + 14 * DAY,
            ..env(&a, to, id)
        };
        {
            let mb = SqliteMailbox::open(&path).unwrap();
            for d in [&a, &b, &c] {
                mb.register_device(d, NOW).unwrap();
            }
            mb.allow_peer(&b, &a, 10).unwrap();
            mb.allow_peer(&c, &a, 10).unwrap();
            let cursor = |o: StoreOutcome| match o {
                StoreOutcome::Stored { cursor, .. } => cursor,
                other => panic!("{other:?}"),
            };
            let acked = cursor(mb.store(&long(&b, "acked"), None, &BIG, NOW).unwrap());
            cursor(mb.store(&long(&b, "waiting"), None, &BIG, NOW).unwrap());
            cursor(mb.store(&long(&c, "purged"), None, &BIG, NOW).unwrap());
            // One the relay expires long before its stated lifetime ends.
            let expired = NewEnvelope {
                dedup_until: NOW + 30 * DAY,
                ..env(&a, &b, "expired")
            };
            cursor(mb.store(&expired, None, &BIG, NOW).unwrap());
            // One acked whose entry ends within the hour anyway.
            let short = cursor(mb.store(&env(&a, &b, "short"), None, &BIG, NOW).unwrap());
            assert_eq!(mb.ack(&b, &[acked, short], NOW).unwrap().len(), 2);
            mb.purge_device(&c, NOW).unwrap();
            assert_eq!(mb.expire(NOW + 60_000, 14 * DAY).unwrap().len(), 1);
            // What the older relay left: the acked and the purged entry until
            // the envelope's expiry, the expired one until its lifetime ends.
            let n = mb
                .lock()
                .execute(
                    "UPDATE dedup SET keep_until = CASE env_id
                         WHEN 'expired' THEN ?1 ELSE expires_at END
                     WHERE env_id IN ('acked', 'purged', 'expired')",
                    params![NOW + 30 * DAY],
                )
                .unwrap();
            assert_eq!(n, 3);
        }

        // The relay starts again two hours later.
        let mb = SqliteMailbox::open(&path).unwrap();
        let now = NOW + 2 * ACKED_DEDUP_KEEP_MS;
        assert_eq!(mb.shorten_old_dedup_entries(now).unwrap(), Shortened(3));
        let hour = now + ACKED_DEDUP_KEEP_MS;
        assert_eq!(keep_until(&mb, "acked"), hour);
        assert_eq!(keep_until(&mb, "purged"), hour);
        // Expired: an hour after its expiry (already past, so the next
        // sweep ends it).
        assert_eq!(
            keep_until(&mb, "expired"),
            NOW + 60_000 + ACKED_DEDUP_KEEP_MS
        );
        // Still waiting, or ending sooner: as they were.
        assert_eq!(keep_until(&mb, "waiting"), NOW + 14 * DAY);
        assert_eq!(keep_until(&mb, "short"), NOW + 120_000);
        // Again, at once or later: nothing changes and nothing is extended.
        assert_eq!(mb.shorten_old_dedup_entries(now).unwrap(), Shortened(0));
        assert_eq!(
            mb.shorten_old_dedup_entries(now + 60_000).unwrap(),
            Shortened(0)
        );
        assert_eq!(keep_until(&mb, "acked"), hour);
        assert_eq!(keep_until(&mb, "purged"), hour);
        // The same schema, so an older relay still opens the file.
        let version: i64 = mb
            .lock()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(
            mb.columns("dedup").unwrap(),
            ["sender", "env_id", "expires_at", "keep_until"]
        );
        // The sweep then ends the shortened entries like any other, and the
        // sender's counter follows.
        mb.expire(hour, 14 * DAY).unwrap();
        assert!(matches!(
            mb.store(&long(&b, "acked"), None, &BIG, hour).unwrap(),
            StoreOutcome::Stored { .. }
        ));
        let (counted, rows): (i64, i64) = mb
            .lock()
            .query_row(
                "SELECT (SELECT dedup_rows FROM devices WHERE id = ?1),
                        (SELECT COUNT(*) FROM dedup WHERE sender = ?1)",
                params![a.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((counted, rows), (2, 2), "waiting, acked again");
    }

    #[test]
    fn a_database_that_follows_the_rule_already_has_nothing_to_shorten() {
        let (mb, a, b) = paired();
        assert_eq!(mb.shorten_old_dedup_entries(NOW).unwrap(), Shortened(0));
        let end = NOW + 24 * 3_600_000;
        let long = |id| NewEnvelope {
            expires_at: end,
            dedup_until: end,
            ..env(&a, &b, id)
        };
        let c = match mb.store(&long("acked"), None, &BIG, NOW).unwrap() {
            StoreOutcome::Stored { cursor, .. } => cursor,
            other => panic!("{other:?}"),
        };
        mb.store(&long("waiting"), None, &BIG, NOW).unwrap();
        mb.ack(&b, &[c], NOW).unwrap();
        // At the ack time or later, a pass finds nothing and extends nothing.
        for at in [NOW, NOW + 60_000, NOW + ACKED_DEDUP_KEEP_MS - 1] {
            assert_eq!(mb.shorten_old_dedup_entries(at).unwrap(), Shortened(0));
            assert_eq!(keep_until(&mb, "acked"), NOW + ACKED_DEDUP_KEEP_MS);
            assert_eq!(keep_until(&mb, "waiting"), end);
        }
    }

    #[test]
    fn the_pass_at_start_changes_nothing_while_the_clock_is_behind_the_database() {
        // pairing-NEW-3: the pass sets end times from `now`, so it runs only
        // when `now` is not earlier than the newest time the database holds
        // (device registrations and the connection log).
        let (mb, a, b) = paired();
        let end = NOW + 24 * 3_600_000;
        let c = match mb
            .store(
                &NewEnvelope {
                    expires_at: end,
                    dedup_until: end,
                    ..env(&a, &b, "acked")
                },
                None,
                &BIG,
                NOW,
            )
            .unwrap()
        {
            StoreOutcome::Stored { cursor, .. } => cursor,
            other => panic!("{other:?}"),
        };
        mb.ack(&b, &[c], NOW).unwrap();
        // What an older relay left: the entry at its full length.
        mb.lock()
            .execute("UPDATE dedup SET keep_until = expires_at", [])
            .unwrap();
        // Devices registered at NOW: a clock 1 ms behind changes nothing.
        assert_eq!(
            mb.shorten_old_dedup_entries(NOW - 1).unwrap(),
            ClockBehind { newest: NOW }
        );
        assert_eq!(keep_until(&mb, "acked"), end);
        // A connection logged ten minutes later counts as well.
        let logged = NOW + 600_000;
        mb.log_connect(&b, "192.0.2.1", logged).unwrap();
        assert_eq!(
            mb.shorten_old_dedup_entries(logged - 1).unwrap(),
            ClockBehind { newest: logged }
        );
        assert_eq!(keep_until(&mb, "acked"), end);
        // From the newest recorded time on, the pass runs as usual.
        assert_eq!(mb.shorten_old_dedup_entries(logged).unwrap(), Shortened(1));
        assert_eq!(keep_until(&mb, "acked"), logged + ACKED_DEDUP_KEEP_MS);
        // An empty database has no recorded time and never counts as behind.
        let empty = SqliteMailbox::open_in_memory().unwrap();
        assert_eq!(empty.shorten_old_dedup_entries(0).unwrap(), Shortened(0));
    }
}
