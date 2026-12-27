//! The daemon's envelope bookkeeping, in one SQLite file next to the task
//! store (`<data dir>/connector/wire.sqlite`):
//!
//! - **receiver state** (seen set and per-sender `seq`), committed in the
//!   same transaction as the inbound payload it accepted (envelope.md §
//!   Receiving, step 11), before the relay ack;
//! - **inbox**: accepted payloads not yet acted on, so a crash between the
//!   ack and the action loses nothing and acts once (the payload is done
//!   only after the action; `SendMessage` is also de-duplicated by
//!   `messageId` in the task store);
//! - **outbound `seq`** per peer and the **outbox** of sealed envelopes:
//!   a payload is sealed once, with its `seq`, in one transaction, and the
//!   same bytes are pushed until the relay confirms (envelope.md § Delivery
//!   semantics). Pushed rows are kept for the maximum envelope lifetime so
//!   a payload handed over again under the same ID is not sealed twice.
//!   While a row waits, its payload is kept with it, so a row the relay
//!   refuses for its age can be sealed again with the same envelope `id`
//!   and `seq` and a fresh `ts` (pairing-NEW-1): still a retry of the same
//!   envelope, which the relay and the recipient de-dup by `id`. The copy
//!   is cleared once the row is pushed or given up;
//! - **commands** from the `batonly grant` CLI to the running daemon;
//! - small **meta** values (the grant per peer, card revisions, the last
//!   acked relay cursor).

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use batonly_core::envelope::{Opened, ReceiverState, SeenRow};
use batonly_core::types::{DeviceId, Timestamp};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

/// The schema, one forward-only step per version (#278): `user_version`
/// is the number of steps applied. Each step runs in its own transaction
/// together with its version bump, so a store is never stamped with a
/// version whose tables it does not have. Step 1 is idempotent (`IF NOT
/// EXISTS`), so a store from before versioning (version 0 with tables)
/// takes it safely. Add a step for every schema change; never edit one.
const MIGRATIONS: &[&str] = &[
    SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6,
];
#[allow(clippy::cast_possible_wrap)] // a handful of steps
const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;
const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS receiver (
  id    INTEGER PRIMARY KEY CHECK (id = 1),
  state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS seq_out (
  peer     TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
  envelope_id TEXT PRIMARY KEY,
  peer        TEXT NOT NULL,
  seq         INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  envelope    TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  pushed_ms   INTEGER
);
CREATE INDEX IF NOT EXISTS outbox_pending ON outbox (pushed_ms, created_ms);
CREATE TABLE IF NOT EXISTS inbox (
  n           INTEGER PRIMARY KEY AUTOINCREMENT,
  envelope_id TEXT NOT NULL,
  peer        TEXT NOT NULL,
  seq         INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  payload     TEXT NOT NULL,
  received_ms INTEGER NOT NULL,
  done_ms     INTEGER
);
CREATE TABLE IF NOT EXISTS imported (
  peer TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS commands (
  n          INTEGER PRIMARY KEY AUTOINCREMENT,
  body       TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  result     TEXT,
  done_ms    INTEGER
);
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
";
/// Step 2 (pairing-NEW-1): the inner payload of an envelope not pushed
/// yet, so it can be sealed again ([`WireStore::reseal`]). `NULL` once the
/// row is pushed or given up, and for rows sealed before this step.
const SCHEMA_V2: &str = "ALTER TABLE outbox ADD COLUMN payload TEXT;";
/// Step 3 (pairing-NEW-1): each row's envelope size, and an index for a
/// peer's waiting rows, so its count and bytes are read without reading
/// the envelopes ([`WireStore::pending_for`]). `NULL` for rows sealed
/// before this step (their envelope's length is used).
const SCHEMA_V3: &str = "
ALTER TABLE outbox ADD COLUMN size INTEGER;
CREATE INDEX IF NOT EXISTS outbox_peer_pending ON outbox (peer, pushed_ms);
";
/// Step 4 (#572): whether a row was drawn by its recipient (a reaction to
/// its envelopes, or the answer to its request), so a hold of a heavy
/// drawer after `relay.rate_limited` holds only those rows
/// ([`OutboxRow::drawn`]). `NULL` (not drawn) for rows sealed before.
const SCHEMA_V4: &str = "ALTER TABLE outbox ADD COLUMN drawn INTEGER;";
/// Step 5 (#446): each row's envelope end (`ts + ttl`, ms), so a payload
/// kept after the relay took it is cleared at that end; where a row
/// stands after its recipient refused it for a stale key
/// ([`STALE_WAITING`], [`STALE_HANDLED`]); for a row that seals a refused
/// one again, the first row's `seq` (`orig_seq`); and whether the row is
/// the answer to a `SendMessage` acted on (`exempt`), whose sealing again
/// is not held to the peer's budgets; for an `a2a.event`, its task
/// (`task_id`), so which event of a task is newer is known after its
/// payload is cleared. `NULL` for rows sealed before.
const SCHEMA_V5: &str = "
ALTER TABLE outbox ADD COLUMN ends_ms INTEGER;
ALTER TABLE outbox ADD COLUMN stale INTEGER;
ALTER TABLE outbox ADD COLUMN orig_seq INTEGER;
ALTER TABLE outbox ADD COLUMN exempt INTEGER;
ALTER TABLE outbox ADD COLUMN task_id TEXT;
";
/// Step 6 (#289 PR 3b): the lane of each inbox row (`fast` or `slow`, from
/// [`super::inbox::lane_name`], the one function the executor's `classify`
/// also uses) and, for an `a2a.request`, its `rpc.method`, so the lane
/// executor reads row headers (never payloads) and the store can skip the
/// rows of a peer whose lane is full. Additive: `NULL` for rows stored
/// before this step, which the step fills in for the unfinished ones
/// ([`backfill_lanes`], in the same transaction). A store at this step is
/// refused by an older build ([`WireError::TooNew`]): this step is one way.
/// The partial index holds only the unfinished rows in row order: it serves
/// the executor's header read (`WHERE done_ms IS NULL ORDER BY n`, tested
/// with `EXPLAIN QUERY PLAN`), which would otherwise walk every finished row
/// kept for a day. The lane is a stored copy of
/// [`super::inbox::lane_of`]: a change to that function needs a new step
/// that runs [`backfill_lanes`] again for the unfinished rows.
const SCHEMA_V6: &str = "
ALTER TABLE inbox ADD COLUMN lane TEXT;
ALTER TABLE inbox ADD COLUMN method TEXT;
CREATE INDEX IF NOT EXISTS inbox_unfinished ON inbox (n) WHERE done_ms IS NULL;
";

/// The `rpc.method` of an `a2a.request` body (what the lane of the row
/// depends on), `None` for any other kind or a body without one.
pub(super) fn body_method<'a>(
    kind: &str,
    body: &'a serde_json::Map<String, serde_json::Value>,
) -> Option<&'a str> {
    if kind != "a2a.request" {
        return None;
    }
    body.get("rpc")?.get("method")?.as_str()
}

/// The step (zero-based) that adds the lane columns and backfills them.
const LANES_STEP: usize = 5;

/// The SQL of [`WireStore::pending_headers`] for this many held peers
/// (slow lane, fast lane).
fn pending_headers_sql(held_slow: usize, held_fast: usize) -> String {
    use std::fmt::Write as _;
    let marks = |n: usize| vec!["?"; n].join(",");
    let mut sql =
        String::from("SELECT n, envelope_id, peer, kind, method FROM inbox WHERE done_ms IS NULL");
    for held in [held_slow, held_fast] {
        if held > 0 {
            let _ = write!(
                sql,
                " AND NOT (COALESCE(lane, 'slow') = ? AND peer IN ({}))",
                marks(held)
            );
        }
    }
    sql.push_str(" ORDER BY n LIMIT ?");
    sql
}

/// Give the unfinished inbox rows of a store from before step 6 their lane
/// and method, with the same functions a new row's are made with. A row
/// whose payload does not parse gets the slow lane and no method (the
/// executor reads it, finds it does not parse and sets it aside).
fn backfill_lanes(tx: &rusqlite::Transaction<'_>) -> Result<(), WireError> {
    let rows = {
        let mut stmt = tx
            .prepare("SELECT n, kind, payload FROM inbox WHERE done_ms IS NULL AND lane IS NULL")?;
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (n, kind, payload) in rows {
        let body: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&payload).unwrap_or_default();
        let method = body_method(&kind, &body);
        tx.execute(
            "UPDATE inbox SET lane = ?2, method = ?3 WHERE n = ?1",
            params![n, super::inbox::lane_name(&kind, method), method],
        )?;
    }
    Ok(())
}

/// [`WireStore::mark_stale`]: the recipient refused the row for a stale
/// key, and it waits for the recipient's new key to be pinned.
const STALE_WAITING: i64 = 1;
/// The row's stale-key refusal is handled: sealed again in a new envelope,
/// or not, for good. A further refusal of it is ignored.
const STALE_HANDLED: i64 = 2;

/// Payload types whose payload is kept after the relay took the row, until
/// the envelope's end, so it can be sealed again in a new envelope if the
/// recipient refuses it for a stale key (#446; `daemon::stale`). A
/// revocation's is kept for its reason.
pub(super) const KEPT_AFTER_PUSH: &[&str] = &[
    "a2a.response",
    "a2a.event",
    "usage.record",
    "credential.request",
    "credential.release",
    "grant.revoke",
];

/// `meta` key: a truncation of the write-ahead log is owed (#597).
const TRUNCATE_OWED: &str = "wal_truncate_owed";

/// Record in the store whether a log truncation is owed. Best effort, logged.
fn persist_truncate_owed(conn: &Connection, owed: bool) {
    let r = if owed {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, '1')
             ON CONFLICT(key) DO UPDATE SET value = '1'",
            [TRUNCATE_OWED],
        )
    } else {
        conn.execute("DELETE FROM meta WHERE key = ?1", [TRUNCATE_OWED])
    };
    if let Err(e) = r {
        batonly_core::elog!(
            "batonly-connector: warning: could not record a pending log truncation: {e}"
        );
    }
}

/// At the unpair of `device`, under the pairing lock (the one that removes
/// the pin): erase what the wire store holds of the tasks the unpair erased
/// and of those it cancelled while they ran ([`WireStore::erase_text_of_tasks`]).
/// Called nowhere else, and nothing is kept for later (#597).
pub(crate) fn erase_unpaired_text(store: &crate::store::TaskStore, wire: &WireStore, device: &str) {
    let mut tasks = store.take_erased_for(device);
    match store.running_linked_tasks(device) {
        Ok(running) => tasks.extend(running),
        Err(e) => batonly_core::elog!("batonly-connector: {e}"),
    }
    if let Err(e) = wire.erase_text_of_tasks(&tasks) {
        batonly_core::elog!("batonly-connector: {e}");
    }
}

/// Pushed outbox rows are kept this long (the longest envelope TTL), then
/// deleted.
const KEEP_PUSHED_MS: i64 = 30 * 86_400_000;
/// Finished commands are kept this long, for diagnostics.
const KEEP_DONE_MS: i64 = 7 * 86_400_000;
/// A finished inbox row's payload (what the peer sent) is kept this long,
/// then cleared; the row itself (envelope ID, peer, kind, times) is kept
/// for [`KEEP_INBOX_ROW_MS`]. What a peer sends is kept with its task in
/// the task store where it matters, so this bounds what a paired device can
/// make B keep (audit CN-09).
const KEEP_INBOX_PAYLOAD_MS: i64 = 3_600_000;
/// Finished inbox rows are kept this long.
const KEEP_INBOX_ROW_MS: i64 = 86_400_000;

/// A wire store failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    /// SQLite.
    #[error("wire store: {0}")]
    Db(#[from] rusqlite::Error),
    /// Stored JSON that does not parse.
    #[error("wire store: {0}")]
    Json(#[from] serde_json::Error),
    /// A store written by a newer build.
    #[error(
        "wire store schema {0} is newer than this build ({SCHEMA_VERSION}); update Batonly on this computer"
    )]
    TooNew(i64),
    /// The store is from an older build (checked without upgrading it).
    #[error(
        "wire store schema {0} is older than this build ({SCHEMA_VERSION}); update or restart the connector"
    )]
    TooOld(i64),
    /// The store's file opened, but a later statement of its setup still
    /// failed with plain `SQLITE_CANTOPEN` after trying again for a moment
    /// (#1337): most likely its `-wal` or `-shm` file could not be opened,
    /// for a moment (in use) or for good (another account's). Holds the
    /// file's name and its path (the message names the path, for the log and the terminal only), and
    /// the last SQLite error as its source, for logs. Nothing a caller
    /// queues was written.
    #[error("{}", batonly_core::sqlite_open::unopenable_text("wire store", .path))]
    Unopenable {
        /// The store's file name.
        file: String,
        /// The store's full path: for the log and the terminal only, never the app's window or a wire message.
        /// Boxed: a `PathBuf` is 32 bytes on Windows and made `DaemonError` 128 bytes there
        /// (`clippy::result_large_err`); a boxed path is 16 on every platform.
        path: Box<std::path::Path>,
        /// The last try's error.
        #[source]
        cause: rusqlite::Error,
    },
    /// Sealing failed; nothing was stored.
    #[error("sealing: {0}")]
    Seal(String),
}

/// An accepted payload waiting to be acted on.
#[derive(Debug, Clone, PartialEq)]
pub struct InboxRow {
    /// Row number (arrival order).
    pub n: i64,
    /// The envelope ID.
    pub envelope_id: String,
    /// The sender.
    pub peer: DeviceId,
    /// The sender's `seq`.
    pub seq: u64,
    /// Payload `type`.
    pub kind: String,
    /// The payload `body`.
    pub body: serde_json::Map<String, serde_json::Value>,
}

/// What the lane executor needs to route an unfinished inbox row: no
/// payload ([`WireStore::pending_headers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxHeader {
    /// Row number (arrival order).
    pub n: i64,
    /// The envelope ID.
    pub envelope_id: String,
    /// The sender, as stored.
    pub peer: String,
    /// Payload `type`.
    pub kind: String,
    /// `rpc.method` of an `a2a.request`.
    pub method: Option<String>,
}

/// A sealed envelope waiting for the relay to confirm the push.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxRow {
    /// Envelope ID.
    pub envelope_id: String,
    /// Recipient.
    pub peer: String,
    /// Its `seq`.
    pub seq: u64,
    /// Payload `type` (local only; the relay never sees it).
    pub kind: String,
    /// The envelope JSON.
    pub envelope: serde_json::Value,
    /// Drawn by its recipient: a reaction to its envelopes, or the answer
    /// to its request (#572). Not drawn: this device's own doing, or part
    /// of a task it holds.
    pub drawn: bool,
    /// The task an `a2a.event` is about (its `task_id` column), for the log's
    /// "result sent" line (C101); none for anything else.
    pub task_id: Option<String>,
    /// An `a2a.event` that ends the task or carries its answer (a final
    /// status or an artifact): the log's "result sent" line is for it only.
    pub final_event: bool,
}

/// What [`WireStore::seal_once_with`] writes with the new row, in the same
/// transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct SealWith<'a> {
    /// The row is drawn by its recipient ([`OutboxRow::drawn`]).
    pub drawn: bool,
    /// Meta values set with it (the key statement sent to a peer, #446).
    pub meta: &'a [(String, String)],
    /// The row whose stale-key refusal this new row answers (#446): it is
    /// marked handled with it, and nothing is stored if it already was.
    pub resolves: Option<&'a str>,
    /// With [`Self::resolves`]: the `seq` of the first row of that payload.
    pub orig_seq: Option<u64>,
    /// The answer to a `SendMessage` acted on ([`SentRow::exempt`]).
    pub exempt: bool,
    /// With [`Self::resolves`] naming an `a2a.event`: nothing is stored,
    /// and the refusal is handled, when a later event of its task was first
    /// sealed to the peer after it ([`WireStore::newer_event`]), read in the
    /// same transaction, so the older event never gets the higher `seq`.
    pub newest_event: bool,
    /// A copy of this `a2a.event` row (#446, an answer's follow-up): with
    /// [`Self::newest_event`], nothing is stored when a newer event of its
    /// task was first sealed after it; the row's own stale-key refusal is
    /// marked handled with the copy.
    pub copy_of: Option<&'a str>,
    /// `(meta key, key ID)`: nothing is stored when that meta value
    /// already records this key ID (`{"kid": …}`), read in the same
    /// transaction (the key statement sent to a peer, #446).
    pub unless_sent: Option<(&'a str, &'a str)>,
}

/// A row the relay took, as a stale-key refusal of it needs it (#446).
#[derive(Debug, Clone, PartialEq)]
pub struct SentRow {
    /// Envelope ID.
    pub envelope_id: String,
    /// Recipient.
    pub peer: String,
    /// Its `seq`.
    pub seq: u64,
    /// Payload `type`.
    pub kind: String,
    /// The envelope JSON (its header names the key it was sealed to).
    pub envelope: serde_json::Value,
    /// Its kept payload, if any ([`KEPT_AFTER_PUSH`]).
    pub payload: Option<serde_json::Value>,
    /// Drawn by its recipient ([`OutboxRow::drawn`]).
    pub drawn: bool,
    /// Its envelope's end (`ts + ttl`, ms); `None` for a row sealed
    /// before this was recorded.
    pub ends_ms: Option<i64>,
    /// The `seq` of the first row of its payload: its own, unless it seals
    /// a refused row again.
    pub orig_seq: u64,
    /// It seals a refused row again.
    pub resealed: bool,
    /// The answer to a `SendMessage` acted on, sealed the first time.
    pub exempt: bool,
    /// For an `a2a.event`, its task, if it said.
    pub task_id: Option<String>,
}

/// What [`WireStore::latest_event_after`] found.
#[derive(Debug, Clone, PartialEq)]
pub enum Latest {
    /// No event of the task was first sealed after.
    None,
    /// The latest one's payload is no longer kept.
    Gone,
    /// The latest one, kept.
    Kept(NewestEvent),
}

/// The latest event of a task ([`WireStore::latest_event_after`]).
#[derive(Debug, Clone, PartialEq)]
pub struct NewestEvent {
    /// The row's envelope ID.
    pub envelope_id: String,
    /// Its kept payload.
    pub payload: serde_json::Value,
    /// Its envelope's end, ms.
    pub ends_ms: i64,
    /// The `seq` of the first row of its payload.
    pub orig_seq: u64,
}

/// The task an `a2a.event` payload (as kept: `{"body": {"event": …}}`) is
/// about, if it says.
pub(super) fn event_task(payload: &serde_json::Value) -> Option<String> {
    let ev = payload.pointer("/body/event")?.as_object()?;
    let (k, v) = ev.iter().next()?;
    let id = if k == "task" {
        v.get("id")
    } else {
        v.get("taskId")
    };
    id?.as_str().map(str::to_owned)
}

/// Whether an `a2a.event` payload (as kept, see [`event_task`]) ends its task
/// or carries its answer: a status update to a final state, or an artifact.
/// Only the shape and the state's name are read, never the content.
pub(super) fn event_is_final(payload: &serde_json::Value) -> bool {
    let Some(ev) = payload.pointer("/body/event").and_then(|e| e.as_object()) else {
        return false;
    };
    let Some((kind, body)) = ev.iter().next() else {
        return false;
    };
    if kind.to_ascii_lowercase().contains("artifact") {
        return true;
    }
    body.pointer("/status/state")
        .and_then(|s| s.as_str())
        .is_some_and(|s| {
            let s = s.to_ascii_lowercase();
            ["completed", "failed", "canceled", "rejected"]
                .iter()
                .any(|f| s.contains(f))
        })
}

/// The key ID the meta value `key` records (`{"kid": …}`), if any.
fn sent_kid(conn: &Connection, key: &str) -> Result<Option<String>, WireError> {
    let sent: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()?;
    Ok(sent
        .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok())
        .and_then(|v| v.get("kid").and_then(|k| k.as_str()).map(str::to_owned)))
}

/// Whether a newer event of the task of the `a2a.event` row `envelope_id`
/// was first sealed after it ([`newer_event_in`]); `None`: no such row.
fn newer_than(conn: &Connection, envelope_id: &str) -> Result<Option<bool>, WireError> {
    let r: Option<(String, i64, Option<String>)> = conn
        .query_row(
            "SELECT peer, COALESCE(orig_seq, seq), task_id FROM outbox WHERE envelope_id = ?1",
            [envelope_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    r.map(|(p, orig, task)| newer_event_in(conn, &p, u(orig), task.as_deref()))
        .transpose()
}

/// [`WireStore::newer_event`] on `conn`.
fn newer_event_in(
    conn: &Connection,
    peer: &str,
    orig_seq: u64,
    task: Option<&str>,
) -> Result<bool, WireError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM outbox
             WHERE peer = ?1 AND seq > ?2 AND kind = 'a2a.event' AND orig_seq IS NULL
               AND (?3 IS NULL OR task_id IS NULL OR task_id = ?3)
             LIMIT 1",
            params![peer, i(orig_seq), task],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// An envelope's end (`ts + ttl`), ms, from its header; `None` when the
/// header does not say.
fn envelope_end_ms(env: &serde_json::Value) -> Option<i64> {
    let ts = env.pointer("/h/ts")?.as_i64()?;
    let ttl = env.pointer("/h/ttl")?.as_i64()?;
    ts.checked_add(ttl.checked_mul(1000)?)
}

/// A queued CLI command.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandRow {
    /// Row number.
    pub n: i64,
    /// The command JSON.
    pub body: serde_json::Value,
    /// When it was queued (ms, the queuing process's clock).
    pub created_ms: i64,
}

/// The store. Each call is one short transaction.
#[derive(Debug)]
pub struct WireStore {
    conn: Mutex<Connection>,
    /// An unpair's log truncation a reader held up; retried by [`WireStore::prune`].
    checkpoint_owed: std::sync::atomic::AtomicBool,
}

fn i(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn u(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// Apply the steps after `from`, each with its version bump in one
/// transaction (#278). The version is read again under each step's write
/// lock: another process opening the same store (the CLI's `grant list`,
/// say) may have applied the step meanwhile, and a step must never run
/// twice.
fn migrate(conn: &mut Connection, from: i64) -> Result<(), WireError> {
    for (i, sql) in MIGRATIONS
        .iter()
        .enumerate()
        .skip(usize::try_from(from).unwrap_or(0))
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if now > SCHEMA_VERSION {
            return Err(WireError::TooNew(now));
        }
        if now > i64::try_from(i).unwrap_or(i64::MAX) {
            continue; // applied by another process
        }
        tx.execute_batch(sql)?;
        if i == LANES_STEP {
            backfill_lanes(&tx)?;
        }
        tx.pragma_update(
            None,
            "user_version",
            i64::try_from(i + 1).unwrap_or(i64::MAX),
        )?;
        tx.commit()?;
    }
    Ok(())
}

/// [`crate::sqlite_open::open_retrying`] for the wire store at `path`.
fn retrying<T>(
    path: &Path,
    retry: &crate::sqlite_open::Retry<'_>,
    open: impl FnMut() -> rusqlite::Result<Connection>,
    setup: impl FnMut(Connection) -> Result<T, WireError>,
) -> Result<T, WireError> {
    crate::sqlite_open::open_retrying(
        retry,
        open,
        setup,
        |e| match e {
            WireError::Db(e) => Some(e),
            _ => None,
        },
        |e| match e {
            WireError::Db(e) => WireError::Unopenable {
                file: crate::sqlite_open::file_name(path),
                path: path.into(),
                cause: e,
            },
            other => other,
        },
    )
}

impl WireStore {
    /// Whether the store at `path` has exactly this build's schema, read
    /// without changing it (another process checks before it queues a
    /// command, so it never upgrades a running connector's store).
    ///
    /// When the file opened but a later statement of the setup could not
    /// open its `-wal` or `-shm` file (plain `SQLITE_CANTOPEN`), it is
    /// opened again for a moment (#1337, [`crate::sqlite_open`]).
    ///
    /// # Errors
    ///
    /// SQLite errors (no such file), or a store from another build.
    /// [`WireError::Unopenable`]: still so after trying again.
    pub fn check_schema(path: &Path) -> Result<(), WireError> {
        Self::check_schema_paced(path, &crate::sqlite_open::DEFAULT)
    }

    /// [`Self::check_schema`], tried again as [`Self::open_paced`] is.
    pub(crate) fn check_schema_paced(
        path: &Path,
        retry: &crate::sqlite_open::Retry<'_>,
    ) -> Result<(), WireError> {
        retrying(
            path,
            retry,
            || crate::sqlite_open::connect_read_only(path),
            |conn| {
                let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
                match v.cmp(&SCHEMA_VERSION) {
                    std::cmp::Ordering::Equal => Ok(()),
                    std::cmp::Ordering::Greater => Err(WireError::TooNew(v)),
                    std::cmp::Ordering::Less => Err(WireError::TooOld(v)),
                }
            },
        )
    }

    /// Open (creating if needed) the store at `path`.
    ///
    /// When the file opened but a later statement of the setup could not
    /// open its `-wal` or `-shm` file (plain `SQLITE_CANTOPEN`), it is
    /// opened again for a moment (#1337, [`crate::sqlite_open`]).
    ///
    /// # Errors
    ///
    /// SQLite errors, or a store from a newer build ([`WireError::TooNew`],
    /// not modified by this build). An older store is migrated forward step by
    /// step ([`MIGRATIONS`]). [`WireError::Unopenable`]: still so after
    /// trying again.
    pub fn open(path: &Path) -> Result<Self, WireError> {
        Self::open_paced(path, &crate::sqlite_open::DEFAULT)
    }

    /// [`Self::open`] with its retry's bound and clock.
    pub(crate) fn open_paced(
        path: &Path,
        retry: &crate::sqlite_open::Retry<'_>,
    ) -> Result<Self, WireError> {
        retrying(
            path,
            retry,
            || crate::sqlite_open::connect(path),
            Self::init,
        )
    }

    /// A private in-memory store, for tests.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn open_in_memory() -> Result<Self, WireError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self, WireError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Before this build writes anything to the file: a newer build's
        // store is not modified by it (no WAL switch, no schema step; #278).
        let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if v > SCHEMA_VERSION {
            return Err(WireError::TooNew(v));
        }
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        // Cleared payloads (kept for a stale-key refusal, #446; inbox rows,
        // CN-09) are overwritten in the file, not left in free pages; copies
        // already in the write-ahead log stay until a checkpoint's frames are
        // overwritten or the log is truncated.
        conn.pragma_update(None, "secure_delete", "ON")?;
        migrate(&mut conn, v)?;
        // A log an earlier run left with deleted text in it is truncated now
        // (#597, S-3).
        // One it cannot truncate stays owed, in the store too (#597).
        let owed = !crate::store::checkpoint_truncate_logged(&conn, "wire store");
        let was_owed: bool = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                [TRUNCATE_OWED],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|v| v == "1");
        if owed != was_owed {
            persist_truncate_owed(&conn, owed);
        }
        Ok(Self {
            conn: Mutex::new(conn),
            checkpoint_owed: std::sync::atomic::AtomicBool::new(owed),
        })
    }

    /// The connection, for tests that write rows directly.
    #[cfg(test)]
    pub(crate) fn lock_for_tests(&self) -> MutexGuard<'_, Connection> {
        self.lock()
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // ---- receiving ------------------------------------------------------

    /// The receiver state (empty on first start).
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn receiver(&self) -> Result<ReceiverState, WireError> {
        let s: Option<String> = self
            .lock()
            .query_row("SELECT state FROM receiver WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        Ok(match s {
            Some(s) => serde_json::from_str(&s)?,
            None => ReceiverState::default(),
        })
    }

    /// Receiving step 11: store the new receiver state and the payload in
    /// one transaction. Returns the inbox row number.
    ///
    /// # Errors
    ///
    /// SQLite; nothing is committed then, and the envelope must not be acked.
    pub fn commit_inbound(
        &self,
        state: &ReceiverState,
        opened: &Opened,
        now: Timestamp,
    ) -> Result<i64, WireError> {
        Ok(self
            .commit_inbound_if(state, opened, now, &|| true)?
            .unwrap_or(0))
    }

    /// [`commit_inbound`](Self::commit_inbound), if `still_paired` says so
    /// inside the transaction: the check and the commit hold the store's lock,
    /// and an unpair's row look-up needs it too, so a row either is not stored
    /// (`None`, nothing committed) or is there for the look-up to find (#597).
    ///
    /// # Errors
    ///
    /// SQLite; nothing is committed then.
    pub fn commit_inbound_if(
        &self,
        state: &ReceiverState,
        opened: &Opened,
        now: Timestamp,
        still_paired: &dyn Fn() -> bool,
    ) -> Result<Option<i64>, WireError> {
        let state = serde_json::to_string(state)?;
        let body = serde_json::to_string(&opened.payload.body)?;
        let method = body_method(&opened.payload.kind, &opened.payload.body);
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO receiver (id, state) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state",
            [&state],
        )?;
        tx.execute(
            "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, lane, method)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                opened.header.id.as_str(),
                opened.header.from.as_str(),
                i(opened.payload.seq),
                opened.payload.kind,
                body,
                now.unix_millis(),
                super::inbox::lane_name(&opened.payload.kind, method),
                method
            ],
        )?;
        let n = tx.last_insert_rowid();
        if !still_paired() {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(n))
    }

    /// Store the receiver state alone (after pruning).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn save_receiver(&self, state: &ReceiverState) -> Result<(), WireError> {
        let state = serde_json::to_string(state)?;
        self.lock().execute(
            "INSERT INTO receiver (id, state) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state",
            [&state],
        )?;
        Ok(())
    }

    /// Accepted payloads not yet acted on, in arrival order.
    ///
    /// A row that does not parse can never be acted on: it is reported (its
    /// number and size and the kind of the fault, never its content) and
    /// set aside as done, so it holds up neither the rows behind it nor
    /// the next read (audit CN-10).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn pending_inbox(&self) -> Result<Vec<InboxRow>, WireError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT n, envelope_id, peer, seq, kind, payload FROM inbox
             WHERE done_ms IS NULL ORDER BY n",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        let mut out = Vec::with_capacity(rows.len());
        for (n, envelope_id, peer, seq, kind, payload) in rows {
            let fault = match (peer.parse::<DeviceId>(), serde_json::from_str(&payload)) {
                (Ok(peer), Ok(body)) => {
                    out.push(InboxRow {
                        n,
                        envelope_id,
                        peer,
                        seq: u(seq),
                        kind,
                        body,
                    });
                    continue;
                }
                (Err(_), _) => "its sender is not a device ID".to_owned(),
                // Not serde's own text: it can quote the payload.
                (_, Err(e)) => format!(
                    "{:?} error at line {}, column {}",
                    e.classify(),
                    e.line(),
                    e.column()
                ),
            };
            batonly_core::elog!(
                "batonly-connector: warning: inbox row {n} ({} bytes) does not parse ({fault}); set aside",
                payload.len()
            );
            // Best effort: a row that stays is reported again and skipped.
            let _ = conn.execute(
                "UPDATE inbox SET done_ms = ?2 WHERE n = ?1 AND done_ms IS NULL",
                params![n, Timestamp::now().unix_millis()],
            );
        }
        Ok(out)
    }

    /// The headers of up to `limit` unfinished rows, lowest row number
    /// first, for the lane executor (#289 PR 3b): never a payload. None of
    /// them is in `exclude`; no `slow` row of a peer in `held_slow` and no
    /// `fast` row of a peer in `held_fast` comes back (the lane is the
    /// column [`super::inbox::lane_name`] wrote).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn pending_headers(
        &self,
        exclude: &std::collections::BTreeSet<i64>,
        held_slow: &std::collections::BTreeSet<String>,
        held_fast: &std::collections::BTreeSet<String>,
        limit: usize,
    ) -> Result<Vec<InboxHeader>, WireError> {
        use rusqlite::types::Value as Sql;
        // The excluded rows are skipped here, not in SQL (their number is
        // not bounded by anything the SQL could take as parameters): read
        // that many more.
        let want = limit.saturating_add(exclude.len());
        let sql = pending_headers_sql(held_slow.len(), held_fast.len());
        let mut args: Vec<Sql> = Vec::new();
        for (lane, held) in [("slow", held_slow), ("fast", held_fast)] {
            if held.is_empty() {
                continue;
            }
            args.push(Sql::Text(lane.to_owned()));
            args.extend(held.iter().map(|p| Sql::Text(p.clone())));
        }
        args.push(Sql::Integer(i64::try_from(want).unwrap_or(i64::MAX)));
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args), |r| {
                Ok(InboxHeader {
                    n: r.get(0)?,
                    envelope_id: r.get(1)?,
                    peer: r.get(2)?,
                    kind: r.get(3)?,
                    method: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .filter(|h| !exclude.contains(&h.n))
            .take(limit)
            .collect())
    }

    /// The unfinished row `n`, with its payload. `Ok(None)`: no such row,
    /// or it is finished. A row that does not parse is reported as the
    /// kind of its fault (never its content), as [`Self::pending_inbox`]
    /// does, and is NOT finished here: the caller sets it aside.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn inbox_row(&self, n: i64) -> Result<Option<Result<InboxRow, String>>, WireError> {
        Ok(self.inbox_rows(&[n])?.into_iter().next())
    }

    /// [`Self::inbox_row`] for several rows (the ones that exist and are
    /// unfinished, in row order).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn inbox_rows(&self, ns: &[i64]) -> Result<Vec<Result<InboxRow, String>>, WireError> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT n, envelope_id, peer, seq, kind, payload FROM inbox
             WHERE n = ?1 AND done_ms IS NULL",
        )?;
        let mut out = Vec::new();
        for n in ns {
            let found = stmt
                .query_row([n], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                })
                .optional()?;
            let Some((n, envelope_id, peer, seq, kind, payload)) = found else {
                continue;
            };
            out.push(match (peer.parse::<DeviceId>(), serde_json::from_str(&payload)) {
                (Ok(peer), Ok(body)) => Ok(InboxRow {
                    n,
                    envelope_id,
                    peer,
                    seq: u(seq),
                    kind,
                    body,
                }),
                (Err(_), _) => Err(format!(
                    "inbox row {n}: its sender is not a device ID"
                )),
                // Not serde's own text: it can quote the payload.
                (_, Err(e)) => Err(format!(
                    "inbox row {n} ({} bytes) does not parse ({:?} error at line {}, column {})",
                    payload.len(),
                    e.classify(),
                    e.line(),
                    e.column()
                )),
            });
        }
        Ok(out)
    }

    /// The payload was acted on.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn finish_inbox(&self, n: i64, now: Timestamp) -> Result<(), WireError> {
        self.lock().execute(
            "UPDATE inbox SET done_ms = ?2 WHERE n = ?1",
            params![n, now.unix_millis()],
        )?;
        Ok(())
    }

    /// Carry a peer's pairing bookkeeping over from its peer file, once:
    /// its outbound `seq` (so the next envelope continues after pairing's)
    /// and the seen rows and `seq` of its pairing envelopes (so a
    /// redelivered pairing envelope is a replay). `state` is the in-memory
    /// receiver state, updated and stored in the same transaction.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn import_peer(
        &self,
        state: &mut ReceiverState,
        peer: &DeviceId,
        last_seq_sent: u64,
        last_seq_received: u64,
        seen: &[SeenRow],
        now: Timestamp,
    ) -> Result<bool, WireError> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done: Option<String> = tx
            .query_row(
                "SELECT peer FROM imported WHERE peer = ?1",
                [peer.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if done.is_some() {
            return Ok(false);
        }
        let mut next = state.clone();
        let rows: Vec<SeenRow> = next.seen.rows().chain(seen.iter().cloned()).collect();
        next.seen = batonly_core::envelope::SeenSet::from_rows(
            rows,
            state.seen.horizon_ms(),
            state.seen.newest_ts_ms(),
        );
        if next.seq.highest(peer).is_none() {
            // Pairing uses a handful of envelopes; record them in order so
            // no gap opens.
            for s in 1..=last_seq_received.min(1000) {
                let _ = next.seq.record(peer, s, now);
            }
        }
        tx.execute(
            "INSERT INTO seq_out (peer, last_seq) VALUES (?1, ?2)
             ON CONFLICT(peer) DO UPDATE SET last_seq = max(last_seq, excluded.last_seq)",
            params![peer.as_str(), i(last_seq_sent)],
        )?;
        tx.execute(
            "INSERT INTO receiver (id, state) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state",
            [serde_json::to_string(&next)?],
        )?;
        tx.execute("INSERT INTO imported (peer) VALUES (?1)", [peer.as_str()])?;
        tx.commit()?;
        *state = next;
        Ok(true)
    }

    // ---- sending --------------------------------------------------------

    /// Seal a payload once: unless an envelope with `envelope_id` is already
    /// stored, reserve the next `seq` for `peer`, call `seal(seq)` and store
    /// the envelope, all in one transaction. Returns whether a new envelope
    /// was stored.
    ///
    /// # Errors
    ///
    /// SQLite, or `seal`'s error (nothing is stored then).
    pub fn seal_once<F>(
        &self,
        envelope_id: &str,
        peer: &DeviceId,
        kind: &str,
        now: Timestamp,
        seal: F,
    ) -> Result<bool, WireError>
    where
        F: FnOnce(u64) -> Result<serde_json::Value, String>,
    {
        self.seal_once_keeping(envelope_id, peer, kind, now, |seq| {
            seal(seq).map(|envelope| (envelope, None))
        })
    }

    /// [`seal_once`](Self::seal_once), where `seal` also returns the inner
    /// payload it sealed, kept with the row until it is pushed or given up
    /// so it can be sealed again ([`reseal`](Self::reseal)).
    ///
    /// # Errors
    ///
    /// SQLite, or `seal`'s error (nothing is stored then).
    pub fn seal_once_keeping<F>(
        &self,
        envelope_id: &str,
        peer: &DeviceId,
        kind: &str,
        now: Timestamp,
        seal: F,
    ) -> Result<bool, WireError>
    where
        F: FnOnce(u64) -> Result<(serde_json::Value, Option<serde_json::Value>), String>,
    {
        self.seal_once_drawn(envelope_id, peer, kind, now, false, seal)
    }

    /// [`seal_once_keeping`](Self::seal_once_keeping), with whether the row
    /// is `drawn` by its recipient ([`OutboxRow::drawn`]).
    ///
    /// # Errors
    ///
    /// SQLite, or `seal`'s error (nothing is stored then).
    pub fn seal_once_drawn<F>(
        &self,
        envelope_id: &str,
        peer: &DeviceId,
        kind: &str,
        now: Timestamp,
        drawn: bool,
        seal: F,
    ) -> Result<bool, WireError>
    where
        F: FnOnce(u64) -> Result<(serde_json::Value, Option<serde_json::Value>), String>,
    {
        self.seal_once_with(
            envelope_id,
            peer,
            kind,
            now,
            &SealWith {
                drawn,
                ..SealWith::default()
            },
            seal,
        )
    }

    /// [`seal_once_keeping`](Self::seal_once_keeping), with what else is
    /// written in the same transaction ([`SealWith`]). Returns whether a
    /// new envelope was stored: not when one with `envelope_id` is already
    /// stored, nor when `with.resolves` names a row whose stale-key refusal
    /// is already handled (or no such row).
    ///
    /// # Errors
    ///
    /// SQLite, or `seal`'s error (nothing is stored then).
    pub fn seal_once_with<F>(
        &self,
        envelope_id: &str,
        peer: &DeviceId,
        kind: &str,
        now: Timestamp,
        with: &SealWith<'_>,
        seal: F,
    ) -> Result<bool, WireError>
    where
        F: FnOnce(u64) -> Result<(serde_json::Value, Option<serde_json::Value>), String>,
    {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT envelope_id FROM outbox WHERE envelope_id = ?1",
                [envelope_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Ok(false);
        }
        if let Some((key, kid)) = with.unless_sent
            && sent_kid(&tx, key)?.as_deref() == Some(kid)
        {
            return Ok(false);
        }
        // A copy of an event (`copy_of`): not when a newer event of its
        // task was first sealed meanwhile.
        if with.newest_event
            && let Some(source) = with.copy_of
            && newer_than(&tx, source)? != Some(false)
        {
            return Ok(false);
        }
        if with.newest_event
            && let Some(refused) = with.resolves
            && newer_than(&tx, refused)? == Some(true)
        {
            tx.execute(
                "UPDATE outbox SET stale = ?2, payload = NULL WHERE envelope_id = ?1",
                params![refused, STALE_HANDLED],
            )?;
            tx.commit()?;
            return Ok(false);
        }
        // Once per refused envelope: the refusal is marked handled with the
        // new row, or nothing is written.
        if let Some(refused) = with.resolves
            && tx.execute(
                "UPDATE outbox SET stale = ?2, payload = NULL WHERE envelope_id = ?1
                   AND pushed_ms IS NOT NULL AND (stale IS NULL OR stale = ?3)",
                params![refused, STALE_HANDLED, STALE_WAITING],
            )? != 1
        {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO seq_out (peer, last_seq) VALUES (?1, 1)
             ON CONFLICT(peer) DO UPDATE SET last_seq = last_seq + 1",
            [peer.as_str()],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT last_seq FROM seq_out WHERE peer = ?1",
            [peer.as_str()],
            |r| r.get(0),
        )?;
        let (env, payload) = seal(u(seq)).map_err(WireError::Seal)?;
        let ends_ms = envelope_end_ms(&env);
        let task_id = (kind == "a2a.event")
            .then(|| payload.as_ref().and_then(event_task))
            .flatten();
        let payload = payload.map(|p| serde_json::to_string(&p)).transpose()?;
        let env = serde_json::to_string(&env)?;
        tx.execute(
            "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload, size, drawn, ends_ms, orig_seq, exempt, task_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                envelope_id,
                peer.as_str(),
                seq,
                kind,
                env,
                now.unix_millis(),
                payload,
                i64::try_from(env.len()).unwrap_or(i64::MAX),
                with.drawn.then_some(1_i64),
                ends_ms,
                with.orig_seq.map(i),
                with.exempt.then_some(1_i64),
                task_id
            ],
        )?;
        // The copied event's own stale-key refusal, now or later, is
        // handled by the copy: it goes once (its payload stays while it
        // waits for the relay).
        if let Some(source) = with.copy_of {
            tx.execute(
                "UPDATE outbox SET stale = ?2 WHERE envelope_id = ?1
                   AND (stale IS NULL OR stale = ?3)",
                params![source, STALE_HANDLED, STALE_WAITING],
            )?;
        }
        for (key, value) in with.meta {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Envelopes not yet confirmed by the relay, oldest first. A row that
    /// does not read or parse is logged and given up; the others are
    /// returned (pairing-NEW-1).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn pending_outbox(&self) -> Result<Vec<OutboxRow>, WireError> {
        type Raw = (
            String,
            String,
            i64,
            String,
            String,
            Option<i64>,
            Option<String>,
            Option<String>,
        );
        let conn = self.lock();
        let raw: Vec<(i64, Option<Raw>)> = {
            let mut stmt = conn.prepare(
                "SELECT rowid, envelope_id, peer, seq, kind, envelope, drawn, task_id,
                        CASE WHEN kind = 'a2a.event' THEN payload END FROM outbox
                 WHERE pushed_ms IS NULL ORDER BY created_ms, peer, seq",
            )?;
            stmt.query_map([], |r| {
                let fields = (|| -> Option<Raw> {
                    Some((
                        r.get(1).ok()?,
                        r.get(2).ok()?,
                        r.get(3).ok()?,
                        r.get(4).ok()?,
                        r.get(5).ok()?,
                        r.get(6).ok()?,
                        // Only for the log: a column that does not read never gives the row up.
                        r.get(7).unwrap_or(None),
                        r.get(8).unwrap_or(None),
                    ))
                })();
                Ok((r.get(0)?, fields))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut out = Vec::with_capacity(raw.len());
        for (rowid, fields) in raw {
            let row = fields.and_then(
                |(envelope_id, peer, seq, kind, env, drawn, task_id, payload)| {
                    Some(OutboxRow {
                        envelope_id,
                        peer,
                        seq: u(seq),
                        kind,
                        envelope: serde_json::from_str(&env).ok()?,
                        drawn: drawn.is_some_and(|d| d != 0),
                        task_id,
                        final_event: payload
                            .and_then(|p| serde_json::from_str::<serde_json::Value>(&p).ok())
                            .is_some_and(|p| event_is_final(&p)),
                    })
                },
            );
            if let Some(r) = row {
                out.push(r);
            } else {
                batonly_core::elog!(
                    "batonly-connector: warning: outbox row {rowid} does not read or parse; given up"
                );
                // Best effort: a row that stays is reported again and
                // skipped.
                let _ = conn.execute(
                    "UPDATE outbox SET pushed_ms = ?2, payload = NULL WHERE rowid = ?1",
                    params![rowid, Timestamp::now().unix_millis()],
                );
            }
        }
        Ok(out)
    }

    /// When the inbound envelope `envelope_id` was accepted, ms, if it is
    /// still in the inbox.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn inbox_received_ms(&self, n: i64) -> Result<Option<i64>, WireError> {
        Ok(self
            .lock()
            .query_row("SELECT received_ms FROM inbox WHERE n = ?1", [n], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Set `key` only if it exists (one statement: never creates it).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn set_meta_existing(&self, key: &str, value: &str) -> Result<(), WireError> {
        self.lock().execute(
            "UPDATE meta SET value = ?2 WHERE key = ?1",
            params![key, value],
        )?;
        Ok(())
    }

    /// When the inbox row with this envelope ID arrived (ms).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn received_ms(&self, envelope_id: &str) -> Result<Option<i64>, WireError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT received_ms FROM inbox WHERE envelope_id = ?1 ORDER BY n DESC LIMIT 1",
                [envelope_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The relay confirmed the push (or it was given up). The kept payload
    /// is cleared.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn mark_pushed(&self, envelope_id: &str, now: Timestamp) -> Result<(), WireError> {
        self.lock().execute(
            "UPDATE outbox SET pushed_ms = ?2, payload = NULL WHERE envelope_id = ?1",
            params![envelope_id, now.unix_millis()],
        )?;
        Ok(())
    }

    /// The relay took the envelope: like [`mark_pushed`](Self::mark_pushed),
    /// except that a payload of a type in [`KEPT_AFTER_PUSH`] is kept until
    /// the envelope's end ([`prune`](Self::prune)), so it can be sealed
    /// again if the recipient refuses it for a stale key (#446).
    ///
    /// # Errors
    ///
    /// SQLite.
    /// `paired`: its recipient is still paired here; otherwise nothing is
    /// kept (a peer forgotten meanwhile keeps nothing of B's).
    pub fn mark_taken(
        &self,
        envelope_id: &str,
        now: Timestamp,
        paired: bool,
    ) -> Result<(), WireError> {
        self.mark_taken_with(envelope_id, now, paired, &[])
    }

    /// [`mark_taken`](Self::mark_taken), with meta rows written in the same
    /// transaction (B's key change records that the relay took a notice
    /// together with the row being done: #279, P2-1).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn mark_taken_with(
        &self,
        envelope_id: &str,
        now: Timestamp,
        paired: bool,
        meta: &[(String, String)],
    ) -> Result<(), WireError> {
        let kept = KEPT_AFTER_PUSH
            .iter()
            .map(|k| format!("'{k}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if paired {
            tx.execute(
                &format!(
                    "UPDATE outbox SET pushed_ms = ?2,
                       payload = CASE WHEN kind IN ({kept}) AND ends_ms IS NOT NULL
                                      THEN payload ELSE NULL END
                     WHERE envelope_id = ?1"
                ),
                params![envelope_id, now.unix_millis()],
            )?;
        } else {
            tx.execute(
                "UPDATE outbox SET pushed_ms = ?2, payload = NULL WHERE envelope_id = ?1",
                params![envelope_id, now.unix_millis()],
            )?;
        }
        for (key, value) in meta {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The row `envelope_id`, once the relay took it (`None`: no such
    /// row, or still waiting).
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn sent_row(&self, envelope_id: &str) -> Result<Option<SentRow>, WireError> {
        type Raw = (
            String,
            String,
            i64,
            String,
            String,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
        );
        let raw: Option<Raw> = self
            .lock()
            .query_row(
                "SELECT envelope_id, peer, seq, kind, envelope, payload, drawn, ends_ms,
                        orig_seq, exempt, task_id
                 FROM outbox WHERE envelope_id = ?1 AND pushed_ms IS NOT NULL",
                [envelope_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            envelope_id,
            peer,
            seq,
            kind,
            env,
            payload,
            drawn,
            ends_ms,
            orig_seq,
            exempt,
            task_id,
        )) = raw
        else {
            return Ok(None);
        };
        Ok(Some(SentRow {
            envelope_id,
            peer,
            seq: u(seq),
            kind,
            envelope: serde_json::from_str(&env)?,
            payload: payload.map(|p| serde_json::from_str(&p)).transpose()?,
            drawn: drawn.is_some_and(|d| d != 0),
            ends_ms,
            orig_seq: orig_seq.map_or(u(seq), u),
            resealed: orig_seq.is_some(),
            exempt: exempt.is_some_and(|d| d != 0),
            task_id,
        }))
    }

    /// The recipient refused the row `envelope_id` for a stale key: it
    /// waits for the recipient's new key. Returns whether it waits: not
    /// when its refusal is already handled (or no row the relay took).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn mark_stale(&self, envelope_id: &str) -> Result<bool, WireError> {
        Ok(self.lock().execute(
            "UPDATE outbox SET stale = ?2
             WHERE envelope_id = ?1 AND pushed_ms IS NOT NULL
               AND (stale IS NULL OR stale = ?2)",
            params![envelope_id, STALE_WAITING],
        )? == 1)
    }

    /// The row's stale-key refusal is handled without a new envelope (its
    /// lifetime ended, it is not a type that is sealed again, ...). Returns
    /// whether it was not handled before.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn stale_handled(&self, envelope_id: &str) -> Result<bool, WireError> {
        Ok(self.lock().execute(
            "UPDATE outbox SET stale = ?2, payload = NULL
             WHERE envelope_id = ?1 AND pushed_ms IS NOT NULL
               AND (stale IS NULL OR stale = ?3)",
            params![envelope_id, STALE_HANDLED, STALE_WAITING],
        )? == 1)
    }

    /// The rows waiting for their recipient's new key ([`Self::mark_stale`]),
    /// `peer`'s only or everyone's, in each peer's `seq` order.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn stale_waiting(&self, peer: Option<&DeviceId>) -> Result<Vec<String>, WireError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT envelope_id FROM outbox
             WHERE stale = ?1 AND (?2 IS NULL OR peer = ?2) ORDER BY peer, seq",
        )?;
        let rows = stmt
            .query_map(params![STALE_WAITING, peer.map(DeviceId::as_str)], |r| {
                r.get(0)
            })?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    /// Whether an `a2a.event` of task `task` was first sealed to `peer`
    /// after `orig_seq` (not a row that seals a refused one again). A row,
    /// or a `task`, that names no task counts as the same task.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn newer_event(
        &self,
        peer: &str,
        orig_seq: u64,
        task: Option<&str>,
    ) -> Result<bool, WireError> {
        newer_event_in(&self.lock(), peer, orig_seq, task)
    }

    /// The latest event of task `task` to `peer`, if it was first sealed
    /// after `seq`: the row (the first one, or one sealing it again) of the
    /// task's highest first-sealed `seq` whose payload is kept;
    /// [`Latest::Gone`] when no such row keeps it (an older one is never
    /// taken for it).
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn latest_event_after(
        &self,
        peer: &str,
        task: &str,
        seq: u64,
    ) -> Result<Latest, WireError> {
        let conn = self.lock();
        let latest: Option<i64> = conn.query_row(
            "SELECT MAX(seq) FROM outbox
             WHERE peer = ?1 AND kind = 'a2a.event' AND orig_seq IS NULL AND task_id = ?2",
            params![peer, task],
            |r| r.get(0),
        )?;
        let Some(latest) = latest.filter(|l| u(*l) > seq) else {
            return Ok(Latest::None);
        };
        let row: Option<(String, String, Option<i64>)> = conn
            .query_row(
                "SELECT envelope_id, payload, ends_ms FROM outbox
                 WHERE peer = ?1 AND kind = 'a2a.event' AND COALESCE(orig_seq, seq) = ?2
                   AND payload IS NOT NULL
                 ORDER BY seq DESC LIMIT 1",
                params![peer, latest],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            Some((envelope_id, payload, Some(ends_ms))) => Latest::Kept(NewestEvent {
                envelope_id,
                payload: serde_json::from_str(&payload)?,
                ends_ms,
                orig_seq: u(latest),
            }),
            _ => Latest::Gone,
        })
    }

    /// The peers with payloads kept after the relay took their rows.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn kept_peers(&self) -> Result<Vec<String>, WireError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT peer FROM outbox WHERE pushed_ms IS NOT NULL AND payload IS NOT NULL",
        )?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    /// Clear the payloads kept for `peer`'s rows the relay took (it is
    /// forgotten).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn clear_kept(&self, peer: &DeviceId) -> Result<usize, WireError> {
        Ok(self.lock().execute(
            "UPDATE outbox SET payload = NULL
             WHERE peer = ?1 AND pushed_ms IS NOT NULL AND payload IS NOT NULL",
            [peer.as_str()],
        )?)
    }

    /// At an unpair (#597), synchronously, while the pairing lock is held and
    /// the unpaired peer can send nothing more: erase, in one transaction,
    /// the wire rows that belong to the tasks the unpair erased or cancelled
    /// and that exist at this instant. A row belongs to a task when it came
    /// from (or goes to) the **device the task came from** and carries the
    /// task's ID or one of its message IDs (a requester chooses its message
    /// IDs, so an ID means something only with the device). A handled inbox
    /// row is emptied and an outbox payload kept for the task is nulled, then
    /// the log is truncated. A row still being handled keeps its payload: it
    /// is emptied with the ordinary retention (about an hour after it is
    /// handled), like every row not linked to a requester copy. Nothing is
    /// noted or queued for later, so no later pass can meet another
    /// pairing's rows.
    ///
    /// # Errors
    ///
    /// SQLite; nothing is erased then (the rows go with the ordinary
    /// retention).
    pub fn erase_text_of_tasks(&self, tasks: &[crate::store::ErasedTask]) -> Result<(), WireError> {
        if tasks.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for t in tasks {
            let ids = serde_json::to_string(&t.message_ids)?;
            tx.execute(
                "UPDATE inbox SET payload = ''
                 WHERE peer = ?1 AND done_ms IS NOT NULL AND payload <> '' AND (
                     CASE WHEN json_valid(payload)
                          THEN json_extract(payload, '$.rpc.params.message.messageId') END
                        IN (SELECT value FROM json_each(?2))
                  OR CASE WHEN json_valid(payload)
                          THEN json_extract(payload, '$.rpc.params.message.taskId') END = ?3
                  OR CASE WHEN json_valid(payload)
                          THEN json_extract(payload, '$.rpc.params.id') END = ?3)",
                params![t.device, ids, t.task_id],
            )?;
            // Event payloads carry the task's ID in the row; a response (to a
            // SendMessage, a GetTask, a CancelTask or a ListTasks) can carry
            // the task and its messages and artifacts, and names it in its
            // result (`task`, the task itself, a message of it, or a page of
            // `tasks`). The whole payload goes when it contains the task,
            // also a page that lists other tasks of the same requester: it
            // is that requester's own answer, and the requester is gone.
            tx.execute(
                "UPDATE outbox SET payload = NULL
                 WHERE peer = ?1 AND payload IS NOT NULL AND (
                     task_id = ?2
                  OR (kind = 'a2a.response' AND json_valid(payload) AND (
                         json_extract(payload, '$.body.rpc.result.task.id') = ?2
                      OR json_extract(payload, '$.body.rpc.result.id') = ?2
                      OR json_extract(payload, '$.body.rpc.result.message.taskId') = ?2
                      OR EXISTS (SELECT 1 FROM json_each(payload, '$.body.rpc.result.tasks')
                                 WHERE json_extract(value, '$.id') = ?2)))
                  OR (kind = 'a2a.event' AND json_valid(payload) AND EXISTS (
                         SELECT 1 FROM json_each(payload, '$.body.event')
                         WHERE json_extract(value, '$.taskId') = ?2
                            OR (key = 'task' AND json_extract(value, '$.id') = ?2))))",
                params![t.device, t.task_id],
            )?;
        }
        tx.commit()?;
        self.truncate_owing(&conn);
        Ok(())
    }

    /// Truncate the log; one that could not be is owed, in the store too, so
    /// a restart keeps trying (#597).
    fn truncate_owing(&self, conn: &Connection) {
        let done = crate::store::checkpoint_truncate_logged(conn, "wire store");
        let was_owed = self
            .checkpoint_owed
            .swap(!done, std::sync::atomic::Ordering::SeqCst);
        if was_owed == done {
            persist_truncate_owed(conn, !done);
        }
    }

    /// Truncate the log once more, as the last step of a peer's cleanup: the
    /// cleanups that came after the erase (the unpushed payloads dropped, the
    /// kept payloads cleared) left their pages in it (#597).
    pub fn truncate_log(&self) {
        let conn = self.lock();
        self.truncate_owing(&conn);
    }

    /// Whether a log truncation after [`erase_text_of_tasks`](Self::erase_text_of_tasks)
    /// is still owed.
    #[must_use]
    pub fn checkpoint_is_owed(&self) -> bool {
        self.checkpoint_owed
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The inner payload kept with a row not pushed yet (`None`: pushed,
    /// given up, sealed before payloads were kept, or no such row).
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt payload.
    pub fn outbox_payload(
        &self,
        envelope_id: &str,
    ) -> Result<Option<serde_json::Value>, WireError> {
        let p: Option<Option<String>> = self
            .lock()
            .query_row(
                "SELECT payload FROM outbox WHERE envelope_id = ?1 AND pushed_ms IS NULL",
                [envelope_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match p.flatten() {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    /// Replace the envelope of a row not pushed yet with `envelope`, the
    /// same payload sealed again (a fresh `ts`; the same envelope `id` and
    /// `seq`, and the row's place in the queue). Returns whether the row was
    /// still waiting.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn reseal(
        &self,
        envelope_id: &str,
        envelope: &serde_json::Value,
    ) -> Result<bool, WireError> {
        let env = serde_json::to_string(envelope)?;
        Ok(self.lock().execute(
            "UPDATE outbox SET envelope = ?2, size = ?3 WHERE envelope_id = ?1 AND pushed_ms IS NULL",
            params![envelope_id, env, i64::try_from(env.len()).unwrap_or(i64::MAX)],
        )? == 1)
    }

    /// How many envelopes to `peer` are not pushed yet, and their size in
    /// bytes.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn pending_for(&self, peer: &DeviceId) -> Result<(usize, u64), WireError> {
        let (n, bytes): (i64, i64) = self.lock().query_row(
            "SELECT COUNT(*), COALESCE(SUM(COALESCE(size, length(envelope))), 0) FROM outbox
             WHERE peer = ?1 AND pushed_ms IS NULL",
            [peer.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((
            usize::try_from(n).unwrap_or(0),
            u64::try_from(bytes).unwrap_or(0),
        ))
    }

    /// Give up on every envelope to `peer` not pushed yet (it is no longer
    /// paired: the relay would refuse them forever). Returns how many.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn drop_unpushed(&self, peer: &DeviceId, now: Timestamp) -> Result<usize, WireError> {
        Ok(self.lock().execute(
            "UPDATE outbox SET pushed_ms = ?2, payload = NULL WHERE peer = ?1 AND pushed_ms IS NULL",
            params![peer.as_str(), now.unix_millis()],
        )?)
    }

    /// [`drop_unpushed`](Self::drop_unpushed), except the envelope `keep`
    /// (the `pair.remove` of an unpairing by B's user).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn drop_unpushed_except(
        &self,
        peer: &DeviceId,
        now: Timestamp,
        keep: &str,
    ) -> Result<usize, WireError> {
        Ok(self.lock().execute(
            "UPDATE outbox SET pushed_ms = ?2, payload = NULL
             WHERE peer = ?1 AND pushed_ms IS NULL AND envelope_id <> ?3",
            params![peer.as_str(), now.unix_millis(), keep],
        )?)
    }

    /// B's own key change, step 8 (#279): `peer`'s sequence numbers start at
    /// 1 again under the new device ID (A tracks a sender by its device ID).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn reset_seq_out(&self, peer: &DeviceId) -> Result<(), WireError> {
        self.lock()
            .execute("DELETE FROM seq_out WHERE peer = ?1", [peer.as_str()])?;
        Ok(())
    }

    /// Whether the envelope `envelope_id` is in the outbox and not pushed
    /// (or given up) yet.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn is_pending(&self, envelope_id: &str) -> Result<bool, WireError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT 1 FROM outbox WHERE envelope_id = ?1 AND pushed_ms IS NULL",
                [envelope_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Where the outbox row `envelope_id` stands, in one read: `None`, no
    /// such row; `Some(false)`, still waiting to be pushed; `Some(true)`,
    /// done (taken or given up).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn push_state(&self, envelope_id: &str) -> Result<Option<bool>, WireError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT pushed_ms IS NOT NULL FROM outbox WHERE envelope_id = ?1",
                [envelope_id],
                |r| r.get::<_, bool>(0),
            )
            .optional()?)
    }

    /// Whether the envelope `envelope_id` was sealed into the outbox
    /// (pushed, given up or waiting).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn is_sealed(&self, envelope_id: &str) -> Result<bool, WireError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT 1 FROM outbox WHERE envelope_id = ?1",
                [envelope_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The payload types of every envelope sealed to `peer`, oldest first
    /// (for tests and diagnostics).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn sent_kinds(&self, peer: &DeviceId) -> Result<Vec<String>, WireError> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT kind FROM outbox WHERE peer = ?1 ORDER BY created_ms, seq")?;
        let rows = stmt
            .query_map([peer.as_str()], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    /// Every envelope sealed to `peer` with its payload type, oldest first
    /// (for tests and diagnostics).
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn sent_envelopes(
        &self,
        peer: &DeviceId,
    ) -> Result<Vec<(String, serde_json::Value)>, WireError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT kind, envelope FROM outbox WHERE peer = ?1 ORDER BY created_ms, seq",
        )?;
        let rows = stmt
            .query_map([peer.as_str()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(k, e)| Ok((k, serde_json::from_str(&e)?)))
            .collect()
    }

    /// Delete pushed envelopes, finished inbox rows and commands past their
    /// retention, and clear finished inbox rows' payloads after
    /// [`KEEP_INBOX_PAYLOAD_MS`].
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn prune(&self, now: Timestamp) -> Result<(), WireError> {
        let now = now.unix_millis();
        let conn = self.lock();
        if self
            .checkpoint_owed
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.truncate_owing(&conn);
        }
        let mut changed = 0;
        changed += conn.execute(
            "DELETE FROM outbox WHERE pushed_ms IS NOT NULL AND pushed_ms < ?1",
            [now.saturating_sub(KEEP_PUSHED_MS)],
        )?;
        // A payload kept after the push goes at its envelope's end (#446).
        changed += conn.execute(
            "UPDATE outbox SET payload = NULL
             WHERE pushed_ms IS NOT NULL AND payload IS NOT NULL
               AND (ends_ms IS NULL OR ends_ms < ?1)",
            [now],
        )?;
        changed += conn.execute(
            "DELETE FROM inbox WHERE done_ms IS NOT NULL AND done_ms < ?1",
            [now.saturating_sub(KEEP_INBOX_ROW_MS)],
        )?;
        changed += conn.execute(
            "UPDATE inbox SET payload = '' WHERE done_ms IS NOT NULL AND done_ms < ?1
               AND payload <> ''",
            [now.saturating_sub(KEEP_INBOX_PAYLOAD_MS)],
        )?;
        // A command carries text too (its body).
        changed += conn.execute(
            "DELETE FROM commands WHERE done_ms IS NOT NULL AND done_ms < ?1",
            [now.saturating_sub(KEEP_DONE_MS)],
        )?;
        // The log still holds the text of what was just emptied or deleted
        // (#597, S-1).
        if changed > 0 {
            self.truncate_owing(&conn);
        }
        Ok(())
    }

    // ---- commands -------------------------------------------------------

    /// Queue a command for the daemon. Returns its number.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn enqueue_command(
        &self,
        body: &serde_json::Value,
        now: Timestamp,
    ) -> Result<i64, WireError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO commands (body, created_ms) VALUES (?1, ?2)",
            params![serde_json::to_string(body)?, now.unix_millis()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// The highest command number there is (0 when there is none).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn last_command_n(&self) -> Result<i64, WireError> {
        Ok(self
            .lock()
            .query_row("SELECT COALESCE(MAX(n), 0) FROM commands", [], |r| r.get(0))?)
    }

    /// When command `n` was queued (ms), if its row exists.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn command_created_ms(&self, n: i64) -> Result<Option<i64>, WireError> {
        Ok(self
            .lock()
            .query_row("SELECT created_ms FROM commands WHERE n = ?1", [n], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Commands not yet run, oldest first.
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn pending_commands(&self) -> Result<Vec<CommandRow>, WireError> {
        self.pending_commands_limited(usize::MAX)
    }

    /// Whether a command numbered above `n` whose `op` starts with
    /// `prefix` exists, finished or not (the control socket's pause
    /// shortcut, #387).
    ///
    /// # Errors
    ///
    /// SQLite, or a row whose body is not JSON.
    pub fn command_with_op_prefix_after(&self, n: i64, prefix: &str) -> Result<bool, WireError> {
        let len = i64::try_from(prefix.len()).unwrap_or(i64::MAX);
        Ok(self.lock().query_row(
            "SELECT EXISTS (SELECT 1 FROM commands WHERE n > ?1 \
             AND substr(json_extract(body, '$.op'), 1, ?3) = ?2)",
            params![n, prefix, len],
            |r| r.get(0),
        )?)
    }

    /// The first `limit` commands not yet run, oldest first.
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn pending_commands_limited(&self, limit: usize) -> Result<Vec<CommandRow>, WireError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT n, body, created_ms FROM commands WHERE done_ms IS NULL ORDER BY n LIMIT ?1",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map([limit], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(n, b, created_ms)| {
                Ok(CommandRow {
                    n,
                    body: serde_json::from_str(&b)?,
                    created_ms,
                })
            })
            .collect()
    }

    /// Record a command's result.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn finish_command(
        &self,
        n: i64,
        result: &serde_json::Value,
        now: Timestamp,
    ) -> Result<(), WireError> {
        self.lock().execute(
            "UPDATE commands SET result = ?2, done_ms = ?3 WHERE n = ?1",
            params![n, serde_json::to_string(result)?, now.unix_millis()],
        )?;
        Ok(())
    }

    /// Finish command `n` only if it is still unfinished (the row is not
    /// overwritten): `true` when this call finished it. For `superseded`,
    /// which must never replace a result a command already wrote.
    ///
    /// # Errors
    ///
    /// SQLite or a result that does not serialize.
    pub fn finish_command_if_pending(
        &self,
        n: i64,
        result: &serde_json::Value,
        now: Timestamp,
    ) -> Result<bool, WireError> {
        let changed = self.lock().execute(
            "UPDATE commands SET result = ?2, done_ms = ?3 WHERE n = ?1 AND done_ms IS NULL",
            params![n, serde_json::to_string(result)?, now.unix_millis()],
        )?;
        Ok(changed > 0)
    }

    /// Finish every command not yet run whose `op` is exactly `op`, with
    /// `result`, without running it: how many. For a read-only command whose
    /// waiter is gone by the time the connector starts (B5I-03).
    ///
    /// # Errors
    ///
    /// SQLite or a result that does not serialize.
    pub fn finish_pending_op(
        &self,
        op: &str,
        result: &serde_json::Value,
        now: Timestamp,
    ) -> Result<usize, WireError> {
        Ok(self.lock().execute(
            "UPDATE commands SET result = ?2, done_ms = ?3 \
             WHERE done_ms IS NULL AND json_extract(body, '$.op') = ?1",
            params![op, serde_json::to_string(result)?, now.unix_millis()],
        )?)
    }

    /// Whether command `n` is stored and not finished.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn command_pending(&self, n: i64) -> Result<bool, WireError> {
        let r: Option<i64> = self
            .lock()
            .query_row(
                "SELECT 1 FROM commands WHERE n = ?1 AND done_ms IS NULL",
                [n],
                |r| r.get(0),
            )
            .optional()?;
        Ok(r.is_some())
    }

    /// A command's result, once it ran.
    ///
    /// # Errors
    ///
    /// SQLite or a corrupt row.
    pub fn command_result(&self, n: i64) -> Result<Option<serde_json::Value>, WireError> {
        let r: Option<Option<String>> = self
            .lock()
            .query_row("SELECT result FROM commands WHERE n = ?1", [n], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(match r.flatten() {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    // ---- meta -----------------------------------------------------------

    /// A meta value.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn meta(&self, key: &str) -> Result<Option<String>, WireError> {
        Ok(self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Set a meta value.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), WireError> {
        self.lock().execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Set several meta values in one transaction: all or none.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn set_meta_many(&self, rows: &[(String, String)]) -> Result<(), WireError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for (k, v) in rows {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![k, v],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Delete a meta value.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn delete_meta(&self, key: &str) -> Result<(), WireError> {
        self.lock()
            .execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Delete a meta value only while it is still `value` (one statement,
    /// so a value written since is kept). Returns whether it was deleted.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn delete_meta_if(&self, key: &str, value: &str) -> Result<bool, WireError> {
        let n = self.lock().execute(
            "DELETE FROM meta WHERE key = ?1 AND value = ?2",
            params![key, value],
        )?;
        Ok(n > 0)
    }

    /// Delete the meta values under `prefix` whose value, a time in ms, is
    /// at or before `now_ms` (or is not a number). Returns how many.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn delete_meta_lapsed(&self, prefix: &str, now_ms: i64) -> Result<usize, WireError> {
        let lapsed: Vec<String> = self
            .meta_prefixed(prefix)?
            .into_iter()
            .filter(|(_, v)| v.parse::<i64>().map_or(true, |t| t <= now_ms))
            .map(|(k, _)| k)
            .collect();
        let conn = self.lock();
        for k in &lapsed {
            conn.execute("DELETE FROM meta WHERE key = ?1", [k])?;
        }
        Ok(lapsed.len())
    }

    /// Every meta value whose key starts with `prefix`.
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn meta_prefixed(&self, prefix: &str) -> Result<Vec<(String, String)>, WireError> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT key, value FROM meta WHERE substr(key, 1, ?2) = ?1 ORDER BY key")?;
        let rows = stmt
            .query_map(
                params![prefix, i64::try_from(prefix.len()).unwrap_or(i64::MAX)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Increment and return a counter kept in meta (starts at 1).
    ///
    /// # Errors
    ///
    /// SQLite.
    pub fn next_counter(&self, key: &str) -> Result<u64, WireError> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cur: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        let next = cur.and_then(|c| c.parse::<u64>().ok()).unwrap_or(0) + 1;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, next.to_string()],
        )?;
        tx.commit()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Audit CN-10: an inbox row that does not parse is set aside; the rows
    /// around it are still handed out.
    #[test]
    fn an_inbox_row_that_does_not_parse_is_set_aside() {
        let w = WireStore::open_in_memory().unwrap();
        let peer = batonly_core::crypto::DeviceKey::from_seed(&[3; 32]).device_id();
        for (id, sender, payload) in [
            ("e1", peer.as_str(), "{\"a\": 1}"),
            ("e2", peer.as_str(), "{\"a\": "),
            ("e3", "not a device", "{}"),
            ("e4", peer.as_str(), "{\"a\": 4}"),
        ] {
            w.lock()
                .execute(
                    "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms)
                     VALUES (?1, ?2, 1, 'peer.ping', ?3, 0)",
                    params![id, sender, payload],
                )
                .unwrap();
        }
        let ids = |w: &WireStore| {
            w.pending_inbox()
                .unwrap()
                .into_iter()
                .map(|r| r.envelope_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&w), ["e1", "e4"]);
        let aside: Vec<String> = {
            let conn = w.lock();
            let mut stmt = conn
                .prepare("SELECT envelope_id FROM inbox WHERE done_ms IS NOT NULL ORDER BY n")
                .unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(aside, ["e2", "e3"]);
        assert_eq!(ids(&w), ["e1", "e4"]);
    }

    /// Audit CN-09: a finished inbox row's payload is cleared after an
    /// hour and the row deleted after a day; a row not acted on yet is
    /// kept whole.
    #[test]
    fn finished_inbox_rows_are_emptied_then_pruned() {
        let w = WireStore::open_in_memory().unwrap();
        let t = Timestamp::from_unix_seconds;
        for (id, done) in [("old", Some(0)), ("recent", Some(3_000)), ("open", None)] {
            w.lock()
                .execute(
                    "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
                     VALUES (?1, 'p', 1, 'a2a.request', '{\"big\": 1}', 0, ?2)",
                    params![id, done.map(|s: i64| s * 1000)],
                )
                .unwrap();
        }
        let rows = |w: &WireStore| -> Vec<(String, String)> {
            let conn = w.lock();
            let mut stmt = conn
                .prepare("SELECT envelope_id, payload FROM inbox ORDER BY n")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let full = "{\"big\": 1}".to_owned();
        w.prune(t(3_601)).unwrap();
        assert_eq!(
            rows(&w),
            [
                ("old".into(), String::new()),
                ("recent".into(), full.clone()),
                ("open".into(), full.clone())
            ]
        );
        assert_eq!(w.received_ms("old").unwrap(), Some(0));
        w.prune(t(86_401)).unwrap();
        assert_eq!(
            rows(&w),
            [("recent".into(), String::new()), ("open".into(), full)]
        );
    }

    /// A request body of message `id` (and, if given, the task it continues).
    fn request(id: &str, task: Option<&str>) -> String {
        let mut m = json!({"messageId": id});
        if let Some(t) = task {
            m["taskId"] = json!(t);
        }
        json!({"rpc": {"method": "SendMessage", "params": {"message": m, "pad": "TEXT"}}})
            .to_string()
    }

    fn insert_inbox(w: &WireStore, env: &str, peer: &DeviceId, payload: &str, done: Option<i64>) {
        w.lock()
            .execute(
                "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
                 VALUES (?1, ?2, 1, 'a2a.request', ?3, 0, ?4)",
                params![env, peer.as_str(), payload, done],
            )
            .unwrap();
    }

    fn payload_of(w: &WireStore, env: &str) -> String {
        w.lock()
            .query_row(
                "SELECT payload FROM inbox WHERE envelope_id = ?1",
                [env],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn raw_holds(dir: &std::path::Path, needle: &str) -> bool {
        ["", "-wal", "-shm"]
            .iter()
            .map(|e| std::fs::read(dir.join(format!("wire.sqlite{e}"))).unwrap_or_default())
            .any(|b| b.windows(needle.len()).any(|x| x == needle.as_bytes()))
    }

    fn erased(device: &DeviceId, task: &str, messages: &[&str]) -> crate::store::ErasedTask {
        crate::store::ErasedTask {
            device: device.as_str().to_owned(),
            task_id: task.to_owned(),
            message_ids: messages.iter().map(|m| (*m).to_owned()).collect(),
        }
    }

    fn device_n(n: u8) -> DeviceId {
        batonly_core::types::b64u_encode([n; 32])
            .parse::<DeviceId>()
            .unwrap()
    }

    /// #597: what an unpair erased from the task store is erased from the wire
    /// store by the exact rows found for those tasks (by the device and the
    /// task's IDs), in the file and in the log, and a row of the same device
    /// that belongs to another task (another pairing) is not touched, by the
    /// erase or by its retry. The two requesters' text is told apart by its
    /// own marker.
    #[test]
    fn an_erase_covers_only_the_rows_found_for_the_erased_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let w = WireStore::open(&dir.path().join("wire.sqlite")).unwrap();
        let device = device_n(5);
        let body =
            |id: &str, task: Option<&str>, mark: &str| request(id, task).replace("TEXT", mark);
        insert_inbox(&w, "e1", &device, &body("m1", None, "MARK-R1-A"), Some(1));
        insert_inbox(
            &w,
            "e2",
            &device,
            &body("m1b", Some("t1"), "MARK-R1-B"),
            Some(1),
        );
        insert_inbox(
            &w,
            "e3",
            &device,
            &json!({"rpc": {"method": "GetTask", "params": {"id": "t1", "pad": "MARK-R1-C"}}})
                .to_string(),
            Some(1),
        );
        // The same device paired again (R2): its own rows.
        insert_inbox(&w, "e4", &device, &body("m2", None, "MARK-R2-A"), Some(2));
        insert_inbox(
            &w,
            "e5",
            &device,
            &body("m2b", Some("t2"), "MARK-R2-B"),
            Some(2),
        );
        for m in ["MARK-R1-A", "MARK-R1-B", "MARK-R1-C", "MARK-R2-A"] {
            assert!(raw_holds(dir.path(), m), "{m}: the test reads the log too");
        }
        w.erase_text_of_tasks(&[erased(&device, "t1", &["m1", "m1b"])])
            .unwrap();
        for e in ["e1", "e2", "e3"] {
            assert_eq!(payload_of(&w, e), "", "{e} is R1's");
        }
        for e in ["e4", "e5"] {
            assert!(payload_of(&w, e).contains("MARK-R2"), "{e} is R2's");
        }
        for m in ["MARK-R1-A", "MARK-R1-B", "MARK-R1-C"] {
            assert!(
                !raw_holds(dir.path(), m),
                "{m}: R1's text is gone from every file"
            );
        }
        for m in ["MARK-R2-A", "MARK-R2-B"] {
            assert!(raw_holds(dir.path(), m), "{m}: R2's text stays");
        }
    }

    /// #597: a row still being handled at the unpair keeps its payload (it
    /// is not erased later by anything but the ordinary retention); R2, the
    /// same device paired again with the same message ID, is never matched:
    /// the unpair looked rows up once and kept nothing. About an hour after
    /// each row is handled, `prune` empties it.
    #[test]
    fn a_row_still_being_handled_keeps_its_payload_and_ages_out_with_the_ordinary_retention() {
        let w = WireStore::open_in_memory().unwrap();
        let device = device_n(6);
        insert_inbox(
            &w,
            "r1",
            &device,
            &request("m", None).replace("TEXT", "MARK-R1"),
            None,
        );
        w.erase_text_of_tasks(&[erased(&device, "t1", &["m"])])
            .unwrap();
        assert!(
            payload_of(&w, "r1").contains("MARK-R1"),
            "being handled: kept"
        );
        // R2 pairs, same message ID, handled; R1's row is handled too.
        insert_inbox(
            &w,
            "r2",
            &device,
            &request("m", None).replace("TEXT", "MARK-R2"),
            Some(3_599_000),
        );
        w.lock_for_tests()
            .execute(
                "UPDATE inbox SET done_ms = 1000 WHERE envelope_id = 'r1'",
                [],
            )
            .unwrap();
        w.prune(Timestamp::from_unix_seconds(3_700)).unwrap();
        assert_eq!(payload_of(&w, "r1"), "", "aged out");
        assert!(
            payload_of(&w, "r2").contains("MARK-R2"),
            "R2's is its own hour"
        );
    }

    /// #597 (review B-1): two devices paired at once that use the same
    /// message ID: only the ended requester's device's rows go, inbox and
    /// outbox.
    #[test]
    fn two_devices_with_the_same_message_id_are_told_apart_by_the_device() {
        let w = WireStore::open_in_memory().unwrap();
        let (a, b) = (device_n(1), device_n(2));
        insert_inbox(
            &w,
            "ea",
            &a,
            &request("m", None).replace("TEXT", "MARK-A"),
            Some(1),
        );
        insert_inbox(
            &w,
            "eb",
            &b,
            &request("m", None).replace("TEXT", "MARK-B"),
            Some(1),
        );
        for (id, peer) in [("oa", &a), ("ob", &b)] {
            w.lock()
                .execute(
                    "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload, task_id)
                     VALUES (?1, ?2, 1, 'a2a.event', '{}', 0, 'KEPT', 'same-task')",
                    params![id, peer.as_str()],
                )
                .unwrap();
        }
        w.erase_text_of_tasks(&[erased(&a, "same-task", &["m"])])
            .unwrap();
        assert_eq!(payload_of(&w, "ea"), "");
        assert!(payload_of(&w, "eb").contains("MARK-B"));
        let out = |id: &str| -> Option<String> {
            w.lock()
                .query_row(
                    "SELECT payload FROM outbox WHERE envelope_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(out("oa"), None);
        assert_eq!(out("ob").as_deref(), Some("KEPT"));
    }

    /// #597 (review S-11): the pairing is checked inside the inbound commit,
    /// under the store's lock; an envelope of a peer that was unpaired
    /// meanwhile is not stored, and nothing of it is committed.
    #[test]
    fn an_inbound_envelope_of_a_peer_unpaired_meanwhile_is_not_stored() {
        use batonly_core::crypto::KeyId;
        use batonly_core::envelope::{Header, Opened, Payload};
        let w = WireStore::open_in_memory().unwrap();
        let from = device_n(4);
        let opened = Opened {
            header: Header {
                v: 1,
                id: crate::ids::new_id().parse().unwrap(),
                from: from.clone(),
                to: device_n(5),
                ts: 1_800_000_000_000,
                ttl: 600,
                alg: "x".into(),
                rkid: KeyId::of(&[1; 32]),
                epk: "e".into(),
                nonce: "n".into(),
            },
            payload: Payload::new(
                1,
                "a2a.request",
                serde_json::from_str(&request("m", None)).unwrap(),
            ),
            via_pairing: false,
        };
        let mut state = ReceiverState::default();
        let t = Timestamp::from_unix_millis(1);
        // Unpaired by the time of the commit: refused, no row.
        assert_eq!(
            w.commit_inbound_if(&state, &opened, t, &|| false).unwrap(),
            None
        );
        let rows: i64 = w
            .lock()
            .query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        // Still paired: stored.
        state = ReceiverState::default();
        assert!(
            w.commit_inbound_if(&state, &opened, t, &|| true)
                .unwrap()
                .is_some()
        );
        assert!(payload_of(&w, opened.header.id.as_str()).contains("TEXT"));
    }

    /// #597 (review B-4): a pushed `a2a.response` that carries the task (its
    /// row has no task ID) is erased with the task, in the file and in the
    /// log, whether it is the answer to a `SendMessage`, a `GetTask` or a
    /// `ListTasks` page (the page goes whole, with the requester's other
    /// tasks it lists); another device's response for the same task ID, a
    /// page without the task, and the same device's response for another
    /// task stay.
    #[test]
    fn a_task_bearing_response_of_the_erased_task_is_erased_too() {
        let dir = tempfile::tempdir().unwrap();
        let w = WireStore::open(&dir.path().join("wire.sqlite")).unwrap();
        let (a, b) = (device_n(1), device_n(2));
        let resp = |result: serde_json::Value| {
            json!({"body": {"rpc": {"jsonrpc": "2.0", "id": 1, "result": result}}}).to_string()
        };
        for (id, peer, payload) in [
            (
                "send",
                &a,
                resp(json!({"task": {"id": "t1", "pad": "MARK-SEND"}})),
            ),
            ("get", &a, resp(json!({"id": "t1", "pad": "MARK-GET"}))),
            (
                "list",
                &a,
                resp(json!({"tasks": [
                    {"id": "t2", "pad": "MARK-LIST-OTHER"}, {"id": "t1", "pad": "MARK-LIST"}
                ]})),
            ),
            (
                "other-task",
                &a,
                resp(json!({"id": "t2", "pad": "MARK-T2"})),
            ),
            (
                "list-without",
                &a,
                resp(json!({"tasks": [{"id": "t2", "pad": "MARK-LW"}]})),
            ),
            ("other-peer", &b, resp(json!({"id": "t1", "pad": "MARK-B"}))),
            (
                "other-peer-list",
                &b,
                resp(json!({"tasks": [{"id": "t1", "pad": "MARK-BL"}]})),
            ),
        ] {
            w.lock_for_tests()
                .execute(
                    "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload)
                     VALUES (?1, ?2, 1, 'a2a.response', '{}', 0, ?3)",
                    params![id, peer.as_str(), payload],
                )
                .unwrap();
        }
        w.erase_text_of_tasks(&[erased(&a, "t1", &[])]).unwrap();
        for m in ["MARK-SEND", "MARK-GET", "MARK-LIST"] {
            assert!(!raw_holds(dir.path(), m), "{m} is gone from every file");
        }
        // The page lists another task of the same requester too: it goes
        // with the page (fail closed).
        assert!(!raw_holds(dir.path(), "MARK-LIST-OTHER"));
        for m in ["MARK-T2", "MARK-LW", "MARK-B", "MARK-BL"] {
            assert!(raw_holds(dir.path(), m), "{m} stays");
        }
    }

    /// #597 (review S-15): an `a2a.event` row with no task ID (written before
    /// events carried it) that names the erased task is erased with it, in the
    /// file and the log, whatever event shape names it; another device's event
    /// for the same task ID and the same device's event for another task stay.
    #[test]
    fn a_legacy_event_row_naming_the_erased_task_is_erased_too() {
        let dir = tempfile::tempdir().unwrap();
        let w = WireStore::open(&dir.path().join("wire.sqlite")).unwrap();
        let (a, b) = (device_n(1), device_n(2));
        let ev = |event: serde_json::Value| json!({"body": {"event": event}}).to_string();
        for (id, peer, payload) in [
            (
                "status",
                &a,
                ev(json!({"statusUpdate": {"taskId": "t1", "pad": "MARK-STATUS"}})),
            ),
            (
                "artifact",
                &a,
                ev(json!({"artifactUpdate": {"taskId": "t1", "pad": "MARK-ART"}})),
            ),
            (
                "task",
                &a,
                ev(json!({"task": {"id": "t1", "pad": "MARK-TASK"}})),
            ),
            (
                "other-task",
                &a,
                ev(json!({"statusUpdate": {"taskId": "t2", "pad": "MARK-T2"}})),
            ),
            (
                "other-peer",
                &b,
                ev(json!({"statusUpdate": {"taskId": "t1", "pad": "MARK-B"}})),
            ),
        ] {
            w.lock_for_tests()
                .execute(
                    "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload)
                     VALUES (?1, ?2, 1, 'a2a.event', '{}', 0, ?3)",
                    params![id, peer.as_str(), payload],
                )
                .unwrap();
        }
        w.erase_text_of_tasks(&[erased(&a, "t1", &[])]).unwrap();
        for m in ["MARK-STATUS", "MARK-ART", "MARK-TASK"] {
            assert!(!raw_holds(dir.path(), m), "{m} is gone from every file");
        }
        for m in ["MARK-T2", "MARK-B"] {
            assert!(raw_holds(dir.path(), m), "{m} stays");
        }
    }

    /// #597 (review S-15): the last step of a peer's cleanup truncates the log:
    /// payloads dropped after the erase (`drop_unpushed`) leave their pages in
    /// it otherwise.
    #[test]
    fn the_final_cleanup_step_truncates_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let w = WireStore::open(&dir.path().join("wire.sqlite")).unwrap();
        let a = device_n(1);
        w.lock_for_tests()
            .execute(
                "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload)
                 VALUES ('pending', ?1, 1, 'a2a.event', '{}', 0, 'MARK-PENDING')",
                [a.as_str()],
            )
            .unwrap();
        assert!(raw_holds(dir.path(), "MARK-PENDING"));
        w.drop_unpushed(&a, Timestamp::from_unix_seconds(1))
            .unwrap();
        w.truncate_log();
        assert!(!raw_holds(dir.path(), "MARK-PENDING"));
    }

    /// #597: outbox payloads kept for the erased tasks go; others stay.
    #[test]
    fn an_erase_empties_the_outbox_payloads_kept_for_the_erased_tasks_only() {
        let w = WireStore::open_in_memory().unwrap();
        let device = device_n(3);
        for (id, task) in [("o1", "t1"), ("o2", "t2")] {
            w.lock()
                .execute(
                    "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload, task_id)
                     VALUES (?1, ?2, 1, 'a2a.event', '{}', 0, 'TEXT', ?3)",
                    params![id, device.as_str(), task],
                )
                .unwrap();
        }
        w.erase_text_of_tasks(&[erased(&device, "t1", &[])])
            .unwrap();
        let p = |id: &str| -> Option<String> {
            w.lock()
                .query_row(
                    "SELECT payload FROM outbox WHERE envelope_id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(p("o1"), None);
        assert_eq!(p("o2").as_deref(), Some("TEXT"));
    }

    /// #597 (review S-1): a housekeeping pass that only deleted expired
    /// commands truncates the log too.
    #[test]
    fn deleting_only_expired_commands_leaves_no_text_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        let w = WireStore::open(&path).unwrap();
        w.lock()
            .execute(
                "INSERT INTO commands (body, created_ms, done_ms) VALUES ('MARKER-cmd-6b1f', 0, 1000)",
                [],
            )
            .unwrap();
        let raw = || {
            ["", "-wal", "-shm"]
                .iter()
                .map(|e| {
                    std::fs::read(dir.path().join(format!("wire.sqlite{e}"))).unwrap_or_default()
                })
                .any(|b| b.windows(15).any(|x| x == b"MARKER-cmd-6b1f"))
        };
        assert!(raw());
        w.prune(Timestamp::from_unix_seconds(8 * 86_400)).unwrap();
        assert!(!raw());
    }

    /// #597 (review S-3): a truncation that could not be done when the store
    /// opened is owed in the store, so a later start knows, and the
    /// housekeeping finishes it once the log is free.
    #[test]
    fn a_truncation_that_could_not_be_done_at_open_is_owed_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        let first = WireStore::open(&path).unwrap();
        first
            .lock()
            .execute(
                "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms)
                 VALUES ('a', 'p', 1, 'k', 'x', 0)",
                [],
            )
            .unwrap();
        // A reader holds the log.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get(0))
            .unwrap();
        first
            .lock()
            .execute("UPDATE inbox SET payload = 'yy'", [])
            .unwrap();
        let second = WireStore::open(&path).unwrap();
        assert!(second.checkpoint_is_owed());
        drop(second);
        let third = WireStore::open(&path).unwrap();
        assert!(third.checkpoint_is_owed(), "owed again after a restart");
        assert_eq!(
            third.meta("wal_truncate_owed").unwrap().as_deref(),
            Some("1")
        );
        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        third.prune(Timestamp::from_unix_seconds(5)).unwrap();
        assert!(!third.checkpoint_is_owed());
        assert_eq!(third.meta("wal_truncate_owed").unwrap(), None);
    }

    /// #597 S-1: the housekeeping that empties handled payloads truncates
    /// the log, so the text is not left in it.
    #[test]
    fn the_housekeeping_leaves_no_emptied_text_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        let w = WireStore::open(&path).unwrap();
        w.lock()
            .execute(
                "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
                 VALUES ('a', 'p', 1, 'a2a.request', 'MARKER-hour-b7c1', 0, 1000)",
                [],
            )
            .unwrap();
        let raw = || {
            ["", "-wal", "-shm"]
                .iter()
                .map(|e| {
                    std::fs::read(dir.path().join(format!("wire.sqlite{e}"))).unwrap_or_default()
                })
                .any(|b| b.windows(16).any(|x| x == b"MARKER-hour-b7c1"))
        };
        assert!(raw());
        w.prune(Timestamp::from_unix_seconds(3_700)).unwrap();
        assert!(!raw());
    }

    /// #289 PR 3b: step 6 adds the lane and method columns to a store at
    /// step 5 and fills them for the rows not finished; finished rows are
    /// left alone, and a second open changes nothing.
    #[test]
    fn step_six_gives_the_unfinished_rows_of_an_older_store_their_lane() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            for sql in &MIGRATIONS[..5] {
                c.execute_batch(sql).unwrap();
            }
            c.pragma_update(None, "user_version", 5).unwrap();
            let peer = batonly_core::crypto::DeviceKey::from_seed(&[3; 32]).device_id();
            let rows: [(&str, &str, &str, Option<i64>); 7] = [
                (
                    "e1",
                    "a2a.request",
                    r#"{"rpc":{"method":"CancelTask"}}"#,
                    None,
                ),
                (
                    "e2",
                    "a2a.request",
                    r#"{"rpc":{"method":"SendMessage"}}"#,
                    None,
                ),
                (
                    "e3",
                    "a2a.request",
                    r#"{"rpc":{"method":"GetTask"}}"#,
                    Some(5),
                ),
                ("e4", "peer.ping", "{}", None),
                ("e5", "pair.remove", "{}", None),
                ("e6", "a2a.request", "{", None),
                ("e7", "a2a.request", r#"{"nothing":1}"#, None),
            ];
            for (id, kind, payload, done) in rows {
                c.execute(
                    "INSERT INTO inbox (envelope_id, peer, seq, kind, payload, received_ms, done_ms)
                     VALUES (?1, ?2, 1, ?3, ?4, 0, ?5)",
                    params![id, peer.as_str(), kind, payload, done],
                )
                .unwrap();
            }
        }
        let read = |w: &WireStore| -> Vec<(String, Option<String>, Option<String>)> {
            let conn = w.lock();
            let mut stmt = conn
                .prepare("SELECT envelope_id, lane, method FROM inbox ORDER BY n")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let some = |s: &str| Some(s.to_owned());
        let w = WireStore::open(&path).unwrap();
        let want = vec![
            ("e1".to_owned(), some("fast"), some("CancelTask")),
            ("e2".to_owned(), some("slow"), some("SendMessage")),
            // Finished: left as it was.
            ("e3".to_owned(), None, None),
            ("e4".to_owned(), some("fast"), None),
            ("e5".to_owned(), some("slow"), None),
            // Does not parse, or has no method: slow, no method.
            ("e6".to_owned(), some("slow"), None),
            ("e7".to_owned(), some("slow"), None),
        ];
        assert_eq!(read(&w), want);
        let version: i64 = w
            .lock()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        drop(w);
        // Opened again: nothing changes.
        assert_eq!(read(&WireStore::open(&path).unwrap()), want);
        // The rows are readable by the executor's query, in row order.
        let (no_n, none) = (
            std::collections::BTreeSet::<i64>::new(),
            std::collections::BTreeSet::<String>::new(),
        );
        let w = WireStore::open(&path).unwrap();
        let heads = w.pending_headers(&no_n, &none, &none, 100).unwrap();
        assert_eq!(
            heads
                .iter()
                .map(|h| h.envelope_id.as_str())
                .collect::<Vec<_>>(),
            ["e1", "e2", "e4", "e5", "e6", "e7"]
        );
        // An older build (one step fewer) refuses the new store before it
        // writes anything: its check is `user_version > its own version`.
        drop(w);
        let c = Connection::open(&path).unwrap();
        let v: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        let older_build = i64::try_from(MIGRATIONS.len() - 1).unwrap();
        assert!(
            v > older_build,
            "{v} is newer than the previous build's {older_build}"
        );
        let said = WireError::TooNew(v).to_string();
        assert!(said.contains("update Batonly on this computer"), "{said}");
    }

    /// The header read walks only the unfinished rows, by index, with and
    /// without held peers (a scan of every finished row kept for a day,
    /// each pass, under the store's one lock, is what the index is for).
    #[test]
    fn the_backfill_runs_in_the_step_that_adds_the_lane_columns() {
        assert_eq!(MIGRATIONS[LANES_STEP], SCHEMA_V6);
        assert!(SCHEMA_V6.contains("ADD COLUMN lane"));
    }

    #[test]
    fn set_meta_existing_never_creates() {
        let w = WireStore::open_in_memory().unwrap();
        w.set_meta_existing("k", "1").unwrap();
        assert_eq!(w.meta("k").unwrap(), None);
        w.set_meta("k", "1").unwrap();
        w.set_meta_existing("k", "2").unwrap();
        assert_eq!(w.meta("k").unwrap().as_deref(), Some("2"));
    }

    #[test]
    fn the_header_read_uses_the_index_of_unfinished_rows() {
        let w = WireStore::open_in_memory().unwrap();
        for (held_slow, held_fast) in [(0, 0), (3, 0), (0, 2), (4, 4)] {
            let sql = pending_headers_sql(held_slow, held_fast);
            let args =
                held_slow + held_fast + usize::from(held_slow > 0) + usize::from(held_fast > 0) + 1;
            let conn = w.lock();
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let plan: Vec<String> = stmt
                .query_map(
                    rusqlite::params_from_iter(std::iter::repeat_n("x", args)),
                    |r| r.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            let plan = plan.join(" | ");
            assert!(
                plan.contains("USING INDEX inbox_unfinished"),
                "{held_slow}/{held_fast}: {plan}"
            );
            assert!(!plan.contains("TEMP B-TREE"), "{plan}");
        }
    }

    #[test]
    fn the_schema_check_reads_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        assert!(WireStore::check_schema(&path).is_err(), "no store");
        assert!(!path.exists(), "not created");
        drop(WireStore::open(&path).unwrap());
        WireStore::check_schema(&path).unwrap();
        for (v, newer) in [(SCHEMA_VERSION + 1, true), (SCHEMA_VERSION - 1, false)] {
            let c = Connection::open(&path).unwrap();
            c.pragma_update(None, "user_version", v).unwrap();
            drop(c);
            match WireStore::check_schema(&path) {
                Err(WireError::TooNew(x)) if newer => assert_eq!(x, v),
                Err(WireError::TooOld(x)) if !newer => assert_eq!(x, v),
                other => panic!("{v}: {other:?}"),
            }
            let c = Connection::open(&path).unwrap();
            let now: i64 = c
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(now, v, "unchanged");
        }
    }

    /// #278: a newer build's store is refused before anything writes to
    /// it (not even the switch to WAL); an older one is migrated step by
    /// step, never just stamped.
    #[test]
    fn a_newer_store_is_left_untouched_and_an_older_one_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE future (x INTEGER);").unwrap();
            c.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        match WireStore::open(&path) {
            Err(WireError::TooNew(v)) => assert_eq!(v, SCHEMA_VERSION + 1),
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "the file changed");
        assert!(
            !dir.path().join("wire.sqlite-wal").exists(),
            "switched to WAL"
        );

        // A store from before versioning: version 0, some tables already.
        let old = dir.path().join("old.sqlite");
        {
            let c = Connection::open(&old).unwrap();
            c.execute_batch(
                "CREATE TABLE receiver (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL);",
            )
            .unwrap();
        }
        drop(WireStore::open(&old).unwrap());
        WireStore::check_schema(&old).unwrap();
        let c = Connection::open(&old).unwrap();
        let tables: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN \
                 ('receiver','seq_out','outbox','inbox','imported','commands','meta')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 7, "every step-1 table exists");
    }

    fn dev(n: u8) -> DeviceId {
        batonly_core::crypto::DeviceKey::from_seed(&[n; 32]).device_id()
    }

    /// #446: the relay's `ok` keeps the payload of a type that is sealed
    /// again after a stale-key refusal, until the envelope's end; other
    /// types', and a given-up row's, are cleared. A refusal waits, and is
    /// handled once, with the new row in one transaction; meta values go
    /// with a row, and not without it.
    #[test]
    #[allow(clippy::assert_is_empty)]
    fn a_taken_row_keeps_its_payload_for_a_stale_key_refusal() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::from_unix_millis(1_000_000);
        let p = dev(3);
        let env = |ttl: i64| json!({"h": {"ts": 1_000_000, "ttl": ttl, "rkid": "k1"}});
        let kept = json!({"v": 1, "seq": 1, "type": "a2a.response", "body": {}});
        for (id, kind) in [
            ("r", "a2a.response"),
            ("e", "a2a.event"),
            ("c", "card.update"),
            ("g", "a2a.response"),
        ] {
            assert!(
                w.seal_once_keeping(id, &p, kind, now, |_| Ok((env(3600), Some(kept.clone()))))
                    .unwrap()
            );
        }
        // Not taken yet: nothing to refuse.
        assert_eq!(w.sent_row("r").unwrap(), None);
        assert!(!w.mark_stale("r").unwrap());
        for id in ["r", "e", "c"] {
            w.mark_taken(id, now, true).unwrap();
        }
        w.mark_pushed("g", now).unwrap();
        let r = w.sent_row("r").unwrap().unwrap();
        assert_eq!(r.payload, Some(kept.clone()));
        assert_eq!(r.ends_ms, Some(1_000_000 + 3_600_000));
        assert_eq!(
            (r.seq, r.kind.as_str(), r.drawn),
            (1, "a2a.response", false)
        );
        assert_eq!(w.sent_row("c").unwrap().unwrap().payload, None, "not kept");
        assert_eq!(w.sent_row("g").unwrap().unwrap().payload, None, "given up");
        assert!(
            w.newer_event(p.as_str(), 1, Some("t")).unwrap(),
            "no task: the same"
        );
        assert!(!w.newer_event(p.as_str(), 2, None).unwrap());

        // Refused: it waits (also when refused again).
        assert!(w.mark_stale("r").unwrap());
        assert!(w.mark_stale("r").unwrap());
        assert_eq!(w.stale_waiting(Some(&p)).unwrap(), ["r"]);
        assert!(w.stale_waiting(Some(&dev(4))).unwrap().is_empty());
        // Sealed again: the new row, its meta and the refusal's end go
        // together, once.
        let meta = [("k".to_owned(), "v".to_owned())];
        let with = SealWith {
            drawn: true,
            meta: &meta,
            resolves: Some("r"),
            orig_seq: Some(1),
            ..SealWith::default()
        };
        assert!(
            w.seal_once_with("r2", &p, "a2a.response", now, &with, |s| {
                assert_eq!(s, 5);
                Ok((env(60), None))
            })
            .unwrap()
        );
        assert_eq!(w.meta("k").unwrap().as_deref(), Some("v"));
        assert!(w.stale_waiting(None).unwrap().is_empty());
        assert_eq!(
            w.sent_row("r").unwrap().unwrap().payload,
            None,
            "no longer needed"
        );
        assert!(w.pending_outbox().unwrap()[0].drawn);
        assert!(
            !w.seal_once_with("r3", &p, "a2a.response", now, &with, |_| panic!("twice"))
                .unwrap()
        );
        assert!(!w.mark_stale("r").unwrap());
        assert!(!w.stale_handled("r").unwrap());
        // Handled without a new row: once too.
        assert!(w.mark_stale("e").unwrap());
        assert!(w.stale_handled("e").unwrap());
        assert!(!w.stale_handled("e").unwrap());
        // A seal that fails writes no meta.
        let meta2 = [("k2".to_owned(), "v".to_owned())];
        let with2 = SealWith {
            meta: &meta2,
            ..SealWith::default()
        };
        assert!(
            w.seal_once_with(
                "x",
                &p,
                "identity.update",
                now,
                &with2,
                |_| Err("no".into())
            )
            .is_err()
        );
        assert_eq!(w.meta("k2").unwrap(), None);
    }

    #[test]
    fn sealing_is_once_per_id_and_seq_counts_up() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::now();
        let p = dev(1);
        let mut seqs = Vec::new();
        assert!(
            w.seal_once("a", &p, "a2a.event", now, |s| {
                seqs.push(s);
                Ok(json!({"n": 1}))
            })
            .unwrap()
        );
        // Handed over again: not sealed again.
        assert!(
            !w.seal_once("a", &p, "a2a.event", now, |_| panic!("resealed"))
                .unwrap()
        );
        assert!(
            w.seal_once("b", &p, "a2a.event", now, |s| {
                seqs.push(s);
                Ok(json!({"n": 2}))
            })
            .unwrap()
        );
        assert_eq!(seqs, [1, 2]);
        assert_eq!(w.pending_outbox().unwrap().len(), 2);
        w.mark_pushed("a", now).unwrap();
        let left = w.pending_outbox().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].envelope_id, "b");
        // A failed seal stores nothing and uses no seq.
        assert!(
            w.seal_once("c", &p, "x", now, |_| Err("no".into()))
                .is_err()
        );
        assert!(w.seal_once("d", &p, "x", now, |s| Ok(json!(s))).unwrap());
        let last = w.pending_outbox().unwrap();
        assert_eq!(last.last().unwrap().seq, 3);
    }

    /// #572: a row says whether its recipient drew it; one sealed without
    /// saying is not drawn.
    #[test]
    fn a_row_says_whether_it_was_drawn() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::now();
        let p = dev(3);
        let env = |_| Ok((json!({"h": {"ts": 1}}), None));
        assert!(
            w.seal_once_drawn("a", &p, "peer.pong", now, true, env)
                .unwrap()
        );
        assert!(
            w.seal_once_drawn("b", &p, "a2a.event", now, false, env)
                .unwrap()
        );
        assert!(
            w.seal_once("c", &p, "grant.issue", now, |_| Ok(json!({})))
                .unwrap()
        );
        let drawn: Vec<bool> = w
            .pending_outbox()
            .unwrap()
            .iter()
            .map(|r| r.drawn)
            .collect();
        assert_eq!(drawn, [true, false, false]);
    }

    /// pairing-NEW-1: a waiting row keeps its payload, can be sealed
    /// again in place (same key, `seq` and place in the queue), and the
    /// payload is cleared once the row is pushed or given up.
    #[test]
    fn a_waiting_row_keeps_its_payload_until_pushed_and_can_be_sealed_again() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::now();
        let p = dev(3);
        let kept = |n: u64| json!({"v": 1, "seq": n, "type": "a2a.event", "body": {}});
        for id in ["a", "b", "c"] {
            assert!(
                w.seal_once_keeping(id, &p, "a2a.event", now, |s| Ok((
                    json!({"h": {"ts": 1}}),
                    Some(kept(s))
                )))
                .unwrap()
            );
        }
        assert_eq!(w.outbox_payload("a").unwrap(), Some(kept(1)));
        let one = r#"{"h":{"ts":1}}"#.len() as u64;
        assert_eq!(w.pending_for(&p).unwrap(), (3, 3 * one));
        assert!(w.reseal("a", &json!({"h": {"ts": 22}})).unwrap());
        assert_eq!(
            w.pending_for(&p).unwrap(),
            (3, 3 * one + 1),
            "its size follows"
        );
        let rows = w.pending_outbox().unwrap();
        let ids: Vec<_> = rows.iter().map(|r| r.envelope_id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"], "its place in the queue is kept");
        assert_eq!(rows[0].seq, 1);
        assert_eq!(rows[0].envelope, json!({"h": {"ts": 22}}));
        // Handed over again under its ID: still not sealed twice.
        assert!(
            !w.seal_once("a", &p, "a2a.event", now, |_| panic!("sealed twice"))
                .unwrap()
        );
        w.mark_pushed("a", now).unwrap();
        assert_eq!(w.outbox_payload("a").unwrap(), None, "cleared once pushed");
        assert!(
            !w.reseal("a", &json!({})).unwrap(),
            "a pushed row is not sealed again"
        );
        assert!(w.is_sealed("a").unwrap() && !w.is_pending("a").unwrap());
        assert!(w.is_pending("b").unwrap());
        assert!(!w.is_sealed("nope").unwrap());
        assert_eq!(w.drop_unpushed_except(&p, now, "c").unwrap(), 1);
        assert!(!w.is_pending("b").unwrap() && w.is_pending("c").unwrap());
        assert_eq!(w.drop_unpushed(&p, now).unwrap(), 1);
        assert_eq!(
            w.outbox_payload("b").unwrap(),
            None,
            "cleared once given up"
        );
        assert_eq!(w.pending_for(&p).unwrap(), (0, 0));
        let still_kept: i64 = w
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE payload IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(still_kept, 0);
        // A row sealed without a payload (before payloads were kept) has none.
        w.seal_once("d", &p, "a2a.event", now, |s| Ok(json!(s)))
            .unwrap();
        assert_eq!(w.outbox_payload("d").unwrap(), None);
    }

    /// pairing-NEW-1: a row that does not parse is given up and the others
    /// are still read.
    #[test]
    fn a_row_that_does_not_parse_is_given_up_and_the_others_are_read() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::now();
        let p = dev(4);
        w.seal_once("a", &p, "x", now, |s| Ok(json!(s))).unwrap();
        w.seal_once("b", &p, "x", now, |s| Ok(json!(s))).unwrap();
        w.lock()
            .execute(
                "UPDATE outbox SET envelope = 'not json' WHERE envelope_id = 'a'",
                [],
            )
            .unwrap();
        let rows = w.pending_outbox().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].envelope_id, "b");
        assert_eq!(w.pending_for(&p).unwrap().0, 1, "given up, not read again");
        assert_eq!(w.received_ms("none").unwrap(), None);
    }

    /// A store from before payloads were kept gets the column; its waiting
    /// rows stay, with no payload.
    #[test]
    fn a_store_from_before_payloads_were_kept_is_migrated_with_its_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(SCHEMA_V1).unwrap();
            c.pragma_update(None, "user_version", 1).unwrap();
            c.execute(
                "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms)
                 VALUES ('old', ?1, 1, 'a2a.event', '{}', 1)",
                [dev(9).as_str()],
            )
            .unwrap();
        }
        let w = WireStore::open(&path).unwrap();
        let rows = w.pending_outbox().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(w.outbox_payload("old").unwrap(), None);
        // No size kept: its envelope's length counts.
        assert_eq!(w.pending_for(&dev(9)).unwrap(), (1, 2));
        WireStore::check_schema(&path).unwrap();
    }

    /// #446: a payload kept after the push goes at its envelope's end, or
    /// with its peer.
    #[test]
    fn a_kept_payload_goes_at_its_end_or_with_its_peer() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::from_unix_millis(1_000_000);
        let p = dev(3);
        let env = |ttl: i64| json!({"h": {"ts": 1_000_000, "ttl": ttl, "rkid": "k1"}});
        let kept = json!({"v": 1, "seq": 1, "type": "a2a.event", "body": {}});
        assert!(
            w.seal_once_keeping("k", &p, "a2a.event", now, |_| Ok((
                env(3600),
                Some(kept.clone())
            )))
            .unwrap()
        );
        w.mark_taken("k", now, true).unwrap();
        w.prune(Timestamp::from_unix_millis(1_000_000 + 3_600_000))
            .unwrap();
        assert!(w.sent_row("k").unwrap().unwrap().payload.is_some());
        w.prune(Timestamp::from_unix_millis(1_000_000 + 3_600_001))
            .unwrap();
        assert_eq!(w.sent_row("k").unwrap().unwrap().payload, None);
        assert!(
            w.seal_once_keeping("m", &p, "a2a.event", now, |_| Ok((
                env(3600),
                Some(kept.clone())
            )))
            .unwrap()
        );
        w.mark_taken("m", now, true).unwrap();
        assert_eq!(w.clear_kept(&p).unwrap(), 1);
        assert_eq!(w.sent_row("m").unwrap().unwrap().payload, None);
    }

    /// #446 (F5): an announcement is not queued when the record already
    /// names its key, read in the same transaction; a row that seals a
    /// refused one again names the first `seq`.
    #[test]
    fn an_announcement_is_queued_once_per_key() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::from_unix_millis(1_000_000);
        let p = dev(3);
        let env = |ttl: i64| json!({"h": {"ts": 1_000_000, "ttl": ttl, "rkid": "k1"}});
        assert!(
            w.seal_once_keeping("r", &p, "a2a.response", now, |_| Ok((
                env(3600),
                Some(json!({}))
            )))
            .unwrap()
        );
        w.mark_taken("r", now, true).unwrap();
        assert!(w.mark_stale("r").unwrap());
        let with = SealWith {
            resolves: Some("r"),
            orig_seq: Some(1),
            ..SealWith::default()
        };
        assert!(
            w.seal_once_with("r2", &p, "a2a.response", now, &with, |_| Ok((
                env(60),
                None
            )))
            .unwrap()
        );
        w.set_meta("sent", r#"{"kid": "k1", "at_ms": 1}"#).unwrap();
        let once = |kid| SealWith {
            unless_sent: Some(("sent", kid)),
            ..SealWith::default()
        };
        assert!(
            !w.seal_once_with("y", &p, "identity.update", now, &once("k1"), |_| panic!(
                "sent"
            ))
            .unwrap()
        );
        assert!(
            w.seal_once_with("y", &p, "identity.update", now, &once("k2"), |_| Ok((
                env(60),
                None
            )))
            .unwrap()
        );
        // The row sealing a refused one again names the first `seq`, and is
        // not a later first row of its kind.
        let r2 = {
            w.mark_taken("r2", now, true).unwrap();
            w.sent_row("r2").unwrap().unwrap()
        };
        assert_eq!((r2.orig_seq, r2.resealed, r2.exempt), (1, true, false));
    }

    /// #446: rows from before step 5 (no end, no payload kept) migrate and
    /// read as first rows of their payload; one taken after the upgrade
    /// keeps no payload (its end is unknown), and nor does a row whose
    /// peer is no longer paired.
    #[test]
    #[allow(clippy::assert_is_empty)]
    fn rows_from_before_step_5_keep_no_payload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            for step in &MIGRATIONS[..4] {
                c.execute_batch(step).unwrap();
            }
            c.pragma_update(None, "user_version", 4).unwrap();
            c.execute(
                "INSERT INTO outbox (envelope_id, peer, seq, kind, envelope, created_ms, payload)
                 VALUES ('old', ?1, 7, 'a2a.response', '{}', 1, '{\"v\": 1}')",
                [dev(9).as_str()],
            )
            .unwrap();
        }
        let w = WireStore::open(&path).unwrap();
        WireStore::check_schema(&path).unwrap();
        let now = Timestamp::now();
        w.mark_taken("old", now, true).unwrap();
        let row = w.sent_row("old").unwrap().unwrap();
        assert_eq!((row.payload, row.ends_ms), (None, None));
        assert_eq!((row.orig_seq, row.resealed, row.exempt), (7, false, false));
        assert!(!w.newer_event(dev(9).as_str(), 0, None).unwrap());
        // A peer no longer paired keeps nothing, whatever the type.
        let env = json!({"h": {"ts": 1, "ttl": 3600}});
        let kept = json!({"v": 1});
        assert!(
            w.seal_once_keeping("new", &dev(9), "a2a.response", now, |_| Ok((
                env.clone(),
                Some(kept.clone())
            )))
            .unwrap()
        );
        w.mark_taken("new", now, false).unwrap();
        assert_eq!(w.sent_row("new").unwrap().unwrap().payload, None);
        assert!(w.kept_peers().unwrap().is_empty());
    }

    #[test]
    fn import_continues_the_pairing_seq_once() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::now();
        let p = dev(2);
        let mut st = ReceiverState::default();
        assert!(w.import_peer(&mut st, &p, 2, 3, &[], now).unwrap());
        assert!(!w.import_peer(&mut st, &p, 9, 9, &[], now).unwrap());
        assert_eq!(st.seq.highest(&p), Some(3));
        assert_eq!(st.seq.gaps(&p).len(), 0);
        w.seal_once("e", &p, "grant.issue", now, |s| Ok(json!(s)))
            .unwrap();
        assert_eq!(w.pending_outbox().unwrap()[0].seq, 3);
        assert_eq!(w.receiver().unwrap(), st);
    }

    #[test]
    fn lapsed_meta_is_pruned_and_used_rows_deleted() {
        let w = WireStore::open_in_memory().unwrap();
        w.set_meta("cancel_pending/p/a", "100").unwrap();
        w.set_meta("cancel_pending/p/b", "300").unwrap();
        w.set_meta("cancel_pending/p/c", "junk").unwrap();
        w.set_meta("other", "1").unwrap();
        assert_eq!(w.delete_meta_lapsed("cancel_pending/", 200).unwrap(), 2);
        let left: Vec<String> = w
            .meta_prefixed("cancel_pending/")
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(left, ["cancel_pending/p/b"]);
        assert_eq!(w.meta("other").unwrap().as_deref(), Some("1"));
        w.delete_meta("cancel_pending/p/b").unwrap();
        assert_eq!(w.meta_prefixed("cancel_pending/").unwrap().len(), 0);
    }

    #[test]
    fn commands_round_trip() {
        let w = WireStore::open_in_memory().unwrap();
        let now = Timestamp::now();
        let n = w.enqueue_command(&json!({"op": "x"}), now).unwrap();
        assert_eq!(w.pending_commands().unwrap()[0].n, n);
        assert_eq!(w.command_result(n).unwrap(), None);
        w.finish_command(n, &json!({"ok": true}), now).unwrap();
        assert_eq!(w.pending_commands().unwrap().len(), 0);
        assert_eq!(w.command_result(n).unwrap(), Some(json!({"ok": true})));
        assert_eq!(w.next_counter("c").unwrap(), 1);
        assert_eq!(w.next_counter("c").unwrap(), 2);
    }
}

#[cfg(test)]
#[path = "wire_final_event_tests.rs"]
mod final_event_tests;
