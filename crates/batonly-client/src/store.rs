//! A's durable local state (#15): what A's app and CLI must remember across
//! restarts, in one SQLite file.
//!
//! - **Tasks**: every [`TaskView`], so the inbox survives a restart and A can
//!   reconcile non-terminal tasks on start (`task-lifecycle.md § Reconciliation
//!   on A's side`). A terminal task is never replaced by a non-terminal view.
//! - **Sequence numbers out**: the per-pair `seq` counter, reserved and
//!   persisted *before* an envelope is sent (`envelope.md § Inner payload`).
//! - **Outbox**: each sealed envelope until the relay confirms the push; after a
//!   disconnect it is re-pushed with the same `id`, `seq` and bytes
//!   (`envelope.md § Delivery semantics`). Only one that waited longer than
//!   the relay accepts is sealed again, under the same `id` and `seq` with a
//!   new `ts` and the same expiry, from the note kept beside it
//!   ([`OUTBOX_NOTE`], [`Store::outbox_reseal`]).
//! - **Receiving** ([`Store::receive`]): in one transaction, the sender's `seq`
//!   (with gaps remembered so a late envelope can fill one), the task's event
//!   order, and the task's new view (`envelope.md § Receiving`, step 11, and
//!   `§ Ordering`).
//! - **Relay cursor**: where the last `fetch` stopped.
//!
//! Sealing, opening and the replay seen-set are the envelope layer's (#11);
//! this store only keeps A's own bookkeeping.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// The shared open helper ([`batonly_core::sqlite_open`]), for the
/// deadline a caller shares between opens ([`Store::open_by`]).
pub use batonly_core::sqlite_open;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::model::TaskView;

/// The schema this build writes. 2 (#386): `tasks.context_id`, indexed.
/// A store at an older version this build can bring up is migrated when
/// opened ([`migrate`]); one it can't is refused.
const SCHEMA_VERSION: i64 = 2;
/// The oldest store version [`migrate`] brings up to [`SCHEMA_VERSION`].
const MIGRATES_FROM: i64 = 1;
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tasks (
  local_id    TEXT PRIMARY KEY,
  version     INTEGER NOT NULL,
  terminal    INTEGER NOT NULL,
  created_at  TEXT NOT NULL,
  last_event_seq INTEGER,
  view        TEXT NOT NULL,
  context_id  TEXT
);
CREATE TABLE IF NOT EXISTS seq_out (
  peer     TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS seq_in (
  peer     TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gaps (
  peer      TEXT NOT NULL,
  seq       INTEGER NOT NULL,
  opened_ms INTEGER NOT NULL,
  PRIMARY KEY (peer, seq)
);
CREATE TABLE IF NOT EXISTS outbox (
  envelope_id TEXT PRIMARY KEY,
  peer        TEXT NOT NULL,
  seq         INTEGER NOT NULL,
  bytes       BLOB NOT NULL,
  local_id    TEXT,
  created_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tasks_by_context ON tasks (context_id);
";

/// The indexes [`SCHEMA`] makes (any other is someone else's).
const INDEXES: [&str; 1] = ["tasks_by_context"];

/// How long opening the store waits for another process holding it: long
/// enough for a migration of a large history ([`migrate`]).
#[cfg(not(test))]
const MIGRATION_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
/// In tests, short by default (tests of a store held by a migration wait
/// it out); a test of many openers at once sets a CI-safe wait
/// ([`tests::with_migration_wait`]).
#[cfg(test)]
const MIGRATION_WAIT: std::time::Duration = std::time::Duration::from_millis(300);
#[cfg(test)]
thread_local! {
    static TEST_MIGRATION_WAIT: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

fn migration_wait() -> std::time::Duration {
    #[cfg(test)]
    if let Some(w) = TEST_MIGRATION_WAIT.with(std::cell::Cell::get) {
        return w;
    }
    MIGRATION_WAIT
}

/// SQLite says another connection holds the database.
fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(f.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

/// Whether the store on `conn` is at a version [`migrate`] brings up: a
/// process that holds it then is most likely doing that.
fn migrating(conn: &Connection) -> bool {
    conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
        .is_ok_and(|v| (MIGRATES_FROM..SCHEMA_VERSION).contains(&v))
}

/// Bring the store from version `from` (at least [`MIGRATES_FROM`]) up to
/// what [`SCHEMA`] expects, inside the caller's transaction (the version
/// stamp follows in the same one, so a crash leaves the old version whole).
fn migrate(tx: &Transaction<'_>, from: i64) -> rusqlite::Result<()> {
    if from < 2 {
        // 2 (#386): each task's conversation as a column, so the tasks of
        // one conversation are found by index, without reading every view.
        // Filled from the views; a row whose view isn't JSON keeps NULL
        // (it is skipped on read anyway).
        tx.execute_batch(
            "ALTER TABLE tasks ADD COLUMN context_id TEXT;
             UPDATE tasks SET context_id = json_extract(view, '$.context_id')
               WHERE json_valid(view);",
        )?;
    }
    Ok(())
}

/// At most this many missing `seq` values are remembered per jump and per
/// peer (the most recent ones). When [`SeqOutcome::Gap`] reports more `missing` than this,
/// the older ones will never be reported by [`Store::give_up_gaps`]: the
/// caller should reconcile open tasks right away.
pub const MAX_GAP_ENTRIES: u64 = 1024;

/// A store failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("stored task is unreadable: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Schema(String),
    /// The store file can't be used by this build: written by another
    /// schema version, or not a readable SQLite database. It is refused,
    /// never moved aside or emptied (#278); the message says what to do.
    #[error("{}", refusal_message(.path, .problem))]
    Refused {
        /// The store file.
        path: PathBuf,
        /// Why it can't be used.
        problem: Unusable,
    },
    /// The same envelope ID was added with different bytes: something re-sealed
    /// a retry, which the protocol forbids.
    #[error(
        "outbox already holds envelope {0} with different bytes (a retry must never be re-sealed)"
    )]
    ResealedRetry(String),
    /// Another process is bringing the store up to this build's version
    /// ([`migrate`]) and held it for longer than this open waits.
    #[error("Batonly is upgrading its data in {}; try again in a moment.", .0.display())]
    Upgrading(PathBuf),
    /// Sealing an envelope failed inside [`Store::queue_envelope`]; nothing
    /// was stored.
    #[error("sealing: {0}")]
    Seal(String),
    /// The store's file opened, but a later statement of its check or
    /// setup still failed with plain `SQLITE_CANTOPEN` after trying again
    /// for a moment (#1340, as the connector's stores in #1337): most likely
    /// its `-wal` or `-shm` file could not be opened, for a moment (in use)
    /// or for good (another account's). Holds the file's name and its path
    /// (the message names the path, for the log and the terminal only), and
    /// the last SQLite error as its source, for logs. Nothing was written.
    #[error("{}", batonly_core::sqlite_open::unopenable_text("database", .path))]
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
    /// A row [`Outgoing::require`] named no longer holds what the send
    /// needs (a claim another run took over): nothing was stored.
    #[error("a condition of this send no longer holds: {0}")]
    Precondition(String),
}

/// An envelope [`Store::queue_envelope`] seals and queues.
#[derive(Debug, Clone, Copy)]
pub struct Outgoing<'a> {
    /// Its envelope ID, chosen before sealing.
    pub envelope_id: &'a str,
    /// The recipient.
    pub peer: &'a str,
    /// The task it is about, if any.
    pub local_id: Option<&'a str>,
    /// Now, ms.
    pub created_ms: u64,
    /// `meta` rows that must hold exactly this value when the envelope is
    /// queued, checked in the same transaction (a claim this send owns).
    pub require: &'a [(String, String)],
}

/// The envelope layer's receiver state, kept in `meta` and updated inside
/// [`Store::receive_checked`]'s transaction: given the stored state (if
/// any), the state to store, or `None` to refuse the envelope (a replay).
pub type StateUpdate<'a> = &'a mut dyn FnMut(Option<&str>) -> Option<String>;

/// [`Store::receive_linked`]: once a task is stored that names another in
/// `resubmit_of`, given that predecessor and every attempt naming it (the
/// stored one included, as stored), the predecessor's new view, or `None`
/// to leave it as it is.
pub type Predecessor<'a> = &'a dyn Fn(TaskView, &[TaskView]) -> Option<TaskView>;

/// Why a store file was refused ([`StoreError::Refused`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    /// Written by a newer Batonly: this schema version is above this build's.
    Newer(i64),
    /// Written by an older Batonly, and this pre-release has no migrations.
    Older(i64),
    /// Not a SQLite database, or a corrupt one (SQLite's words).
    Damaged(String),
}

/// What [`StoreError::Refused`] tells the person: what happened, the file,
/// that nothing was deleted, and what to do.
fn refusal_message(path: &Path, problem: &Unusable) -> String {
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let path = path.display();
    let start_over = format!(
        "To start over instead, accepting that this device loses its task history and its \
         record of the Mode 2 model keys it created: first delete any Batonly keys you no \
         longer need on your OpenRouter keys page (this device won't know about them \
         afterwards). Then quit Batonly and stop any running `batonly` commands, move \
         {name} somewhere else yourself, together with {name}-wal and {name}-shm if they \
         are next to it, and open Batonly again."
    );
    match problem {
        Unusable::Newer(v) => format!(
            "Batonly can't open its local store {path}: a newer version of Batonly has \
             already opened and updated this data (store version {v}; this version reads up \
             to {SCHEMA_VERSION}), and this older version can't read it. Nothing was deleted \
             or moved. Update this copy of Batonly (the app and the `batonly` command) to the \
             newest version, then open it again."
        ),
        Unusable::Older(v) => format!(
            "Batonly can't open its local store {path}: it was written by an older Batonly \
             (store version {v}; this version reads {SCHEMA_VERSION}), and this pre-release \
             can't convert it. Nothing was deleted or moved. Update Batonly to a version that \
             reads it, or go back to the version that wrote it. {start_over}"
        ),
        Unusable::Damaged(why) => format!(
            "Batonly can't open its local store {path}: the file is damaged or isn't a \
             Batonly store ({why}). Nothing was deleted or moved. Restore it from a backup \
             if you have one. {start_over}"
        ),
    }
}

/// SQLite says the file itself is unusable (not a database, or corrupt), as
/// opposed to busy, locked or an I/O hiccup.
fn is_damaged(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(
                f.code,
                rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt
            )
    )
}

pub type StoreResult<T> = Result<T, StoreError>;

/// Where an incoming envelope's `seq` falls for its sender. None of these
/// means "drop": the seen-set rejects replays, not `seq`. They tell the caller
/// whether envelopes are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeqOutcome {
    /// The next one expected.
    InOrder,
    /// Ahead of the next expected: `missing` envelopes are late or expired.
    /// They're remembered; see [`Store::give_up_gaps`].
    Gap { missing: u64 },
    /// One of the missing envelopes, arriving late.
    FillsGap,
    /// At or below the high mark and not a missing one: a duplicate delivery,
    /// or an envelope whose gap was already given up.
    Old,
}

/// What an incoming task event may do to the task (`envelope.md § Ordering`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventEffect {
    /// Newer than any event applied to the task: it may change the state.
    State,
    /// Older than the last applied event, or the task is terminal: it may add
    /// content the task lacks (an artifact, a usage record with a higher
    /// usage `seq`), but must not change the state.
    ContentOnly,
    /// Not about a task A has.
    Ignore,
}

/// What [`Store::receive`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    pub seq: SeqOutcome,
    pub effect: EventEffect,
    /// Whether the task view the caller produced was stored.
    pub stored: bool,
}

/// The `meta` key prefix of what the sender keeps beside an outbox row
/// (its type, and the payload when it may be sealed again): written in the
/// row's own transaction, removed with the row.
pub const OUTBOX_NOTE: &str = "outbox/note/";

/// An envelope waiting for the relay to confirm the push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    pub envelope_id: String,
    pub peer: String,
    pub seq: u64,
    pub bytes: Vec<u8>,
    pub local_id: Option<String>,
    pub created_ms: u64,
}

/// A's local store. Cheap to share behind an `Arc`.
pub struct Store {
    conn: Mutex<Connection>,
    /// For tests: one read of the other state that is to fail
    /// ([`Self::fail_one_meta_read`]).
    #[cfg(any(test, feature = "test-support"))]
    fail_meta_read: Mutex<Option<(String, usize, usize)>>,
}

/// For tests: what [`Store::fail_one_meta_read`] is given to make the read
/// of task `local_id` ([`Store::task`]) fail.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn task_read(local_id: &str) -> String {
    format!("task:{local_id}")
}

fn to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn is_terminal(task: &TaskView) -> bool {
    task.state.is_some_and(crate::model::TaskState::is_terminal)
        || task.reason.as_deref() == Some("undelivered")
}

/// Upsert a task view: a higher `version` wins, except that a terminal row is
/// never replaced by a non-terminal view. A newer terminal view may replace an
/// older terminal one (the same final state with its final usage, say).
fn put_task_tx(tx: &Transaction<'_>, task: &TaskView) -> StoreResult<bool> {
    let view = stored_json(task)?;
    // `undelivered` is A's own reading of the relay's expiry notice, which
    // is only a hint: B may have fetched the request without acking it. A
    // view from B (it names B's task) may still replace that row (#139).
    let over_undelivered =
        task.task_id.is_some() && !is_terminal(task) && stored_undelivered(tx, &task.local_id)?;
    let changed = tx.execute(
        "INSERT INTO tasks (local_id, version, terminal, created_at, view, context_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?7)
         ON CONFLICT(local_id) DO UPDATE SET version = excluded.version, terminal = excluded.terminal,
           view = excluded.view, context_id = excluded.context_id
         WHERE excluded.version > tasks.version
           AND (tasks.terminal = 0 OR excluded.terminal = 1 OR ?6)",
        params![
            task.local_id,
            to_i64(task.version),
            is_terminal(task),
            task.created_at,
            view,
            over_undelivered,
            task.context_id
        ],
    )?;
    Ok(changed > 0)
}

/// Whether `t` is final only through A's own `undelivered` (the relay's
/// expiry notice, a hint): no state from B, no task ID from B. B's word
/// may still replace it (#139).
#[must_use]
pub fn only_undelivered(t: &TaskView) -> bool {
    t.state.is_none()
        && t.task_id.is_none()
        && t.reason.as_deref() == Some(crate::model::reason::UNDELIVERED)
}

/// [`only_undelivered`] for the stored row of `local_id`.
fn stored_undelivered(tx: &Transaction<'_>, local_id: &str) -> StoreResult<bool> {
    let view: Option<String> = tx
        .query_row(
            "SELECT view FROM tasks WHERE local_id = ?1 AND terminal = 1",
            [local_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(view
        .and_then(|v| decode_view(&v).ok())
        .is_some_and(|t| only_undelivered(&t)))
}

/// After `view` was stored: let `f` rewrite the task it names in
/// `resubmit_of` ([`Predecessor`]).
fn relink_tx(tx: &Transaction<'_>, view: &TaskView, f: Predecessor<'_>) -> StoreResult<()> {
    let Some(prev) = view.resubmit_of.as_deref() else {
        return Ok(());
    };
    let Some(old) = task_tx(tx, prev)? else {
        return Ok(());
    };
    let newer: Vec<TaskView> = tasks_tx(tx)?
        .into_iter()
        .filter(|t| t.resubmit_of.as_deref() == Some(prev))
        .collect();
    if let Some(old) = f(old, &newer) {
        put_task_tx(tx, &old)?;
    }
    Ok(())
}

/// The fields of a [`TaskView`] derived from the others: never stored, and
/// ignored in a stored row, so a code another build doesn't know (a
/// retired status, a newer `why_not`) can't make a task unreadable.
const DERIVED: [&str; 7] = [
    "status",
    "status_label",
    "may_continue_until",
    "actions",
    "actions_rev",
    "actions_version",
    "mode3",
];

/// A view as the store keeps it: without its [`DERIVED`] fields.
fn stored_json(task: &TaskView) -> serde_json::Result<String> {
    let mut v = serde_json::to_value(task)?;
    if let Some(o) = v.as_object_mut() {
        for k in DERIVED {
            o.remove(k);
        }
    }
    serde_json::to_string(&v)
}

/// A stored view, with its [`DERIVED`] fields computed again (whatever an
/// older or newer build wrote in them).
fn decode_view(s: &str) -> serde_json::Result<TaskView> {
    let mut v: serde_json::Value = serde_json::from_str(s)?;
    if let Some(o) = v.as_object_mut() {
        for k in DERIVED {
            o.remove(k);
        }
    }
    let mut t: TaskView = serde_json::from_value(v)?;
    // A stored reason is a code (AD-02 client part): one that is not
    // shaped like one, from an earlier build or a damaged row, is read as
    // no reason, so it can't steer the task's status or reach the window.
    if t.reason
        .as_deref()
        .is_some_and(|r| !crate::model::reason::is_code(r))
    {
        t.reason = None;
        t.reason_params = serde_json::Map::new();
    }
    // As is a stored `waiting_on` (intake requires a code too).
    if t.waiting_on
        .as_deref()
        .is_some_and(|w| !crate::model::reason::is_code(w))
    {
        t.waiting_on = None;
    }
    t.refresh_status();
    Ok(t)
}

/// The SQL for a task's view without what the actions never look at
/// (its conversation, results, prompt and usage), so a projection of many
/// tasks is parsed without their bulk.
const SKELETON: &str = "json_set(view, '$.timeline', json('[]'), '$.artifacts', json('[]'), \
     '$.prompt', '', '$.title', '', '$.status_message', NULL, '$.usage', NULL)";

fn task_tx(tx: &Transaction<'_>, local_id: &str) -> StoreResult<Option<TaskView>> {
    let view: Option<String> = tx
        .query_row(
            "SELECT view FROM tasks WHERE local_id = ?1",
            [local_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(view.map(|v| decode_view(&v)).transpose()?)
}

/// Every readable task (an unreadable row is skipped, as in `tasks`).
fn tasks_tx(tx: &Transaction<'_>) -> StoreResult<Vec<TaskView>> {
    let mut stmt = tx.prepare("SELECT view FROM tasks")?;
    let views = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(views.iter().filter_map(|v| decode_view(v).ok()).collect())
}

/// Remove the [`OUTBOX_NOTE`] of `envelope_id`.
fn delete_note_tx(tx: &Transaction<'_>, envelope_id: &str) -> StoreResult<()> {
    tx.execute(
        "DELETE FROM meta WHERE key = ?1 || ?2",
        params![OUTBOX_NOTE, envelope_id],
    )?;
    Ok(())
}

fn set_meta_tx(tx: &Transaction<'_>, key: &str, value: &str) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn incoming_seq_tx(
    tx: &Transaction<'_>,
    peer: &str,
    seq: u64,
    now_ms: u64,
) -> StoreResult<SeqOutcome> {
    let last: Option<i64> = tx
        .query_row("SELECT last_seq FROM seq_in WHERE peer = ?1", [peer], |r| {
            r.get(0)
        })
        .optional()?;
    let last = last.map_or(0, to_u64);
    if seq <= last {
        let filled = tx.execute(
            "DELETE FROM gaps WHERE peer = ?1 AND seq = ?2",
            params![peer, to_i64(seq)],
        )?;
        return Ok(if filled > 0 {
            SeqOutcome::FillsGap
        } else {
            SeqOutcome::Old
        });
    }
    let missing = seq - last - 1;
    for m in (seq - missing.min(MAX_GAP_ENTRIES))..seq {
        tx.execute(
            "INSERT OR IGNORE INTO gaps (peer, seq, opened_ms) VALUES (?1, ?2, ?3)",
            params![peer, to_i64(m), to_i64(now_ms)],
        )?;
    }
    if missing > 0 {
        // Per peer too, the most recent ones only: jump after jump can't
        // grow the table.
        tx.execute(
            "DELETE FROM gaps WHERE peer = ?1 AND seq < (
               SELECT seq FROM gaps WHERE peer = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)",
            params![peer, to_i64(MAX_GAP_ENTRIES - 1)],
        )?;
    }
    tx.execute(
        "INSERT INTO seq_in (peer, last_seq) VALUES (?1, ?2)
         ON CONFLICT(peer) DO UPDATE SET last_seq = excluded.last_seq",
        params![peer, to_i64(seq)],
    )?;
    Ok(if missing == 0 {
        SeqOutcome::InOrder
    } else {
        SeqOutcome::Gap { missing }
    })
}

fn event_effect_tx(tx: &Transaction<'_>, local_id: &str, seq: u64) -> StoreResult<EventEffect> {
    let row: Option<(Option<i64>, bool)> = tx
        .query_row(
            "SELECT last_event_seq, terminal FROM tasks WHERE local_id = ?1",
            [local_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    // Final only as A-local `undelivered` (a hint): B's word still sets
    // its state (#139).
    let row = match row {
        Some((last, true)) if stored_undelivered(tx, local_id)? => Some((last, false)),
        r => r,
    };
    Ok(match row {
        None => EventEffect::Ignore,
        Some((_, true)) => EventEffect::ContentOnly,
        Some((Some(last), false)) if to_i64(seq) <= last => EventEffect::ContentOnly,
        Some((_, false)) => {
            tx.execute(
                "UPDATE tasks SET last_event_seq = ?2 WHERE local_id = ?1",
                params![local_id, to_i64(seq)],
            )?;
            EventEffect::State
        }
    })
}

/// The tables [`SCHEMA`] creates.
const TABLES: [&str; 6] = ["tasks", "seq_out", "seq_in", "gaps", "outbox", "meta"];

/// `e` as a refusal if SQLite says the file itself is unusable.
fn refused_by_sqlite(path: &Path, e: rusqlite::Error) -> StoreError {
    if is_damaged(&e) {
        StoreError::Refused {
            path: path.into(),
            problem: Unusable::Damaged(e.to_string()),
        }
    } else {
        StoreError::Db(e)
    }
}

/// `path` with `suffix` appended to its file name (`-wal`, `-journal`).
fn beside(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    p.into()
}

/// `path` as an absolute `file:` URI with `immutable=1`, or `None` if it
/// can't be written as one.
fn immutable_uri(path: &Path) -> Option<String> {
    let abs = std::path::absolute(path).ok()?;
    let p = abs.to_str()?;
    // A backslash separates directories only on Windows; elsewhere it is
    // part of a file name, and escaped below.
    #[cfg(windows)]
    let p = p.replace('\\', "/");
    let mut uri = String::from("file://");
    // `file:///C:/…` on Windows.
    if !p.starts_with('/') {
        uri.push('/');
    }
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:".contains(&b) {
            uri.push(char::from(b));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut uri, format_args!("%{b:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    Some(uri)
}

/// A read-only connection to `path` that writes nothing beside it either,
/// and whether it is `immutable`. With a `-wal` or `-journal` next to the
/// file, their contents count (a `-wal` may hold the newest version
/// stamp), so this is a plain read-only connection: SQLite may add a
/// `-shm`, but never checkpoints or removes the `-wal`. Without either
/// (and when `immutable` is allowed), `immutable=1` reads the file alone,
/// without leaving an empty `-wal` and `-shm` beside a refused file.
// The read-only check's own connection (an `immutable` URI, or a plain
// read-only one), tried again by [`check_on`] as `sqlite_open` does (#1340).
#[allow(clippy::disallowed_methods)]
fn read_only(path: &Path, immutable: bool) -> rusqlite::Result<(Connection, bool)> {
    use rusqlite::OpenFlags;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let pending = beside(path, "-wal").exists() || beside(path, "-journal").exists();
    if immutable
        && !pending
        && let Some(uri) = immutable_uri(path)
    {
        let conn = Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI)?;
        return Ok((conn, true));
    }
    Ok((Connection::open_with_flags(path, flags)?, false))
}

/// Check the store at `path` on a read-only connection, so a refused file
/// (and any `-wal` beside it) is left exactly as it was: no checkpoint, no
/// re-stamp.
///
/// An `immutable` check can race another process that opened the store
/// meanwhile and is checkpointing into it, so any failure there is checked
/// once more, and only that answer counts. The second check picks its
/// connection afresh: a process still at work keeps a `-wal` (or a
/// `-journal`) beside the file, so the second check reads through a plain
/// read-only connection and sees its pending writes. With neither there,
/// nothing is writing any more and `immutable` reads the settled file,
/// without leaving an empty `-wal` and `-shm` beside a refused one.
fn check_file(path: &Path, deadline: &sqlite_open::Deadline<'_>) -> StoreResult<()> {
    match check_on(path, true, deadline) {
        (Err(_), true) => check_on(path, true, deadline).0,
        (r, _) => r,
    }
}

/// [`check_file`] on one connection; also whether it was `immutable`.
///
/// `PRAGMA quick_check` reads the whole file, which grows with history, so
/// it runs only when this open may follow an unclean shutdown (a `-wal` is
/// there) or will complete an unfinished creation (version 0); a clean
/// store at this version skips it.
fn check_on(
    path: &Path,
    immutable: bool,
    deadline: &sqlite_open::Deadline<'_>,
) -> (StoreResult<()>, bool) {
    let mut was_immutable = false;
    // A first read that can't open the `-wal` or `-shm` file is tried
    // again for a moment (#1340); the open of the file itself is not.
    let result = retrying(
        path,
        deadline,
        || {
            let (conn, imm) = read_only(path, immutable)?;
            was_immutable = imm;
            Ok(conn)
        },
        |conn| check(&conn, path),
    );
    (result, was_immutable)
}

/// The check of [`check_on`] on its connection.
fn check(conn: &Connection, path: &Path) -> StoreResult<()> {
    let refused = |e| refused_by_sqlite(path, e);
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let mut problem = inspect(conn).map_err(refused)?;
    if problem.is_none() {
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(refused)?;
        if version != SCHEMA_VERSION || beside(path, "-wal").exists() {
            let verdict: String = conn
                .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
                .map_err(refused)?;
            if verdict != "ok" {
                problem = Some(Unusable::Damaged(verdict));
            }
        }
    }
    match problem {
        Some(problem) => Err(StoreError::Refused {
            path: path.into(),
            problem,
        }),
        None => Ok(()),
    }
}

/// [`sqlite_open::open_retrying_by`] for the store at `path`: a plain
/// `SQLITE_CANTOPEN` after the open is tried again until `deadline`, then
/// [`StoreError::Unopenable`].
fn retrying<T>(
    path: &Path,
    deadline: &sqlite_open::Deadline<'_>,
    open: impl FnMut() -> rusqlite::Result<Connection>,
    setup: impl FnMut(Connection) -> StoreResult<T>,
) -> StoreResult<T> {
    sqlite_open::open_retrying_by(
        deadline,
        open,
        setup,
        |e| match e {
            StoreError::Db(e) => Some(e),
            _ => None,
        },
        |e| match e {
            StoreError::Db(cause) => StoreError::Unopenable {
                file: sqlite_open::file_name(path),
                path: path.into(),
                cause,
            },
            other => other,
        },
    )
}

/// `PRAGMA journal_mode = WAL`, retried for a few seconds while another
/// process holds the file: SQLite answers "database is locked" at once
/// here, without the busy handler (several processes creating one store).
fn set_wal(conn: &Connection) -> rusqlite::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match conn.pragma_update(None, "journal_mode", "WAL") {
            Err(rusqlite::Error::SqliteFailure(f, _))
                if f.code == rusqlite::ErrorCode::DatabaseBusy
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            r => return r,
        }
    }
}

/// Why the store on `conn` can't be used, if it can't. Reads only.
///
/// Version 0 is a new file, or one whose creation never finished (before
/// creation was one transaction, a crash or a second process between the
/// tables and the stamp left that): it may be completed only if every table
/// in it is one of ours, with our columns. Anything else at version 0 is
/// not a Batonly store.
fn inspect(conn: &Connection) -> rusqlite::Result<Option<Unusable>> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Ok(Some(Unusable::Newer(version)));
    }
    if version == SCHEMA_VERSION {
        return Ok(None);
    }
    if version >= MIGRATES_FROM {
        return Ok(None); // brought up to date when opened ([`migrate`])
    }
    if version > 0 {
        return Ok(Some(Unusable::Older(version)));
    }
    if version < 0 {
        return Ok(Some(Unusable::Damaged(format!("store version {version}"))));
    }
    // Our schema makes tables only (their primary-key indexes are
    // `sqlite_autoindex_*`); any index, trigger or view is someone else's.
    let objects: Vec<(String, String)> = conn
        .prepare(
            "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' \
             ORDER BY type, name",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    if objects.is_empty() {
        return Ok(None);
    }
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(SCHEMA)?;
    let foreign: Vec<&str> = objects
        .iter()
        .filter(|(kind, t)| {
            !(kind == "index" && INDEXES.contains(&t.as_str()))
                && (kind != "table"
                    || !TABLES.contains(&t.as_str())
                    || columns(conn, t).ok() != Some(columns(&reference, t).unwrap_or_default()))
        })
        .map(|(_, t)| t.as_str())
        .collect();
    Ok((!foreign.is_empty()).then(|| {
        Unusable::Damaged(format!(
            "it has no store version and tables Batonly doesn't make: {}",
            foreign.join(", ")
        ))
    }))
}

/// A table's columns: name, type, not-null, primary-key position.
fn columns(conn: &Connection, table: &str) -> rusqlite::Result<Vec<(String, String, i64, i64)>> {
    conn.prepare("SELECT name, type, \"notnull\", pk FROM pragma_table_info(?1) ORDER BY cid")?
        .query_map([table], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect()
}

impl Store {
    /// Open (or create) the store at `path`.
    ///
    /// # Errors
    ///
    /// When the file can't be opened. A file written by another schema
    /// version, or not a readable Batonly store, is [`StoreError::Refused`]
    /// and left as it is: it is checked on a read-only connection first, so
    /// nothing here moves, empties, checkpoints or re-stamps it.
    pub fn open(path: &Path) -> StoreResult<Self> {
        Self::open_by(path, &sqlite_open::DEFAULT.deadline())
    }

    /// [`Self::open`] with its retry's bound and clock.
    #[cfg(test)]
    pub(crate) fn open_paced(path: &Path, retry: &sqlite_open::Retry<'_>) -> StoreResult<Self> {
        Self::open_by(path, &retry.deadline())
    }

    /// [`Self::open`] until `deadline`, which the open's steps share, and
    /// a caller may share with its next open: the check and the setup are
    /// each tried again while it lasts when their first read can't open the
    /// `-wal` or `-shm` file, beside the app or `batonly task` holding the
    /// store (#1340); then [`StoreError::Unopenable`]. A step after it makes
    /// one try, without waiting.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_by(path: &Path, deadline: &sqlite_open::Deadline<'_>) -> StoreResult<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| StoreError::Schema(format!("{}: {e}", dir.display())))?;
        }
        if path.exists() {
            check_file(path, deadline)?;
        }
        retrying(
            path,
            deadline,
            || sqlite_open::connect(path),
            |conn| Self::init(conn, path),
        )
    }

    /// A store that lives only in memory (tests, the CLI's one-shot runs).
    ///
    /// # Errors
    ///
    /// When SQLite can't create it.
    pub fn open_in_memory() -> StoreResult<Self> {
        Self::init(Connection::open_in_memory()?, Path::new(":memory:"))
    }

    /// Set the connection up, and create the schema and stamp its version
    /// in one transaction, so a crash or a second process never leaves
    /// tables without the version (or the version without its tables).
    fn init(mut conn: Connection, path: &Path) -> StoreResult<Self> {
        let refused = |e| refused_by_sqlite(path, e);
        // Longer than in use: another process may be migrating the store,
        // which takes as long as its history ([`migrate`]).
        conn.busy_timeout(migration_wait())?;
        // Held by a process that is migrating the store: say so, not
        // "database is locked".
        let held = |conn: &Connection, e: rusqlite::Error| {
            if is_busy(&e) && migrating(conn) {
                StoreError::Upgrading(path.to_path_buf())
            } else {
                refused(e)
            }
        };
        set_wal(&conn).map_err(|e| held(&conn, e))?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
            .map_err(|e| held(&conn, e))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(refused)?;
        // Again under the write lock: another process may have created or
        // changed the store since the read-only check.
        let problem = inspect(&tx).map_err(refused)?;
        if let Some(problem) = problem {
            return Err(StoreError::Refused {
                path: path.into(),
                problem,
            });
        }
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if (MIGRATES_FROM..SCHEMA_VERSION).contains(&version) {
            migrate(&tx, version).map_err(refused)?;
        }
        tx.execute_batch(SCHEMA).map_err(refused)?;
        // Notes whose row is gone (an earlier build removed the row and
        // knew nothing of its note).
        tx.execute(
            "DELETE FROM meta WHERE substr(key, 1, length(?1)) = ?1
               AND substr(key, length(?1) + 1) NOT IN (SELECT envelope_id FROM outbox)",
            [OUTBOX_NOTE],
        )?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Self {
            conn: Mutex::new(conn),
            #[cfg(any(test, feature = "test-support"))]
            fail_meta_read: Mutex::new(None),
        })
    }

    /// For tests: makes ONE read fail, of the key or prefix `of` exactly
    /// ([`Self::meta`], [`Self::meta_prefixed`]) or of one task
    /// ([`Self::task`], as [`task_read`]), after letting `skip` such reads
    /// through. Every other query answers as usual.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fail_one_meta_read(&self, of: &str, skip: usize) {
        *self.fail_meta_read_slot() = Some((of.to_owned(), skip, 1));
    }

    /// For tests: as [`Self::fail_one_meta_read`] with no read let
    /// through, for every read of `of` until [`Self::meta_read_failed`]
    /// disarms it (a store that stays unreadable for a while).
    #[cfg(any(test, feature = "test-support"))]
    pub fn fail_meta_reads(&self, of: &str) {
        *self.fail_meta_read_slot() = Some((of.to_owned(), 0, usize::MAX));
    }

    /// For tests: whether every read set with
    /// [`Self::fail_one_meta_read`] has failed (it is disarmed either way).
    #[cfg(any(test, feature = "test-support"))]
    pub fn meta_read_failed(&self) -> bool {
        self.fail_meta_read_slot().take().is_none()
    }

    /// For tests: whether a read set with [`Self::fail_one_meta_read`] is
    /// still to fail (nothing is disarmed).
    #[cfg(any(test, feature = "test-support"))]
    pub fn meta_read_armed(&self) -> bool {
        self.fail_meta_read_slot().is_some()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn fail_meta_read_slot(&self) -> MutexGuard<'_, Option<(String, usize, usize)>> {
        self.fail_meta_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The failure a test asked for, for a read of `of`.
    #[cfg(any(test, feature = "test-support"))]
    fn meta_read_hook(&self, of: &str) -> StoreResult<()> {
        let mut slot = self.fail_meta_read_slot();
        match slot.as_mut() {
            Some((want, skip, times)) if want == of => {
                if *skip == 0 {
                    *times = times.saturating_sub(1);
                    if *times == 0 {
                        *slot = None;
                    }
                    return Err(StoreError::Schema(format!(
                        "a test made the read of {of} fail"
                    )));
                }
                *skip -= 1;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The connection, for tests elsewhere in the crate that write rows
    /// by hand.
    #[cfg(test)]
    pub(crate) fn lock_for_tests(&self) -> MutexGuard<'_, Connection> {
        self.lock()
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves SQLite consistent (the
        // transaction rolls back on drop), so a poisoned lock is still usable.
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // ---- tasks ----------------------------------------------------------

    /// Save a task view. A higher `version` wins (updates can arrive out of
    /// order), but a terminal task is never replaced by a non-terminal view.
    /// Returns whether this view was stored.
    ///
    /// # Errors
    ///
    /// On a database or serialisation failure.
    pub fn put_task(&self, task: &TaskView) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = put_task_tx(&tx, task)?;
        tx.commit()?;
        Ok(stored)
    }

    /// Delete the task `local_id`, the meta rows `keys` and every meta row
    /// under each of `prefixes`, in one transaction (C53: "Remove" erases
    /// an owner's tasks). Gone already: nothing changes.
    ///
    /// # Errors
    ///
    /// On a database failure; nothing is committed then.
    pub fn delete_task(
        &self,
        local_id: &str,
        keys: &[String],
        prefixes: &[String],
    ) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM tasks WHERE local_id = ?1", [local_id])?;
        tx.execute("DELETE FROM outbox WHERE local_id = ?1", [local_id])?;
        for k in keys {
            tx.execute("DELETE FROM meta WHERE key = ?1", [k])?;
        }
        for p in prefixes {
            tx.execute(
                "DELETE FROM meta WHERE substr(key, 1, length(?1)) = ?1",
                [p],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// [`Self::put_task`], and if `task` is stored, `predecessor` rewrites
    /// the task it names in `resubmit_of`, in the same transaction (see
    /// [`Predecessor`]). It must not call the `Store`.
    ///
    /// # Errors
    ///
    /// On a database or serialisation failure; nothing is committed then.
    pub fn put_task_linked(
        &self,
        task: &TaskView,
        predecessor: Predecessor<'_>,
    ) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = put_task_tx(&tx, task)?;
        if stored {
            relink_tx(&tx, task, predecessor)?;
        }
        tx.commit()?;
        Ok(stored)
    }

    /// One task.
    ///
    /// # Errors
    ///
    /// On a database or deserialisation failure.
    pub fn task(&self, local_id: &str) -> StoreResult<Option<TaskView>> {
        #[cfg(any(test, feature = "test-support"))]
        self.meta_read_hook(&task_read(local_id))?;
        let view: Option<String> = self
            .lock()
            .query_row(
                "SELECT view FROM tasks WHERE local_id = ?1",
                [local_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(view.map(|v| decode_view(&v)).transpose()?)
    }

    fn select_tasks(&self, sql: &str) -> StoreResult<Vec<TaskView>> {
        self.select_tasks_with(sql, [])
    }

    /// Every task, newest first, or an error when any stored row can't be
    /// read. For what counts the attempts of a task tree (the key budget of
    /// a resubmission or a renewal): a row skipped there would be an attempt
    /// whose spend is not counted, so nothing is known and the caller waits
    /// or refuses, as it does for an unreadable parent (#811).
    ///
    /// # Errors
    ///
    /// On a database failure, or [`StoreError::Json`] for the first row that
    /// can't be decoded.
    pub fn tasks_all_readable(&self) -> StoreResult<Vec<TaskView>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT view FROM tasks ORDER BY created_at DESC, local_id DESC")?;
        let views = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(views
            .iter()
            .map(|v| decode_view(v))
            .collect::<serde_json::Result<Vec<_>>>()?)
    }

    fn select_tasks_with(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> StoreResult<Vec<TaskView>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(sql)?;
        let views = stmt
            .query_map(params, |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // A row this build can't read (written by an older or newer pre-release
        // with a different TaskView shape) is skipped, not fatal.
        Ok(views
            .iter()
            .filter_map(|v| match decode_view(v) {
                Ok(t) => Some(t),
                Err(e) => {
                    batonly_core::elog!(
                        "batonly: skipping an unreadable task in the local store: {e}"
                    );
                    None
                }
            })
            .collect())
    }

    /// How many rows this connection has changed since it opened. Grows
    /// with every write, so an unchanged count means nothing was written.
    #[must_use]
    pub fn changes(&self) -> u64 {
        self.lock().total_changes()
    }

    /// Every task, newest first.
    ///
    /// # Errors
    ///
    /// On a database or deserialisation failure.
    pub fn tasks(&self) -> StoreResult<Vec<TaskView>> {
        self.select_tasks("SELECT view FROM tasks ORDER BY created_at DESC, local_id DESC")
    }

    /// The tasks whose B-side task ID is `task_id` (of any peer: the caller
    /// checks whose), newest first. SQLite picks them, so only those are
    /// parsed, not every task's view.
    ///
    /// # Errors
    ///
    /// On a database failure. An unreadable row is skipped, as in
    /// [`Self::tasks`].
    pub fn tasks_with_task_id(&self, task_id: &str) -> StoreResult<Vec<TaskView>> {
        self.select_tasks_with(
            "SELECT view FROM tasks
             WHERE CASE WHEN json_valid(view) THEN json_extract(view, '$.task_id') END = ?1
             ORDER BY created_at DESC, local_id DESC",
            [task_id],
        )
    }

    /// The local IDs of the tasks whose stored view is over `bytes` long,
    /// for [`crate::bounds`] to bring back within its limits one by one.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn task_ids_over(&self, bytes: usize) -> StoreResult<Vec<String>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT local_id FROM tasks WHERE length(CAST(view AS BLOB)) > ?1")?;
        let ids = stmt
            .query_map([i64::try_from(bytes).unwrap_or(i64::MAX)], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(ids)
    }

    /// Every task in the conversations `contexts` (or in all, with
    /// `None`), each without its timeline, artifacts, prompt, title, status
    /// message and usage: what the actions of tasks in those conversations
    /// depend on (`requester::ActionWorld`). The conversations are found
    /// by the `context_id` index, and SQLite drops the bulk, so Rust parses
    /// small rows of those conversations only.
    ///
    /// # Errors
    ///
    /// On a database failure. An unreadable row is skipped, as in
    /// [`Self::tasks`].
    pub fn task_skeletons(&self, contexts: Option<&[&str]>) -> StoreResult<Vec<TaskView>> {
        let conn = self.lock();
        let rows: Vec<String> = match contexts {
            Some(c) => {
                let wanted = serde_json::to_string(c)?;
                conn.prepare(&format!(
                    "SELECT {SKELETON} FROM tasks \
                     WHERE context_id IN (SELECT value FROM json_each(?1)) AND json_valid(view)"
                ))?
                .query_map([wanted], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
            }
            None => conn
                // A row that isn't JSON (skipped on read anyway) must not
                // fail the whole query.
                .prepare(&format!(
                    "SELECT {SKELETON} FROM tasks WHERE json_valid(view)"
                ))?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?,
        };
        drop(conn);
        Ok(rows.iter().filter_map(|v| decode_view(v).ok()).collect())
    }

    /// Tasks not yet terminal: the ones A reconciles with `GetTask` on start.
    ///
    /// # Errors
    ///
    /// On a database or deserialisation failure.
    pub fn open_tasks(&self) -> StoreResult<Vec<TaskView>> {
        self.select_tasks(
            "SELECT view FROM tasks WHERE terminal = 0 ORDER BY created_at DESC, local_id DESC",
        )
    }

    // ---- receiving --------------------------------------------------------

    /// Take one incoming payload from `peer` with sender `seq`, all in one
    /// transaction (`envelope.md § Receiving`, step 11): record the `seq` (and
    /// any gap it opens or fills), work out what the event may do to task
    /// `local_id` (if it's about one), let `apply` build the task's new view
    /// from that and the task's current view (read in the same transaction),
    /// and store the view. If anything fails, nothing is recorded, so the
    /// relay's redelivery is processed again from scratch.
    ///
    /// `apply` runs while the store is locked: it must not call the `Store`
    /// (that would deadlock). Everything it needs is passed in. Removing
    /// duplicate artifacts or usage records is its job: an envelope delivered
    /// twice arrives as [`SeqOutcome::Old`] with [`EventEffect::ContentOnly`].
    /// The task's event order advances on [`EventEffect::State`] even if the
    /// view `apply` returns isn't stored (an older `version`).
    ///
    /// # Errors
    ///
    /// On a database or serialisation failure; nothing is committed then.
    pub fn receive<F>(
        &self,
        peer: &str,
        seq: u64,
        now_ms: u64,
        local_id: Option<&str>,
        apply: F,
    ) -> StoreResult<Received>
    where
        F: FnOnce(SeqOutcome, EventEffect, Option<TaskView>) -> Option<TaskView>,
    {
        self.receive_with_meta(peer, seq, now_ms, &[], local_id, apply)
    }

    /// [`Self::receive`], also writing `meta` key/value pairs in the same
    /// transaction: the envelope layer's receiver state (seen set), and
    /// documents the payload carried (a grant, an Agent Card), so that
    /// everything receiving step 11 commits lands together or not at all.
    /// Keys are namespaced by the caller; `cursor` is this store's own.
    ///
    /// # Errors
    ///
    /// As [`Self::receive`].
    pub fn receive_with_meta<F>(
        &self,
        peer: &str,
        seq: u64,
        now_ms: u64,
        meta: &[(String, String)],
        local_id: Option<&str>,
        apply: F,
    ) -> StoreResult<Received>
    where
        F: FnOnce(SeqOutcome, EventEffect, Option<TaskView>) -> Option<TaskView>,
    {
        let r = self.receive_checked(peer, seq, now_ms, None, meta, local_id, apply)?;
        // Without a state update nothing refuses the envelope.
        Ok(r.unwrap_or(Received {
            seq: SeqOutcome::Old,
            effect: EventEffect::Ignore,
            stored: false,
        }))
    }

    /// [`Self::receive_with_meta`], with the receiver state re-read and
    /// updated inside the transaction: `state` is `(meta key, update)`. When
    /// the update refuses (the envelope was committed meanwhile, a
    /// replay), nothing is written and `None` is returned.
    ///
    /// # Errors
    ///
    /// As [`Self::receive`].
    #[allow(clippy::too_many_arguments)] // one transaction's worth of inputs
    pub fn receive_checked<F>(
        &self,
        peer: &str,
        seq: u64,
        now_ms: u64,
        state: Option<(&str, StateUpdate<'_>)>,
        meta: &[(String, String)],
        local_id: Option<&str>,
        apply: F,
    ) -> StoreResult<Option<Received>>
    where
        F: FnOnce(SeqOutcome, EventEffect, Option<TaskView>) -> Option<TaskView>,
    {
        self.receive_linked(peer, seq, now_ms, state, meta, local_id, apply, None)
    }

    /// [`Self::receive_checked`], and when the view `apply` returns is
    /// stored and names a predecessor in `resubmit_of`, `predecessor`
    /// rewrites that predecessor in the same transaction (see
    /// [`Predecessor`]). Like `apply`, it must not call the `Store`.
    ///
    /// # Errors
    ///
    /// As [`Self::receive`].
    #[allow(clippy::too_many_arguments)] // one transaction's worth of inputs
    pub fn receive_linked<F>(
        &self,
        peer: &str,
        seq: u64,
        now_ms: u64,
        state: Option<(&str, StateUpdate<'_>)>,
        meta: &[(String, String)],
        local_id: Option<&str>,
        apply: F,
        predecessor: Option<Predecessor<'_>>,
    ) -> StoreResult<Option<Received>>
    where
        F: FnOnce(SeqOutcome, EventEffect, Option<TaskView>) -> Option<TaskView>,
    {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((key, update)) = state {
            let current: Option<String> = tx
                .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
                .optional()?;
            let Some(next) = update(current.as_deref()) else {
                return Ok(None);
            };
            set_meta_tx(&tx, key, &next)?;
        }
        for (k, v) in meta {
            set_meta_tx(&tx, k, v)?;
        }
        let seq_outcome = incoming_seq_tx(&tx, peer, seq, now_ms)?;
        let effect = match local_id {
            Some(id) => event_effect_tx(&tx, id, seq)?,
            None => EventEffect::Ignore,
        };
        let current = match local_id {
            Some(id) => {
                let view: Option<String> = tx
                    .query_row("SELECT view FROM tasks WHERE local_id = ?1", [id], |r| {
                        r.get(0)
                    })
                    .optional()?;
                view.map(|v| decode_view(&v)).transpose()?
            }
            None => None,
        };
        let existed = current.is_some();
        let stored = match apply(seq_outcome, effect, current) {
            Some(view) => {
                let stored = put_task_tx(&tx, &view)?;
                // A task this event created: later events order after it.
                if stored && !existed && local_id == Some(view.local_id.as_str()) {
                    tx.execute(
                        "UPDATE tasks SET last_event_seq = ?2 WHERE local_id = ?1",
                        params![view.local_id, to_i64(seq)],
                    )?;
                }
                if stored && let Some(f) = predecessor {
                    relink_tx(&tx, &view, f)?;
                }
                stored
            }
            None => false,
        };
        tx.commit()?;
        Ok(Some(Received {
            seq: seq_outcome,
            effect,
            stored,
        }))
    }

    /// Carry a peer's pairing bookkeeping over, in one transaction: the
    /// outgoing `seq` continues after `last_sent`, the incoming one is at
    /// `last_received`, and `meta` is written (the seen rows, an "imported"
    /// mark).
    ///
    /// # Errors
    ///
    /// On a database failure; nothing is committed then.
    pub fn import_pairing(
        &self,
        peer: &str,
        last_sent: u64,
        last_received: u64,
        now_ms: u64,
        meta: &[(String, String)],
    ) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO seq_out (peer, last_seq) VALUES (?1, ?2)
             ON CONFLICT(peer) DO UPDATE SET last_seq = max(last_seq, excluded.last_seq)",
            params![peer, to_i64(last_sent)],
        )?;
        if last_received > 0 {
            incoming_seq_tx(&tx, peer, last_received, now_ms)?;
            // Pairing's own envelopes arrived in order: no gap to wait for.
            tx.execute(
                "DELETE FROM gaps WHERE peer = ?1 AND seq < ?2",
                params![peer, to_i64(last_received)],
            )?;
        }
        for (k, v) in meta {
            set_meta_tx(&tx, k, v)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Send, all in one transaction: store the task view (if any) and the
    /// `meta` pairs, reserve the next `seq` for the peer, seal with it, and
    /// keep the envelope in the outbox. If any step fails nothing is kept,
    /// and no `seq` is used. Returns the `seq`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Seal`], or a database failure.
    pub fn queue_envelope<F>(
        &self,
        task: Option<&TaskView>,
        meta: &[(String, String)],
        out: &Outgoing<'_>,
        seal: F,
    ) -> StoreResult<u64>
    where
        F: FnOnce(u64) -> Result<Vec<u8>, String>,
    {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (k, v) in out.require {
            let cur: Option<String> = tx
                .query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
                .optional()?;
            if cur.as_deref() != Some(v.as_str()) {
                return Err(StoreError::Precondition(k.clone()));
            }
        }
        if let Some(t) = task {
            put_task_tx(&tx, t)?;
        }
        for (k, v) in meta {
            set_meta_tx(&tx, k, v)?;
        }
        tx.execute(
            "INSERT INTO seq_out (peer, last_seq) VALUES (?1, 1)
             ON CONFLICT(peer) DO UPDATE SET last_seq = last_seq + 1",
            [out.peer],
        )?;
        let seq = to_u64(tx.query_row(
            "SELECT last_seq FROM seq_out WHERE peer = ?1",
            [out.peer],
            |r| r.get(0),
        )?);
        let bytes = seal(seq).map_err(StoreError::Seal)?;
        tx.execute(
            "INSERT INTO outbox (envelope_id, peer, seq, bytes, local_id, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                out.envelope_id,
                out.peer,
                to_i64(seq),
                bytes,
                out.local_id,
                to_i64(out.created_ms)
            ],
        )?;
        tx.commit()?;
        Ok(seq)
    }

    /// Missing envelopes waited for since `now_ms - wait_ms` or longer
    /// (`envelope.md § Ordering`: wait up to 60 s): stop waiting for them and
    /// return them, so the caller reconciles open tasks with `GetTask`.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn give_up_gaps(&self, now_ms: u64, wait_ms: u64) -> StoreResult<Vec<(String, u64)>> {
        let cutoff = to_i64(now_ms.saturating_sub(wait_ms));
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired = {
            let mut stmt =
                tx.prepare("SELECT peer, seq FROM gaps WHERE opened_ms <= ?1 ORDER BY peer, seq")?;
            let rows = stmt.query_map([cutoff], |r| {
                Ok((r.get::<_, String>(0)?, to_u64(r.get(1)?)))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.execute("DELETE FROM gaps WHERE opened_ms <= ?1", [cutoff])?;
        tx.commit()?;
        Ok(expired)
    }

    // ---- sequence numbers out --------------------------------------------

    /// Reserve the next outgoing `seq` for `peer` and persist it before anything
    /// is sent. Starts at 1.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn reserve_seq(&self, peer: &str) -> StoreResult<u64> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO seq_out (peer, last_seq) VALUES (?1, 1)
             ON CONFLICT(peer) DO UPDATE SET last_seq = last_seq + 1",
            [peer],
        )?;
        let seq: i64 = tx.query_row(
            "SELECT last_seq FROM seq_out WHERE peer = ?1",
            [peer],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(to_u64(seq))
    }

    // ---- outbox -----------------------------------------------------------

    /// Keep a sealed envelope until the relay confirms it. Adding the same
    /// envelope again is a no-op; adding the same ID with different bytes is an
    /// error, because a retry must never be re-sealed.
    ///
    /// # Errors
    ///
    /// [`StoreError::ResealedRetry`], or a database failure.
    pub fn outbox_add(&self, entry: &OutboxEntry) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT bytes FROM outbox WHERE envelope_id = ?1",
                [&entry.envelope_id],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(bytes) if bytes == entry.bytes => {}
            Some(_) => return Err(StoreError::ResealedRetry(entry.envelope_id.clone())),
            None => {
                tx.execute(
                    "INSERT INTO outbox (envelope_id, peer, seq, bytes, local_id, created_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        entry.envelope_id,
                        entry.peer,
                        to_i64(entry.seq),
                        entry.bytes,
                        entry.local_id,
                        to_i64(entry.created_ms)
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Envelopes still to push, per peer in `seq` order.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn outbox_pending(&self) -> StoreResult<Vec<OutboxEntry>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT envelope_id, peer, seq, bytes, local_id, created_ms FROM outbox ORDER BY peer, seq")?;
        let rows = stmt.query_map([], |r| {
            Ok(OutboxEntry {
                envelope_id: r.get(0)?,
                peer: r.get(1)?,
                seq: to_u64(r.get(2)?),
                bytes: r.get(3)?,
                local_id: r.get(4)?,
                created_ms: to_u64(r.get(5)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The relay confirmed the push (`ok`, including `duplicate: true`).
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn outbox_done(&self, envelope_id: &str) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM outbox WHERE envelope_id = ?1", [envelope_id])?;
        delete_note_tx(&tx, envelope_id)?;
        tx.commit()?;
        Ok(())
    }

    /// Replace a waiting envelope's bytes with the same envelope sealed
    /// again (same ID and `seq`, a new `ts`): only while it is still
    /// there. Returns whether it was.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn outbox_reseal(&self, envelope_id: &str, bytes: &[u8]) -> StoreResult<bool> {
        Ok(self.lock().execute(
            "UPDATE outbox SET bytes = ?2 WHERE envelope_id = ?1",
            params![envelope_id, bytes],
        )? > 0)
    }

    /// Remove an envelope from the outbox and the meta row `meta_key` in
    /// one transaction: both go, or (on a failure) neither.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn outbox_done_and_forget(&self, envelope_id: &str, meta_key: &str) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM outbox WHERE envelope_id = ?1", [envelope_id])?;
        tx.execute("DELETE FROM meta WHERE key = ?1", [meta_key])?;
        tx.commit()?;
        Ok(())
    }

    /// Take an envelope back out of the outbox before the relay confirmed
    /// it, writing `meta` in the same transaction: only if the envelope was
    /// still there. Returns whether it was; when it was not, or when any
    /// step fails, nothing is changed. (The relay may already hold an
    /// envelope it has not confirmed: taking it back stops a later push,
    /// it does not prove the envelope never left.)
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn outbox_withdraw(
        &self,
        envelope_id: &str,
        meta: &[(String, String)],
    ) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute("DELETE FROM outbox WHERE envelope_id = ?1", [envelope_id])?;
        if n == 0 {
            return Ok(false);
        }
        delete_note_tx(&tx, envelope_id)?;
        for (k, v) in meta {
            set_meta_tx(&tx, k, v)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Give up on every envelope to `peer` not yet pushed, except `keep`
    /// (unpairing: nothing else should reach a peer once it is forgotten).
    /// Returns how many were dropped.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn outbox_drop_peer(&self, peer: &str, keep: Option<&str>) -> StoreResult<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM meta WHERE key IN (SELECT ?3 || envelope_id FROM outbox
               WHERE peer = ?1 AND envelope_id IS NOT ?2)",
            params![peer, keep, OUTBOX_NOTE],
        )?;
        let n = tx.execute(
            "DELETE FROM outbox WHERE peer = ?1 AND envelope_id IS NOT ?2",
            params![peer, keep],
        )?;
        tx.commit()?;
        Ok(n)
    }

    // ---- other state ------------------------------------------------------

    /// A value the caller stored with [`Self::set_meta`] or
    /// [`Self::receive_with_meta`].
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn meta(&self, key: &str) -> StoreResult<Option<String>> {
        #[cfg(any(test, feature = "test-support"))]
        self.meta_read_hook(key)?;
        Ok(self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Every stored key that starts with `prefix`, with its value, in key
    /// order.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn meta_prefixed(&self, prefix: &str) -> StoreResult<Vec<(String, String)>> {
        #[cfg(any(test, feature = "test-support"))]
        self.meta_read_hook(prefix)?;
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT key, value FROM meta WHERE substr(key, 1, ?2) = ?1 ORDER BY key")?;
        let rows = stmt.query_map(
            params![prefix, i64::try_from(prefix.len()).unwrap_or(i64::MAX)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Remove the value under `key`, if any.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn delete_meta(&self, key: &str) -> StoreResult<()> {
        self.lock()
            .execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Reads two rows and writes both in one `Immediate` transaction: `f`
    /// gets their current values and returns the two new ones, or `None` to
    /// change nothing. Returns whether it wrote.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn update_meta_pair(
        &self,
        key_a: &str,
        key_b: &str,
        f: impl FnOnce(Option<&str>, Option<&str>) -> Option<(String, String)>,
    ) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let get = |k: &str| -> StoreResult<Option<String>> {
            Ok(tx
                .query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0))
                .optional()?)
        };
        let (a, b) = (get(key_a)?, get(key_b)?);
        let Some((na, nb)) = f(a.as_deref(), b.as_deref()) else {
            return Ok(false);
        };
        set_meta_tx(&tx, key_a, &na)?;
        set_meta_tx(&tx, key_b, &nb)?;
        tx.commit()?;
        Ok(true)
    }

    /// Remove the value under `key` only while it is still `value`: a
    /// newer one stored in its place meanwhile stays. Returns whether a row
    /// was removed.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn delete_meta_if(&self, key: &str, value: &str) -> StoreResult<bool> {
        let n = self.lock().execute(
            "DELETE FROM meta WHERE key = ?1 AND value = ?2",
            params![key, value],
        )?;
        Ok(n > 0)
    }

    /// Remove the value under `key` if it is a JSON object whose number at
    /// `path` (a JSON path such as `$.at_ms`) is at most `max`, in one
    /// statement: a value stored in its place meanwhile with a larger
    /// number is kept. Returns whether a row was removed.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn delete_meta_at_most(&self, key: &str, path: &str, max: u64) -> StoreResult<bool> {
        let n = self.lock().execute(
            "DELETE FROM meta WHERE key = ?1 AND json_valid(value)
             AND json_type(value, ?2) = 'integer' AND json_extract(value, ?2) <= ?3",
            params![key, path, i64::try_from(max).unwrap_or(i64::MAX)],
        )?;
        Ok(n > 0)
    }

    /// Store a value under `key` (namespaced by the caller).
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn set_meta(&self, key: &str, value: &str) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_meta_tx(&tx, key, value)?;
        tx.commit()?;
        Ok(())
    }

    /// Store every `(key, value)` of `set` and remove every key of
    /// `delete`, in one transaction: all of it, or nothing.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn write_meta(&self, set: &[(String, String)], delete: &[String]) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for key in delete {
            tx.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        }
        for (key, value) in set {
            set_meta_tx(&tx, key, value)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reads `key`, lets `f` give its new value (`None`: leave it), and
    /// writes it, in one transaction. Returns the new value, if any.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn update_meta(
        &self,
        key: &str,
        f: impl FnOnce(Option<&str>) -> Option<String>,
    ) -> StoreResult<Option<String>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        let Some(new) = f(old.as_deref()) else {
            return Ok(None);
        };
        set_meta_tx(&tx, key, &new)?;
        tx.commit()?;
        Ok(Some(new))
    }

    // ---- relay cursor -----------------------------------------------------

    /// The relay mailbox cursor after the last acked envelope (0 at first).
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn cursor(&self) -> StoreResult<u64> {
        let v: Option<String> = self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = 'cursor'", [], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v.and_then(|s| s.parse().ok()).unwrap_or(0))
    }

    /// Move the cursor forward; it never goes back.
    ///
    /// # Errors
    ///
    /// On a database failure.
    pub fn set_cursor(&self, cursor: u64) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key = 'cursor'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if current
            .and_then(|s| s.parse::<u64>().ok())
            .is_none_or(|c| cursor > c)
        {
            tx.execute(
                "INSERT INTO meta (key, value) VALUES ('cursor', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [cursor.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// Open stores on this thread with `wait` for another opener.
    pub(crate) fn with_migration_wait(wait: std::time::Duration) {
        super::TEST_MIGRATION_WAIT.with(|c| c.set(Some(wait)));
    }

    use super::*;
    use crate::model::{Caps, DeliveryState, DisplayStatus, TaskState};

    /// A stored reason that is not shaped like a code is read as none
    /// (AD-02 client part); a code is kept.
    #[test]
    fn a_stored_reason_that_is_not_a_code_is_read_as_none() {
        let store = Store::open_in_memory().unwrap();
        let mut bad = view("bad", 1, Some(TaskState::Failed), "2026-01-01T00:00:00Z");
        bad.reason = Some(format!("Not a code\n{}", "x".repeat(500)));
        bad.reason_params.insert("by".into(), "peer".into());
        bad.waiting_on = Some("Not a code".into());
        let mut good = view("good", 1, Some(TaskState::Failed), "2026-01-01T00:00:00Z");
        good.reason = Some("grant_expired".into());
        store.put_task(&bad).unwrap();
        store.put_task(&good).unwrap();
        let read = store.task("bad").unwrap().unwrap();
        assert_eq!(read.reason, None);
        assert!(read.reason_params.is_empty());
        assert_eq!(read.waiting_on, None);
        assert_eq!(
            store
                .tasks()
                .unwrap()
                .iter()
                .find(|t| t.local_id == "bad")
                .unwrap()
                .reason,
            None
        );
        assert_eq!(
            store.task("good").unwrap().unwrap().reason.as_deref(),
            Some("grant_expired")
        );
    }

    fn view(id: &str, version: u64, state: Option<TaskState>, created: &str) -> TaskView {
        let mut t = TaskView {
            local_id: id.into(),
            task_id: None,
            context_id: "ctx".into(),
            agent_key: "p/a".into(),
            agent_name: "A".into(),
            peer_name: "Sam".into(),
            skill_id: None,
            mode: 1,
            caps: Caps::default(),
            b_caps: None,
            wall_clock_started_at: None,
            title: "t".into(),
            prompt: "p".into(),
            attachments: vec![],
            delivery: DeliveryState::Acked,
            state,
            reason: None,
            waiting_on: None,
            status_message: None,
            resubmittable: None,
            runtime_may_continue: None,
            may_continue_until: None,
            context_restarted: false,
            last_sign_of_life_at: None,
            turn_ended: false,
            conversation_epoch: None,
            starter: None,
            paid_instead: None,
            auto_pay_note: None,
            isolation: None,
            grant_id: None,
            waiting_until: None,
            follow_up_of: None,
            resubmit_of: None,
            resubmitted: false,
            artifacts: vec![],
            usage: None,
            provider_figure: None,
            trimmed: crate::bounds::Trimmed::default(),
            timeline: vec![],
            results_dir: None,
            created_at: created.into(),
            updated_at: created.into(),
            version,
            status: DisplayStatus::Sending,
            status_label: String::new(),
            reason_params: serde_json::Map::new(),
            actions: crate::model::TaskActions::default(),
            actions_rev: 0,
            actions_version: 0,
            mode3: None,
        };
        t.refresh_status();
        t
    }

    /// #386: the derived fields are never stored, and whatever a row holds
    /// in them (a retired status, a code a newer build added, nothing at
    /// all) the task still loads, with them derived again.
    #[test]
    fn derived_fields_are_not_stored_and_never_make_a_row_unreadable() {
        let store = Store::open_in_memory().unwrap();
        let mut t = view("l1", 1, Some(TaskState::Rejected), T0);
        t.reason = Some("approval_denied".into());
        t.touch();
        store.put_task(&t).unwrap();
        let raw: String = store
            .lock()
            .query_row("SELECT view FROM tasks WHERE local_id = 'l1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        let raw: serde_json::Value = serde_json::from_str(&raw).unwrap();
        for k in DERIVED {
            assert!(raw.get(k).is_none(), "{k} stored");
        }
        assert_eq!(
            store.task("l1").unwrap().unwrap().status,
            DisplayStatus::DeclinedByB
        );

        // Rows as an older or newer build wrote them.
        let mut old = serde_json::to_value(&t).unwrap();
        old["local_id"] = "old".into();
        old["status"] = "declined".into();
        old["status_label"] = "Declined".into();
        old.as_object_mut().unwrap().remove("actions");
        old.as_object_mut().unwrap().remove("reason_params");
        let mut newer = serde_json::to_value(&t).unwrap();
        newer["local_id"] = "newer".into();
        newer["reason"] = "grant_unknown".into();
        newer["status"] = "something_future".into();
        newer["actions"]["follow_up"] =
            serde_json::json!({"allowed": false, "why_not": "a_future_code"});
        for v in [&old, &newer] {
            store
                .lock()
                .execute(
                    "INSERT INTO tasks (local_id, version, terminal, created_at, view) \
                     VALUES (?1, 1, 1, ?2, ?3)",
                    params![v["local_id"].as_str().unwrap(), T0, v.to_string()],
                )
                .unwrap();
        }
        // Through every read path.
        let old_read = store.task("old").unwrap().unwrap();
        assert_eq!(old_read.status, DisplayStatus::DeclinedByB, "re-derived");
        assert_eq!(old_read.status_label, "Declined by the other computer");
        assert!(old_read.reason_params.is_empty());
        assert!(old_read.actions.follow_up.allowed);
        let newer_read = store.task("newer").unwrap().unwrap();
        assert_eq!(newer_read.status, DisplayStatus::NotAccepted);
        assert!(newer_read.actions.follow_up.allowed);
        assert_eq!(store.tasks().unwrap().len(), 3);
        assert_eq!(store.task_skeletons(None).unwrap().len(), 3);
    }

    /// Version 1 (no `context_id` column) is brought up when opened: the
    /// column is filled from the views, indexed, and kept in step, and the
    /// conversation query uses the index.
    #[test]
    fn a_version_1_store_is_migrated_and_conversations_are_found_by_index() {
        const V1_TASKS: &str = "CREATE TABLE tasks (
  local_id    TEXT PRIMARY KEY,
  version     INTEGER NOT NULL,
  terminal    INTEGER NOT NULL,
  created_at  TEXT NOT NULL,
  last_event_seq INTEGER,
  view        TEXT NOT NULL
);";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        {
            let v1 = SCHEMA
                .split_inclusive(");")
                .skip(1)
                .take(TABLES.len() - 1)
                .collect::<String>();
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&format!("{V1_TASKS}{v1}")).unwrap();
            let mut t = view("old", 1, Some(TaskState::Completed), T0);
            t.context_id = "c-old".into();
            c.execute(
                "INSERT INTO tasks (local_id, version, terminal, created_at, view) \
                 VALUES ('old', 1, 1, ?1, ?2)",
                params![T0, serde_json::to_string(&t).unwrap()],
            )
            .unwrap();
            c.execute(
                "INSERT INTO tasks (local_id, version, terminal, created_at, view) \
                 VALUES ('junk', 1, 1, ?1, 'not json')",
                [T0],
            )
            .unwrap();
            c.pragma_update(None, "user_version", 1).unwrap();
        }
        let s = Store::open(&path).unwrap();
        let v: i64 = s
            .lock()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        let ctx: Option<String> = s
            .lock()
            .query_row(
                "SELECT context_id FROM tasks WHERE local_id = 'old'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ctx.as_deref(), Some("c-old"), "backfilled");
        let ids = |s: &Store, c: &str| -> Vec<String> {
            s.task_skeletons(Some(&[c]))
                .unwrap()
                .into_iter()
                .map(|t| t.local_id)
                .collect()
        };
        assert_eq!(ids(&s, "c-old"), ["old"]);
        // Kept in step by every save.
        let mut n = view("new", 1, Some(TaskState::Working), T0);
        n.context_id = "c-new".into();
        s.put_task(&n).unwrap();
        assert_eq!(ids(&s, "c-new"), ["new"]);
        // The query uses the index, not a scan of every view.
        let plan: Vec<String> = s
            .lock()
            .prepare(&format!(
                "EXPLAIN QUERY PLAN SELECT {SKELETON} FROM tasks \
                 WHERE context_id IN (SELECT value FROM json_each(?1))"
            ))
            .unwrap()
            .query_map(["[\"c-new\"]"], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|p| p.contains("tasks_by_context")),
            "{plan:?}"
        );
        drop(s);
        // Opened again: nothing to do.
        assert_eq!(ids(&Store::open(&path).unwrap(), "c-old"), ["old"]);
    }

    /// Another process holding a store that still has to be migrated: the
    /// open says Batonly is upgrading its data, not "database is locked".
    #[test]
    fn an_open_during_another_s_migration_says_batonly_is_upgrading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let c = Connection::open(&path).unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        c.execute_batch("CREATE TABLE tasks (local_id TEXT PRIMARY KEY, version INTEGER NOT NULL, terminal INTEGER NOT NULL, created_at TEXT NOT NULL, last_event_seq INTEGER, view TEXT NOT NULL);")
            .unwrap();
        c.pragma_update(None, "user_version", 1).unwrap();
        c.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let Err(e) = Store::open(&path) else {
            panic!("opened while held");
        };
        assert!(matches!(e, StoreError::Upgrading(_)), "{e}");
        assert!(e.to_string().contains("upgrading its data"), "{e}");
        c.execute_batch("ROLLBACK;").unwrap();
    }

    /// The projection the actions are built from: only the conversations
    /// asked for, without the bulk of each task.
    #[test]
    fn skeletons_hold_only_the_conversations_asked_for_and_no_bulk() {
        let store = Store::open_in_memory().unwrap();
        for (id, ctx) in [("a", "c1"), ("b", "c1"), ("c", "c2"), ("d", "c3")] {
            let mut t = view(id, 1, Some(TaskState::Completed), T0);
            t.context_id = ctx.into();
            t.prompt = "a long prompt".repeat(100);
            t.timeline.push(crate::model::TimelineEntry {
                at: T0.into(),
                speaker: crate::model::Speaker::Me,
                text: "hi".into(),
            });
            t.results_dir = Some("/r".into());
            store.put_task(&t).unwrap();
        }
        let got = store.task_skeletons(Some(&["c1", "c3"])).unwrap();
        let mut ids: Vec<&str> = got.iter().map(|t| t.local_id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["a", "b", "d"]);
        for t in &got {
            assert!(t.prompt.is_empty() && t.timeline.is_empty());
            // What the actions look at is kept.
            assert_eq!(t.results_dir.as_deref(), Some("/r"));
            assert_eq!(t.state, Some(TaskState::Completed));
        }
        assert_eq!(store.task_skeletons(Some(&[])).unwrap().len(), 0);
        assert_eq!(store.task_skeletons(None).unwrap().len(), 4);
        // A row that isn't JSON fails neither query.
        store
            .lock()
            .execute(
                "INSERT INTO tasks (local_id, version, terminal, created_at, view, context_id) \
                 VALUES ('junk', 1, 1, ?1, 'not json', 'c1')",
                [T0],
            )
            .unwrap();
        assert_eq!(store.task_skeletons(None).unwrap().len(), 4);
        assert_eq!(store.task_skeletons(Some(&["c1"])).unwrap().len(), 2);
    }

    const T0: &str = "2026-11-12T10:00:00Z";

    #[test]
    fn tasks_survive_reopening_and_keep_the_highest_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        {
            let s = Store::open(&path).unwrap();
            assert!(
                s.put_task(&view("t1", 2, Some(TaskState::Working), T0))
                    .unwrap()
            );
            assert!(
                !s.put_task(&view("t1", 1, Some(TaskState::Submitted), T0))
                    .unwrap(),
                "older version ignored"
            );
            s.put_task(&view(
                "t2",
                1,
                Some(TaskState::Completed),
                "2026-11-12T11:00:00Z",
            ))
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        let all = s.tasks().unwrap();
        assert_eq!(
            all.iter().map(|t| t.local_id.as_str()).collect::<Vec<_>>(),
            ["t2", "t1"],
            "newest first"
        );
        assert_eq!(
            s.task("t1").unwrap().unwrap().state,
            Some(TaskState::Working)
        );
        assert_eq!(
            s.open_tasks()
                .unwrap()
                .iter()
                .map(|t| t.local_id.as_str())
                .collect::<Vec<_>>(),
            ["t1"]
        );
    }

    #[test]
    fn a_terminal_task_is_never_replaced_by_a_non_terminal_view() {
        let s = Store::open_in_memory().unwrap();
        s.put_task(&view("t", 5, Some(TaskState::Completed), T0))
            .unwrap();
        assert!(
            !s.put_task(&view("t", 6, Some(TaskState::Working), T0))
                .unwrap()
        );
        assert_eq!(
            s.task("t").unwrap().unwrap().state,
            Some(TaskState::Completed)
        );
        assert_eq!(s.open_tasks().unwrap().len(), 0);
        // A newer terminal view (say, with the final usage) is fine.
        assert!(
            s.put_task(&view("t", 7, Some(TaskState::Completed), T0))
                .unwrap()
        );
    }

    #[test]
    fn undelivered_counts_as_finished() {
        let s = Store::open_in_memory().unwrap();
        let mut t = view("t", 1, None, T0);
        t.delivery = DeliveryState::Expired;
        t.reason = Some("undelivered".into());
        s.put_task(&t).unwrap();
        assert!(
            s.open_tasks().unwrap().is_empty(),
            "nothing to reconcile: B never saw it"
        );
    }

    #[test]
    fn events_after_terminal_or_out_of_order_may_add_content_only() {
        let s = Store::open_in_memory().unwrap();
        s.put_task(&view("t", 1, Some(TaskState::Working), T0))
            .unwrap();
        let effect = |seq| {
            s.receive("B", seq, 0, Some("t"), |_, _, _| None)
                .unwrap()
                .effect
        };
        assert_eq!(effect(5), EventEffect::State);
        assert_eq!(
            effect(4),
            EventEffect::ContentOnly,
            "older event: may add an artifact, not change state"
        );
        assert_eq!(effect(7), EventEffect::State);
        s.put_task(&view("t", 2, Some(TaskState::Completed), T0))
            .unwrap();
        assert_eq!(
            effect(9),
            EventEffect::ContentOnly,
            "terminal: the final usage still lands"
        );
        assert_eq!(
            s.receive("B", 10, 0, Some("nope"), |_, _, _| None)
                .unwrap()
                .effect,
            EventEffect::Ignore
        );
    }

    #[test]
    fn receive_applies_the_callers_view_in_the_same_transaction() {
        let s = Store::open_in_memory().unwrap();
        s.put_task(&view("t", 1, Some(TaskState::Submitted), T0))
            .unwrap();
        let r = s
            .receive("B", 1, 0, Some("t"), |seq, effect, current| {
                assert_eq!((seq, effect), (SeqOutcome::InOrder, EventEffect::State));
                assert_eq!(
                    current.unwrap().state,
                    Some(TaskState::Submitted),
                    "the current view, read in the transaction"
                );
                Some(view("t", 2, Some(TaskState::Working), T0))
            })
            .unwrap();
        assert!(r.stored);
        assert_eq!(
            s.task("t").unwrap().unwrap().state,
            Some(TaskState::Working)
        );
    }

    #[test]
    fn a_failed_receive_records_nothing_so_redelivery_is_processed_again() {
        let s = Store::open_in_memory().unwrap();
        s.put_task(&view("t", 1, Some(TaskState::Working), T0))
            .unwrap();
        // The caller crashes while building the view:
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.receive("B", 1, 0, Some("t"), |_, _, _| {
                panic!("crash while applying")
            })
        }));
        assert!(result.is_err());
        // Nothing was committed: the redelivery is in order and may change state.
        let r = s.receive("B", 1, 0, Some("t"), |_, _, _| None).unwrap();
        assert_eq!((r.seq, r.effect), (SeqOutcome::InOrder, EventEffect::State));
    }

    #[test]
    fn gaps_stay_bounded_per_peer_however_often_seq_jumps() {
        let s = Store::open_in_memory().unwrap();
        let gaps = |peer: &str| -> i64 {
            s.lock_for_tests()
                .query_row("SELECT count(*) FROM gaps WHERE peer = ?1", [peer], |r| {
                    r.get(0)
                })
                .unwrap()
        };
        let jump = 2 * MAX_GAP_ENTRIES;
        let mut at = 0;
        for _ in 0..5 {
            at += jump;
            s.receive("B", at, 0, None, |_, _, _| None).unwrap();
        }
        assert_eq!(gaps("B"), to_i64(MAX_GAP_ENTRIES));
        // The most recent ones are kept: the one just below the last seq.
        assert_eq!(
            s.receive("B", at - 1, 0, None, |_, _, _| None).unwrap().seq,
            SeqOutcome::FillsGap
        );
        // Small gaps add up to the same bound, and another peer has its own.
        for _ in 0..(MAX_GAP_ENTRIES + 10) {
            at += 2;
            s.receive("B", at, 0, None, |_, _, _| None).unwrap();
        }
        assert_eq!(gaps("B"), to_i64(MAX_GAP_ENTRIES));
        s.receive("C", 3, 0, None, |_, _, _| None).unwrap();
        assert_eq!(gaps("C"), 2);
    }

    #[test]
    fn gaps_are_remembered_filled_and_given_up() {
        let s = Store::open_in_memory().unwrap();
        let seq = |n, now| s.receive("B", n, now, None, |_, _, _| None).unwrap().seq;
        assert_eq!(seq(1, 0), SeqOutcome::InOrder);
        assert_eq!(seq(4, 1_000), SeqOutcome::Gap { missing: 2 });
        assert_eq!(
            seq(2, 2_000),
            SeqOutcome::FillsGap,
            "42 arriving late fills its gap"
        );
        assert_eq!(
            seq(2, 2_000),
            SeqOutcome::Old,
            "the same envelope again is a duplicate"
        );
        assert_eq!(seq(5, 3_000), SeqOutcome::InOrder);
        assert!(
            s.give_up_gaps(30_000, 60_000).unwrap().is_empty(),
            "still waiting"
        );
        assert_eq!(
            s.give_up_gaps(61_000, 60_000).unwrap(),
            vec![("B".to_owned(), 3)]
        );
        assert_eq!(
            seq(3, 62_000),
            SeqOutcome::Old,
            "after giving up, a straggler is just old"
        );
        assert_eq!(
            s.receive("C", 1, 0, None, |_, _, _| None).unwrap().seq,
            SeqOutcome::InOrder,
            "per sender"
        );
    }

    #[test]
    fn outgoing_seq_starts_at_one_per_peer_and_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        {
            let s = Store::open(&path).unwrap();
            assert_eq!(s.reserve_seq("B").unwrap(), 1);
            assert_eq!(s.reserve_seq("B").unwrap(), 2);
            assert_eq!(s.reserve_seq("C").unwrap(), 1);
        }
        assert_eq!(
            Store::open(&path).unwrap().reserve_seq("B").unwrap(),
            3,
            "never reused after a restart"
        );
    }

    /// A row's note goes with the row, however the row goes; a note left
    /// without its row goes when the store is opened.
    #[test]
    fn an_outbox_note_goes_with_its_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.sqlite");
        let s = Store::open(&path).unwrap();
        let queue = |id: &str, peer: &str| {
            let out = Outgoing {
                envelope_id: id,
                peer,
                local_id: None,
                require: &[],
                created_ms: 1,
            };
            let note = (format!("{OUTBOX_NOTE}{id}"), "{}".to_owned());
            s.queue_envelope(None, &[note], &out, |_| Ok(vec![1]))
                .unwrap();
        };
        let has = |s: &Store, id: &str| s.meta(&format!("{OUTBOX_NOTE}{id}")).unwrap().is_some();
        for id in ["e1", "e2", "e3", "e4", "e5"] {
            queue(id, if id == "e4" || id == "e5" { "C" } else { "B" });
        }
        assert!(s.outbox_reseal("e1", &[2]).unwrap());
        assert!(!s.outbox_reseal("gone", &[2]).unwrap());
        assert_eq!(s.outbox_pending().unwrap()[0].bytes, [2]);
        s.outbox_done("e1").unwrap();
        assert!(s.outbox_withdraw("e2", &[]).unwrap());
        assert_eq!(s.outbox_drop_peer("C", Some("e5")).unwrap(), 1);
        assert!(!has(&s, "e1") && !has(&s, "e2") && !has(&s, "e4"));
        assert!(has(&s, "e3") && has(&s, "e5"));
        // As an earlier build would: the row goes, its note stays.
        s.lock()
            .execute("DELETE FROM outbox WHERE envelope_id = 'e3'", [])
            .unwrap();
        drop(s);
        let s = Store::open(&path).unwrap();
        assert!(!has(&s, "e3") && has(&s, "e5"));
    }

    #[test]
    fn outbox_keeps_envelopes_until_confirmed_and_refuses_a_reseal() {
        let s = Store::open_in_memory().unwrap();
        let e = |id: &str, seq, bytes: &[u8]| OutboxEntry {
            envelope_id: id.into(),
            peer: "B".into(),
            seq,
            bytes: bytes.to_vec(),
            local_id: Some("t".into()),
            created_ms: 1,
        };
        s.outbox_add(&e("e2", 2, &[2])).unwrap();
        s.outbox_add(&e("e1", 1, &[1])).unwrap();
        s.outbox_add(&e("e1", 1, &[1])).unwrap();
        assert!(matches!(
            s.outbox_add(&e("e1", 1, &[9])),
            Err(StoreError::ResealedRetry(_))
        ));
        let pending = s.outbox_pending().unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|p| p.envelope_id.as_str())
                .collect::<Vec<_>>(),
            ["e1", "e2"],
            "seq order, no duplicate"
        );
        assert_eq!(pending[0].bytes, vec![1], "the original bytes are kept");
        s.outbox_done("e1").unwrap();
        assert_eq!(s.outbox_pending().unwrap().len(), 1);
    }

    #[test]
    fn cursor_only_moves_forward() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.cursor().unwrap(), 0);
        s.set_cursor(10).unwrap();
        s.set_cursor(7).unwrap();
        assert_eq!(s.cursor().unwrap(), 10);
    }

    #[test]
    fn concurrent_saves_keep_the_highest_version() {
        let s = std::sync::Arc::new(Store::open_in_memory().unwrap());
        let handles: Vec<_> = (1..=20)
            .map(|v| {
                let s = s.clone();
                std::thread::spawn(move || {
                    s.put_task(&view("t", v, Some(TaskState::Working), T0))
                        .unwrap()
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(s.task("t").unwrap().unwrap().version, 20);
    }

    /// Every file in `dir`, by name, with its bytes.
    fn snapshot(dir: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
        let mut all: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.file_name(), std::fs::read(e.path()).unwrap())
            })
            .collect();
        all.sort();
        all
    }

    /// A store holding one task, then stamped with version `v`.
    fn stamped(path: &Path, v: i64) {
        let s = Store::open(path).unwrap();
        s.put_task(&view("kept", 1, Some(TaskState::Working), T0))
            .unwrap();
        drop(s);
        let c = Connection::open(path).unwrap();
        c.pragma_update(None, "user_version", v).unwrap();
    }

    fn refusal(path: &Path) -> (Unusable, String) {
        let Err(e) = Store::open(path) else {
            panic!("opened");
        };
        let msg = e.to_string();
        let StoreError::Refused { path: p, problem } = e else {
            panic!("{msg}");
        };
        assert_eq!(p, path);
        assert!(msg.contains(&path.display().to_string()), "{msg}");
        assert!(msg.contains("Nothing was deleted or moved"), "{msg}");
        (problem, msg)
    }

    #[test]
    fn a_newer_store_is_refused_and_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        // Characters a `file:` URI must escape, a non-ASCII one included.
        // `?` can't be in a Windows file name: there, the rest only.
        #[cfg(not(windows))]
        let name = "my störe #1 ?%.db";
        #[cfg(windows)]
        let name = "my störe #1 %.db";
        let path = dir.path().join(name);
        stamped(&path, SCHEMA_VERSION + 1);
        let before = snapshot(dir.path());
        let (problem, msg) = refusal(&path);
        assert_eq!(problem, Unusable::Newer(SCHEMA_VERSION + 1));
        assert!(
            msg.contains("a newer version of Batonly has already opened and updated this data"),
            "{msg}"
        );
        assert!(msg.contains("the app and the `batonly` command"), "{msg}");
        assert_eq!(snapshot(dir.path()), before, "same files, same bytes");
    }

    #[test]
    fn an_older_store_is_refused_with_how_to_start_over() {
        // Every older version so far migrates, so no file is refused as
        // "older" yet: the message is checked on its own.
        let path = Path::new("/data/requester.sqlite");
        let msg = refusal_message(path, &Unusable::Older(1));
        assert!(msg.contains("written by an older Batonly"), "{msg}");
        assert!(msg.contains("Nothing was deleted or moved"), "{msg}");
        assert!(
            msg.contains("requester.sqlite-wal and requester.sqlite-shm"),
            "{msg}"
        );
        assert!(msg.contains("stop any running `batonly` commands"), "{msg}");
    }

    #[test]
    fn a_damaged_file_is_refused_and_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        std::fs::write(&path, b"this is not a SQLite database, just some bytes.").unwrap();
        let before = snapshot(dir.path());
        let (problem, msg) = refusal(&path);
        assert!(matches!(problem, Unusable::Damaged(_)), "{problem:?}");
        assert!(msg.contains("damaged"), "{msg}");
        assert!(msg.contains("move a.db somewhere else"), "{msg}");
        assert_eq!(snapshot(dir.path()), before, "same files, same bytes");
    }

    #[test]
    fn version_0_with_foreign_tables_is_not_a_batonly_store() {
        // A table of another app, and one of ours with other columns.
        for sql in [
            "CREATE TABLE photos (id INTEGER PRIMARY KEY);",
            "CREATE TABLE tasks (local_id TEXT PRIMARY KEY);",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("a.db");
            Connection::open(&path).unwrap().execute_batch(sql).unwrap();
            let before = snapshot(dir.path());
            let (problem, msg) = refusal(&path);
            assert!(matches!(problem, Unusable::Damaged(_)), "{problem:?}");
            assert!(msg.contains("tables Batonly doesn't make"), "{msg}");
            assert_eq!(
                snapshot(dir.path()),
                before,
                "{sql}: same files, same bytes"
            );
        }
    }

    #[test]
    fn an_unfinished_creation_is_completed() {
        // Some of our tables, no version stamp: a crash or race between the
        // tables and the stamp before creation was one transaction.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let whole = SCHEMA.split_inclusive(");").take(2).collect::<String>();
        Connection::open(&path)
            .unwrap()
            .execute_batch(&whole)
            .unwrap();
        let s = Store::open(&path).unwrap();
        s.put_task(&view("t", 1, Some(TaskState::Working), T0))
            .unwrap();
        s.set_meta("k", "v").unwrap();
        drop(s);
        let c = Connection::open(&path).unwrap();
        let v: i64 = c
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    #[test]
    fn a_store_opens_again_through_a_relative_path() {
        // `--data-dir ./x` or `BATONLY_DATA_DIR=x`: the check's `file:`
        // URI must be made absolute.
        let dir = tempfile::tempdir_in(".").unwrap();
        let rel = Path::new(".")
            .join(dir.path().file_name().unwrap())
            .join("sub")
            .join("a.db");
        assert!(rel.is_relative());
        let s = Store::open(&rel).unwrap();
        s.put_task(&view("t", 1, Some(TaskState::Working), T0))
            .unwrap();
        drop(s);
        let s = Store::open(&rel).unwrap();
        assert_eq!(s.tasks().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_backslash_is_part_of_a_unix_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a\\b.db");
        let s = Store::open(&path).unwrap();
        s.put_task(&view("t", 1, Some(TaskState::Working), T0))
            .unwrap();
        drop(s);
        let s = Store::open(&path).unwrap();
        assert_eq!(s.tasks().unwrap().len(), 1);
        assert!(!dir.path().join("a").exists(), "not a directory separator");
    }

    #[test]
    fn several_processes_can_create_one_store_together() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (path, barrier) = (path.clone(), barrier.clone());
                // Separate connections, as separate processes would have.
                std::thread::spawn(move || {
                    // Eight openers on a loaded CI machine can each wait
                    // well past the tests' default 300 ms for the others'
                    // creation; production waits a minute.
                    with_migration_wait(std::time::Duration::from_secs(30));
                    barrier.wait();
                    Store::open(&path).map(drop)
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    }

    #[test]
    fn version_0_with_an_index_or_view_of_its_own_is_not_a_batonly_store() {
        let ours = SCHEMA.split_inclusive(");").next().unwrap();
        for extra in [
            "CREATE INDEX by_version ON tasks (version);",
            "CREATE VIEW all_tasks AS SELECT * FROM tasks;",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("a.db");
            Connection::open(&path)
                .unwrap()
                .execute_batch(&format!("{ours}{extra}"))
                .unwrap();
            let (problem, _) = refusal(&path);
            assert!(
                matches!(problem, Unusable::Damaged(_)),
                "{extra}: {problem:?}"
            );
        }
    }

    #[test]
    fn a_version_stamp_still_in_the_wal_is_refused_and_both_files_left_untouched() {
        // A crash left the newer stamp only in the -wal (no checkpoint).
        let live = tempfile::tempdir().unwrap();
        let src = live.path().join("a.db");
        drop(Store::open(&src).unwrap());
        let c = Connection::open(&src).unwrap();
        c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        c.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let wal = dir.path().join("a.db-wal");
        std::fs::copy(&src, &path).unwrap();
        std::fs::copy(live.path().join("a.db-wal"), &wal).unwrap();
        drop(c);
        let (db_before, wal_before) = (std::fs::read(&path).unwrap(), std::fs::read(&wal).unwrap());
        assert!(wal_before.len() > 32, "the stamp is in the -wal");
        let (problem, _) = refusal(&path);
        assert_eq!(problem, Unusable::Newer(SCHEMA_VERSION + 1));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            db_before,
            "main file unchanged"
        );
        assert_eq!(std::fs::read(&wal).unwrap(), wal_before, "-wal unchanged");
    }

    #[test]
    fn an_unreadable_row_is_skipped_not_fatal() {
        let s = Store::open_in_memory().unwrap();
        s.put_task(&view("good", 1, Some(TaskState::Working), T0))
            .unwrap();
        s.lock()
            .execute("INSERT INTO tasks (local_id, version, terminal, created_at, view) VALUES ('old', 1, 0, ?1, '{\"old\":1}')", [T0])
            .unwrap();
        let ids: Vec<String> = s.tasks().unwrap().into_iter().map(|t| t.local_id).collect();
        assert_eq!(ids, ["good"]);
    }

    #[test]
    fn counting_every_task_fails_closed_on_an_unreadable_row() {
        let s = Store::open_in_memory().unwrap();
        s.put_task(&view("good", 1, Some(TaskState::Working), T0))
            .unwrap();
        assert_eq!(s.tasks_all_readable().unwrap().len(), 1);
        s.lock()
            .execute("INSERT INTO tasks (local_id, version, terminal, created_at, view) VALUES ('old', 1, 0, ?1, '{\"old\":1}')", [T0])
            .unwrap();
        assert!(matches!(s.tasks_all_readable(), Err(StoreError::Json(_))));
        assert_eq!(s.tasks().unwrap().len(), 1, "the list still skips it");
    }

    #[test]
    fn the_change_count_grows_only_with_writes() {
        let s = Store::open_in_memory().unwrap();
        let before = s.changes();
        let _ = s.tasks().unwrap();
        assert_eq!(s.changes(), before, "reads change nothing");
        assert!(
            s.put_task(&view("t1", 1, None, "2026-11-13T00:00:00Z"))
                .unwrap()
        );
        let after = s.changes();
        assert!(after > before);
        // A stale write is refused and changes nothing.
        assert!(
            !s.put_task(&view("t1", 0, None, "2026-11-13T00:00:00Z"))
                .unwrap()
        );
        assert_eq!(s.changes(), after);
    }
}

#[cfg(test)]
#[path = "store_open_tests.rs"]
mod open_tests;
