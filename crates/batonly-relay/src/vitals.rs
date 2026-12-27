//! Opt-in beta usage vitals (G22a, #1227): `POST /v1/vitals`.
//!
//! One unauthenticated endpoint that takes a fixed list of coarse events
//! from the apps (a person turned it on) and keeps counts. Privacy first:
//!
//! - The body is `{event, install_id, app_version, os, ts}` and nothing
//!   else: other fields are dropped, an `event` outside the list is refused,
//!   and a code outside the fixed code lists is counted as `other`. The
//!   shapes are in `docs/protocol/examples/vitals.vector.json`, which the
//!   relay's and the app's tests both read.
//! - The handler reads the body and the `Content-Type` header, never the
//!   client's address or another header, writes no log line about a request,
//!   and the answer carries no body. The store holds no address, no header
//!   and no timestamp finer than an hour.
//! - Raw rows are deleted after about 90 days (the pruner runs hourly and
//!   truncates the write-ahead log, and deleted pages are zeroed); a daily
//!   counts table (no install ID) is kept.
//! - Off unless `[vitals] enabled = true`; then a route that answers `404`
//!   is what a relay without it looks like.
//!
//! Accepted risks (threat-model.md, row RL-11): anyone can post any allowed
//! event, so the counts can be poisoned or drowned and the route's budget
//! held empty by one sender; an install ID is a random number the app made,
//! not an identity.
//!
//! It is its own `SQLite` file beside the mailbox and shares no code with
//! the envelope path.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use rusqlite::{Connection, params};
use serde_json::Value;

use crate::config::VitalsConfig;
use crate::ip_limits::PreAuth;
use crate::rate::Bucket;
use crate::server::{Shared, close_if_unauthenticated};

/// The route.
pub const PATH: &str = "/v1/vitals";

/// Largest body read, bytes. A real event is about 150.
pub const MAX_BODY: usize = 1024;

/// Events without a detail.
pub const PLAIN_EVENTS: &[&str] = &[
    "app_opened",
    "setup_completed",
    "pair_completed",
    "first_task_received",
    "sharing_on_day_7",
    "update_installed",
];
/// The event that carries a step, `setup_step_reached:<1..6>`.
pub const STEP_EVENT: &str = "setup_step_reached";
/// Highest step.
pub const LAST_STEP: u8 = 6;
/// Codes after `setup_failed:`. Another code of the right shape is counted
/// as `other`.
pub const SETUP_FAILED_CODES: &[&str] = &[
    "relay_unreachable",
    "pairing_in_progress",
    "connector_stopped",
    "app_location",
    "existing_connector",
    "key_missing",
    "key_rejected",
    "runtime_not_found",
    "service_failed",
    "pair_ended",
    "cancelled",
];
/// Codes after `crash:`.
pub const CRASH_CODES: &[&str] = &["panic"];
/// The detail of a code outside the lists.
pub const OTHER: &str = "other";
/// Longest code (the shape check; the list is what is stored).
const MAX_CODE: usize = 40;
/// Longest app version.
const MAX_VERSION: usize = 24;
/// Operating systems.
pub const OSES: &[&str] = &["macos", "windows", "linux"];
/// Distinct versions counted per day; the rest are counted as `other`
/// (the raw row keeps the true one, so the owner's per-version view does
/// not lose them).
const MAX_VERSIONS_PER_DAY: i64 = 50;
/// Most rows the daily counts table may hold; beyond it only existing rows
/// count up.
const MAX_COUNT_ROWS: u64 = 200_000;
/// Days the daily counts are kept.
const COUNT_DAYS: i64 = 730;
/// A `ts` older than this, or further ahead than [`FUTURE_SLACK_S`], is
/// refused (a client that queued events while offline stays inside it).
const PAST_WINDOW_S: i64 = 7 * 86_400;
const FUTURE_SLACK_S: i64 = 3_600;
/// Installs the per-install limiter tracks at once.
const MAX_TRACKED_INSTALLS: usize = 50_000;
/// Lines of each list in the owner's summary.
const SUMMARY_TOP: usize = 20;
/// How often old rows are deleted, seconds.
pub const PRUNE_EVERY_S: u64 = 3_600;

/// One accepted event, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// One of the lists above.
    pub name: &'static str,
    /// The step number or the code; empty for a plain event.
    pub detail: String,
    /// 32 lowercase hex characters, made by the app.
    pub install_id: String,
    /// `1.2.3`, or `1.2.3-beta.1` / `1.2.3-rc.1`.
    pub app_version: String,
    /// `macos`, `windows` or `linux`.
    pub os: &'static str,
    /// Unix seconds, cut to the hour.
    pub ts_hour: i64,
}

/// Why a body was refused. Never sent back: the answer is a bare status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not a JSON object, or a field of the wrong type or shape.
    Shape,
    /// An event outside the list.
    Event,
    /// A `ts` outside the window.
    Time,
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CODE
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

fn is_version(s: &str) -> bool {
    let (core, pre) = s.split_once('-').map_or((s, None), |(c, p)| (c, Some(p)));
    let nums: Vec<&str> = core.split('.').collect();
    let num = |n: &str| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit());
    s.len() <= MAX_VERSION
        && nums.len() == 3
        && nums.iter().all(|n| num(n))
        && pre.is_none_or(|p| {
            p.split_once('.')
                .is_some_and(|(kind, n)| matches!(kind, "beta" | "rc") && num(n))
        })
}

/// The event name and its detail, when it is on the list.
fn parse_name(s: &str) -> Option<(&'static str, String)> {
    if let Some(name) = PLAIN_EVENTS.iter().find(|n| **n == s) {
        return Some((name, String::new()));
    }
    let (base, rest) = s.split_once(':')?;
    if base == STEP_EVENT {
        let step: u8 = rest.parse().ok()?;
        return ((1..=LAST_STEP).contains(&step) && rest == step.to_string())
            .then(|| (STEP_EVENT, rest.to_owned()));
    }
    let (name, list) = match base {
        "setup_failed" => ("setup_failed", SETUP_FAILED_CODES),
        "crash" => ("crash", CRASH_CODES),
        _ => return None,
    };
    is_code(rest).then(|| {
        let known = list.contains(&rest);
        (name, if known { rest } else { OTHER }.to_owned())
    })
}

/// Check a request body. Fields other than the five are dropped.
///
/// # Errors
///
/// [`Refused`] with the class of the problem.
pub fn parse(body: &[u8], now_s: i64) -> Result<Event, Refused> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return Err(Refused::Shape);
    };
    let text = |k: &str| map.get(k).and_then(Value::as_str).ok_or(Refused::Shape);
    let (name, detail) = parse_name(text("event")?).ok_or(Refused::Event)?;
    let install_id = text("install_id")?;
    let app_version = text("app_version")?;
    let os_text = text("os")?;
    let os = OSES.iter().find(|o| **o == os_text).ok_or(Refused::Shape)?;
    let ts = map
        .get("ts")
        .and_then(Value::as_i64)
        .ok_or(Refused::Shape)?;
    if !is_hex32(install_id) || !is_version(app_version) {
        return Err(Refused::Shape);
    }
    if ts < now_s - PAST_WINDOW_S || ts > now_s + FUTURE_SLACK_S {
        return Err(Refused::Time);
    }
    Ok(Event {
        name,
        detail,
        install_id: install_id.to_owned(),
        app_version: app_version.to_owned(),
        os,
        ts_hour: ts - ts.rem_euclid(3_600),
    })
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
    ts_hour INTEGER NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL,
    install_id TEXT NOT NULL,
    app_version TEXT NOT NULL,
    os TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts_hour);
CREATE TABLE IF NOT EXISTS counts (
    day INTEGER NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL,
    app_version TEXT NOT NULL,
    os TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (day, event, detail, app_version, os)
) WITHOUT ROWID;
";

/// What the store keeps and for how long.
#[derive(Debug, Clone, Copy)]
pub struct Caps {
    /// Raw rows at once; the oldest go first.
    pub max_rows: u64,
    /// Raw rows per day of `ts`, so one day's flood costs one day.
    pub rows_per_day: u64,
}

impl Caps {
    /// The caps for a config.
    #[must_use]
    pub fn of(cfg: &VitalsConfig) -> Self {
        Self {
            max_rows: cfg.max_rows,
            rows_per_day: (cfg.max_rows / u64::from(cfg.retention_days.max(1))).max(1),
        }
    }
}

#[derive(Debug)]
struct Inner {
    conn: Connection,
    /// Raw rows and counts rows, kept so no accepted event counts a table.
    raw_rows: u64,
    count_rows: u64,
}

/// The store: raw rows for about the retention, daily counts for longer.
#[derive(Debug)]
pub struct Store {
    inner: Mutex<Inner>,
}

/// A store error: SQLite's text, which holds nothing about a request.
#[derive(Debug)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self(e.to_string())
    }
}

/// The tables, for the test of what is stored.
#[derive(Debug, Clone, Copy)]
pub enum Table {
    /// Raw rows.
    Events,
    /// Daily counts.
    Counts,
}

fn rows_of(conn: &Connection, table: &str) -> Result<u64, StoreError> {
    let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

impl Store {
    /// Open (creating it owner-only) the vitals database at `path`.
    ///
    /// # Errors
    ///
    /// The file cannot be created or opened.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        match o.open(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(StoreError(format!("cannot create {}: {e}", path.display()))),
        }
        Self::init(Connection::open(path)?)
    }

    /// A private in-memory store (tests, and a relay with no database file).
    ///
    /// # Errors
    ///
    /// `SQLite` failure.
    pub fn in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        // Deleted rows are overwritten with zeros, not left in free pages.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        let (raw_rows, count_rows) = (rows_of(&conn, "events")?, rows_of(&conn, "counts")?);
        Ok(Self {
            inner: Mutex::new(Inner {
                conn,
                raw_rows,
                count_rows,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count the event on `now_s`'s day (the day it arrived, not the
    /// sender's), and keep its raw row with the true version unless the day
    /// is full (`caps.rows_per_day`); when the table is full the oldest rows
    /// go. A version beyond [`MAX_VERSIONS_PER_DAY`] new ones a day is
    /// counted as `other`.
    ///
    /// # Errors
    ///
    /// `SQLite` failure.
    pub fn record(&self, e: &Event, now_s: i64, caps: Caps) -> Result<(), StoreError> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let tx = inner.conn.transaction()?;
        let day = now_s.div_euclid(86_400);
        let version = capped_version(&tx, day, &e.app_version)?;
        let key = params![day, e.name, e.detail, version, e.os];
        let bumped = tx.execute(
            "UPDATE counts SET n = n + 1 WHERE day=?1 AND event=?2 AND detail=?3 AND app_version=?4 AND os=?5",
            key,
        )?;
        let mut new_count = 0;
        if bumped == 0 && inner.count_rows < MAX_COUNT_ROWS {
            tx.execute(
                "INSERT INTO counts (day, event, detail, app_version, os, n) VALUES (?1, ?2, ?3, ?4, ?5, 1)",
                key,
            )?;
            new_count = 1;
        }
        let day_start = e.ts_hour - e.ts_hour.rem_euclid(86_400);
        let today: i64 = tx.query_row(
            "SELECT COUNT(*) FROM events WHERE ts_hour >= ?1 AND ts_hour < ?2",
            [day_start, day_start + 86_400],
            |r| r.get(0),
        )?;
        let mut added = 0;
        if u64::try_from(today).unwrap_or(u64::MAX) < caps.rows_per_day {
            tx.execute(
                "INSERT INTO events (ts_hour, event, detail, install_id, app_version, os) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![e.ts_hour, e.name, e.detail, e.install_id, e.app_version, e.os],
            )?;
            added = 1;
        }
        let mut shed = 0;
        let over = (inner.raw_rows + added).saturating_sub(caps.max_rows);
        if over > 0 {
            shed = tx.execute(
                "DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY ts_hour LIMIT ?1)",
                [i64::try_from(over).unwrap_or(i64::MAX)],
            )?;
        }
        tx.commit()?;
        inner.raw_rows = (inner.raw_rows + added).saturating_sub(shed as u64);
        inner.count_rows += new_count;
        Ok(())
    }

    /// Delete raw rows older than `days` days (about: a row with a `ts` an
    /// hour ahead lives an hour longer, and the pass runs hourly) and counts
    /// older than the count retention, then empty the write-ahead log, so
    /// the deleted rows are in no file. Returns the raw rows deleted.
    ///
    /// # Errors
    ///
    /// `SQLite` failure.
    pub fn prune(&self, now_s: i64, days: u32) -> Result<usize, StoreError> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let cutoff = now_s - i64::from(days) * 86_400 + 3_600;
        let gone = inner
            .conn
            .execute("DELETE FROM events WHERE ts_hour < ?1", [cutoff])?;
        inner.conn.execute(
            "DELETE FROM counts WHERE day < ?1",
            [now_s.div_euclid(86_400) - COUNT_DAYS],
        )?;
        inner.raw_rows = rows_of(&inner.conn, "events")?;
        inner.count_rows = rows_of(&inner.conn, "counts")?;
        // Reports a busy writer as data, not as an error: try again next hour.
        let _ = inner
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        Ok(gone)
    }

    /// Raw rows now.
    ///
    /// # Errors
    ///
    /// `SQLite` failure.
    pub fn raw_rows(&self) -> Result<u64, StoreError> {
        Ok(self.lock().raw_rows)
    }

    /// The columns of a table, for the test that nothing about a sender is
    /// stored.
    ///
    /// # Errors
    ///
    /// `SQLite` failure.
    pub fn columns(&self, table: Table) -> Result<Vec<String>, StoreError> {
        let name = match table {
            Table::Events => "events",
            Table::Counts => "counts",
        };
        let guard = self.lock();
        let mut st = guard.conn.prepare(&format!("PRAGMA table_info({name})"))?;
        let rows = st.query_map([], |r| r.get::<_, String>(1))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// `version`, or `other` when `day` already counts [`MAX_VERSIONS_PER_DAY`]
/// other versions.
fn capped_version(
    tx: &rusqlite::Transaction<'_>,
    day: i64,
    version: &str,
) -> Result<String, StoreError> {
    let known: i64 = tx.query_row(
        "SELECT COUNT(*) FROM counts WHERE day=?1 AND app_version=?2",
        params![day, version],
        |r| r.get(0),
    )?;
    let distinct: i64 = tx.query_row(
        "SELECT COUNT(DISTINCT app_version) FROM counts WHERE day=?1",
        [day],
        |r| r.get(0),
    )?;
    Ok(if known > 0 || distinct < MAX_VERSIONS_PER_DAY {
        version.to_owned()
    } else {
        OTHER.to_owned()
    })
}

/// The limiters: the whole route, each install, and new installs.
#[derive(Debug)]
pub struct Limits {
    global: Bucket,
    new_installs: Bucket,
    installs: HashMap<String, Bucket>,
    per_install: u64,
}

impl Limits {
    fn new(cfg: &VitalsConfig, now_ms: i64) -> Self {
        Self {
            global: Bucket::new(cfg.global_per_minute, cfg.global_per_minute, 60_000, now_ms),
            new_installs: Bucket::new(
                cfg.new_installs_per_minute,
                cfg.new_installs_per_minute,
                60_000,
                now_ms,
            ),
            installs: HashMap::new(),
            per_install: cfg.per_install_per_hour,
        }
    }

    /// Take a token for this install, one for a first sight of it, and one
    /// from the route's own bucket. Made-up install IDs cost a token from
    /// the small new-install bucket each, so a flood of them cannot empty
    /// the route's bucket for the known installs.
    ///
    /// # Errors
    ///
    /// The wait in milliseconds. A new install is refused while
    /// [`MAX_TRACKED_INSTALLS`] are tracked and none is idle.
    pub fn take(&mut self, install: &str, now_ms: i64) -> Result<(), u64> {
        let known = self.installs.contains_key(install);
        if !known {
            self.new_installs.check(1, now_ms)?;
        }
        self.global.check(1, now_ms)?;
        if !known && self.installs.len() >= MAX_TRACKED_INSTALLS {
            self.installs.retain(|_, b| !b.is_full(now_ms));
            if self.installs.len() >= MAX_TRACKED_INSTALLS {
                return Err(60_000);
            }
        }
        let per = self.per_install;
        let bucket = self
            .installs
            .entry(install.to_owned())
            .or_insert_with(|| Bucket::new(per, per, 3_600_000, now_ms));
        bucket.take(1, now_ms)?;
        if !known {
            self.new_installs.take(1, now_ms)?;
        }
        self.global.take(1, now_ms)
    }

    /// Installs tracked now.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.installs.len()
    }
}

/// What a running relay holds for the route.
#[derive(Debug)]
pub struct Vitals {
    pub(crate) store: Arc<Store>,
    limits: Mutex<Limits>,
    pub(crate) cfg: VitalsConfig,
    /// When a store failure was last logged (unix seconds), so a full disk
    /// is one line a minute, not one per event.
    last_warned: AtomicI64,
}

impl Vitals {
    /// The store and the limiters for `cfg`.
    #[must_use]
    pub fn new(store: Store, cfg: &VitalsConfig, now_ms: i64) -> Self {
        Self {
            store: Arc::new(store),
            limits: Mutex::new(Limits::new(cfg, now_ms)),
            cfg: cfg.clone(),
            last_warned: AtomicI64::new(i64::MIN),
        }
    }

    fn limits(&self) -> MutexGuard<'_, Limits> {
        self.limits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn warn_store(&self, now_s: i64, e: &StoreError) {
        let last = self.last_warned.load(Ordering::Relaxed);
        if now_s.saturating_sub(last) >= 60
            && self
                .last_warned
                .compare_exchange(last, now_s, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            // SQLite's own text only: nothing of the request.
            tracing::warn!("vitals store failed: {e}");
        }
    }
}

fn status(code: StatusCode) -> Response {
    let mut r = code.into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Whether the request says it is JSON. A browser form or a cross-site
/// request cannot send `application/json` without a preflight the relay
/// does not answer, so a web page cannot post events for its visitor.
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        })
}

/// `POST /v1/vitals`. Reads the body and the `Content-Type` header and
/// nothing else of the request: not the client's address, not another
/// header (only the connection's own pre-auth slot, which holds no address
/// in any log). Answers a bare status.
pub(crate) async fn post(
    State(shared): State<Arc<Shared>>,
    preauth: Option<Extension<PreAuth>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let preauth = preauth.map(|e| e.0);
    let r = if is_json(&headers) {
        post_inner(&shared, body).await
    } else {
        status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
    };
    close_if_unauthenticated(r, preauth.as_ref())
}

async fn post_inner(shared: &Arc<Shared>, body: Body) -> Response {
    let Some(vitals) = shared.vitals.as_ref() else {
        return status(StatusCode::NOT_FOUND);
    };
    let wait = std::time::Duration::from_secs(vitals.cfg.body_wait_s);
    let bytes = match tokio::time::timeout(wait, Limited::new(body, MAX_BODY).collect()).await {
        Ok(Ok(c)) => c.to_bytes(),
        Ok(Err(e)) if e.downcast_ref::<LengthLimitError>().is_some() => {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(Err(_)) => return status(StatusCode::BAD_REQUEST),
        Err(_) => return status(StatusCode::REQUEST_TIMEOUT),
    };
    let millis = shared.now();
    let secs = millis.div_euclid(1000);
    let event = match parse(&bytes, secs) {
        Ok(e) => e,
        Err(Refused::Event) => return status(StatusCode::UNPROCESSABLE_ENTITY),
        Err(Refused::Shape | Refused::Time) => return status(StatusCode::BAD_REQUEST),
    };
    if let Err(wait_ms) = vitals.limits().take(&event.install_id, millis) {
        let mut r = status(StatusCode::TOO_MANY_REQUESTS);
        if let Ok(v) = HeaderValue::from_str(&wait_ms.div_ceil(1000).max(1).to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    let (store, caps) = (Arc::clone(&vitals.store), Caps::of(&vitals.cfg));
    match tokio::task::spawn_blocking(move || store.record(&event, secs, caps)).await {
        Ok(Ok(())) => status(StatusCode::NO_CONTENT),
        Ok(Err(e)) => {
            vitals.warn_store(secs, &e);
            status(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(_) => status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// The owner's summary: the setup funnel, installs per version, and the
/// codes, for the last `days` days. Opens the file read-only.
///
/// # Errors
///
/// The file cannot be opened, or `SQLite` failure.
pub fn summary(path: &Path, now_s: i64, days: u32) -> Result<String, StoreError> {
    use std::fmt::Write as _;
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let since = now_s - i64::from(days) * 86_400;
    let since_day = since.div_euclid(86_400);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Batonly vitals, last {days} days (counts; no addresses)"
    );
    let _ = writeln!(
        out,
        "\nFunnel (distinct installs that reached each step, from raw rows):"
    );
    let steps: Vec<(String, String)> = (1..=LAST_STEP)
        .map(|s| (STEP_EVENT.to_owned(), s.to_string()))
        .chain(
            [
                "setup_completed",
                "pair_completed",
                "first_task_received",
                "sharing_on_day_7",
            ]
            .map(|e| (e.to_owned(), String::new())),
        )
        .collect();
    for (event, detail) in steps {
        let n: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT install_id) FROM events WHERE ts_hour >= ?1 AND event = ?2 AND detail = ?3",
            params![since, event, detail],
            |r| r.get(0),
        )?;
        let label = if detail.is_empty() {
            event
        } else {
            format!("{event} {detail}")
        };
        let _ = writeln!(out, "  {label:<28}{n}");
    }
    let total: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT install_id) FROM events WHERE ts_hour >= ?1",
        [since],
        |r| r.get(0),
    )?;
    let _ = writeln!(out, "  (distinct installs seen)   {total}");
    let top = i64::try_from(SUMMARY_TOP).unwrap_or(20);
    let _ = writeln!(out, "\nInstalls per version (top {SUMMARY_TOP}):");
    let mut st = conn.prepare(
        "SELECT app_version, COUNT(DISTINCT install_id) FROM events WHERE ts_hour >= ?1 GROUP BY app_version ORDER BY 2 DESC, 1 LIMIT ?2",
    )?;
    for row in st.query_map(params![since, top], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (v, n) = row?;
        let _ = writeln!(out, "  {v:<28}{n}");
    }
    for (title, event) in [("Crash codes", "crash"), ("Setup failures", "setup_failed")] {
        let _ = writeln!(out, "\n{title} (from the daily counts, top {SUMMARY_TOP}):");
        let mut st = conn.prepare(
            "SELECT detail, SUM(n) FROM counts WHERE day >= ?1 AND event = ?2 GROUP BY detail ORDER BY 2 DESC, 1 LIMIT ?3",
        )?;
        for row in st.query_map(params![since_day, event, top], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (c, n) = row?;
            let _ = writeln!(out, "  {c:<28}{n}");
        }
    }
    let n: i64 = conn.query_row(
        "SELECT COALESCE(SUM(n), 0) FROM counts WHERE day >= ?1 AND event = 'update_installed'",
        [since_day],
        |r| r.get(0),
    )?;
    let _ = writeln!(out, "\nUpdates installed: {n}");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn body(event: &str) -> String {
        format!(
            r#"{{"event":"{event}","install_id":"{ID}","app_version":"0.9.1","os":"macos","ts":{NOW}}}"#
        )
    }

    #[test]
    fn the_list_is_fixed() {
        for ok in [
            "app_opened",
            "setup_completed",
            "pair_completed",
            "first_task_received",
            "sharing_on_day_7",
            "update_installed",
            "setup_step_reached:1",
            "setup_step_reached:6",
            "setup_failed:relay_unreachable",
            "setup_failed:some_new_code",
            "crash:panic",
        ] {
            assert!(parse(body(ok).as_bytes(), NOW).is_ok(), "{ok}");
        }
        for bad in [
            "app_closed",
            "",
            "setup_step_reached",
            "setup_step_reached:0",
            "setup_step_reached:7",
            "setup_step_reached:01",
            "setup_step_reached:-1",
            "setup_failed:",
            "setup_failed:Has Space",
            "setup_failed:a.b",
            "crash:../etc",
            "app_opened:1",
            "crash:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert_eq!(
                parse(body(bad).as_bytes(), NOW),
                Err(Refused::Event),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_code_outside_the_lists_is_stored_as_other() {
        let e = parse(body("setup_failed:sams_macbook_local").as_bytes(), NOW).unwrap();
        assert_eq!(e.detail, OTHER);
        let e = parse(body("crash:report_q3").as_bytes(), NOW).unwrap();
        assert_eq!(e.detail, OTHER);
        let e = parse(body("setup_failed:key_missing").as_bytes(), NOW).unwrap();
        assert_eq!(e.detail, "key_missing");
    }

    #[test]
    fn extra_fields_are_dropped_and_wrong_shapes_refused() {
        let with_extra = format!(
            r#"{{"event":"app_opened","install_id":"{ID}","app_version":"0.9.1","os":"macos","ts":{NOW},"ip":"203.0.113.9","name":"Sam"}}"#
        );
        let e = parse(with_extra.as_bytes(), NOW).unwrap();
        assert_eq!(e.name, "app_opened");
        assert!(!format!("{e:?}").contains("203.0.113.9"));
        assert!(!format!("{e:?}").contains("Sam"));
        for bad in [
            "[]",
            "null",
            "not json",
            r#"{"event":1}"#,
            &body("app_opened").replace("macos", "plan9"),
            &body("app_opened").replace("macos", "other"),
            &body("app_opened").replace(ID, "short"),
            &body("app_opened").replace(ID, &ID.to_uppercase()),
            &body("app_opened").replace(ID, "01234567-89ab-cdef-0123-456789abcdef"),
            &body("app_opened").replace("0.9.1", "0.9"),
            &body("app_opened").replace("0.9.1", "0.9.1 beta"),
            &body("app_opened").replace("0.9.1", "0.9.1-sams.macbook"),
            &body("app_opened").replace(&NOW.to_string(), "\"now\""),
        ] {
            assert_eq!(parse(bad.as_bytes(), NOW), Err(Refused::Shape), "{bad}");
        }
        let old = body("app_opened").replace(&NOW.to_string(), &(NOW - 8 * 86_400).to_string());
        assert_eq!(parse(old.as_bytes(), NOW), Err(Refused::Time));
        let ahead = body("app_opened").replace(&NOW.to_string(), &(NOW + 7_200).to_string());
        assert_eq!(parse(ahead.as_bytes(), NOW), Err(Refused::Time));
        for ok in ["0.9.1-beta.2", "1.0.0-rc.1"] {
            let b = body("app_opened").replace("0.9.1", ok);
            assert!(parse(b.as_bytes(), NOW).is_ok(), "{ok}");
        }
    }

    #[test]
    fn the_time_is_cut_to_the_hour() {
        let e = parse(body("app_opened").as_bytes(), NOW).unwrap();
        assert_eq!(e.ts_hour % 3_600, 0);
        assert!(NOW - e.ts_hour < 3_600);
    }

    fn event(name: &'static str, detail: &str, version: &str) -> Event {
        Event {
            name,
            detail: detail.to_owned(),
            install_id: ID.to_owned(),
            app_version: version.to_owned(),
            os: "macos",
            ts_hour: NOW - NOW % 3_600,
        }
    }

    const CAPS: Caps = Caps {
        max_rows: 10_000,
        rows_per_day: 10_000,
    };

    #[test]
    fn the_store_holds_no_sender_and_prunes_raw_rows_not_counts() {
        let s = Store::in_memory().unwrap();
        for table in [Table::Events, Table::Counts] {
            for c in &s.columns(table).unwrap() {
                for banned in ["ip", "addr", "header", "agent", "cookie", "host"] {
                    assert!(!c.contains(banned), "{c}");
                }
            }
        }
        assert!(
            !s.columns(Table::Counts)
                .unwrap()
                .contains(&"install_id".to_owned())
        );
        s.record(&event("app_opened", "", "0.9.1"), NOW, CAPS)
            .unwrap();
        s.record(&event("app_opened", "", "0.9.1"), NOW, CAPS)
            .unwrap();
        assert_eq!(s.raw_rows().unwrap(), 2);
        // Well before 90 days: kept; after: the raw rows go, the counts stay.
        assert_eq!(s.prune(NOW + 85 * 86_400, 90).unwrap(), 0);
        assert_eq!(s.prune(NOW + 91 * 86_400, 90).unwrap(), 2);
        assert_eq!(s.raw_rows().unwrap(), 0);
        let n: i64 = s
            .lock()
            .conn
            .query_row("SELECT SUM(n) FROM counts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }

    /// S-2: pruned rows are in no file: not in free pages, not in the log.
    #[test]
    fn a_pruned_install_id_is_in_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.db");
        let s = Store::open(&path).unwrap();
        let mut e = event("app_opened", "", "0.9.1");
        e.install_id = "feedfacefeedfacefeedfacefeedface".to_owned();
        s.record(&e, NOW, CAPS).unwrap();
        // Positive control: before the prune the id is in the files.
        let read_all = || {
            let mut all = Vec::new();
            for f in std::fs::read_dir(dir.path()).unwrap() {
                let path = f.unwrap().path();
                // `-shm` is SQLite's shared-memory index (no row content) and
                // is byte-range locked on Windows while the database is open.
                if path.to_string_lossy().ends_with("-shm") {
                    continue;
                }
                all.extend(std::fs::read(path).unwrap());
            }
            all
        };
        let has = |bytes: &[u8]| {
            bytes
                .windows(e.install_id.len())
                .any(|w| w == e.install_id.as_bytes())
        };
        assert!(has(&read_all()), "the control: the id was written");
        assert_eq!(s.prune(NOW + 100 * 86_400, 90).unwrap(), 1);
        assert!(!has(&read_all()), "the id is gone from every file");
    }

    #[test]
    fn a_full_day_and_a_full_table_shed_without_blinding() {
        let s = Store::in_memory().unwrap();
        let caps = Caps {
            max_rows: 5,
            rows_per_day: 3,
        };
        for _ in 0..10 {
            s.record(&event("app_opened", "", "0.9.1"), NOW, caps)
                .unwrap();
        }
        assert_eq!(
            s.raw_rows().unwrap(),
            3,
            "a day's cap: the flood costs one day"
        );
        // Rows of other days are not touched by that day's flood.
        let mut other = event("app_opened", "", "0.9.1");
        other.ts_hour -= 86_400;
        s.record(&other, NOW, caps).unwrap();
        assert_eq!(s.raw_rows().unwrap(), 4);
        // The counts kept counting.
        let n: i64 = s
            .lock()
            .conn
            .query_row("SELECT SUM(n) FROM counts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 11);
        // The table cap sheds the oldest, not the new.
        for d in 2..8 {
            let mut e = event("app_opened", "", "0.9.1");
            e.ts_hour -= d * 86_400;
            s.record(&e, NOW, caps).unwrap();
        }
        assert_eq!(s.raw_rows().unwrap(), 5);
        let newest: i64 = s
            .lock()
            .conn
            .query_row(
                "SELECT COUNT(*) FROM events WHERE ts_hour >= ?1",
                [NOW - NOW % 86_400],
                |r| r.get(0),
            )
            .unwrap();
        assert!(newest > 0, "the oldest rows went first");
    }

    #[test]
    fn made_up_versions_fold_in_the_counts_but_not_in_the_raw_rows() {
        let s = Store::in_memory().unwrap();
        for i in 0..80 {
            s.record(&event("app_opened", "", &format!("1.0.{i}")), NOW, CAPS)
                .unwrap();
        }
        let guard = s.lock();
        let counted: i64 = guard
            .conn
            .query_row("SELECT COUNT(DISTINCT app_version) FROM counts", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(counted, MAX_VERSIONS_PER_DAY + 1, "fifty and `other`");
        let raw: i64 = guard
            .conn
            .query_row("SELECT COUNT(DISTINCT app_version) FROM events", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(raw, 80, "the raw rows keep the true version");
    }

    fn cfg(per_install: u64, global: u64, new_installs: u64) -> VitalsConfig {
        VitalsConfig {
            enabled: true,
            per_install_per_hour: per_install,
            global_per_minute: global,
            new_installs_per_minute: new_installs,
            ..VitalsConfig::default()
        }
    }

    #[test]
    fn the_limits_are_per_install_and_for_the_route() {
        let mut l = Limits::new(&cfg(3, 100, 100), 0);
        for _ in 0..3 {
            l.take("a", 0).unwrap();
        }
        assert!(l.take("a", 0).is_err(), "the install's own bucket");
        l.take("b", 0).unwrap();
        l.take("a", 3_600_000).unwrap();
        let mut l = Limits::new(&cfg(100, 2, 100), 0);
        l.take("a", 0).unwrap();
        l.take("b", 0).unwrap();
        assert!(l.take("c", 0).is_err(), "the route's bucket");
    }

    /// S-3: a flood of made-up install IDs cannot empty the route's bucket
    /// for installs the route already knows.
    #[test]
    fn made_up_installs_do_not_starve_known_ones() {
        let mut l = Limits::new(&cfg(100, 600, 5), 0);
        l.take("real", 0).unwrap();
        let mut taken = 0;
        for i in 0..10_000 {
            if l.take(&format!("fake{i}"), 0).is_ok() {
                taken += 1;
            }
        }
        assert!(
            taken <= 5,
            "{taken}: new installs are a small bucket of their own"
        );
        l.take("real", 0).unwrap();
        // The map stays bounded however many IDs are made up over time.
        let mut l = Limits::new(&cfg(100, u64::MAX / 120_000, u64::MAX / 120_000), 0);
        for i in 0..=MAX_TRACKED_INSTALLS {
            let _ = l.take(&format!("{i}"), 0);
        }
        assert!(l.tracked() <= MAX_TRACKED_INSTALLS);
    }

    #[test]
    fn only_json_is_taken() {
        let mut h = HeaderMap::new();
        assert!(!is_json(&h));
        for (v, ok) in [
            ("application/json", true),
            ("Application/JSON; charset=utf-8", true),
            ("text/plain", false),
            ("application/x-www-form-urlencoded", false),
            ("multipart/form-data", false),
        ] {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(v));
            assert_eq!(is_json(&h), ok, "{v}");
        }
    }
}
