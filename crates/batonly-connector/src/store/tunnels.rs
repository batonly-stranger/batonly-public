//! Mode 3 tunnel records ([mode3.md § 7.2]): one row per attempt, written
//! ahead of everything the attempt creates outside the database, so a crash
//! at any later step leaves something the orphan sweep (§ 7.6) can find.
//!
//! States: `requested` (the key exists, `tunnel.request` is queued),
//! `offered` (A's offer was accepted: `stream_secret` is in the key store and
//! `known_hosts` is written), `running` (the master is up and the attempt is
//! published to the wrapper), `ended`. An ended row keeps `tunnel_id` and
//! `prev_tunnel_id` for the audit log and as the seen-set that makes a
//! `tunnel_id` single-use; its file, socket and key-store references are
//! cleared only once those are gone ([`TaskStore::forget_tunnel_files`]).
//!
//! **Never stored:** `stream_secret`. The row holds the name of its key-store
//! entry only (`secret_ref`).
//!
//! [mode3.md § 7.2]: ../../../../docs/protocol/mode3.md

use std::path::PathBuf;

use batonly_core::mode3::Ed25519PublicKey;
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use rusqlite::{OptionalExtension, Row, Transaction, params};

use super::{StoreError, TaskStore, corrupt, write_outbound};
use crate::mode3::{AttemptName, Mode3Runtime};
use crate::outbox::OutboxMessage;

/// Schema step 3: the `tunnels` table.
pub(super) const MIGRATION: &str = r"
CREATE TABLE tunnels (
    attempt TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    peer TEXT NOT NULL,
    runtime TEXT NOT NULL,
    state TEXT NOT NULL,
    tunnel_id TEXT UNIQUE,
    prev_tunnel_id TEXT,
    conn INTEGER,
    client_key TEXT NOT NULL,
    key_path TEXT,
    known_hosts_path TEXT,
    socket_dir TEXT,
    secret_ref TEXT,
    start_deadline INTEGER NOT NULL,
    expires_at INTEGER,
    end_reason TEXT,
    request_queued_at INTEGER,
    created_at INTEGER NOT NULL,
    offered_at INTEGER,
    running_at INTEGER,
    ended_at INTEGER,
    updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX tunnels_live_task ON tunnels (task_id) WHERE state <> 'ended';
CREATE INDEX tunnels_state ON tunnels (state);
CREATE INDEX tunnels_task ON tunnels (task_id, created_at);
";

/// Where an attempt's tunnel is (§ 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelState {
    /// The key exists and `tunnel.request` is (being) queued; waiting for
    /// A's offer within the start window.
    Requested,
    /// A's offer was accepted: the secret is in the key store, `known_hosts`
    /// is written. The runtime side is being built.
    Offered,
    /// The master is up and the attempt is published to the wrapper.
    Running,
    /// Torn down (or being torn down: see [`TunnelRecord::needs_cleanup`]).
    Ended,
}

impl TunnelState {
    /// The state as stored.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Offered => "offered",
            Self::Running => "running",
            Self::Ended => "ended",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        Ok(match s {
            "requested" => Self::Requested,
            "offered" => Self::Offered,
            "running" => Self::Running,
            "ended" => Self::Ended,
            _ => return Err(corrupt(format!("tunnel state {s:?}"))),
        })
    }
}

/// One attempt's tunnel record. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelRecord {
    /// The attempt (`rh-<attempt>`), minted by B, never reused.
    pub attempt: AttemptName,
    /// B's task ID (A-facing).
    pub task_id: String,
    /// A's device: the task's sender, the only device whose offer and close
    /// count.
    pub peer: DeviceId,
    /// The runtime the attempt runs on.
    pub runtime: Mode3Runtime,
    /// The state.
    pub state: TunnelState,
    /// From A's offer.
    pub tunnel_id: Option<Uuid7>,
    /// For a resubmission: the tunnel of the attempt it resubmits, which an
    /// offer reusing the kept sandbox names (§ 4.4).
    pub prev_tunnel_id: Option<Uuid7>,
    /// The last connection number (§ 3.1), once a master was started.
    pub conn: Option<u32>,
    /// The public half of the attempt's key, as sent in `tunnel.request`.
    pub client_key: Ed25519PublicKey,
    /// The private key file (`<data>/mode3/<task_id>/id_ed25519`).
    pub key_path: Option<PathBuf>,
    /// The one-line `known_hosts`, once offered.
    pub known_hosts_path: Option<PathBuf>,
    /// The short socket directory (`/tmp/bt-…`), once created.
    pub socket_dir: Option<PathBuf>,
    /// The key-store entry holding `stream_secret`, once offered.
    pub secret_ref: Option<String>,
    /// The start window's end: no offer by then is `start_timeout` (§ 5).
    pub start_deadline: Timestamp,
    /// The sandbox's hard end, from the offer.
    pub expires_at: Option<Timestamp>,
    /// Why it ended.
    pub end_reason: Option<String>,
    /// When `tunnel.request` was queued (in the same transaction).
    pub request_queued_at: Option<Timestamp>,
    /// Created (`requested`).
    pub created_at: Timestamp,
    /// Moved to `offered`.
    pub offered_at: Option<Timestamp>,
    /// Moved to `running`.
    pub running_at: Option<Timestamp>,
    /// Moved to `ended`.
    pub ended_at: Option<Timestamp>,
    /// Last changed.
    pub updated_at: Timestamp,
}

impl TunnelRecord {
    /// A new record in `requested` (§ 7.2 step 1).
    #[must_use]
    #[allow(clippy::too_many_arguments)] // one row's identity
    pub fn requested(
        attempt: AttemptName,
        task_id: String,
        peer: DeviceId,
        runtime: Mode3Runtime,
        client_key: Ed25519PublicKey,
        key_path: PathBuf,
        prev_tunnel_id: Option<Uuid7>,
        start_deadline: Timestamp,
        now: Timestamp,
    ) -> Self {
        Self {
            attempt,
            task_id,
            peer,
            runtime,
            state: TunnelState::Requested,
            tunnel_id: None,
            prev_tunnel_id,
            conn: None,
            client_key,
            key_path: Some(key_path),
            known_hosts_path: None,
            socket_dir: None,
            secret_ref: None,
            start_deadline,
            expires_at: None,
            end_reason: None,
            request_queued_at: None,
            created_at: now,
            offered_at: None,
            running_at: None,
            ended_at: None,
            updated_at: now,
        }
    }

    /// Whether the attempt still has resources to remove: anything not
    /// ended, or an ended record whose files, socket directory or key-store
    /// entry teardown hasn't confirmed gone.
    #[must_use]
    pub fn needs_cleanup(&self) -> bool {
        self.state != TunnelState::Ended
            || self.key_path.is_some()
            || self.known_hosts_path.is_some()
            || self.socket_dir.is_some()
            || self.secret_ref.is_some()
    }

    /// The connection number the next master uses: `conn + 1`, or 0 for
    /// the first (§ 3.1).
    #[must_use]
    pub fn next_conn(&self) -> u32 {
        self.conn.map_or(0, |c| c.saturating_add(1))
    }
}

/// What [`TaskStore::offer_tunnel`] records from an accepted offer.
#[derive(Debug, Clone)]
pub struct OfferUpdate<'a> {
    /// A's `tunnel_id`.
    pub tunnel_id: &'a Uuid7,
    /// The key-store entry the secret is under.
    pub secret_ref: &'a str,
    /// The written `known_hosts`.
    pub known_hosts_path: &'a std::path::Path,
    /// The sandbox's hard end.
    pub expires_at: Timestamp,
}

/// Why [`TaskStore::set_tunnel_conn`] refused a connection number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnRefused {
    /// No such attempt, or it isn't `offered` or `running`.
    #[error("the attempt is not live")]
    NotLive,
    /// The number would skip one or go back (§ 3.1: `conn + 1` only).
    #[error("connection {asked} after {current:?} skips or goes back")]
    OutOfOrder {
        /// The persisted number.
        current: Option<u32>,
        /// The number asked for.
        asked: u32,
    },
}

const COLUMNS: &str = "attempt, task_id, peer, runtime, state, tunnel_id, prev_tunnel_id, conn,
    client_key, key_path, known_hosts_path, socket_dir, secret_ref, start_deadline, expires_at,
    end_reason, request_queued_at, created_at, offered_at, running_at, ended_at, updated_at";

fn path_text(p: Option<&PathBuf>) -> Result<Option<&str>, StoreError> {
    p.map(|p| {
        p.to_str()
            .ok_or_else(|| corrupt(format!("non-UTF-8 path {}", p.display())))
    })
    .transpose()
}

fn ts(ms: Option<i64>) -> Option<Timestamp> {
    ms.map(Timestamp::from_unix_millis)
}

fn parsed<T: std::str::FromStr>(s: Option<String>, what: &str) -> Result<Option<T>, StoreError> {
    s.map(|s| s.parse().map_err(|_| corrupt(format!("{what} {s:?}"))))
        .transpose()
}

fn runtime_str(r: Mode3Runtime) -> &'static str {
    match r {
        Mode3Runtime::OpenClaw => "openclaw",
        Mode3Runtime::Hermes => "hermes",
    }
}

fn read_row(r: &Row<'_>) -> rusqlite::Result<RawRow> {
    Ok(RawRow {
        attempt: r.get(0)?,
        task_id: r.get(1)?,
        peer: r.get(2)?,
        runtime: r.get(3)?,
        state: r.get(4)?,
        tunnel_id: r.get(5)?,
        prev_tunnel_id: r.get(6)?,
        conn: r.get(7)?,
        client_key: r.get(8)?,
        key_path: r.get(9)?,
        known_hosts_path: r.get(10)?,
        socket_dir: r.get(11)?,
        secret_ref: r.get(12)?,
        start_deadline: r.get(13)?,
        expires_at: r.get(14)?,
        end_reason: r.get(15)?,
        request_queued_at: r.get(16)?,
        created_at: r.get(17)?,
        offered_at: r.get(18)?,
        running_at: r.get(19)?,
        ended_at: r.get(20)?,
        updated_at: r.get(21)?,
    })
}

struct RawRow {
    attempt: String,
    task_id: String,
    peer: String,
    runtime: String,
    state: String,
    tunnel_id: Option<String>,
    prev_tunnel_id: Option<String>,
    conn: Option<i64>,
    client_key: String,
    key_path: Option<String>,
    known_hosts_path: Option<String>,
    socket_dir: Option<String>,
    secret_ref: Option<String>,
    start_deadline: i64,
    expires_at: Option<i64>,
    end_reason: Option<String>,
    request_queued_at: Option<i64>,
    created_at: i64,
    offered_at: Option<i64>,
    running_at: Option<i64>,
    ended_at: Option<i64>,
    updated_at: i64,
}

impl RawRow {
    fn into_record(self) -> Result<TunnelRecord, StoreError> {
        Ok(TunnelRecord {
            attempt: AttemptName::new(&self.attempt)
                .map_err(|_| corrupt(format!("attempt {:?}", self.attempt)))?,
            task_id: self.task_id,
            peer: self
                .peer
                .parse()
                .map_err(|_| corrupt(format!("peer {:?}", self.peer)))?,
            runtime: match self.runtime.as_str() {
                "openclaw" => Mode3Runtime::OpenClaw,
                "hermes" => Mode3Runtime::Hermes,
                r => return Err(corrupt(format!("runtime {r:?}"))),
            },
            state: TunnelState::parse(&self.state)?,
            tunnel_id: parsed(self.tunnel_id, "tunnel_id")?,
            prev_tunnel_id: parsed(self.prev_tunnel_id, "prev_tunnel_id")?,
            conn: self
                .conn
                .map(|c| u32::try_from(c).map_err(|_| corrupt(format!("conn {c}"))))
                .transpose()?,
            client_key: self.client_key.parse().map_err(|_| corrupt("client_key"))?,
            key_path: self.key_path.map(PathBuf::from),
            known_hosts_path: self.known_hosts_path.map(PathBuf::from),
            socket_dir: self.socket_dir.map(PathBuf::from),
            secret_ref: self.secret_ref,
            start_deadline: Timestamp::from_unix_millis(self.start_deadline),
            expires_at: ts(self.expires_at),
            end_reason: self.end_reason,
            request_queued_at: ts(self.request_queued_at),
            created_at: Timestamp::from_unix_millis(self.created_at),
            offered_at: ts(self.offered_at),
            running_at: ts(self.running_at),
            ended_at: ts(self.ended_at),
            updated_at: Timestamp::from_unix_millis(self.updated_at),
        })
    }
}

fn query(
    tx: &Transaction<'_>,
    where_: &str,
    p: impl rusqlite::Params,
) -> Result<Vec<TunnelRecord>, StoreError> {
    let sql = format!("SELECT {COLUMNS} FROM tunnels {where_}");
    let mut stmt = tx.prepare(&sql)?;
    let rows = stmt.query_map(p, read_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?.into_record()?);
    }
    Ok(out)
}

fn one(tx: &Transaction<'_>, attempt: &AttemptName) -> Result<Option<TunnelRecord>, StoreError> {
    Ok(query(tx, "WHERE attempt = ?1", [attempt.as_str()])?
        .into_iter()
        .next())
}

fn unique_violation(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _)
        if f.code == rusqlite::ErrorCode::ConstraintViolation)
}

impl TaskStore {
    /// § 7.2 step 1: persist a new attempt's record (in `requested`).
    ///
    /// # Errors
    ///
    /// [`StoreError::Duplicate`] if the task already has a live (not ended)
    /// attempt or the attempt name exists; SQLite errors.
    pub fn insert_tunnel(&self, rec: &TunnelRecord) -> Result<(), StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let r = tx.execute(
            &format!(
                "INSERT INTO tunnels ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                 ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)"
            ),
            params![
                rec.attempt.as_str(),
                rec.task_id,
                rec.peer.as_str(),
                runtime_str(rec.runtime),
                rec.state.as_str(),
                rec.tunnel_id.as_ref().map(Uuid7::as_str),
                rec.prev_tunnel_id.as_ref().map(Uuid7::as_str),
                rec.conn,
                rec.client_key.to_b64u(),
                path_text(rec.key_path.as_ref())?,
                path_text(rec.known_hosts_path.as_ref())?,
                path_text(rec.socket_dir.as_ref())?,
                rec.secret_ref,
                rec.start_deadline.unix_millis(),
                rec.expires_at.map(Timestamp::unix_millis),
                rec.end_reason,
                rec.request_queued_at.map(Timestamp::unix_millis),
                rec.created_at.unix_millis(),
                rec.offered_at.map(Timestamp::unix_millis),
                rec.running_at.map(Timestamp::unix_millis),
                rec.ended_at.map(Timestamp::unix_millis),
                rec.updated_at.unix_millis(),
            ],
        );
        match r {
            Err(e) if unique_violation(&e) => return Err(StoreError::Duplicate),
            r => r?,
        };
        tx.commit()?;
        Ok(())
    }

    /// § 7.2 step 2: queue `tunnel.request` (`out`) for a `requested`
    /// attempt and note that it is queued, in one transaction. Returns
    /// `false` (nothing written) if the attempt isn't `requested` or its
    /// request is already queued.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn queue_tunnel_request(
        &self,
        attempt: &AttemptName,
        out: &[OutboxMessage],
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let Some(rec) = one(&tx, attempt)? else {
            return Ok(false);
        };
        let n = tx.execute(
            "UPDATE tunnels SET request_queued_at = ?2, updated_at = ?2
             WHERE attempt = ?1 AND state = 'requested' AND request_queued_at IS NULL",
            params![attempt.as_str(), now.unix_millis()],
        )?;
        if n == 0 {
            return Ok(false);
        }
        write_outbound(&tx, Some(&rec.task_id), now, out)?;
        tx.commit()?;
        Ok(true)
    }

    /// One attempt's record.
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn tunnel(&self, attempt: &AttemptName) -> Result<Option<TunnelRecord>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        one(&tx, attempt)
    }

    /// The task's live (not ended) attempt, if any.
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn live_tunnel_for_task(&self, task_id: &str) -> Result<Option<TunnelRecord>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        Ok(
            query(&tx, "WHERE task_id = ?1 AND state <> 'ended'", [task_id])?
                .into_iter()
                .next(),
        )
    }

    /// Whether the task has any tunnel row, live or ended: a task that has
    /// one ran (or was to run) as Mode 3, whatever its own record says.
    ///
    /// Only the existence of a row is asked (`EXISTS`): no row is read or
    /// parsed, so a damaged row still counts as one (a damaged row must not
    /// read as "no tunnel", nor as a store error that is not one).
    ///
    /// # Errors
    ///
    /// SQLite errors (the table cannot be queried).
    pub fn has_tunnel_for_task(&self, task_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM tunnels WHERE task_id = ?1)",
            [task_id],
            |r| r.get(0),
        )?)
    }

    /// The `tunnel_id` of the task's latest attempt that had one: what a
    /// resubmission of the task names as `prev_tunnel_id`.
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn last_tunnel_id(&self, task_id: &str) -> Result<Option<Uuid7>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        Ok(query(
            &tx,
            "WHERE task_id = ?1 AND tunnel_id IS NOT NULL ORDER BY created_at DESC, offered_at DESC",
            [task_id],
        )?
        .into_iter()
        .find_map(|r| r.tunnel_id))
    }

    /// Whether `tunnel_id` was ever seen, as an attempt's tunnel or as a
    /// `prev_tunnel_id` (§ 2.2: new for every attempt, never reused).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn tunnel_id_seen(&self, tunnel_id: &Uuid7) -> Result<bool, StoreError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT 1 FROM tunnels WHERE tunnel_id = ?1 OR prev_tunnel_id = ?1 LIMIT 1",
                [tunnel_id.as_str()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Records in any of `states`.
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn tunnels_in_states(
        &self,
        states: &[TunnelState],
    ) -> Result<Vec<TunnelRecord>, StoreError> {
        if states.is_empty() {
            return Ok(Vec::new());
        }
        let list = states
            .iter()
            .map(|s| format!("'{}'", s.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        query(
            &tx,
            &format!("WHERE state IN ({list}) ORDER BY created_at"),
            [],
        )
    }

    /// Ended records whose cleanup isn't confirmed ([`TunnelRecord::needs_cleanup`]).
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn uncleaned_ended_tunnels(&self) -> Result<Vec<TunnelRecord>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        query(
            &tx,
            "WHERE state = 'ended' AND (key_path IS NOT NULL OR known_hosts_path IS NOT NULL
               OR socket_dir IS NOT NULL OR secret_ref IS NOT NULL) ORDER BY created_at",
            [],
        )
    }

    /// Every record that still has resources to remove
    /// ([`TunnelRecord::needs_cleanup`]): attempts not ended and ended ones
    /// whose cleanup isn't confirmed. Each holds a sandbox slot.
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn tunnels_needing_cleanup(&self) -> Result<Vec<TunnelRecord>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        query(
            &tx,
            "WHERE state != 'ended' OR key_path IS NOT NULL OR known_hosts_path IS NOT NULL
               OR socket_dir IS NOT NULL OR secret_ref IS NOT NULL ORDER BY created_at",
            [],
        )
    }

    /// § 7.2 step 3: `requested` → `offered`. Returns `false` if the
    /// attempt isn't `requested` (a second offer, or already ended).
    ///
    /// # Errors
    ///
    /// [`StoreError::Duplicate`] if `tunnel_id` is another attempt's; SQLite
    /// errors.
    pub fn offer_tunnel(
        &self,
        attempt: &AttemptName,
        offer: &OfferUpdate<'_>,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let kh = offer
            .known_hosts_path
            .to_str()
            .ok_or_else(|| corrupt("non-UTF-8 known_hosts path"))?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let r = tx.execute(
            "UPDATE tunnels SET state = 'offered', tunnel_id = ?2, secret_ref = ?3,
                 known_hosts_path = ?4, expires_at = ?5, offered_at = ?6, updated_at = ?6
             WHERE attempt = ?1 AND state = 'requested'",
            params![
                attempt.as_str(),
                offer.tunnel_id.as_str(),
                offer.secret_ref,
                kh,
                offer.expires_at.unix_millis(),
                now.unix_millis()
            ],
        );
        let n = match r {
            Err(e) if unique_violation(&e) => return Err(StoreError::Duplicate),
            r => r?,
        };
        tx.commit()?;
        Ok(n == 1)
    }

    /// Notes the attempt's socket directory (before it is created, so the
    /// sweep finds it). Only while `offered` or `running`; returns whether
    /// it was written.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn set_tunnel_socket_dir(
        &self,
        attempt: &AttemptName,
        dir: &std::path::Path,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let d = dir
            .to_str()
            .ok_or_else(|| corrupt("non-UTF-8 socket directory"))?;
        let n = self.lock().execute(
            "UPDATE tunnels SET socket_dir = ?2, updated_at = ?3
             WHERE attempt = ?1 AND state IN ('offered', 'running')",
            params![attempt.as_str(), d, now.unix_millis()],
        )?;
        Ok(n == 1)
    }

    /// § 7.2 step 5: `offered` → `running`. Returns `false` if the attempt
    /// isn't `offered`.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn set_tunnel_running(
        &self,
        attempt: &AttemptName,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let n = self.lock().execute(
            "UPDATE tunnels SET state = 'running', running_at = ?2, updated_at = ?2
             WHERE attempt = ?1 AND state = 'offered'",
            params![attempt.as_str(), now.unix_millis()],
        )?;
        Ok(n == 1)
    }

    /// Persists the next master's connection number (§ 3.1): only for an
    /// `offered` or `running` attempt, and only `conn` itself again or
    /// `conn + 1` (0 for the first), never skipping a number.
    ///
    /// # Errors
    ///
    /// The outer error is SQLite; the inner says why the number was refused.
    pub fn set_tunnel_conn(
        &self,
        attempt: &AttemptName,
        conn_no: u32,
        now: Timestamp,
    ) -> Result<Result<(), ConnRefused>, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let Some(rec) = one(&tx, attempt)? else {
            return Ok(Err(ConnRefused::NotLive));
        };
        if !matches!(rec.state, TunnelState::Offered | TunnelState::Running) {
            return Ok(Err(ConnRefused::NotLive));
        }
        let ok = match rec.conn {
            None => conn_no == 0,
            Some(c) => conn_no == c || Some(conn_no) == c.checked_add(1),
        };
        if !ok {
            return Ok(Err(ConnRefused::OutOfOrder {
                current: rec.conn,
                asked: conn_no,
            }));
        }
        tx.execute(
            "UPDATE tunnels SET conn = ?2, updated_at = ?3 WHERE attempt = ?1",
            params![attempt.as_str(), conn_no, now.unix_millis()],
        )?;
        tx.commit()?;
        Ok(Ok(()))
    }

    /// Moves the attempt from `expected` to `ended` with `reason`, and
    /// queues `out` (B's `tunnel.close`) in the same transaction: a
    /// compare-and-set, so a caller acting on a record it read earlier
    /// changes nothing once another step moved it on. The file, socket and
    /// key-store references stay until [`Self::forget_tunnel_files`].
    /// Returns the record as it was, or `None` (nothing written) if it
    /// doesn't exist or isn't in `expected` (or `expected` is `Ended`).
    ///
    /// # Errors
    ///
    /// SQLite errors or a corrupt row.
    pub fn end_tunnel(
        &self,
        attempt: &AttemptName,
        expected: TunnelState,
        reason: &str,
        out: &[OutboxMessage],
        now: Timestamp,
    ) -> Result<Option<TunnelRecord>, StoreError> {
        self.alive()?;
        if expected == TunnelState::Ended {
            return Ok(None);
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let Some(rec) = one(&tx, attempt)? else {
            return Ok(None);
        };
        let n = tx.execute(
            "UPDATE tunnels SET state = 'ended', end_reason = ?2, ended_at = ?3, updated_at = ?3
             WHERE attempt = ?1 AND state = ?4",
            params![
                attempt.as_str(),
                reason,
                now.unix_millis(),
                expected.as_str()
            ],
        )?;
        if n == 0 {
            return Ok(None);
        }
        write_outbound(&tx, Some(&rec.task_id), now, out)?;
        tx.commit()?;
        Ok(Some(rec))
    }

    /// Teardown's last step (§ 7.6): the attempt's files, socket directory
    /// and key-store entry are gone, so only `tunnel_id` and
    /// `prev_tunnel_id` stay. Only for an ended record.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn forget_tunnel_files(
        &self,
        attempt: &AttemptName,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let n = self.lock().execute(
            "UPDATE tunnels SET key_path = NULL, known_hosts_path = NULL, socket_dir = NULL,
                 secret_ref = NULL, updated_at = ?2
             WHERE attempt = ?1 AND state = 'ended'",
            params![attempt.as_str(), now.unix_millis()],
        )?;
        Ok(n == 1)
    }
}
