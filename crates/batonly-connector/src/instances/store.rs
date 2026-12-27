//! The instance records in the connector's task store (instances.md § 2.2,
//! § 2.3, § 4): requesters and their devices, one record per instance, and
//! runtime contexts keyed by `(instance_id, context_id)`.
//!
//! Every change is one transaction. Lifecycle writes compare and bump
//! `generation` ([`TaskStore::write_instance`]); task-path notes
//! (`last_task_at`, `bytes_on_disk`) compare it without bumping, so they
//! never undo a transition and a transition never loses them.
//!
//! A purge keeps the row as a tombstone (state `purged`; skills, runtime
//! data and failure cleared; ID, requester and times kept), so the primary
//! key makes instance IDs never reusable. Its context rows stay as
//! tombstones too (no runtime context), which is how a later copy of the
//! same requester knows a conversation starts over (§ 6.1).

use std::collections::HashSet;

use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use super::ids::{ConversationEpoch, InstanceId, RequesterId};
use crate::store::{StoreError, TaskStore, corrupt};

/// Schema step 13 (12c 6a2 B5i): the quarantine's records, one row per
/// directory the connector moved there (the day's folder name, the copy's
/// ID, when). A sidecar file is not proof; this is.
pub(crate) const QUARANTINE_MIGRATION: &str = r"
CREATE TABLE IF NOT EXISTS instance_quarantine (
    entry TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    PRIMARY KEY (entry, instance_id)
);
";

/// Schema step 11 (after the phase tip's audit heads, CN-08/CN-09).
pub(crate) const MIGRATION: &str = r"
CREATE TABLE requesters (
    requester_id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    rotation_until INTEGER
);
CREATE TABLE requester_devices (
    device_id TEXT NOT NULL,
    requester_id TEXT NOT NULL REFERENCES requesters (requester_id),
    from_at INTEGER NOT NULL,
    until_at INTEGER
);
CREATE UNIQUE INDEX requester_devices_current_device
    ON requester_devices (device_id) WHERE until_at IS NULL;
CREATE UNIQUE INDEX requester_devices_current_requester
    ON requester_devices (requester_id) WHERE until_at IS NULL;
CREATE INDEX requester_devices_requester ON requester_devices (requester_id);
CREATE TABLE instances (
    instance_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    requester_id TEXT REFERENCES requesters (requester_id),
    grant_id TEXT,
    kind TEXT NOT NULL CHECK (kind IN ('instance', 'legacy')),
    payer TEXT CHECK (payer IN ('provider', 'requester')),
    state TEXT NOT NULL,
    generation INTEGER NOT NULL,
    epoch TEXT,
    skills TEXT,
    keep_until INTEGER,
    runtime TEXT,
    created_at INTEGER NOT NULL,
    last_task_at INTEGER,
    bytes_on_disk INTEGER NOT NULL DEFAULT 0,
    ended_reason TEXT,
    ended_at INTEGER,
    failed TEXT,
    token_pending INTEGER NOT NULL DEFAULT 0,
    op TEXT,
    prior_end TEXT,
    CHECK (kind = 'legacy' OR (requester_id IS NOT NULL AND grant_id IS NOT NULL
                               AND payer IS NOT NULL AND epoch IS NOT NULL))
);
CREATE UNIQUE INDEX instances_live_per_requester
    ON instances (requester_id, agent_id) WHERE state <> 'purged';
CREATE INDEX instances_state ON instances (state);
CREATE TABLE instance_contexts (
    instance_id TEXT NOT NULL REFERENCES instances (instance_id),
    context_id TEXT NOT NULL,
    runtime_context_id TEXT UNIQUE,
    PRIMARY KEY (instance_id, context_id)
);
CREATE INDEX instance_contexts_context ON instance_contexts (context_id);
";

/// An instance's state (§ 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    /// Record written, runtime change in progress.
    Creating,
    /// Serving.
    Ready,
    /// The grant ended; tasks draining, token removed.
    Suspended,
    /// A key rotation waits for B's re-check (§ 4.7).
    Held,
    /// Kept for a renewal until `keep_until`.
    Retained,
    /// Purge in progress.
    Purging,
    /// Tombstone.
    Purged,
    /// Create, sync or start failed.
    Failed,
}

impl InstanceState {
    /// Every state.
    pub const ALL: [Self; 8] = [
        Self::Creating,
        Self::Ready,
        Self::Suspended,
        Self::Held,
        Self::Retained,
        Self::Purging,
        Self::Purged,
        Self::Failed,
    ];

    /// The state as stored and in the control API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Ready => "ready",
            Self::Suspended => "suspended",
            Self::Held => "held",
            Self::Retained => "retained",
            Self::Purging => "purging",
            Self::Purged => "purged",
            Self::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| corrupt(format!("instance state {s:?}")))
    }

    /// Whether the lifecycle (§ 4, its diagram and § 4.1-4.9) has an edge
    /// from `self` to `to`. Staying in a state is not a transition.
    #[must_use]
    pub fn can_become(self, to: Self) -> bool {
        use InstanceState::{Creating, Failed, Held, Purged, Purging, Ready, Retained, Suspended};
        match self {
            // § 4.3: created, or failed.
            Creating => matches!(to, Ready | Failed),
            // The grant ends (§ 4.4, § 4.7); reset or `--fresh` purge under
            // one hold (§ 4.8); a later check fails it (§ 2.4, § 7.2).
            Ready => matches!(to, Suspended | Purging | Failed),
            // Drained: kept, held for a rotation, or purged (unpair,
            // declined rotation; § 4.6, § 4.7).
            Suspended => matches!(to, Retained | Held | Purging),
            // Held: confirmed (§ 4.7), confirmed with no grant left to
            // re-issue (kept as after an expiry), or declined, forced or
            // expired.
            Held => matches!(to, Ready | Retained | Purging),
            // Retained: a re-grant reattaches (§ 4.5), or retention ends
            // or B purges.
            Retained => matches!(to, Ready | Purging),
            // B purges, or retries (§ 4.8: the create steps again).
            Failed => matches!(to, Creating | Purging),
            Purging => to == Purged,
            Purged => false,
        }
    }
}

/// Whether a record is a requester's copy or the retired shared state
/// (`kind: legacy`, § 6.3; written by the migration PR).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceKind {
    /// A requester's copy.
    Instance,
    /// The retired shared state.
    Legacy,
}

impl InstanceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Legacy => "legacy",
        }
    }
}

/// Who pays for a copy's model calls (§ 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Payer {
    /// B (Mode 1).
    Provider,
    /// A (Mode 2).
    Requester,
}

impl Payer {
    /// As stored.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Requester => "requester",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "provider" => Ok(Self::Provider),
            "requester" => Ok(Self::Requester),
            _ => Err(corrupt(format!("payer {s:?}"))),
        }
    }
}

/// One approved skill a copy carries: its name and SHA-256 (§ 2.4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SkillPin {
    /// The skill's name.
    pub name: String,
    /// Lowercase hex SHA-256 of its `SKILL.md`.
    pub sha256: String,
}

/// The skills a copy carries and their combined hash (§ 2.3 `skills`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarriedSkills {
    /// Sorted by name.
    pub skills: Vec<SkillPin>,
    /// SHA-256 over every `name NUL sha256 LF`, in order.
    pub combined: String,
}

impl CarriedSkills {
    /// The set, sorted, with its combined hash.
    #[must_use]
    pub fn new(mut skills: Vec<SkillPin>) -> Self {
        skills.sort();
        skills.dedup();
        let mut h = Sha256::new();
        for s in &skills {
            h.update(s.name.as_bytes());
            h.update([0]);
            h.update(s.sha256.as_bytes());
            h.update(b"\n");
        }
        let combined = h
            .finalize()
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write as _;
                let _ = write!(acc, "{b:02x}");
                acc
            });
        Self { skills, combined }
    }
}

/// Why a copy isn't serving (`ended.reason`, § 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The grant was revoked.
    Revoked,
    /// The grant expired.
    Expired,
    /// A key rotation waits for B's re-check.
    RotationPending,
    /// B declined the rotation.
    RotationDeclined,
    /// Either side unpaired.
    Unpaired,
    /// `instance reset`.
    Reset,
    /// The agent was switched to `shared` (§ 6.1).
    IsolationShared,
}

impl EndReason {
    /// Every reason.
    pub const ALL: [Self; 7] = [
        Self::Revoked,
        Self::Expired,
        Self::RotationPending,
        Self::RotationDeclined,
        Self::Unpaired,
        Self::Reset,
        Self::IsolationShared,
    ];

    /// As stored and in the control API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::RotationPending => "rotation_pending",
            Self::RotationDeclined => "rotation_declined",
            Self::Unpaired => "unpaired",
            Self::Reset => "reset",
            Self::IsolationShared => "isolation_shared",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| corrupt(format!("end reason {s:?}")))
    }

    /// Whether this end is of the requester itself (an unpair or a
    /// declined rotation, § 4.6, § 4.7 step 4): none of its copies is ever
    /// reattached or recreated, and its devices stop mapping to it.
    #[must_use]
    pub fn ends_requester(self) -> bool {
        matches!(self, Self::Unpaired | Self::RotationDeclined)
    }

    /// Whether this end purges the copy once drained, without retention
    /// (§ 4.6, § 4.7 step 4).
    #[must_use]
    pub fn purges_at_once(self) -> bool {
        matches!(self, Self::Unpaired | Self::RotationDeclined | Self::Reset)
    }
}

/// `ended {reason, at}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// Why.
    pub reason: EndReason,
    /// When (for an expiry: `expires_at`).
    pub at: Timestamp,
}

/// A failure code (§ 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    /// Not enough free disk.
    DiskLow,
    /// The instance reached `max_instance_mb`.
    InstanceFull,
    /// The runtime config or home couldn't be written.
    RuntimeWriteFailed,
    /// The read-back didn't match.
    RuntimeVerifyFailed,
    /// An approved skill couldn't be copied or hash-checked.
    SkillCopyFailed,
    /// The skill files changed after the copy.
    SkillsChangedOutside,
    /// A Hermes gateway didn't become ready.
    GatewayStartFailed,
}

impl FailureCode {
    /// Every code (instances.md § 4.1 lists the same set; a test compares
    /// them).
    pub const ALL: [Self; 7] = [
        Self::DiskLow,
        Self::InstanceFull,
        Self::RuntimeWriteFailed,
        Self::RuntimeVerifyFailed,
        Self::SkillCopyFailed,
        Self::SkillsChangedOutside,
        Self::GatewayStartFailed,
    ];
}

/// `failed {code, params}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    /// The code.
    pub code: FailureCode,
    /// Its params (§ 4.1 table).
    #[serde(default)]
    pub params: Map<String, Value>,
}

/// A transition written ahead of its runtime change (§ 4.2), finished or
/// undone by the sweep after a crash (§ 4.9 step 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PendingOp {
    /// Building the copy (state `creating`).
    Create,
    /// B's retry of a failed copy (state `creating`): the copy holds a
    /// person's conversations, so an unfinished retry goes back to `failed`,
    /// never to a purge (12c PR 6a2 B1b).
    Retry,
    /// Reattaching a retained copy to a new grant (§ 4.5).
    Reattach {
        /// The new grant.
        grant_id: Uuid7,
        /// Its payer.
        payer: Payer,
    },
    /// Removing the token and aborting sessions (state `suspended`).
    Suspend,
    /// Confirming a rotation (§ 4.7): undone unless its one commit landed.
    Confirm {
        /// The re-issued grant.
        grant_id: Uuid7,
        /// The new device.
        new_device: DeviceId,
    },
    /// Purging (state `purging`); with `recreate`, a fresh copy for the same
    /// requester and agent follows in the tombstone's transaction (reset,
    /// `--fresh`).
    Purge {
        /// The copy to create next.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recreate: Option<Recreate>,
    },
}

/// The fresh copy a reset or `--fresh` purge is followed by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recreate {
    /// Its grant.
    pub grant_id: Uuid7,
    /// Its payer.
    pub payer: Payer,
    /// Its skills.
    pub skills: CarriedSkills,
}

/// An instance record (§ 2.3). Holds no secret and no content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceRecord {
    /// `rh-req-…`.
    pub instance_id: InstanceId,
    /// The shared agent.
    pub agent_id: String,
    /// The requester (§ 2.2).
    pub requester_id: RequesterId,
    /// The current grant.
    pub grant_id: Uuid7,
    /// Always [`InstanceKind::Instance`] in this build's API.
    pub kind: InstanceKind,
    /// Who pays.
    pub payer: Payer,
    /// State.
    pub state: InstanceState,
    /// Bumped on every lifecycle write (§ 4.2).
    pub generation: u64,
    /// The copy's `conversation_epoch`.
    pub epoch: ConversationEpoch,
    /// The skills it carries.
    pub skills: CarriedSkills,
    /// Set in `held` and `retained`, and on a `failed` copy once its grant
    /// ends.
    pub keep_until: Option<Timestamp>,
    /// The runtime's data ([`super::runtime::RuntimeRecord::data`]).
    pub runtime: Option<Value>,
    /// Created.
    pub created_at: Timestamp,
    /// The last task's time.
    pub last_task_at: Option<Timestamp>,
    /// Last measured size.
    pub bytes_on_disk: u64,
    /// Why it isn't serving.
    pub ended: Option<Ended>,
    /// Why it failed.
    pub failed: Option<Failure>,
    /// The token removal or session abort failed; the sweep retries.
    pub token_pending: bool,
    /// A transition written ahead and not yet marked done.
    pub op: Option<PendingOp>,
    /// The copy's own end (revoke, expiry, `isolation_shared`) recorded
    /// beside a key rotation's `rotation_pending`, whichever came first: the
    /// copy still goes at its own date, and a confirm doesn't revive it (it
    /// becomes `retained` under this end). Cleared on the tombstone.
    pub prior_end: Option<Ended>,
}

impl InstanceRecord {
    /// A new record in `creating`, generation 1, with a fresh epoch.
    #[must_use]
    pub fn creating(
        instance_id: InstanceId,
        requester_id: RequesterId,
        agent_id: &str,
        grant_id: Uuid7,
        payer: Payer,
        skills: CarriedSkills,
        now: Timestamp,
    ) -> Self {
        Self {
            instance_id,
            agent_id: agent_id.to_owned(),
            requester_id,
            grant_id,
            kind: InstanceKind::Instance,
            payer,
            state: InstanceState::Creating,
            generation: 1,
            epoch: ConversationEpoch::mint(),
            skills,
            keep_until: None,
            runtime: None,
            created_at: now,
            last_task_at: None,
            bytes_on_disk: 0,
            ended: None,
            failed: None,
            token_pending: false,
            op: Some(PendingOp::Create),
            prior_end: None,
        }
    }
}

const COLUMNS: &str = "instance_id, agent_id, requester_id, grant_id, kind, payer, state, \
    generation, epoch, skills, keep_until, runtime, created_at, last_task_at, bytes_on_disk, \
    ended_reason, ended_at, failed, token_pending, op, prior_end";

fn ms(t: Timestamp) -> i64 {
    t.unix_millis()
}

fn json_col<T: Serialize>(v: Option<&T>) -> Result<Option<String>, StoreError> {
    v.map(|v| serde_json::to_string(v).map_err(corrupt))
        .transpose()
}

fn parse_json<T: for<'de> Deserialize<'de>>(s: Option<String>) -> Result<Option<T>, StoreError> {
    s.map(|s| serde_json::from_str(&s).map_err(|e| corrupt(format!("instance column: {e}"))))
        .transpose()
}

fn read_row(r: &Row<'_>) -> Result<InstanceRecord, StoreError> {
    let text = |i: usize| -> Result<String, StoreError> { Ok(r.get::<_, String>(i)?) };
    let opt =
        |i: usize| -> Result<Option<String>, StoreError> { Ok(r.get::<_, Option<String>>(i)?) };
    let kind = match text(4)?.as_str() {
        "instance" => InstanceKind::Instance,
        other => {
            return Err(corrupt(format!(
                "instance kind {other:?} is not read by this build"
            )));
        }
    };
    let ended = match (opt(15)?, r.get::<_, Option<i64>>(16)?) {
        (Some(reason), Some(at)) => Some(Ended {
            reason: EndReason::parse(&reason)?,
            at: Timestamp::from_unix_millis(at),
        }),
        _ => None,
    };
    let state = InstanceState::parse(&text(6)?)?;
    Ok(InstanceRecord {
        instance_id: text(0)?.parse().map_err(corrupt)?,
        agent_id: text(1)?,
        requester_id: opt(2)?.unwrap_or_default().parse().map_err(corrupt)?,
        grant_id: opt(3)?.unwrap_or_default().parse().map_err(corrupt)?,
        kind,
        payer: Payer::parse(&opt(5)?.unwrap_or_default())?,
        state,
        generation: u64::try_from(r.get::<_, i64>(7)?).map_err(corrupt)?,
        epoch: opt(8)?.unwrap_or_default().parse().map_err(corrupt)?,
        skills: parse_json(opt(9)?)?.unwrap_or_default(),
        keep_until: r
            .get::<_, Option<i64>>(10)?
            .map(Timestamp::from_unix_millis),
        runtime: parse_json(opt(11)?)?,
        created_at: Timestamp::from_unix_millis(r.get(12)?),
        last_task_at: r
            .get::<_, Option<i64>>(13)?
            .map(Timestamp::from_unix_millis),
        bytes_on_disk: u64::try_from(r.get::<_, i64>(14)?).unwrap_or(0),
        ended,
        failed: parse_json(opt(17)?)?,
        token_pending: r.get::<_, i64>(18)? != 0,
        op: parse_json(opt(19)?)?,
        prior_end: parse_json(opt(20)?)?,
    })
}

/// SQLite's constraint failure (a primary key or unique index).
fn is_constraint(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation)
}

fn insert_in(tx: &Transaction<'_>, rec: &InstanceRecord) -> Result<(), StoreError> {
    let r = tx.execute(
        &format!(
            "INSERT INTO instances ({COLUMNS}) VALUES \
             (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)"
        ),
        params![
            rec.instance_id.as_str(),
            rec.agent_id,
            rec.requester_id.as_str(),
            rec.grant_id.as_str(),
            rec.kind.as_str(),
            rec.payer.as_str(),
            rec.state.as_str(),
            i64::try_from(rec.generation).map_err(corrupt)?,
            rec.epoch.as_str(),
            json_col(Some(&rec.skills))?,
            rec.keep_until.map(ms),
            json_col(rec.runtime.as_ref())?,
            ms(rec.created_at),
            rec.last_task_at.map(ms),
            i64::try_from(rec.bytes_on_disk).unwrap_or(i64::MAX),
            rec.ended.map(|e| e.reason.as_str()),
            rec.ended.map(|e| ms(e.at)),
            json_col(rec.failed.as_ref())?,
            i64::from(rec.token_pending),
            json_col(rec.op.as_ref())?,
            json_col(rec.prior_end.as_ref())?,
        ],
    );
    match r {
        Ok(_) => Ok(()),
        Err(e) if is_constraint(&e) => Err(StoreError::Duplicate),
        Err(e) => Err(e.into()),
    }
}

/// The lifecycle columns, compared on `expected` generation. Leaves
/// `last_task_at` and `bytes_on_disk` (task-path notes) alone.
fn write_in(tx: &Transaction<'_>, rec: &InstanceRecord, expected: u64) -> Result<bool, StoreError> {
    let n = tx.execute(
        "UPDATE instances SET grant_id = ?2, payer = ?3, state = ?4, generation = ?5, epoch = ?6,
             skills = ?7, keep_until = ?8, runtime = ?9, ended_reason = ?10, ended_at = ?11,
             failed = ?12, token_pending = ?13, op = ?14, prior_end = ?16
         WHERE instance_id = ?1 AND generation = ?15",
        params![
            rec.instance_id.as_str(),
            rec.grant_id.as_str(),
            rec.payer.as_str(),
            rec.state.as_str(),
            i64::try_from(rec.generation).map_err(corrupt)?,
            rec.epoch.as_str(),
            json_col(Some(&rec.skills))?,
            rec.keep_until.map(ms),
            json_col(rec.runtime.as_ref())?,
            rec.ended.map(|e| e.reason.as_str()),
            rec.ended.map(|e| ms(e.at)),
            json_col(rec.failed.as_ref())?,
            i64::from(rec.token_pending),
            json_col(rec.op.as_ref())?,
            i64::try_from(expected).map_err(corrupt)?,
            json_col(rec.prior_end.as_ref())?,
        ],
    )?;
    Ok(n == 1)
}

/// Whether the requester has a current device (a pairing that stands).
/// Every runtime context copy `id` minted stays known as the copy's
/// (left), so a late call for one is never taken for the shared runtime's.
/// Those rows hold connector-minted IDs only.
fn leave_live_contexts_in(tx: &Transaction<'_>, id: &str) -> Result<(), StoreError> {
    let live: Vec<String> = {
        let mut st = tx.prepare(
            "SELECT runtime_context_id FROM instance_contexts
             WHERE instance_id = ?1 AND runtime_context_id IS NOT NULL
               AND substr(context_id, 1, 1) <> char(1)",
        )?;
        st.query_map([id], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for rt in live {
        leave_in(tx, id, &rt)?;
    }
    Ok(())
}

/// The purge's context rows (#694 follow-up 2): an unpair or a declined
/// rotation forgets the requester, so its rows go; any other end keeps a
/// tombstone row per context, with no runtime context and A's
/// `context_id` only keyed-hashed ([`super::tombstone`]).
fn retire_contexts_in(
    tx: &Transaction<'_>,
    rec: &InstanceRecord,
    tombstones: &super::tombstone::Tombstones,
) -> Result<(), StoreError> {
    let id = rec.instance_id.as_str();
    leave_live_contexts_in(tx, id)?;
    if rec.ended.is_some_and(|e| e.reason.ends_requester()) {
        tx.execute(
            "DELETE FROM instance_contexts
             WHERE instance_id = ?1 AND substr(context_id, 1, 1) <> char(1)",
            [id],
        )?;
        return Ok(());
    }
    let key = tombstones.key()?;
    let rows: Vec<String> = {
        let mut st = tx.prepare(
            "SELECT context_id FROM instance_contexts
             WHERE instance_id = ?1 AND substr(context_id, 1, 1) <> char(1)",
        )?;
        st.query_map([id], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for c in rows {
        tx.execute(
            "DELETE FROM instance_contexts WHERE instance_id = ?1 AND context_id = ?2",
            params![id, c],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO instance_contexts (instance_id, context_id, runtime_context_id)
             VALUES (?1, ?2, NULL)",
            params![id, key.mac(&c)],
        )?;
    }
    Ok(())
}

/// The key of a left runtime context's row: a control character first,
/// which no `context_id` of A's has (admission refuses it).
fn left_key(runtime_context: &str) -> String {
    format!("\u{1}left/{runtime_context}")
}

/// Leave `runtime_context` of copy `id`: A's row loses it (the next
/// resolve mints a fresh one and says the conversation restarts), and a
/// row of its own keeps it mapped to the copy.
fn leave_in(tx: &Transaction<'_>, id: &str, runtime_context: &str) -> Result<(), StoreError> {
    let moved = tx.execute(
        "UPDATE instance_contexts SET runtime_context_id = NULL
         WHERE instance_id = ?1 AND runtime_context_id = ?2
           AND substr(context_id, 1, 1) <> char(1)",
        params![id, runtime_context],
    )?;
    if moved > 0 {
        tx.execute(
            "INSERT OR IGNORE INTO instance_contexts (instance_id, context_id, runtime_context_id)
             VALUES (?1, ?2, ?3)",
            params![id, left_key(runtime_context), runtime_context],
        )?;
    }
    Ok(())
}

fn has_current_device(tx: &Transaction<'_>, requester: &RequesterId) -> Result<bool, StoreError> {
    Ok(tx
        .query_row(
            "SELECT 1 FROM requester_devices WHERE requester_id = ?1 AND until_at IS NULL",
            [requester.as_str()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn requester_in(
    conn: &rusqlite::Connection,
    device: &DeviceId,
) -> Result<Option<RequesterId>, StoreError> {
    conn.query_row(
        "SELECT requester_id FROM requester_devices WHERE device_id = ?1 AND until_at IS NULL",
        [device.as_str()],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .map(|s| s.parse().map_err(corrupt))
    .transpose()
}

/// The task store's open transaction, as a [`crate::orchestrator::CopyGate`]
/// check reads it: the instance rows and the task rows are in one SQLite
/// file behind one connection, so a check made on this is atomic with the
/// task write it guards (12c PR 6a2 B1b, G2).
pub struct StoreTx<'a, 'c> {
    tx: &'a Transaction<'c>,
}

impl<'a, 'c> StoreTx<'a, 'c> {
    pub(crate) fn new(tx: &'a Transaction<'c>) -> Self {
        Self { tx }
    }

    /// Whether task `t` (of a copy) may deliver content now: its runtime
    /// context was minted in a copy that is `ready`, whose requester has no
    /// key rotation pending and still maps to the task's own device. Every
    /// other answer, and a store error, is `false` (fail closed).
    #[must_use]
    pub fn copy_may_deliver(&self, t: &crate::store::TaskRecord) -> bool {
        copy_may_deliver_in(self.tx, t).unwrap_or(false)
    }
}

fn copy_may_deliver_in(
    tx: &Transaction<'_>,
    t: &crate::store::TaskRecord,
) -> Result<bool, StoreError> {
    if t.runtime.context_id.is_empty() {
        return Ok(false);
    }
    let Some(id): Option<String> = tx
        .query_row(
            "SELECT instance_id FROM instance_contexts WHERE runtime_context_id = ?1",
            [t.runtime.context_id.as_str()],
            |r| r.get(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    let Some((state, requester)): Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT state, requester_id FROM instances WHERE instance_id = ?1 AND kind = 'instance'",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    else {
        return Ok(false);
    };
    if InstanceState::parse(&state)? != InstanceState::Ready {
        return Ok(false);
    }
    let Some(requester) = requester else {
        return Ok(false);
    };
    let requester: RequesterId = requester.parse().map_err(corrupt)?;
    let pending: Option<i64> = tx
        .query_row(
            "SELECT rotation_until FROM requesters WHERE requester_id = ?1",
            [requester.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if pending.is_some() {
        return Ok(false);
    }
    // The task's own device is still the requester's current one.
    Ok(requester_in(tx, &t.requester)?.is_some_and(|r| r == requester))
}

impl TaskStore {
    /// The requester a device currently maps to (§ 2.2).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn requester_for_device(
        &self,
        device: &DeviceId,
    ) -> Result<Option<RequesterId>, StoreError> {
        requester_in(&self.lock(), device)
    }

    /// A new requester whose current device is `device`, in one
    /// transaction. [`StoreError::Duplicate`] if the device already maps to
    /// one.
    ///
    /// # Errors
    ///
    /// SQLite errors, or [`StoreError::Duplicate`].
    pub fn insert_requester(
        &self,
        requester: &RequesterId,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO requesters (requester_id, created_at) VALUES (?1, ?2)",
            params![requester.as_str(), ms(now)],
        )
        .map_err(|e| {
            if is_constraint(&e) {
                StoreError::Duplicate
            } else {
                e.into()
            }
        })?;
        tx.execute(
            "INSERT INTO requester_devices (device_id, requester_id, from_at) VALUES (?1, ?2, ?3)",
            params![device.as_str(), requester.as_str(), ms(now)],
        )
        .map_err(|e| {
            if is_constraint(&e) {
                StoreError::Duplicate
            } else {
                e.into()
            }
        })?;
        tx.commit()?;
        Ok(())
    }

    /// The requester `device` maps to, minting one if it has none. Meant
    /// for the insert of an admitted starter task: a sender that is refused
    /// never gets a requester. Two racers for a new device end with one
    /// row: a [`StoreError::Duplicate`] is read again.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a mapping that vanished between the two reads.
    pub fn ensure_requester(
        &self,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<RequesterId, StoreError> {
        Ok(self.ensure_requester_noting(device, now)?.0)
    }

    /// [`Self::ensure_requester`], and whether this call inserted the row
    /// (not one that was there, or that a racing mint inserted): only a
    /// requester the caller inserted may be taken back
    /// ([`Self::discard_unused_requester`], #786).
    ///
    /// # Errors
    ///
    /// As [`Self::ensure_requester`].
    pub fn ensure_requester_noting(
        &self,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<(RequesterId, bool), StoreError> {
        if let Some(r) = self.requester_for_device(device)? {
            return Ok((r, false));
        }
        let fresh = RequesterId::mint();
        match self.insert_requester(&fresh, device, now) {
            Ok(()) => Ok((fresh, true)),
            Err(StoreError::Duplicate) => Ok((
                self.requester_for_device(device)?
                    .ok_or_else(|| corrupt("the requester mapping vanished"))?,
                false,
            )),
            Err(e) => Err(e),
        }
    }

    /// [`Self::end_requester`] for the requester `device` maps to, with no
    /// copies to write (a connector without per-requester copies): the
    /// mapping ends and the starter ledger is dropped as at any unpair.
    /// Nothing happens if the device maps to no requester.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn end_requester_of_device(
        &self,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        if let Some(r) = self.requester_for_device(device)? {
            self.end_requester(&r, now, &[])?;
        }
        Ok(())
    }

    /// Delete `requester`, with its device history, when it is unused: no
    /// copy (the context rows hang off copies), no device but one, and no
    /// starter ledger, unit or streak row. The read that decides and the
    /// delete are one transaction. For a requester the caller minted itself
    /// ([`Self::ensure_requester_noting`] said so) that a refused grant then
    /// left unused. Returns whether it went. A requester with anything of
    /// its own stays (#786, K6A-26).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn discard_unused_requester(&self, requester: &RequesterId) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let count = |sql: &str| -> Result<i64, StoreError> {
            Ok(tx.query_row(sql, [requester.as_str()], |row| row.get(0))?)
        };
        let used = count("SELECT COUNT(*) FROM instances WHERE requester_id = ?1")?
            + count("SELECT COUNT(*) FROM starter_ledger WHERE requester_id = ?1")?
            + count("SELECT COUNT(*) FROM starter_units WHERE requester_id = ?1")?
            + count("SELECT COUNT(*) FROM starter_requesters WHERE requester_id = ?1")?;
        let devices = count("SELECT COUNT(*) FROM requester_devices WHERE requester_id = ?1")?;
        if used > 0 || devices > 1 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM requester_devices WHERE requester_id = ?1",
            [requester.as_str()],
        )?;
        tx.execute(
            "DELETE FROM requesters WHERE requester_id = ?1",
            [requester.as_str()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Every device a requester has had: `(device, from, until)`, oldest
    /// first.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn requester_devices(
        &self,
        requester: &RequesterId,
    ) -> Result<Vec<(DeviceId, Timestamp, Option<Timestamp>)>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT device_id, from_at, until_at FROM requester_devices
             WHERE requester_id = ?1 ORDER BY from_at, rowid",
        )?;
        let rows = st
            .query_map([requester.as_str()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(d, f, u)| {
                Ok((
                    d.parse().map_err(corrupt)?,
                    Timestamp::from_unix_millis(f),
                    u.map(Timestamp::from_unix_millis),
                ))
            })
            .collect()
    }

    fn instances_where(
        &self,
        clause: &str,
        args: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<InstanceRecord>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM instances WHERE kind = 'instance' AND ({clause}) ORDER BY created_at, instance_id"
        ))?;
        let mut rows = st.query(args)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(read_row(r)?);
        }
        Ok(out)
    }

    /// [`StoreTx::copy_may_deliver`] on a transaction of its own (a check
    /// before something costly; the authoritative one is read inside the
    /// task's own transaction).
    #[must_use]
    pub fn copy_may_deliver(&self, t: &crate::store::TaskRecord) -> bool {
        let mut conn = self.lock();
        conn.transaction()
            .map_err(StoreError::from)
            .and_then(|tx| copy_may_deliver_in(&tx, t))
            .unwrap_or(false)
    }

    /// One instance record, tombstones included.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a corrupt row.
    pub fn instance(&self, id: &InstanceId) -> Result<Option<InstanceRecord>, StoreError> {
        Ok(self
            .instances_where("instance_id = ?1", &[&id.as_str()])?
            .into_iter()
            .next())
    }

    /// The requester's copy of `agent_id` that is not purged.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a corrupt row.
    pub fn live_instance(
        &self,
        requester: &RequesterId,
        agent_id: &str,
    ) -> Result<Option<InstanceRecord>, StoreError> {
        Ok(self
            .instances_where(
                "requester_id = ?1 AND agent_id = ?2 AND state <> 'purged'",
                &[&requester.as_str(), &agent_id],
            )?
            .into_iter()
            .next())
    }

    /// The requester's copies that are not purged.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a corrupt row.
    pub fn instances_of(&self, requester: &RequesterId) -> Result<Vec<InstanceRecord>, StoreError> {
        self.instances_where(
            "requester_id = ?1 AND state <> 'purged'",
            &[&requester.as_str()],
        )
    }

    /// Every instance that is not purged.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a corrupt row.
    pub fn unpurged_instances(&self) -> Result<Vec<InstanceRecord>, StoreError> {
        self.instances_where("state <> 'purged'", &[])
    }

    /// Record that the connector is moving copy `id`'s directory into the
    /// quarantine folder `entry` at `at` (written **before** the move: a
    /// record with no directory is harmless, a directory with no record is
    /// never deleted).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn record_quarantine(
        &self,
        entry: &str,
        id: &InstanceId,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        self.alive()?;
        self.lock().execute(
            "INSERT OR IGNORE INTO instance_quarantine (entry, instance_id, at_ms) VALUES (?1, ?2, ?3)",
            rusqlite::params![entry, id.as_str(), at.unix_millis()],
        )?;
        Ok(())
    }

    /// The copy IDs the connector recorded as moved into quarantine folder
    /// `entry`.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a stored ID that does not parse.
    pub fn quarantine_records(&self, entry: &str) -> Result<Vec<InstanceId>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT instance_id FROM instance_quarantine WHERE entry = ?1 ORDER BY instance_id",
        )?;
        let rows = st
            .query_map([entry], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|s| {
                s.parse()
                    .map_err(|_| corrupt(format!("quarantine id {s:?}")))
            })
            .collect()
    }

    /// Forget the record of `id` in quarantine folder `entry` (its
    /// directory was deleted).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn forget_quarantine(&self, entry: &str, id: &InstanceId) -> Result<(), StoreError> {
        self.alive()?;
        self.lock().execute(
            "DELETE FROM instance_quarantine WHERE entry = ?1 AND instance_id = ?2",
            rusqlite::params![entry, id.as_str()],
        )?;
        Ok(())
    }

    /// Every instance ID ever recorded, tombstones and legacy rows
    /// included.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn instance_ids_ever(&self) -> Result<HashSet<String>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare("SELECT instance_id FROM instances")?;
        let ids = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(ids)
    }

    /// Insert a new record, in one transaction with the check that its
    /// requester still has a current device: `false`, writing nothing, for
    /// a requester that was unpaired or declined (a stale `requester_id`
    /// gets nothing). [`StoreError::Duplicate`] for an ID ever used, or a
    /// second unpurged copy of the same requester and agent.
    ///
    /// # Errors
    ///
    /// SQLite errors, or [`StoreError::Duplicate`].
    pub fn insert_instance(&self, rec: &InstanceRecord) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if !has_current_device(&tx, &rec.requester_id)? {
            return Ok(false);
        }
        insert_in(&tx, rec)?;
        tx.commit()?;
        Ok(true)
    }

    /// A lifecycle write: the record's lifecycle columns, if its stored
    /// generation is still `expected`. Returns whether it was written.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn write_instance(&self, rec: &InstanceRecord, expected: u64) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let ok = write_in(&tx, rec, expected)?;
        tx.commit()?;
        Ok(ok)
    }

    /// A lifecycle write, and with `rotation` the requester's rotation
    /// window starting (unless one runs), in one transaction.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn write_instance_with_rotation(
        &self,
        rec: &InstanceRecord,
        expected: u64,
        rotation: Option<Timestamp>,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if !write_in(&tx, rec, expected)? {
            return Ok(false);
        }
        if let Some(until) = rotation {
            tx.execute(
                "UPDATE requesters SET rotation_until = ?2
                 WHERE requester_id = ?1 AND rotation_until IS NULL",
                params![rec.requester_id.as_str(), ms(until)],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// The purge's last step (§ 4.8), in one transaction: the record becomes
    /// the tombstone `rec` (state `purged`), its context rows lose their
    /// runtime context, and `then` (a reset's or `--fresh` copy) is
    /// inserted only if its requester still has a current device. Returns
    /// `None` if the generation moved (nothing written), else whether
    /// `then` was inserted.
    ///
    /// # Errors
    ///
    /// SQLite errors, or [`StoreError::Duplicate`] for `then`.
    pub fn tombstone_instance(
        &self,
        rec: &InstanceRecord,
        expected: u64,
        then: Option<&InstanceRecord>,
        now: Timestamp,
    ) -> Result<Option<bool>, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if !write_in(&tx, rec, expected)? {
            return Ok(None);
        }
        retire_contexts_in(&tx, rec, &self.tombstones)?;
        // An unpair or a declined rotation forgets the requester: its tasks'
        // text goes with the copy, now that they have drained (#597).
        let erase = rec.ended.is_some_and(|e| e.reason.ends_requester());
        if erase {
            crate::store::erase_ended_requesters_tasks_in(&tx, now)?;
        }
        let mut inserted = false;
        if let Some(next) = then
            && has_current_device(&tx, &next.requester_id)?
        {
            insert_in(&tx, next)?;
            inserted = true;
        }
        tx.commit()?;
        if erase {
            self.truncate_after_erase(&conn);
        }
        Ok(Some(inserted))
    }

    /// A rotation's confirm (§ 4.7 step 2), in one transaction: the old
    /// device's row ends, the new device's starts under the same requester,
    /// and each instance is written (compared on its expected generation).
    /// Returns `false`, writing nothing, if any generation moved.
    ///
    /// # Errors
    ///
    /// SQLite errors, or [`StoreError::Duplicate`] if the new device maps to
    /// a requester already.
    pub fn commit_rotation(
        &self,
        requester: &RequesterId,
        old_device: &DeviceId,
        new_device: &DeviceId,
        now: Timestamp,
        instances: &[(InstanceRecord, u64)],
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "UPDATE requester_devices SET until_at = ?3
             WHERE device_id = ?1 AND requester_id = ?2 AND until_at IS NULL",
            params![old_device.as_str(), requester.as_str(), ms(now)],
        )?;
        if n != 1 {
            return Err(corrupt(
                "the rotated-from device is not the requester's current one",
            ));
        }
        tx.execute(
            "INSERT INTO requester_devices (device_id, requester_id, from_at) VALUES (?1, ?2, ?3)",
            params![new_device.as_str(), requester.as_str(), ms(now)],
        )
        .map_err(|e| {
            if is_constraint(&e) {
                StoreError::Duplicate
            } else {
                e.into()
            }
        })?;
        for (rec, expected) in instances {
            if !write_in(&tx, rec, *expected)? {
                return Ok(false);
            }
        }
        tx.execute(
            "UPDATE requesters SET rotation_until = NULL WHERE requester_id = ?1",
            [requester.as_str()],
        )?;
        // A confirmed rotation keeps the requester, so it keeps its starter
        // ledger and streak (starter-tasks.md § 3.3): nothing is deleted.
        tx.commit()?;
        Ok(true)
    }

    /// B's own key change re-issues a grant to the SAME requester device
    /// (#279 step 8, #786): in one transaction each instance is written
    /// (compared on its expected generation) and the requester's rotation
    /// window is cleared, no device row changing. Returns `false`, writing
    /// nothing, if any generation moved, if no window stands, or if the
    /// window ran out by `now` (read inside the transaction, so a window
    /// that ends meanwhile is never cleared).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn commit_reattach_held(
        &self,
        requester: &RequesterId,
        now: Timestamp,
        instances: &[(InstanceRecord, u64)],
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let until: Option<i64> = tx
            .query_row(
                "SELECT rotation_until FROM requesters WHERE requester_id = ?1",
                [requester.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if until.is_none_or(|u| u <= ms(now)) {
            return Ok(false);
        }
        for (rec, expected) in instances {
            if !write_in(&tx, rec, *expected)? {
                return Ok(false);
            }
        }
        tx.execute(
            "UPDATE requesters SET rotation_until = NULL WHERE requester_id = ?1",
            [requester.as_str()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Undo of [`Self::commit_reattach_held`] (the grant it was for was never
    /// stored): in one transaction each instance is written back if its
    /// generation is still the one the reattach left (one that moved since is
    /// left exactly as it is), and, if any was written back, the requester's
    /// rotation window is set again to `until`. Returns, per instance,
    /// whether it was written back.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn restore_held(
        &self,
        requester: &RequesterId,
        until: Timestamp,
        instances: &[(InstanceRecord, u64)],
    ) -> Result<Vec<bool>, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut done = Vec::with_capacity(instances.len());
        for (rec, expected) in instances {
            done.push(write_in(&tx, rec, *expected)?);
        }
        if done.iter().any(|d| *d) {
            tx.execute(
                "UPDATE requesters SET rotation_until = ?2 WHERE requester_id = ?1",
                params![requester.as_str(), ms(until)],
            )?;
        }
        tx.commit()?;
        Ok(done)
    }

    /// A task-path note (§ 4.2): the last task's time, if the generation is
    /// still `generation`. Doesn't bump it.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn note_instance_task(
        &self,
        id: &InstanceId,
        generation: u64,
        at: Timestamp,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let n = self.lock().execute(
            "UPDATE instances SET last_task_at = ?3 WHERE instance_id = ?1 AND generation = ?2",
            params![
                id.as_str(),
                i64::try_from(generation).map_err(corrupt)?,
                ms(at)
            ],
        )?;
        Ok(n == 1)
    }

    /// A task-path note: the measured size, if the generation is still
    /// `generation`. Doesn't bump it.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn note_instance_bytes(
        &self,
        id: &InstanceId,
        generation: u64,
        bytes: u64,
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let n = self.lock().execute(
            "UPDATE instances SET bytes_on_disk = ?3 WHERE instance_id = ?1 AND generation = ?2",
            params![
                id.as_str(),
                i64::try_from(generation).map_err(corrupt)?,
                i64::try_from(bytes).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(n == 1)
    }

    /// A's `context_id` in this instance: `None` if never used here,
    /// `Some(None)` for a tombstone, `Some(Some(runtime context))`
    /// otherwise. Always scoped by the instance.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn instance_context(
        &self,
        id: &InstanceId,
        context_id: &str,
    ) -> Result<Option<Option<String>>, StoreError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT runtime_context_id FROM instance_contexts
                 WHERE instance_id = ?1 AND context_id = ?2",
                params![id.as_str(), context_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?)
    }

    /// A's `context_id` in this instance (§ 2.3, § 6.1), in one
    /// transaction with the instance's state: `None`, writing nothing,
    /// unless the instance is `ready`, so a purge racing this can never
    /// leave a live context row on a tombstone. Otherwise the runtime
    /// context it maps to (`fresh` on first use, or when its row was
    /// retired) and whether the conversation starts over: the row was
    /// retired, or the requester used this `context_id` with this agent
    /// under an earlier copy. Only this instance's rows and the requester's
    /// own copies are looked at.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn resolve_instance_context(
        &self,
        id: &InstanceId,
        context_id: &str,
        fresh: &str,
    ) -> Result<Option<(String, bool)>, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let owner: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT state, requester_id, agent_id FROM instances WHERE instance_id = ?1",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((state, Some(requester), agent)) = owner else {
            return Ok(None);
        };
        if state != InstanceState::Ready.as_str() {
            return Ok(None);
        }
        // Nothing is resolved while the requester's key rotation is
        // pending (#694 follow-up 1): its copies are being held, and only
        // the confirm or the decline decides what serves next.
        let rotating: Option<Option<i64>> = tx
            .query_row(
                "SELECT rotation_until FROM requesters WHERE requester_id = ?1",
                [requester.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if rotating.flatten().is_some() {
            return Ok(None);
        }
        let row: Option<Option<String>> = tx
            .query_row(
                "SELECT runtime_context_id FROM instance_contexts
                 WHERE instance_id = ?1 AND context_id = ?2",
                params![id.as_str(), context_id],
                |r| r.get(0),
            )
            .optional()?;
        let restarted = match row {
            Some(Some(rt)) => return Ok(Some((rt, false))),
            Some(None) => true,
            None => {
                // A tombstone this install's current key cannot check (an
                // old unkeyed row, another key's, or a key file made anew)
                // answers "starts over" too: the signal is never dropped
                // silently (instances.md § 2.3).
                let key = self.tombstones.key()?;
                tx.query_row(
                    "SELECT 1 FROM instance_contexts c JOIN instances i USING (instance_id)
                     WHERE (c.context_id IN (?3, ?5)
                            OR substr(c.context_id, 1, 7) = 'sha256:'
                            OR (substr(c.context_id, 1, 6) = 'hmac1:'
                                AND substr(c.context_id, 1, length(?6)) <> ?6))
                       AND i.requester_id = ?1 AND i.agent_id = ?2
                       AND i.instance_id <> ?4
                     LIMIT 1",
                    params![
                        requester,
                        agent,
                        context_id,
                        id.as_str(),
                        key.mac(context_id),
                        key.prefix()
                    ],
                    |_| Ok(()),
                )
                .optional()?
                .is_some()
            }
        };
        tx.execute(
            "INSERT INTO instance_contexts (instance_id, context_id, runtime_context_id)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (instance_id, context_id) DO UPDATE
                SET runtime_context_id = excluded.runtime_context_id
                WHERE runtime_context_id IS NULL",
            params![id.as_str(), context_id, fresh],
        )?;
        tx.commit()?;
        Ok(Some((fresh.to_owned(), restarted)))
    }

    /// At an unpair or a declined rotation (§ 4.6, § 4.7 step 4), in one
    /// transaction: every copy in `copies` is written (compared on its
    /// expected generation; each carries its recorded end), and every
    /// current device of the requester stops mapping to it, so a later
    /// pairing is a new requester. Returns `false`, writing nothing, if any
    /// generation moved.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn end_requester(
        &self,
        requester: &RequesterId,
        now: Timestamp,
        copies: &[(InstanceRecord, u64)],
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for (rec, expected) in copies {
            if !write_in(&tx, rec, *expected)? {
                return Ok(false);
            }
        }
        // First every runtime context of its copies is left (a context a
        // copy minted stays known as the copy's, as at a purge), so the
        // delete below never takes the record of which copy a context
        // belongs to.
        // The contexts are therefore left at the requester's end, not at the
        // purge (#786): an open task in one still counts for its copy while
        // it drains, so nothing elsewhere may assume the earlier timing.
        let ids: Vec<String> = {
            let mut st = tx.prepare("SELECT instance_id FROM instances WHERE requester_id = ?1")?;
            st.query_map([requester.as_str()], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for id in &ids {
            leave_live_contexts_in(&tx, id)?;
        }
        // The requester is forgotten: so are the context rows (the hashed
        // tombstones too) of every copy it ever had, the purged ones of an
        // earlier reset or revoke included (instances.md § 2.3). The left
        // contexts' own rows stay: they only keep a late call for a left
        // runtime context mapped to its copy.
        tx.execute(
            "DELETE FROM instance_contexts
             WHERE instance_id IN (SELECT instance_id FROM instances WHERE requester_id = ?1)
               AND substr(context_id, 1, 1) <> char(1)",
            [requester.as_str()],
        )?;
        tx.execute(
            "UPDATE requester_devices SET until_at = ?2 WHERE requester_id = ?1 AND until_at IS NULL",
            params![requester.as_str(), ms(now)],
        )?;
        tx.execute(
            "UPDATE requesters SET rotation_until = NULL WHERE requester_id = ?1",
            [requester.as_str()],
        )?;
        // The starter ledger goes with the requester, in the same commit
        // as the mapping end: its row and its final units; the units of
        // tasks not yet settled stay (starter-tasks.md § 3.3).
        crate::store::end_starter_requester_in(&tx, requester)?;
        // What the requester sent and was answered is not kept for A to
        // fetch again, since A is gone (#597): the finished tasks go in the
        // same commit; a task still draining is erased with its copy's purge.
        let erased = crate::store::erase_ended_requesters_tasks_in(&tx, now)?.1;
        tx.commit()?;
        self.truncate_after_erase(&conn);
        self.note_erased(erased);
        Ok(true)
    }

    /// A key rotation arrived (§ 4.7 step 1; #694 follow-up 1), in one
    /// transaction: every copy in `copies` is written (compared on its
    /// expected generation, each marked `rotation_pending`) and the
    /// requester's rotation window starts at `until` (unless one runs).
    /// Returns `false`, writing nothing, if any generation moved.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn hold_requester(
        &self,
        requester: &RequesterId,
        until: Option<Timestamp>,
        copies: &[(InstanceRecord, u64)],
    ) -> Result<bool, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        for (rec, expected) in copies {
            if !write_in(&tx, rec, *expected)? {
                return Ok(false);
            }
        }
        if let Some(until) = until {
            tx.execute(
                "UPDATE requesters SET rotation_until = ?2
                 WHERE requester_id = ?1 AND rotation_until IS NULL",
                params![requester.as_str(), ms(until)],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// A runtime context is left (a lost turn, a turn never seen to end):
    /// its row keeps A's `context_id` with no runtime context, so the next
    /// resolve mints a fresh one and says the conversation restarts.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn retire_runtime_context(&self, runtime_context: &str) -> Result<(), StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let owner: Option<String> = tx
            .query_row(
                "SELECT instance_id FROM instance_contexts WHERE runtime_context_id = ?1",
                [runtime_context],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = owner {
            leave_in(&tx, &id, runtime_context)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Whether the requester used A's `context_id` with `agent_id` in any
    /// of its copies, this one or an earlier one (a tombstone's keyed hash
    /// counts, and so does a tombstone the current key cannot check).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn context_used(
        &self,
        requester: &RequesterId,
        agent_id: &str,
        context_id: &str,
    ) -> Result<bool, StoreError> {
        let key = self.tombstones.key()?;
        Ok(self
            .lock()
            .query_row(
                "SELECT 1 FROM instance_contexts c JOIN instances i USING (instance_id)
                 WHERE (c.context_id IN (?3, ?4)
                        OR substr(c.context_id, 1, 7) = 'sha256:'
                        OR (substr(c.context_id, 1, 6) = 'hmac1:'
                            AND substr(c.context_id, 1, length(?5)) <> ?5))
                   AND i.requester_id = ?1 AND i.agent_id = ?2
                 LIMIT 1",
                params![
                    requester.as_str(),
                    agent_id,
                    context_id,
                    key.mac(context_id),
                    key.prefix()
                ],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Forget left runtime contexts no task record names any more (the
    /// task store pruned them, O17): no call can come for them.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn prune_left_contexts(&self) -> Result<usize, StoreError> {
        self.alive()?;
        Ok(self.lock().execute(
            "DELETE FROM instance_contexts
             WHERE substr(context_id, 1, 1) = char(1)
               AND NOT EXISTS (
                   SELECT 1 FROM tasks
                   WHERE json_valid(record)
                     AND json_extract(record, '$.runtime.context_id')
                         = instance_contexts.runtime_context_id)",
            [],
        )?)
    }

    /// Whether `runtime_context` was minted in a copy and left since.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn copy_context_left(&self, runtime_context: &str) -> Result<bool, StoreError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT 1 FROM instance_contexts WHERE runtime_context_id = ?1 AND context_id = ?2",
                params![runtime_context, left_key(runtime_context)],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The copy a runtime context was minted in, if any (the connector
    /// routes a task's runtime calls by it).
    ///
    /// # Errors
    ///
    /// SQLite errors, or a corrupt row.
    pub fn instance_for_runtime_context(
        &self,
        runtime_context: &str,
    ) -> Result<Option<InstanceId>, StoreError> {
        let id: Option<String> = self
            .lock()
            .query_row(
                "SELECT instance_id FROM instance_contexts WHERE runtime_context_id = ?1",
                [runtime_context],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|s| s.parse().map_err(corrupt)).transpose()
    }

    /// Whether the requester has a current device.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn requester_has_device(&self, requester: &RequesterId) -> Result<bool, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        has_current_device(&tx, requester)
    }

    /// A key rotation of the requester started (§ 4.7 step 1): its window
    /// ends at `until`, unless one is already running (the earlier end is
    /// kept). The window is the requester's, so it runs out whatever its
    /// copies are (held, failed, retained, or none).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn start_rotation(
        &self,
        requester: &RequesterId,
        until: Timestamp,
    ) -> Result<(), StoreError> {
        self.alive()?;
        self.lock().execute(
            "UPDATE requesters SET rotation_until = ?2
             WHERE requester_id = ?1 AND rotation_until IS NULL",
            params![requester.as_str(), ms(until)],
        )?;
        Ok(())
    }

    /// When the requester's pending rotation runs out, if one is pending.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn rotation_until(&self, requester: &RequesterId) -> Result<Option<Timestamp>, StoreError> {
        Ok(self
            .lock()
            .query_row(
                "SELECT rotation_until FROM requesters WHERE requester_id = ?1",
                [requester.as_str()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten()
            .map(Timestamp::from_unix_millis))
    }

    /// Requesters whose pending rotation ran out by `now`.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a corrupt row.
    pub fn rotations_due(&self, now: Timestamp) -> Result<Vec<RequesterId>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT requester_id FROM requesters
             WHERE rotation_until IS NOT NULL AND rotation_until <= ?1
             ORDER BY requester_id",
        )?;
        let ids = st
            .query_map([ms(now)], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|s| s.parse().map_err(corrupt))
            .collect()
    }

    /// The context rows of an instance: `(context_id, runtime context)`.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn instance_contexts(
        &self,
        id: &InstanceId,
    ) -> Result<Vec<(String, Option<String>)>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT context_id, runtime_context_id FROM instance_contexts
             WHERE instance_id = ?1 AND substr(context_id, 1, 1) <> char(1)
             ORDER BY context_id",
        )?;
        let rows = st
            .query_map([id.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_become_matches_the_diagram() {
        use InstanceState::{Creating, Failed, Held, Purged, Purging, Ready, Retained, Suspended};
        let legal = [
            (Creating, Ready),
            (Creating, Failed),
            (Ready, Suspended),
            (Ready, Purging),
            (Ready, Failed),
            (Suspended, Retained),
            (Suspended, Held),
            (Suspended, Purging),
            (Held, Ready),
            (Held, Retained),
            (Held, Purging),
            (Retained, Ready),
            (Retained, Purging),
            (Failed, Creating),
            (Failed, Purging),
            (Purging, Purged),
        ];
        for from in InstanceState::ALL {
            for to in InstanceState::ALL {
                assert_eq!(
                    from.can_become(to),
                    legal.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
        }
        for s in InstanceState::ALL {
            assert_eq!(InstanceState::parse(s.as_str()).unwrap(), s);
            assert!(!Purged.can_become(s), "purged is final");
        }
    }

    #[test]
    fn carried_skills_are_sorted_and_hashed() {
        let a = SkillPin {
            name: "a".into(),
            sha256: "00".into(),
        };
        let b = SkillPin {
            name: "b".into(),
            sha256: "11".into(),
        };
        let x = CarriedSkills::new(vec![b.clone(), a.clone()]);
        let y = CarriedSkills::new(vec![a, b]);
        assert_eq!(x, y);
        assert_eq!(x.combined.len(), 64);
        assert_ne!(x.combined, CarriedSkills::new(vec![]).combined);
    }

    /// #786, K6A-26: only a requester this call inserted is reported as
    /// minted; an unused one is taken back, one that something else uses
    /// (a copy's device history, a starter row a racing mint wrote between
    /// the mint and the check) is not.
    #[test]
    fn an_unused_requester_is_taken_back_and_a_used_one_is_not() {
        let store = TaskStore::open_in_memory().unwrap();
        let now = Timestamp::from_unix_seconds(1_000);
        let dev = |n: u8| batonly_core::crypto::DeviceKey::from_seed(&[n; 32]).device_id();
        // Unused: minted, reported as minted, taken back with its history.
        let (rq, minted) = store.ensure_requester_noting(&dev(1), now).unwrap();
        assert!(minted);
        let (again, minted_again) = store.ensure_requester_noting(&dev(1), now).unwrap();
        assert_eq!((again, minted_again), (rq.clone(), false));
        assert!(store.discard_unused_requester(&rq).unwrap());
        assert!(store.requester_for_device(&dev(1)).unwrap().is_none());
        assert_eq!(store.requester_devices(&rq).unwrap(), vec![]);
        // A starter task used it between the mint and the check (injected):
        // kept, with its starter rows.
        let (rq2, _) = store.ensure_requester_noting(&dev(2), now).unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO starter_requesters (requester_id) VALUES (?1)",
                [rq2.as_str()],
            )
            .unwrap();
        assert!(!store.discard_unused_requester(&rq2).unwrap());
        assert_eq!(store.requester_for_device(&dev(2)).unwrap(), Some(rq2));
        // Each starter table counts.
        for (n, sql) in [
            (
                3_u8,
                "INSERT INTO starter_ledger (requester_id, agent_id, updated_at) VALUES (?1, 'a', 1)",
            ),
            (
                4_u8,
                "INSERT INTO starter_units (task_id, requester_id, agent_id, state, cap_pico, day, reset_gen, created_at, updated_at)
                 VALUES ('t', ?1, 'a', 'reserved', 1, '20260101', 0, 1, 1)",
            ),
        ] {
            let (r, _) = store.ensure_requester_noting(&dev(n), now).unwrap();
            store.lock().execute(sql, [r.as_str()]).unwrap();
            assert!(!store.discard_unused_requester(&r).unwrap(), "table {n}");
        }
        // A requester with a second device (a rotation's history) stays.
        let (rq5, _) = store.ensure_requester_noting(&dev(5), now).unwrap();
        store
            .lock()
            .execute(
                "INSERT INTO requester_devices (device_id, requester_id, from_at, until_at)
                 VALUES (?1, ?2, 1, 2)",
                params![dev(6).as_str(), rq5.as_str()],
            )
            .unwrap();
        assert!(!store.discard_unused_requester(&rq5).unwrap());
    }
}
