//! The starter ledger ([starter-tasks.md § 3.2, § 3.3, § 7]): B's count of
//! the free tasks it has paid for, per (requester, agent), and the daily
//! starter budget's spend and reservations.
//!
//! **Units.** One row per starter task (`starter_units`), moved only by
//! guarded updates (`UPDATE ... WHERE task_id = ? AND state = <from>`); the
//! ledger, day and streak changes are made only when exactly one row moved.
//! A replay therefore does nothing, and a final state (`settled`,
//! `refunded`, `released`) never moves again:
//!
//! ```text
//! reserved -> counted -> settled
//! reserved -> counted -> refunded
//! reserved -> released
//! ```
//!
//! **The effect is derived here, never passed in.** [`apply_write`] runs in
//! the store's own write path (`insert_row`, `update_row`) from the task's
//! old and new state and the record's `starter` block; a caller cannot
//! forget a hook, and a direct state write cannot leave a unit that
//! start-up reconcile would later release (12Q-P-03).
//!
//! **The session marker.** B's key can be charged from the moment a session
//! is opened, so the unit's `opened_at` is set BEFORE the session is
//! opened ([`TaskStore::starter_mark_opened`]) and cleared only when `start`
//! created none. A unit with the marker is never released unless the
//! session's own live final record shows a cost of exactly 0 and the unit
//! was not resumed; otherwise it is counted and refund-barred, and its day
//! share settles at no less than the full `cap_pico` (12Q-P-01).
//!
//! **Never stored:** a key, a task's text, or a free-form reason: the unit
//! holds a typed reason code and a typed fault class only.
//!
//! [starter-tasks.md § 3.2, § 3.3, § 7]: ../../../../docs/protocol/starter-tasks.md

use batonly_core::a2a::TaskState;
use batonly_core::types::{Timestamp, Usd};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{StoreError, TaskRecord, TaskStore, corrupt};
use crate::instances::ids::RequesterId;

/// Schema step 12: the starter ledger. **A one-way door**: a build from
/// before refuses a store that has it (`TooNew`).
///
/// - No foreign key to `requesters` or `tasks`, deliberately: the units of
///   unsettled tasks must outlive the requester's mapping (unpair), and a
///   purged task's unit is deleted by hand in the same transaction. The
///   check a key would make is made in `reserve` instead (the requester
///   must have a current device).
/// - `fault_class` has no closed CHECK so a later class needs no migration;
///   [`FaultClass::parse`] refuses an unknown value on read. `state` keeps
///   its CHECK.
/// - `opened_at` is both the time the session marker was set and the token
///   that clears it. It may hold a nonce later without a migration.
pub(super) const MIGRATION: &str = r"
CREATE TABLE starter_ledger (
    requester_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    counted INTEGER NOT NULL DEFAULT 0 CHECK (counted >= 0),
    spent_pico INTEGER NOT NULL DEFAULT 0 CHECK (spent_pico >= 0),
    reset_gen INTEGER NOT NULL DEFAULT 0 CHECK (reset_gen >= 0),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (requester_id, agent_id)
);
CREATE TABLE starter_units (
    task_id TEXT NOT NULL PRIMARY KEY,
    requester_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    state TEXT NOT NULL
        CHECK (state IN ('reserved', 'counted', 'settled', 'refunded', 'released')),
    cap_pico INTEGER NOT NULL CHECK (cap_pico > 0),
    day TEXT NOT NULL,
    opened_at INTEGER,
    refund_barred INTEGER NOT NULL DEFAULT 0 CHECK (refund_barred IN (0, 1)),
    end_reason TEXT,
    fault_class TEXT,
    reset_gen INTEGER NOT NULL CHECK (reset_gen >= 0),
    spent_pico INTEGER CHECK (spent_pico IS NULL OR spent_pico >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX starter_units_pair ON starter_units (requester_id, agent_id, state);
CREATE INDEX starter_units_state ON starter_units (state);
CREATE TABLE starter_days (
    day TEXT NOT NULL PRIMARY KEY,
    spent_pico INTEGER NOT NULL DEFAULT 0 CHECK (spent_pico >= 0),
    reserved_pico INTEGER NOT NULL DEFAULT 0 CHECK (reserved_pico >= 0)
);
CREATE TABLE starter_requesters (
    requester_id TEXT NOT NULL PRIMARY KEY,
    refund_streak INTEGER NOT NULL DEFAULT 0 CHECK (refund_streak >= 0),
    last_refund_ended_at INTEGER
);
";

/// The `counters` row holding the latest starter day seen, as `yyyymmdd`.
const LATEST_DAY: &str = "starter_day";

/// Whose fault a starter task's end was, typed (never the runtime's text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultClass {
    /// B's starter key failed (401, 402, a 403 naming the key limit or a
    /// budget).
    BKey,
    /// B's proxy failed, or upstream was unreachable or failed.
    BProxy,
    /// Another B-side runtime fault, not traced to the task's own input.
    BRuntime,
    /// Traced to the task's own input: the unit is used.
    Input,
    /// No fault: a normal end.
    None,
}

impl FaultClass {
    /// As stored.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BKey => "b_key",
            Self::BProxy => "b_proxy",
            Self::BRuntime => "b_runtime",
            Self::Input => "input",
            Self::None => "none",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        Ok(match s {
            "b_key" => Self::BKey,
            "b_proxy" => Self::BProxy,
            "b_runtime" => Self::BRuntime,
            "input" => Self::Input,
            "none" => Self::None,
            _ => return Err(corrupt("unknown starter fault class")),
        })
    }

    /// Whether the fault is B's, so a $0 end may be refunded.
    #[must_use]
    pub fn is_b_fault(self) -> bool {
        matches!(self, Self::BKey | Self::BProxy | Self::BRuntime)
    }
}

/// A task's starter block: what admission froze, and what the task's end
/// says. Present on a starter task only; the store derives the ledger from
/// it ([`apply_write`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterTask {
    /// Starter tasks counted and reserved for the pair, this one included,
    /// when it was admitted.
    pub used: u64,
    /// The allowance (`starter.tasks`) of the revision that admitted it.
    pub of: u64,
    /// The task's spend cap, and the daily-budget share reserved for it:
    /// the agent's `starter.spend_usd`, never A's lower cap.
    pub cap_usd: Usd,
    /// The daily starter budget at admission, for the recheck made inside
    /// the insert transaction.
    pub daily_budget_usd: Usd,
    /// The requester (`rq-...`) the unit is keyed by.
    pub requester_id: String,
    /// The local day (`YYYY-MM-DD`) the reservation is booked to.
    pub day: String,
    /// B's starter key failed during this task.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_failed: bool,
    /// The typed reason code the task ended with (`runtime_error`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
    /// Whose fault the end was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<FaultClass>,
    /// The `seq` of the final usage record that came from the task's live
    /// session (`stop_with_record`), not from a rebuild of stored totals.
    /// The store trusts a final record only when the record's own `seq`
    /// equals this: only then may it release or refund (12Q-P-01). `None`
    /// fails closed. Every field added here later must be serde-default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_final_seq: Option<u64>,
}

/// Where a unit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnitState {
    /// Held at admission.
    Reserved,
    /// The task reached `WORKING` (or must be charged as if it had).
    Counted,
    /// Final: counted, and its spend booked.
    Settled,
    /// Final: counted, then given back (B's fault, $0).
    Refunded,
    /// Final: never counted.
    Released,
}

impl UnitState {
    /// As stored.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Counted => "counted",
            Self::Settled => "settled",
            Self::Refunded => "refunded",
            Self::Released => "released",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        Ok(match s {
            "reserved" => Self::Reserved,
            "counted" => Self::Counted,
            "settled" => Self::Settled,
            "refunded" => Self::Refunded,
            "released" => Self::Released,
            _ => return Err(corrupt("unknown starter unit state")),
        })
    }

    /// Whether the state can never change again.
    #[must_use]
    pub fn is_final(self) -> bool {
        matches!(self, Self::Settled | Self::Refunded | Self::Released)
    }
}

/// One starter task's unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarterUnit {
    /// The task.
    pub task_id: String,
    /// The requester it is keyed by.
    pub requester_id: String,
    /// The agent.
    pub agent_id: String,
    /// Where it is.
    pub state: UnitState,
    /// The daily-budget share it holds, in picodollars.
    pub cap_pico: u64,
    /// The day the share is booked to.
    pub day: String,
    /// A session may have been opened for the task (set before it is).
    pub opened_at: Option<Timestamp>,
    /// The unit can never be refunded.
    pub refund_barred: bool,
    /// The typed end reason.
    pub end_reason: Option<String>,
    /// The typed fault.
    pub fault_class: Option<FaultClass>,
    /// The ledger's reset generation when the unit was counted.
    pub reset_gen: u64,
    /// What the day was charged when it settled.
    pub spent_pico: Option<u64>,
}

/// A pair's ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StarterLedger {
    /// Tasks counted (since the last reset).
    pub counted: u64,
    /// Tasks reserved (units in state `reserved`).
    pub reserved: u64,
    /// The sum of final records' costs, in picodollars, for B's display.
    pub spent_pico: u64,
    /// How many times B reset the count.
    pub reset_gen: u64,
}

/// One day's starter budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StarterDay {
    /// Booked as spent, in picodollars.
    pub spent_pico: u64,
    /// Held by live units, in picodollars.
    pub reserved_pico: u64,
}

/// What [`TaskStore::starter_reconcile`] repaired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reconciled {
    /// Reserved units released (no session was opened).
    pub released: usize,
    /// Reserved units counted at full cap and refund-barred (a session may
    /// have been opened).
    pub counted_barred: usize,
    /// Reserved units of a `WORKING` task counted (cannot happen under one
    /// transaction; repaired).
    pub counted_repaired: usize,
    /// Counted units of ended tasks settled at the full cap.
    pub settled: usize,
}

/// The result of [`TaskStore::starter_mark_opened`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// The marker was set now; pass the mark to clear it if no session was
    /// created.
    Marked(Timestamp),
    /// The unit is already marked or counted: a session may exist.
    AlreadyOpen,
    /// There is no live unit for the task: no session may start.
    NotLive,
}

/// One step of the ledger a task write implies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Insert the unit (`reserved`) and hold its day share.
    Reserve,
    /// `reserved -> counted`, at the write that is `WORKING`.
    Count,
    /// The task ended: release or count a reserved unit; record the end of
    /// a counted one.
    End,
    /// The final usage record is present: settle or refund a counted unit.
    Final,
}

/// What a task write implies for the ledger, from its old state (`None` on
/// an insert), its new state, whether its record has a starter block and
/// whether it holds a final usage record. Pure. Every step is itself a
/// guarded update, so the list never has to be exact to be safe: it only
/// has to name the steps that could apply.
pub(super) fn starter_effect(
    old: Option<TaskState>,
    new: TaskState,
    has_starter: bool,
    has_final: bool,
) -> Vec<Step> {
    if !has_starter {
        return Vec::new();
    }
    let Some(old) = old else {
        // Born terminal (a cancel that overtook the request, a rejection
        // by a later step): no unit (12Q-P-04).
        if new.is_terminal() {
            return Vec::new();
        }
        let mut v = vec![Step::Reserve];
        if new == TaskState::Working {
            v.push(Step::Count);
        }
        return v;
    };
    // A final state never moves back.
    if old.is_terminal() && !new.is_terminal() {
        return Vec::new();
    }
    let mut v = Vec::new();
    if new == TaskState::Working {
        v.push(Step::Count);
    }
    if new.is_terminal() {
        v.push(Step::End);
        if has_final {
            v.push(Step::Final);
        }
    }
    v
}

fn ms(t: Timestamp) -> i64 {
    t.unix_millis()
}

fn pico_i64(p: u128) -> Result<i64, StoreError> {
    i64::try_from(p).map_err(|_| corrupt("starter amount out of range"))
}

fn pico_u64(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| corrupt("negative starter amount"))
}

/// `YYYY-MM-DD` as `yyyymmdd`, or `None` if it is not that shape.
fn day_number(day: &str) -> Option<i64> {
    let b = day.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits: String = day.chars().filter(|c| *c != '-').collect();
    if digits.len() != 8 || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// A reason code is lowercase letters, digits and underscores, so no free
/// text can reach the table.
fn check_reason(r: &str) -> Result<(), StoreError> {
    let ok = !r.is_empty()
        && r.len() <= 64
        && r.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
    if ok {
        Ok(())
    } else {
        Err(corrupt("starter end reason is not a typed code"))
    }
}

/// The final record's `cost_usd` in picodollars, if the task holds a final
/// record whose cost parses.
fn final_cost_pico(task: &TaskRecord) -> Option<u128> {
    if !task.consumption.has_final() {
        return None;
    }
    task.consumption
        .record
        .as_ref()
        .and_then(|r| r.pointer("/model/cost_usd"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Usd>().ok())
        .map(|u| u.picodollars())
}

/// Whether the task's final record is the live session's own.
fn is_live_final(task: &TaskRecord, s: &StarterTask) -> bool {
    task.consumption.has_final() && s.live_final_seq == Some(task.consumption.seq())
}

fn read_unit_row(r: &rusqlite::Row<'_>) -> Result<StarterUnit, StoreError> {
    let state: String = r.get("state")?;
    let fault: Option<String> = r.get("fault_class")?;
    let spent: Option<i64> = r.get("spent_pico")?;
    let opened: Option<i64> = r.get("opened_at")?;
    Ok(StarterUnit {
        task_id: r.get("task_id")?,
        requester_id: r.get("requester_id")?,
        agent_id: r.get("agent_id")?,
        state: UnitState::parse(&state)?,
        cap_pico: pico_u64(r.get("cap_pico")?)?,
        day: r.get("day")?,
        opened_at: opened.map(Timestamp::from_unix_millis),
        refund_barred: r.get::<_, i64>("refund_barred")? == 1,
        end_reason: r.get("end_reason")?,
        fault_class: fault.as_deref().map(FaultClass::parse).transpose()?,
        reset_gen: pico_u64(r.get("reset_gen")?)?,
        spent_pico: spent.map(pico_u64).transpose()?,
    })
}

fn load_unit(tx: &Transaction<'_>, task_id: &str) -> Result<Option<StarterUnit>, StoreError> {
    tx.query_row(
        "SELECT * FROM starter_units WHERE task_id = ?1",
        [task_id],
        |r| Ok(read_unit_row(r)),
    )
    .optional()?
    .transpose()
}

fn ledger_of(
    tx: &Transaction<'_>,
    requester: &str,
    agent: &str,
) -> Result<StarterLedger, StoreError> {
    let row: Option<(i64, i64, i64)> = tx
        .query_row(
            "SELECT counted, spent_pico, reset_gen FROM starter_ledger
             WHERE requester_id = ?1 AND agent_id = ?2",
            params![requester, agent],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let reserved: i64 = tx.query_row(
        "SELECT COUNT(*) FROM starter_units
         WHERE requester_id = ?1 AND agent_id = ?2 AND state = 'reserved'",
        params![requester, agent],
        |r| r.get(0),
    )?;
    let (counted, spent, gen_) = row.unwrap_or((0, 0, 0));
    Ok(StarterLedger {
        counted: pico_u64(counted)?,
        reserved: pico_u64(reserved)?,
        spent_pico: pico_u64(spent)?,
        reset_gen: pico_u64(gen_)?,
    })
}

fn day_of(tx: &Transaction<'_>, day: &str) -> Result<StarterDay, StoreError> {
    let row: Option<(i64, i64)> = tx
        .query_row(
            "SELECT spent_pico, reserved_pico FROM starter_days WHERE day = ?1",
            [day],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (s, r) = row.unwrap_or((0, 0));
    Ok(StarterDay {
        spent_pico: pico_u64(s)?,
        reserved_pico: pico_u64(r)?,
    })
}

fn latest_day(tx: &Transaction<'_>) -> Result<Option<i64>, StoreError> {
    Ok(tx
        .query_row(
            "SELECT value FROM counters WHERE name = ?1",
            [LATEST_DAY],
            |r| r.get(0),
        )
        .optional()?)
}

fn note_day_in(tx: &Transaction<'_>, day: &str) -> Result<(), StoreError> {
    let n = day_number(day).ok_or_else(|| corrupt("starter day is not YYYY-MM-DD"))?;
    // The day only moves forward.
    tx.execute(
        "INSERT INTO counters (name, value) VALUES (?1, ?2)
         ON CONFLICT (name) DO UPDATE SET value = MAX(value, excluded.value)",
        params![LATEST_DAY, n],
    )?;
    Ok(())
}

/// Hold `cap` of `day`'s budget.
fn day_hold(tx: &Transaction<'_>, day: &str, cap: i64) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO starter_days (day, spent_pico, reserved_pico) VALUES (?1, 0, ?2)
         ON CONFLICT (day) DO UPDATE SET reserved_pico = reserved_pico + excluded.reserved_pico",
        params![day, cap],
    )?;
    Ok(())
}

/// Give back `cap` of `day`'s held budget and book `spent`. The CHECKs make
/// an amount that would go negative fail the transaction.
fn day_settle(tx: &Transaction<'_>, day: &str, cap: i64, spent: i64) -> Result<(), StoreError> {
    let n = tx.execute(
        "UPDATE starter_days
            SET reserved_pico = reserved_pico - ?2, spent_pico = spent_pico + ?3
          WHERE day = ?1",
        params![day, cap, spent],
    )?;
    if n == 1 {
        Ok(())
    } else {
        Err(corrupt("a starter unit's day has no budget row"))
    }
}

/// The recheck, inside the insert transaction, beside the admission lock:
/// the allowance has a free unit and the day has room.
fn recheck(tx: &Transaction<'_>, s: &StarterTask, agent: &str, cap: i64) -> Result<(), StoreError> {
    // A day before the latest one seen (a clock set back) books nothing.
    if let (Some(n), Some(latest)) = (day_number(&s.day), latest_day(tx)?)
        && n < latest
    {
        return Err(StoreError::StarterLimit);
    }
    let led = ledger_of(tx, &s.requester_id, agent)?;
    if led.counted.saturating_add(led.reserved) >= s.of {
        return Err(StoreError::StarterLimit);
    }
    let day = day_of(tx, &s.day)?;
    let budget = pico_i64(s.daily_budget_usd.picodollars())?;
    let cap = pico_u64(cap)?;
    let used = day
        .spent_pico
        .saturating_add(day.reserved_pico)
        .saturating_add(cap);
    if used > pico_u64(budget)? {
        return Err(StoreError::StarterLimit);
    }
    Ok(())
}

fn reserve(tx: &Transaction<'_>, task: &TaskRecord, s: &StarterTask) -> Result<(), StoreError> {
    s.requester_id
        .parse::<RequesterId>()
        .map_err(|_| corrupt("starter requester is not a requester ID"))?;
    let cap = pico_i64(s.cap_usd.picodollars())?;
    if cap <= 0 {
        return Err(corrupt("a starter cap must be above zero"));
    }
    day_number(&s.day).ok_or_else(|| corrupt("starter day is not YYYY-MM-DD"))?;
    let now = ms(task.updated_at);
    // The requester must still be mapped to a device: an admission that
    // resolved it just before an unpair must not re-create its rows.
    // And the device of the task itself: a unit is never billed to another
    // requester than the one the task came from.
    let mapped = tx
        .query_row(
            "SELECT 1 FROM requester_devices
              WHERE requester_id = ?1 AND device_id = ?2 AND until_at IS NULL",
            params![s.requester_id, task.requester.as_str()],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !mapped {
        return Err(StoreError::NoCurrentDevice);
    }
    recheck(tx, s, &task.agent_id, cap)?;
    tx.execute(
        "INSERT OR IGNORE INTO starter_ledger (requester_id, agent_id, updated_at)
         VALUES (?1, ?2, ?3)",
        params![s.requester_id, task.agent_id, now],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO starter_requesters (requester_id) VALUES (?1)",
        [&s.requester_id],
    )?;
    // A unit for a new task never exists: a conflict fails the insert.
    tx.execute(
        "INSERT INTO starter_units
            (task_id, requester_id, agent_id, state, cap_pico, day, reset_gen,
             created_at, updated_at)
         VALUES (?1, ?2, ?3, 'reserved', ?4, ?5,
                 (SELECT reset_gen FROM starter_ledger WHERE requester_id = ?2 AND agent_id = ?3),
                 ?6, ?6)",
        params![task.task_id, s.requester_id, task.agent_id, cap, s.day, now],
    )?;
    day_hold(tx, &s.day, cap)?;
    note_day_in(tx, &s.day)?;
    Ok(())
}

/// `reserved -> counted`. `barred` marks the unit refund-barred (it was
/// counted because a session may have been opened, not because it worked).
fn count(
    tx: &Transaction<'_>,
    unit: &StarterUnit,
    barred: bool,
    now: i64,
) -> Result<bool, StoreError> {
    let n = tx.execute(
        "UPDATE starter_units
            SET state = 'counted', refund_barred = refund_barred OR ?2, updated_at = ?3,
                reset_gen = COALESCE((SELECT reset_gen FROM starter_ledger
                                      WHERE requester_id = ?4 AND agent_id = ?5), reset_gen)
          WHERE task_id = ?1 AND state = 'reserved'",
        params![
            unit.task_id,
            i64::from(barred),
            now,
            unit.requester_id,
            unit.agent_id
        ],
    )?;
    if n != 1 {
        return Ok(false);
    }
    tx.execute(
        "UPDATE starter_ledger SET counted = counted + 1, updated_at = ?3
          WHERE requester_id = ?1 AND agent_id = ?2",
        params![unit.requester_id, unit.agent_id, now],
    )?;
    Ok(true)
}

/// `reserved -> released`, but only where the unit may be given back: no
/// session was opened, or the session's own live final record shows a cost
/// of exactly 0 and the unit was not resumed (`refund_barred` clear).
fn release(
    tx: &Transaction<'_>,
    unit: &StarterUnit,
    live_zero: bool,
    now: i64,
) -> Result<bool, StoreError> {
    let n = tx.execute(
        "UPDATE starter_units SET state = 'released', updated_at = ?3
          WHERE task_id = ?1 AND state = 'reserved'
            AND (opened_at IS NULL OR (?2 AND refund_barred = 0))",
        params![unit.task_id, live_zero, now],
    )?;
    if n != 1 {
        return Ok(false);
    }
    day_settle(tx, &unit.day, pico_i64(u128::from(unit.cap_pico))?, 0)?;
    Ok(true)
}

/// `counted -> settled`, booking `charge` to the day and `cost` to the
/// pair's display total.
fn settle(
    tx: &Transaction<'_>,
    unit: &StarterUnit,
    charge: i64,
    cost: i64,
    barred: bool,
    now: i64,
) -> Result<bool, StoreError> {
    let n = tx.execute(
        "UPDATE starter_units
            SET state = 'settled', spent_pico = ?2, refund_barred = refund_barred OR ?3,
                updated_at = ?4
          WHERE task_id = ?1 AND state = 'counted'",
        params![unit.task_id, charge, i64::from(barred), now],
    )?;
    if n != 1 {
        return Ok(false);
    }
    day_settle(tx, &unit.day, pico_i64(u128::from(unit.cap_pico))?, charge)?;
    tx.execute(
        "UPDATE starter_ledger SET spent_pico = spent_pico + ?3, updated_at = ?4
          WHERE requester_id = ?1 AND agent_id = ?2",
        params![unit.requester_id, unit.agent_id, cost, now],
    )?;
    tx.execute(
        "UPDATE starter_requesters SET refund_streak = 0 WHERE requester_id = ?1",
        [&unit.requester_id],
    )?;
    Ok(true)
}

/// `counted -> refunded`: the unit is given back. The ledger's count falls
/// only if the unit was counted under the ledger's current reset
/// generation; the day's share is released with nothing booked.
fn refund(
    tx: &Transaction<'_>,
    unit: &StarterUnit,
    ended_at: i64,
    now: i64,
) -> Result<bool, StoreError> {
    let n = tx.execute(
        "UPDATE starter_units SET state = 'refunded', spent_pico = 0, updated_at = ?2
          WHERE task_id = ?1 AND state = 'counted' AND refund_barred = 0",
        params![unit.task_id, now],
    )?;
    if n != 1 {
        return Ok(false);
    }
    tx.execute(
        "UPDATE starter_ledger SET counted = counted - 1, updated_at = ?4
          WHERE requester_id = ?1 AND agent_id = ?2 AND reset_gen = ?3 AND counted > 0",
        params![
            unit.requester_id,
            unit.agent_id,
            pico_i64(u128::from(unit.reset_gen))?,
            now
        ],
    )?;
    day_settle(tx, &unit.day, pico_i64(u128::from(unit.cap_pico))?, 0)?;
    tx.execute(
        "UPDATE starter_requesters
            SET refund_streak = refund_streak + 1, last_refund_ended_at = ?2
          WHERE requester_id = ?1",
        params![unit.requester_id, ended_at],
    )?;
    Ok(true)
}

/// Settle a counted unit at no less than its full cap, refund-barred: the
/// spend of a session whose end was not seen is unknown (12Q-P-01).
fn settle_at_cap(
    tx: &Transaction<'_>,
    unit: &StarterUnit,
    known_cost: Option<u128>,
    now: i64,
) -> Result<bool, StoreError> {
    let cap = u128::from(unit.cap_pico);
    let charge = pico_i64(known_cost.map_or(cap, |c| c.max(cap)))?;
    let cost = pico_i64(known_cost.unwrap_or(cap))?;
    settle(tx, unit, charge, cost, true, now)
}

/// The ledger effect of a task write that has just been made (its row
/// inserted or updated). `old` is the stored state before, `None` for an
/// insert. Called by the store's own write path only.
/// The stored row a write replaces: its state, and whether the task had
/// run (it was `WORKING` or `INPUT_REQUIRED`, or in a mid-task or
/// answer approval), read from the OLD record, not the new one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Prior {
    pub(super) state: TaskState,
    pub(super) ran: bool,
}

pub(super) fn apply_write(
    tx: &Transaction<'_>,
    prior: Option<Prior>,
    task: &TaskRecord,
) -> Result<(), StoreError> {
    let old = prior.map(|p| p.state);
    // The marked live `seq` and the record it vouches for are one fact: a
    // block that names a seq the record does not hold is refused, so a later
    // rebuilt record can never be read as live (12Q-S-11).
    if let Some(n) = task.starter.as_ref().and_then(|s| s.live_final_seq)
        && (n == 0 || !task.consumption.has_final() || task.consumption.seq() != n)
    {
        return Err(corrupt(
            "a live final seq is marked without the final record that has it",
        ));
    }
    let steps = starter_effect(
        old,
        task.state,
        task.starter.is_some(),
        task.consumption.has_final(),
    );
    let Some(s) = task.starter.as_ref() else {
        // A terminal write that dropped the starter block must not leave a
        // unit that waits for the next start.
        if task.state.is_terminal() {
            end_unreadable_in(
                tx,
                &task.task_id,
                task.updated_at,
                prior.is_some_and(|p| p.ran),
            )?;
        }
        return Ok(());
    };
    let now = ms(task.updated_at);
    for step in steps {
        match step {
            Step::Reserve => reserve(tx, task, s)?,
            Step::Count => {
                if let Some(u) = load_unit(tx, &task.task_id)? {
                    count(tx, &u, false, now)?;
                }
            }
            Step::End => end(tx, prior, task, s, now)?,
            Step::Final => finish(tx, task, s, now)?,
        }
    }
    Ok(())
}

/// The task ended: a reserved unit is released only where allowed, else
/// counted and barred; a counted unit takes the typed end.
fn end(
    tx: &Transaction<'_>,
    prior: Option<Prior>,
    task: &TaskRecord,
    s: &StarterTask,
    now: i64,
) -> Result<(), StoreError> {
    let Some(unit) = load_unit(tx, &task.task_id)? else {
        return Ok(());
    };
    if unit.state == UnitState::Reserved {
        // A task that was running when it ended is never released, even if
        // its unit was somehow not counted: count and bar it. (Not decided
        // by `started_at`, which a resubmission carries from its original.)
        if prior.is_some_and(|p| p.ran) {
            count(tx, &unit, true, now)?;
        } else {
            let live_zero = is_live_final(task, s) && final_cost_pico(task) == Some(0);
            if !release(tx, &unit, live_zero, now)? {
                count(tx, &unit, true, now)?;
            }
        }
    }
    if let Some(reason) = s.end_reason.as_deref() {
        check_reason(reason)?;
        tx.execute(
            "UPDATE starter_units SET end_reason = ?2, fault_class = ?3, updated_at = ?4
              WHERE task_id = ?1 AND state = 'counted' AND end_reason IS NULL",
            params![
                task.task_id,
                reason,
                s.fault.unwrap_or(FaultClass::None).as_str(),
                now
            ],
        )?;
    }
    Ok(())
}

/// The final usage record is stored: refund or settle a counted unit.
fn finish(
    tx: &Transaction<'_>,
    task: &TaskRecord,
    s: &StarterTask,
    now: i64,
) -> Result<(), StoreError> {
    let Some(unit) = load_unit(tx, &task.task_id)? else {
        return Ok(());
    };
    if unit.state != UnitState::Counted {
        return Ok(());
    }
    let cost = final_cost_pico(task);
    let ended_at = task.terminal_at.map_or(now, ms);
    let b_fault = unit.fault_class.is_some_and(FaultClass::is_b_fault);
    let live = is_live_final(task, s);
    if live && task.state == TaskState::Failed && !unit.refund_barred && cost == Some(0) && b_fault
    {
        refund(tx, &unit, ended_at, now)?;
        return Ok(());
    }
    // A record that was not the live session's, or has no readable cost,
    // is never trusted for less than the cap.
    if !live || cost.is_none() || unit.refund_barred {
        settle_at_cap(tx, &unit, cost, now)?;
    } else {
        let c = pico_i64(cost.unwrap_or(0))?;
        settle(tx, &unit, c, c, false, now)?;
    }
    Ok(())
}

/// Delete the pair-keyed rows of an ended requester, in the unpair
/// transaction: the ledger row and the final units go; the units of tasks
/// not yet settled stay, so the day's reservation always has its row and no
/// spend is lost. `starter_days` is never lowered. (A finished task's unit
/// not settled yet is settled at its cap when the task is erased at the
/// unpair, `erase_ended_requesters_tasks_in`, as when the 30 days end. That
/// is intended (#597): fail-closed for B's starter budget, since the final
/// usage of a task whose requester is gone would never arrive.)
pub(crate) fn end_requester_in(
    tx: &Transaction<'_>,
    requester: &RequesterId,
) -> Result<(), StoreError> {
    let r = requester.as_str();
    tx.execute(
        "DELETE FROM starter_units
          WHERE requester_id = ?1 AND state IN ('settled', 'refunded', 'released')",
        [r],
    )?;
    tx.execute("DELETE FROM starter_ledger WHERE requester_id = ?1", [r])?;
    tx.execute(
        "DELETE FROM starter_requesters WHERE requester_id = ?1",
        [r],
    )?;
    Ok(())
}

/// A direct state write ended the task without a record
/// (`fail_unreadable_task`): the same end a normal write would make.
pub(super) fn end_unreadable_in(
    tx: &Transaction<'_>,
    task_id: &str,
    now: Timestamp,
    ran: bool,
) -> Result<(), StoreError> {
    let Some(unit) = load_unit(tx, task_id)? else {
        return Ok(());
    };
    if unit.state == UnitState::Reserved && (ran || !release(tx, &unit, false, ms(now))?) {
        count(tx, &unit, true, ms(now))?;
    }
    Ok(())
}

/// Before the tasks matching `cond` are purged: settle what is not final
/// (at the full cap) and delete their units.
pub(super) fn purge_in(
    tx: &Transaction<'_>,
    cond_sql: &str,
    cond: &[&dyn rusqlite::ToSql],
    now: Timestamp,
) -> Result<(), StoreError> {
    let ids: Vec<String> = {
        let mut st = tx.prepare(&format!("SELECT task_id FROM tasks WHERE {cond_sql}"))?;
        st.query_map(cond, |r| r.get::<_, String>(0))?
            .collect::<Result<_, _>>()?
    };
    for id in ids {
        let Some(unit) = load_unit(tx, &id)? else {
            continue;
        };
        match unit.state {
            UnitState::Reserved => {
                if !release(tx, &unit, false, ms(now))? {
                    count(tx, &unit, true, ms(now))?;
                }
                if let Some(u) = load_unit(tx, &id)?
                    && u.state == UnitState::Counted
                {
                    settle_at_cap(tx, &u, None, ms(now))?;
                }
            }
            UnitState::Counted => {
                settle_at_cap(tx, &unit, None, ms(now))?;
            }
            _ => {}
        }
        tx.execute("DELETE FROM starter_units WHERE task_id = ?1", [&id])?;
    }
    Ok(())
}

impl TaskStore {
    /// The unit of a starter task.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a row that does not parse.
    pub fn starter_unit(&self, task_id: &str) -> Result<Option<StarterUnit>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        load_unit(&tx, task_id)
    }

    /// Every unit of a pair, oldest first.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a row that does not parse.
    pub fn starter_units_of(
        &self,
        requester: &RequesterId,
        agent: &str,
    ) -> Result<Vec<StarterUnit>, StoreError> {
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT * FROM starter_units WHERE requester_id = ?1 AND agent_id = ?2
             ORDER BY created_at, task_id",
        )?;
        st.query_map(params![requester.as_str(), agent], |r| Ok(read_unit_row(r)))?
            .map(|r| r.map_err(StoreError::from).and_then(|u| u))
            .collect()
    }

    /// A pair's ledger (zeros when it has none).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn starter_ledger(
        &self,
        requester: &RequesterId,
        agent: &str,
    ) -> Result<StarterLedger, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        ledger_of(&tx, requester.as_str(), agent)
    }

    /// Whether the pair has a ledger row (a pair listed only through a
    /// reserved unit has none, and a reset has nothing to reset there).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn starter_ledger_exists(
        &self,
        requester: &RequesterId,
        agent: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM starter_ledger WHERE requester_id = ?1 AND agent_id = ?2",
            params![requester.as_str(), agent],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Every pair that has a ledger row, with its ledger: `(requester,
    /// agent, ledger)`, in a stable order. For B's status.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a row that does not parse.
    pub fn starter_pairs(&self) -> Result<Vec<(RequesterId, String, StarterLedger)>, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let pairs: Vec<(String, String)> = {
            let mut st = tx.prepare(
                "SELECT requester_id, agent_id FROM starter_ledger
                 UNION
                 SELECT requester_id, agent_id FROM starter_units WHERE state = 'reserved'
                 ORDER BY 1, 2",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        pairs
            .into_iter()
            .map(|(r, a)| {
                let l = ledger_of(&tx, &r, &a)?;
                Ok((r.parse().map_err(corrupt)?, a, l))
            })
            .collect()
    }

    /// A day's starter budget (zeros when it has no row).
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn starter_day(&self, day: &str) -> Result<StarterDay, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        day_of(&tx, day)
    }

    /// A requester's refund streak and when the last refunded task ended.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn starter_streak(
        &self,
        requester: &RequesterId,
    ) -> Result<(u64, Option<Timestamp>), StoreError> {
        let row: Option<(i64, Option<i64>)> = self
            .lock()
            .query_row(
                "SELECT refund_streak, last_refund_ended_at FROM starter_requesters
                 WHERE requester_id = ?1",
                [requester.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (n, at) = row.unwrap_or((0, None));
        Ok((pico_u64(n)?, at.map(Timestamp::from_unix_millis)))
    }

    /// The latest starter day seen (`YYYY-MM-DD`); the day only moves
    /// forward.
    ///
    /// # Errors
    ///
    /// SQLite errors.
    pub fn starter_latest_day(&self) -> Result<Option<String>, StoreError> {
        let v: Option<i64> = self
            .lock()
            .query_row(
                "SELECT value FROM counters WHERE name = ?1",
                [LATEST_DAY],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.map(|n| format!("{:04}-{:02}-{:02}", n / 10_000, n / 100 % 100, n % 100)))
    }

    /// Note a starter day; it never moves the latest day back.
    ///
    /// # Errors
    ///
    /// SQLite errors, or a day that is not `YYYY-MM-DD`.
    pub fn starter_note_day(&self, day: &str) -> Result<(), StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        note_day_in(&tx, day)?;
        tx.commit()?;
        Ok(())
    }

    /// Set the unit's session marker BEFORE a session is opened for the
    /// task. [`Mark::Marked`] carries the mark to pass to
    /// [`Self::starter_clear_opened`]; [`Mark::AlreadyOpen`] means a session
    /// may exist (the unit is marked or counted): nothing here may clear it
    /// and no second one may start; [`Mark::NotLive`] means no live unit.
    /// A failed commit means no session may be started.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_mark_opened(&self, task_id: &str, now: Timestamp) -> Result<Mark, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let n = tx.execute(
            "UPDATE starter_units SET opened_at = ?2, updated_at = ?2
              WHERE task_id = ?1 AND state = 'reserved' AND opened_at IS NULL",
            params![task_id, ms(now)],
        )?;
        let out = if n == 1 {
            Mark::Marked(now)
        } else {
            match load_unit(&tx, task_id)? {
                Some(u) if !u.state.is_final() => Mark::AlreadyOpen,
                _ => Mark::NotLive,
            }
        };
        tx.commit()?;
        Ok(out)
    }

    /// Clear the marker [`Self::starter_mark_opened`] set, because `start`
    /// opened no session. Only a marker with this exact mark is cleared, and
    /// only while the unit is `reserved`. Returns whether it was.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_clear_opened(&self, task_id: &str, mark: Timestamp) -> Result<bool, StoreError> {
        self.alive()?;
        let n = self.lock().execute(
            "UPDATE starter_units SET opened_at = NULL
              WHERE task_id = ?1 AND state = 'reserved' AND opened_at = ?2",
            params![task_id, ms(mark)],
        )?;
        Ok(n == 1)
    }

    /// Bar the unit's refund for good (the task was resumed after a
    /// restart). Returns whether the unit was live.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_bar_refund(&self, task_id: &str) -> Result<bool, StoreError> {
        self.alive()?;
        let n = self.lock().execute(
            "UPDATE starter_units SET refund_barred = 1
              WHERE task_id = ?1 AND state IN ('reserved', 'counted')",
            [task_id],
        )?;
        Ok(n == 1)
    }

    /// B resets a pair's count: `counted` falls to 0 and the reset
    /// generation rises, so a refund of a unit counted before it never
    /// lowers the new count. Open units stay. Returns the new generation,
    /// or `None` if the pair has no ledger.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_reset(
        &self,
        requester: &RequesterId,
        agent: &str,
        now: Timestamp,
    ) -> Result<Option<u64>, StoreError> {
        Ok(self
            .starter_reset_counted(requester, agent, now)?
            .map(|(_, g)| g))
    }

    /// [`Self::starter_reset`], also giving the count it replaced, read in
    /// the same transaction: `(counted before, new generation)`.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_reset_counted(
        &self,
        requester: &RequesterId,
        agent: &str,
        now: Timestamp,
    ) -> Result<Option<(u64, u64)>, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let before = ledger_of(&tx, requester.as_str(), agent)?.counted;
        let n = tx.execute(
            "UPDATE starter_ledger SET counted = 0, reset_gen = reset_gen + 1, updated_at = ?3
              WHERE requester_id = ?1 AND agent_id = ?2",
            params![requester.as_str(), agent, ms(now)],
        )?;
        let out = if n == 1 {
            Some((before, ledger_of(&tx, requester.as_str(), agent)?.reset_gen))
        } else {
            None
        };
        tx.commit()?;
        Ok(out)
    }

    /// At start: repair the units a crash left, in one transaction.
    ///
    /// - a `reserved` unit with the session marker is counted at full cap
    ///   and refund-barred, whatever its task is (a session may have been
    ///   opened: never released, never refunded);
    /// - a `reserved` unit with no marker of a missing or terminal task is
    ///   released;
    /// - a `reserved` unit of a `WORKING` (or `INPUT_REQUIRED`) task is
    ///   counted (repair);
    /// - a `counted` unit of a missing or terminal task is settled at no
    ///   less than the full cap.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_reconcile(&self, now: Timestamp) -> Result<Reconciled, StoreError> {
        self.alive()?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut out = Reconciled::default();
        // Everything alive at a start has crossed a restart: whatever its
        // session did meanwhile is unknown, so none of it is refundable.
        tx.execute(
            "UPDATE starter_units SET refund_barred = 1
              WHERE refund_barred = 0
                AND (state = 'counted' OR (state = 'reserved' AND opened_at IS NOT NULL))",
            [],
        )?;
        let cands = reconcile_candidates(&tx)?;
        for (unit, task_state, _terminal_at, record) in cands {
            let terminal = task_state.is_none_or(TaskState::is_terminal);
            match unit.state {
                UnitState::Reserved => {
                    if unit.opened_at.is_some() {
                        if count(&tx, &unit, true, ms(now))? {
                            out.counted_barred += 1;
                        }
                    } else if terminal {
                        if release(&tx, &unit, false, ms(now))? {
                            out.released += 1;
                        }
                    } else if matches!(
                        task_state,
                        Some(TaskState::Working | TaskState::InputRequired)
                    ) && count(&tx, &unit, true, ms(now))?
                    {
                        out.counted_repaired += 1;
                    }
                }
                UnitState::Counted if terminal => {
                    let cost = record_cost(record.as_deref());
                    if settle_at_cap(&tx, &unit, cost, ms(now))? {
                        out.settled += 1;
                    }
                }
                _ => {}
            }
        }
        // A unit counted just now for a session that may have been opened
        // and whose task is already over settles in the same pass.
        let again = reconcile_candidates(&tx)?;
        for (unit, task_state, _t, record) in again {
            if unit.state == UnitState::Counted
                && unit.refund_barred
                && task_state.is_none_or(TaskState::is_terminal)
                && settle_at_cap(&tx, &unit, record_cost(record.as_deref()), ms(now))?
            {
                out.settled += 1;
            }
        }
        // Final units whose task is gone have nothing left to settle (also
        // those this pass has just settled or released).
        tx.execute(
            "DELETE FROM starter_units
              WHERE state IN ('settled', 'refunded', 'released')
                AND NOT EXISTS (SELECT 1 FROM tasks WHERE tasks.task_id = starter_units.task_id)",
            [],
        )?;
        tx.commit()?;
        Ok(out)
    }

    /// B repairs a clock that was set forward (`starter.reset_day`). `day`
    /// **must be the connector's current local day**, passed by the control
    /// path and never taken from B's or A's input: an earlier target would
    /// let today's budget be spent again. Every day after `day` is folded into `day` (spent and reserved kept), the
    /// live units are re-keyed to it so they settle there, and the latest
    /// day becomes `day`. Returns how many day rows were folded.
    ///
    /// # Errors
    ///
    /// SQLite errors, a day that is not `YYYY-MM-DD`, or an injected crash.
    pub fn starter_reset_day(&self, day: &str, now: Timestamp) -> Result<usize, StoreError> {
        self.alive()?;
        let n = day_number(day).ok_or_else(|| corrupt("starter day is not YYYY-MM-DD"))?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let later: Vec<(String, i64, i64)> = {
            let mut st = tx.prepare(
                "SELECT day, spent_pico, reserved_pico FROM starter_days WHERE day > ?1",
            )?;
            st.query_map([day], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()?
        };
        for (d, spent, reserved) in &later {
            tx.execute(
                "INSERT INTO starter_days (day, spent_pico, reserved_pico) VALUES (?1, ?2, ?3)
                 ON CONFLICT (day) DO UPDATE
                    SET spent_pico = spent_pico + excluded.spent_pico,
                        reserved_pico = reserved_pico + excluded.reserved_pico",
                params![day, spent, reserved],
            )?;
            tx.execute("DELETE FROM starter_days WHERE day = ?1", [d])?;
        }
        tx.execute(
            "UPDATE starter_units SET day = ?1, updated_at = ?2 WHERE day > ?1",
            params![day, ms(now)],
        )?;
        tx.execute(
            "INSERT INTO counters (name, value) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![LATEST_DAY, n],
        )?;
        tx.commit()?;
        Ok(later.len())
    }

    /// While the connector runs: a counted unit of a task that ended more
    /// than `wait_s` seconds ago and never got its final record settles at
    /// no less than the full cap, no refund (12Q-P-14c). Returns how many.
    ///
    /// # Errors
    ///
    /// SQLite errors, or an injected crash.
    pub fn starter_settle_overdue(&self, now: Timestamp, wait_s: i64) -> Result<usize, StoreError> {
        self.alive()?;
        let cutoff = ms(now.plus_seconds(-wait_s));
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut n = 0;
        for (unit, task_state, terminal_at, record) in reconcile_candidates(&tx)? {
            let overdue = task_state.is_some_and(TaskState::is_terminal)
                && terminal_at.is_some_and(|t| t <= cutoff);
            if unit.state == UnitState::Counted
                && overdue
                && settle_at_cap(&tx, &unit, record_cost(record.as_deref()), ms(now))?
            {
                n += 1;
            }
        }
        tx.commit()?;
        Ok(n)
    }
}

type Candidate = (StarterUnit, Option<TaskState>, Option<i64>, Option<String>);

/// The live units (`reserved`, `counted`) with their task's state, end time
/// and record, if the task still exists.
fn reconcile_candidates(tx: &Transaction<'_>) -> Result<Vec<Candidate>, StoreError> {
    let mut st = tx.prepare(
        "SELECT u.*, t.state AS task_state, t.terminal_at AS task_terminal, t.record AS task_record
           FROM starter_units u LEFT JOIN tasks t ON t.task_id = u.task_id
          WHERE u.state IN ('reserved', 'counted')
          ORDER BY u.created_at, u.task_id",
    )?;
    let rows = st.query_map([], |r| {
        let unit = read_unit_row(r);
        let state: Option<String> = r.get("task_state")?;
        let terminal: Option<i64> = r.get("task_terminal")?;
        let record: Option<String> = r.get("task_record")?;
        Ok((unit, state, terminal, record))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (unit, state, terminal, record) = row?;
        let state = state
            .map(|s| {
                TaskState::ALL
                    .iter()
                    .copied()
                    .find(|t| t.as_str() == s)
                    .ok_or_else(|| corrupt("unknown task state"))
            })
            .transpose()?;
        out.push((unit?, state, terminal, record));
    }
    Ok(out)
}

/// The cost of a stored record's final usage record, if it has one.
fn record_cost(record: Option<&str>) -> Option<u128> {
    let v: Value = serde_json::from_str(record?).ok()?;
    let r = v.pointer("/consumption/record")?;
    if r.get("final").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    r.pointer("/model/cost_usd")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Usd>().ok())
        .map(|u| u.picodollars())
}

#[cfg(test)]
mod effect_tests {
    use super::*;

    /// The derivation, for every (old, new) pair: a final state never moves
    /// back, and only a starter task has an effect.
    #[test]
    fn the_effect_of_every_state_pair() {
        let olds: Vec<Option<TaskState>> = std::iter::once(None)
            .chain(TaskState::ALL.iter().copied().map(Some))
            .collect();
        for old in olds {
            for new in TaskState::ALL {
                for has_final in [false, true] {
                    assert!(
                        starter_effect(old, new, false, has_final).is_empty(),
                        "{old:?} -> {new:?} without a starter block"
                    );
                    let steps = starter_effect(old, new, true, has_final);
                    match old {
                        None if new.is_terminal() => {
                            assert!(steps.is_empty(), "born {new:?} has no unit");
                        }
                        None => {
                            assert_eq!(steps[0], Step::Reserve, "born {new:?}");
                            assert_eq!(
                                steps.contains(&Step::Count),
                                new == TaskState::Working,
                                "born {new:?}"
                            );
                            assert!(!steps.contains(&Step::End));
                            assert!(!steps.contains(&Step::Final));
                        }
                        Some(o) if o.is_terminal() && !new.is_terminal() => {
                            assert!(steps.is_empty(), "{o:?} -> {new:?} moves a final state");
                        }
                        Some(_) => {
                            assert!(!steps.contains(&Step::Reserve), "{old:?} -> {new:?}");
                            assert_eq!(steps.contains(&Step::Count), new == TaskState::Working);
                            assert_eq!(steps.contains(&Step::End), new.is_terminal());
                            assert_eq!(
                                steps.contains(&Step::Final),
                                new.is_terminal() && has_final
                            );
                            // Count first, then End, then Final.
                            let mut sorted = steps.clone();
                            sorted.sort_by_key(|s| match s {
                                Step::Reserve => 0,
                                Step::Count => 1,
                                Step::End => 2,
                                Step::Final => 3,
                            });
                            assert_eq!(steps, sorted);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn days_and_reasons_are_typed() {
        assert_eq!(day_number("2026-11-27"), Some(20_261_127));
        assert_eq!(day_number("2026-1-27"), None);
        assert_eq!(day_number("2026/11/27"), None);
        assert_eq!(day_number("2026-11-2x"), None);
        assert!(check_reason("runtime_error").is_ok());
        assert!(check_reason("").is_err());
        assert!(check_reason("Runtime error").is_err());
        assert!(check_reason("a\nb").is_err());
        assert!(check_reason(&"a".repeat(65)).is_err());
    }
}

#[cfg(test)]
mod tests {
    use batonly_core::types::DeviceId;
    use serde_json::json;

    use super::*;
    use crate::store::Consumption;
    use crate::store::tests::record;

    /// 0.25 USD.
    const CAP: u64 = 250_000_000_000;
    const DAY: &str = "2026-11-27";
    const AGENT: &str = "research";

    fn starter(rq: &RequesterId, of: u64, budget: &str) -> StarterTask {
        StarterTask {
            used: 1,
            of,
            cap_usd: "0.25".parse().unwrap(),
            daily_budget_usd: budget.parse().unwrap(),
            requester_id: rq.to_string(),
            day: DAY.into(),
            key_failed: false,
            end_reason: None,
            fault: None,
            live_final_seq: None,
        }
    }

    fn task(id: &str, s: Option<StarterTask>, state: TaskState) -> TaskRecord {
        let mut t = record(id, &format!("m-{id}"), state);
        if let Some(st) = &s {
            t.requester = device_for(&st.requester_id);
        }
        t.starter = s.map(Box::new);
        t
    }

    /// A device ID that differs from every other this helper made.
    fn fresh_device() -> DeviceId {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-";
        let base = record("x", "x", TaskState::Submitted).requester;
        let i = N.fetch_add(1, Ordering::SeqCst) % alphabet.len();
        let mut id = base.as_str().to_owned();
        id.replace_range(0..1, std::str::from_utf8(&alphabet[i..=i]).unwrap());
        id.parse().unwrap()
    }

    /// The one device a requester's tasks come from, in these tests.
    fn device_for(requester: &str) -> DeviceId {
        thread_local! {
            static DEVICES: std::cell::RefCell<std::collections::HashMap<String, DeviceId>> =
                std::cell::RefCell::default();
        }
        DEVICES.with(|m| {
            m.borrow_mut()
                .entry(requester.to_owned())
                .or_insert_with(fresh_device)
                .clone()
        })
    }

    /// The requester has a current device (an admission needs one).
    fn ensure_paired(s: &TaskStore, rq: &RequesterId) {
        if s.requester_devices(rq).unwrap().is_empty() {
            s.insert_requester(rq, &device_for(rq.as_str()), now())
                .unwrap();
        }
    }

    fn mark(s: &TaskStore, id: &str) -> Timestamp {
        match s.starter_mark_opened(id, now()).unwrap() {
            Mark::Marked(t) => t,
            m => panic!("{m:?}"),
        }
    }

    fn admit(s: &TaskStore, id: &str, rq: &RequesterId) {
        ensure_paired(s, rq);
        s.insert_task(
            &task(id, Some(starter(rq, 10, "5.00")), TaskState::Submitted),
            &[],
        )
        .unwrap();
    }

    fn step(s: &TaskStore, id: &str, f: impl FnOnce(&mut TaskRecord)) {
        s.update_task(id, |t| {
            f(t);
            Some(vec![])
        })
        .unwrap()
        .unwrap();
    }

    fn work(s: &TaskStore, id: &str) {
        step(s, id, |t| {
            t.state = TaskState::Working;
            t.started_at = Some(t.updated_at);
        });
    }

    /// End a task; `fin` is the final record's cost, `live` whether it came
    /// from the live session.
    fn finish_task(
        s: &TaskStore,
        id: &str,
        state: TaskState,
        why: Option<(&str, FaultClass)>,
        fin: Option<&str>,
        live: bool,
    ) {
        step(s, id, |t| {
            t.state = state;
            t.terminal_at = Some(t.updated_at);
            let st = t.starter.as_mut().unwrap();
            if let Some((r, f)) = why {
                st.end_reason = Some(r.into());
                st.fault = Some(f);
            }
            st.live_final_seq = live.then_some(9);
            if let Some(c) = fin {
                t.consumption = Consumption {
                    record: Some(json!({"seq": 9, "final": true, "model": {"cost_usd": c}})),
                    ..Consumption::default()
                };
            }
        });
    }

    fn unit(s: &TaskStore, id: &str) -> StarterUnit {
        s.starter_unit(id).unwrap().unwrap()
    }

    fn ledger(s: &TaskStore, rq: &RequesterId) -> StarterLedger {
        s.starter_ledger(rq, AGENT).unwrap()
    }

    fn day(s: &TaskStore) -> StarterDay {
        s.starter_day(DAY).unwrap()
    }

    fn now() -> Timestamp {
        Timestamp::from_unix_seconds(1_000_000)
    }

    #[test]
    fn the_migration_count_is_pinned() {
        // Migrations 12 to 14 are one-way doors: a colliding rebase must fail here.
        assert_eq!(crate::store::MIGRATIONS.len(), 14);
        let s = TaskStore::open_in_memory().unwrap();
        assert_eq!(s.schema_version().unwrap(), 14);
    }

    #[test]
    fn admission_reserves_one_unit_and_the_days_share() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        let u = unit(&s, "t1");
        assert_eq!(u.state, UnitState::Reserved);
        assert_eq!(
            (u.cap_pico, u.opened_at, u.refund_barred),
            (CAP, None, false)
        );
        assert_eq!(
            ledger(&s, &rq),
            StarterLedger {
                counted: 0,
                reserved: 1,
                spent_pico: 0,
                reset_gen: 0
            }
        );
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 0,
                reserved_pico: CAP
            }
        );
        assert_eq!(s.starter_latest_day().unwrap().as_deref(), Some(DAY));
    }

    #[test]
    fn a_task_born_terminal_gets_no_unit_and_a_duplicate_leaves_nothing() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        s.insert_task(
            &task("c1", Some(starter(&rq, 3, "2.00")), TaskState::Canceled),
            &[],
        )
        .unwrap();
        assert!(s.starter_unit("c1").unwrap().is_none());
        admit(&s, "t1", &rq);
        let mut dup = task("t2", Some(starter(&rq, 3, "2.00")), TaskState::Submitted);
        dup.message_id = "m-t1".into();
        assert!(matches!(
            s.insert_task(&dup, &[]),
            Err(StoreError::Duplicate)
        ));
        assert!(s.starter_unit("t2").unwrap().is_none());
        assert_eq!(day(&s).reserved_pico, CAP);
    }

    #[test]
    fn a_failing_admission_leaves_neither_task_nor_unit() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        ensure_paired(&s, &rq);
        // Not a requester ID.
        let mut bad = starter(&rq, 3, "2.00");
        bad.requester_id = "device-key".into();
        assert!(
            s.insert_task(&task("t1", Some(bad), TaskState::Submitted), &[])
                .is_err()
        );
        // Not a day.
        let mut bad = starter(&rq, 3, "2.00");
        bad.day = "today".into();
        assert!(
            s.insert_task(&task("t2", Some(bad), TaskState::Submitted), &[])
                .is_err()
        );
        for id in ["t1", "t2"] {
            assert!(s.task(id).unwrap().is_none());
            assert!(s.starter_unit(id).unwrap().is_none());
        }
        assert_eq!(day(&s), StarterDay::default());
    }

    #[test]
    fn the_insert_rechecks_the_allowance_and_the_day() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        ensure_paired(&s, &rq);
        s.insert_task(
            &task("a", Some(starter(&rq, 1, "2.00")), TaskState::Submitted),
            &[],
        )
        .unwrap();
        let r = s.insert_task(
            &task("b", Some(starter(&rq, 1, "2.00")), TaskState::Submitted),
            &[],
        );
        assert!(matches!(r, Err(StoreError::StarterLimit)));
        assert!(s.task("b").unwrap().is_none() && s.starter_unit("b").unwrap().is_none());
        // The day: a budget of 0.25 holds one task of 0.25.
        let other = RequesterId::mint();
        ensure_paired(&s, &other);
        let r = s.insert_task(
            &task("c", Some(starter(&other, 3, "0.25")), TaskState::Submitted),
            &[],
        );
        assert!(matches!(r, Err(StoreError::StarterLimit)), "{r:?}");
        let r = s.insert_task(
            &task("d", Some(starter(&other, 3, "0")), TaskState::Submitted),
            &[],
        );
        assert!(matches!(r, Err(StoreError::StarterLimit)));
        assert_eq!(day(&s).reserved_pico, CAP);
        assert_eq!(ledger(&s, &other).reserved, 0);
    }

    #[test]
    fn working_counts_once_and_a_replay_does_nothing() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        work(&s, "t1");
        work(&s, "t1");
        step(&s, "t1", |t| t.state = TaskState::InputRequired);
        work(&s, "t1");
        assert_eq!(unit(&s, "t1").state, UnitState::Counted);
        assert_eq!(
            ledger(&s, &rq),
            StarterLedger {
                counted: 1,
                reserved: 0,
                spent_pico: 0,
                reset_gen: 0
            }
        );
        // The day still holds the full share while the task runs.
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 0,
                reserved_pico: CAP
            }
        );
    }

    #[test]
    fn a_settled_unit_books_its_cost_and_cannot_move_again() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        work(&s, "t1");
        finish_task(&s, "t1", TaskState::Completed, None, Some("0.1"), true);
        let u = unit(&s, "t1");
        assert_eq!(
            (u.state, u.spent_pico, u.refund_barred),
            (UnitState::Settled, Some(100_000_000_000), false)
        );
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 100_000_000_000,
                reserved_pico: 0
            }
        );
        assert_eq!(ledger(&s, &rq).spent_pico, 100_000_000_000);
        // Replay, and a different final record: nothing moves.
        finish_task(&s, "t1", TaskState::Completed, None, Some("0.2"), true);
        finish_task(
            &s,
            "t1",
            TaskState::Failed,
            Some(("runtime_error", FaultClass::BKey)),
            Some("0"),
            true,
        );
        assert_eq!(unit(&s, "t1"), u);
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 100_000_000_000,
                reserved_pico: 0
            }
        );
        assert_eq!(ledger(&s, &rq).counted, 1);
    }

    #[test]
    fn a_b_fault_at_exactly_zero_is_refunded_once() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        work(&s, "t1");
        let why = Some(("runtime_error", FaultClass::BKey));
        finish_task(&s, "t1", TaskState::Failed, why, Some("0.000"), true);
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.spent_pico), (UnitState::Refunded, Some(0)));
        assert_eq!(ledger(&s, &rq).counted, 0);
        assert_eq!(day(&s), StarterDay::default());
        let (streak, at) = s.starter_streak(&rq).unwrap();
        assert_eq!((streak, at), (1, Some(now())));
        // A replay and a later, different final record change nothing.
        finish_task(&s, "t1", TaskState::Failed, why, Some("0"), true);
        finish_task(&s, "t1", TaskState::Failed, why, Some("0.2"), true);
        assert_eq!(unit(&s, "t1"), u);
        assert_eq!(s.starter_streak(&rq).unwrap().0, 1);
        assert_eq!(ledger(&s, &rq).counted, 0);
    }

    #[test]
    fn nothing_but_a_live_zero_cost_b_fault_is_refunded() {
        let cases: [(&str, FaultClass, Option<&str>, bool, bool); 5] = [
            // (name, fault, final cost, live, barred first)
            ("input fault", FaultClass::Input, Some("0"), true, false),
            ("no fault", FaultClass::None, Some("0"), true, false),
            (
                "more than zero",
                FaultClass::BKey,
                Some("0.000001"),
                true,
                false,
            ),
            (
                "rebuilt record",
                FaultClass::BProxy,
                Some("0"),
                false,
                false,
            ),
            ("resumed", FaultClass::BRuntime, Some("0"), true, true),
        ];
        for (name, fault, cost, live, barred) in cases {
            let s = TaskStore::open_in_memory().unwrap();
            let rq = RequesterId::mint();
            admit(&s, "t1", &rq);
            work(&s, "t1");
            if barred {
                assert!(s.starter_bar_refund("t1").unwrap());
            }
            finish_task(
                &s,
                "t1",
                TaskState::Failed,
                Some(("runtime_error", fault)),
                cost,
                live,
            );
            let u = unit(&s, "t1");
            assert_eq!(u.state, UnitState::Settled, "{name}");
            assert_eq!(ledger(&s, &rq).counted, 1, "{name}");
            // The day is charged at least the cap when the unit was barred
            // or the record was not the live one.
            let expect = match name {
                "input fault" | "no fault" => 0,
                "more than zero" => 1_000_000,
                _ => CAP,
            };
            assert_eq!(u.spent_pico, Some(expect), "{name}");
            assert_eq!(s.starter_streak(&rq).unwrap().0, 0, "{name}");
        }
    }

    #[test]
    fn a_settle_ends_the_refund_streak() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        let why = Some(("runtime_error", FaultClass::BKey));
        for id in ["a", "b"] {
            admit(&s, id, &rq);
            work(&s, id);
            finish_task(&s, id, TaskState::Failed, why, Some("0"), true);
        }
        assert_eq!(s.starter_streak(&rq).unwrap().0, 2);
        admit(&s, "c", &rq);
        work(&s, "c");
        finish_task(&s, "c", TaskState::Completed, None, Some("0.01"), true);
        assert_eq!(s.starter_streak(&rq).unwrap().0, 0);
    }

    #[test]
    fn a_unit_ended_before_working_without_a_session_is_released() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        finish_task(&s, "t1", TaskState::Canceled, None, None, false);
        assert_eq!(unit(&s, "t1").state, UnitState::Released);
        assert_eq!(ledger(&s, &rq), StarterLedger::default());
        assert_eq!(day(&s), StarterDay::default());
        // Final: a later write with a record does not move it.
        finish_task(&s, "t1", TaskState::Canceled, None, Some("5"), true);
        assert_eq!(unit(&s, "t1").state, UnitState::Released);
        assert_eq!(day(&s), StarterDay::default());
    }

    #[test]
    fn the_session_marker_is_set_before_and_cleared_only_by_its_own_mark() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        let first = mark(&s, "t1");
        assert_eq!(unit(&s, "t1").opened_at, Some(now()));
        // Already marked: a session may exist, nothing here may clear it.
        assert_eq!(
            s.starter_mark_opened("t1", now().plus_seconds(5)).unwrap(),
            Mark::AlreadyOpen
        );
        assert!(!s.starter_clear_opened("t1", now().plus_seconds(5)).unwrap());
        assert_eq!(unit(&s, "t1").opened_at, Some(now()));
        // start created no session: cleared, and may be marked again.
        assert!(s.starter_clear_opened("t1", first).unwrap());
        assert_eq!(unit(&s, "t1").opened_at, None);
        let second = s.starter_mark_opened("t1", now().plus_seconds(9)).unwrap();
        let Mark::Marked(second) = second else {
            panic!("{second:?}")
        };
        work(&s, "t1");
        // Counted: the marker is never cleared or set again.
        assert!(!s.starter_clear_opened("t1", second).unwrap());
        assert_eq!(
            s.starter_mark_opened("t1", now()).unwrap(),
            Mark::AlreadyOpen
        );
        assert_eq!(s.starter_mark_opened("nope", now()).unwrap(), Mark::NotLive);
        finish_task(&s, "t1", TaskState::Completed, None, Some("0.01"), true);
        assert_eq!(s.starter_mark_opened("t1", now()).unwrap(), Mark::NotLive);
        assert!(unit(&s, "t1").opened_at.is_some());
    }

    #[test]
    fn an_early_end_with_a_session_opened_is_counted_not_released() {
        // No final record yet: counted, barred, waits for the final record.
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        mark(&s, "t1");
        finish_task(
            &s,
            "t1",
            TaskState::Failed,
            Some(("runtime_unavailable", FaultClass::BRuntime)),
            None,
            false,
        );
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.refund_barred), (UnitState::Counted, true));
        assert_eq!(ledger(&s, &rq).counted, 1);
        // A live final record later: barred, so booked at max(cap, cost).
        finish_task(
            &s,
            "t1",
            TaskState::Failed,
            Some(("runtime_unavailable", FaultClass::BRuntime)),
            Some("0"),
            true,
        );
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.spent_pico), (UnitState::Settled, Some(CAP)));
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: CAP,
                reserved_pico: 0
            }
        );
    }

    #[test]
    fn an_early_end_releases_only_on_the_sessions_own_live_zero_record() {
        // (live, cost) -> released?
        for (live, cost, released) in [
            (true, "0", true),
            (true, "0.000", true),
            (true, "0.01", false),
            (false, "0", false),
        ] {
            let s = TaskStore::open_in_memory().unwrap();
            let rq = RequesterId::mint();
            admit(&s, "t1", &rq);
            mark(&s, "t1");
            finish_task(&s, "t1", TaskState::Canceled, None, Some(cost), live);
            let u = unit(&s, "t1");
            if released {
                assert_eq!(u.state, UnitState::Released, "{live} {cost}");
                assert_eq!(day(&s), StarterDay::default());
                assert_eq!(ledger(&s, &rq).counted, 0);
            } else {
                assert_eq!(u.state, UnitState::Settled, "{live} {cost}");
                assert!(u.refund_barred);
                assert!(u.spent_pico.unwrap() >= CAP);
                assert_eq!(ledger(&s, &rq).counted, 1);
            }
        }
        // A resumed unit (barred) never releases, whatever the record says.
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        mark(&s, "t1");
        s.starter_bar_refund("t1").unwrap();
        finish_task(&s, "t1", TaskState::Canceled, None, Some("0"), true);
        assert_eq!(unit(&s, "t1").state, UnitState::Settled);
    }

    #[test]
    fn a_typed_end_only() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        work(&s, "t1");
        let r = s.update_task("t1", |t| {
            t.state = TaskState::Failed;
            t.terminal_at = Some(t.updated_at);
            t.starter.as_mut().unwrap().end_reason = Some("it said: sk-or-v1-abc".into());
            Some(vec![])
        });
        assert!(r.is_err());
        // The whole write rolled back.
        assert_eq!(s.task("t1").unwrap().unwrap().state, TaskState::Working);
        assert!(unit(&s, "t1").end_reason.is_none());
        finish_task(
            &s,
            "t1",
            TaskState::Failed,
            Some(("runtime_error", FaultClass::Input)),
            None,
            false,
        );
        let u = unit(&s, "t1");
        assert_eq!(u.end_reason.as_deref(), Some("runtime_error"));
        assert_eq!(u.fault_class, Some(FaultClass::Input));
    }

    #[test]
    fn writes_outside_the_orchestrator_cannot_leave_a_releasable_unit() {
        // AUTH_REQUIRED back to SUBMITTED and the like move nothing.
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        step(&s, "t1", |t| t.state = TaskState::AuthRequired);
        step(&s, "t1", |t| t.state = TaskState::Submitted);
        assert_eq!(unit(&s, "t1").state, UnitState::Reserved);
        // A task a direct write fails (fail_unreadable_task): released with
        // no session, counted and barred with one.
        admit(&s, "t2", &rq);
        mark(&s, "t2");
        assert!(s.fail_unreadable_task("t1", now(), &[]).unwrap());
        assert!(s.fail_unreadable_task("t2", now(), &[]).unwrap());
        assert_eq!(unit(&s, "t1").state, UnitState::Released);
        let u = unit(&s, "t2");
        assert_eq!((u.state, u.refund_barred), (UnitState::Counted, true));
    }

    #[test]
    fn the_reset_generation_protects_the_new_count_from_a_late_refund() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "old", &rq);
        work(&s, "old");
        assert_eq!(ledger(&s, &rq).counted, 1);
        assert_eq!(s.starter_reset(&rq, AGENT, now()).unwrap(), Some(1));
        assert_eq!(ledger(&s, &rq).counted, 0);
        // The open unit stays; a new task counts under the new generation.
        admit(&s, "new", &rq);
        work(&s, "new");
        assert_eq!((unit(&s, "new").reset_gen, ledger(&s, &rq).counted), (1, 1));
        // The old task's refund releases its day share and ends the unit,
        // but never lowers the new count.
        let why = Some(("runtime_error", FaultClass::BKey));
        finish_task(&s, "old", TaskState::Failed, why, Some("0"), true);
        assert_eq!(unit(&s, "old").state, UnitState::Refunded);
        assert_eq!(ledger(&s, &rq).counted, 1);
        assert_eq!(day(&s).reserved_pico, CAP);
        // A refund inside the generation does lower it.
        finish_task(&s, "new", TaskState::Failed, why, Some("0"), true);
        assert_eq!(ledger(&s, &rq).counted, 0);
        assert_eq!(
            s.starter_reset(&RequesterId::mint(), AGENT, now()).unwrap(),
            None
        );
    }

    #[test]
    fn the_checks_make_a_bug_fail_instead_of_wrap() {
        let s = TaskStore::open_in_memory().unwrap();
        let c = s.lock();
        assert!(
            c.execute("INSERT INTO starter_days VALUES ('d', -1, 0)", [])
                .is_err()
        );
        assert!(
            c.execute("INSERT INTO starter_days VALUES ('d', 0, -1)", [])
                .is_err()
        );
        c.execute("INSERT INTO starter_days VALUES ('d', 0, 0)", [])
            .unwrap();
        assert!(
            c.execute(
                "UPDATE starter_days SET reserved_pico = reserved_pico - 1",
                []
            )
            .is_err()
        );
        assert!(
            c.execute(
                "INSERT INTO starter_ledger VALUES ('r', 'a', -1, 0, 0, 0)",
                []
            )
            .is_err()
        );
        let unit = |state: &str, cap: i64, fault: &str, barred: i64, spent: &str| {
            c.execute(
                &format!(
                    "INSERT INTO starter_units (task_id, requester_id, agent_id, state, cap_pico,
                        day, refund_barred, fault_class, reset_gen, spent_pico, created_at, updated_at)
                     VALUES ('x', 'r', 'a', '{state}', {cap}, 'd', {barred}, {fault}, 0, {spent}, 0, 0)"
                ),
                [],
            )
        };
        assert!(
            unit("reserved", 0, "NULL", 0, "NULL").is_err(),
            "cap above zero"
        );
        assert!(unit("done", 1, "NULL", 0, "NULL").is_err(), "state");
        assert!(
            c.execute("INSERT INTO starter_days (day) VALUES (NULL)", [])
                .is_err(),
            "text keys are NOT NULL"
        );
        assert!(
            unit("reserved", 1, "NULL", 2, "NULL").is_err(),
            "barred flag"
        );
        assert!(unit("settled", 1, "NULL", 0, "-1").is_err(), "spent");
        assert!(unit("settled", 1, "'b_key'", 1, "5").is_ok());
        drop(c);
        // The latest day only moves forward.
        s.starter_note_day("2026-11-27").unwrap();
        s.starter_note_day("2026-11-20").unwrap();
        assert_eq!(
            s.starter_latest_day().unwrap().as_deref(),
            Some("2026-11-27")
        );
        assert!(s.starter_note_day("27-11-2026").is_err());
    }

    fn file_store(dir: &tempfile::TempDir) -> TaskStore {
        TaskStore::open(&dir.path().join("tasks.db")).unwrap()
    }

    #[test]
    fn crash_after_admission_before_the_marker_keeps_the_unit_and_the_task() {
        let dir = tempfile::tempdir().unwrap();
        let rq = RequesterId::mint();
        {
            let s = file_store(&dir);
            admit(&s, "t1", &rq);
            s.crash_now();
            assert!(s.starter_mark_opened("t1", now()).is_err());
        }
        let s = file_store(&dir);
        assert_eq!(s.starter_reconcile(now()).unwrap(), Reconciled::default());
        assert_eq!(unit(&s, "t1").state, UnitState::Reserved);
        assert_eq!(ledger(&s, &rq).reserved, 1);
        // The task starts again, with one unit.
        mark(&s, "t1");
        work(&s, "t1");
        assert_eq!(ledger(&s, &rq).counted, 1);
        assert_eq!(s.starter_units_of(&rq, AGENT).unwrap().len(), 1);
    }

    #[test]
    fn crash_with_the_session_open_before_working_is_counted_at_full_cap() {
        let dir = tempfile::tempdir().unwrap();
        let rq = RequesterId::mint();
        {
            let s = file_store(&dir);
            admit(&s, "t1", &rq);
            mark(&s, "t1");
            s.crash_now();
            assert!(s.update_task("t1", |_| Some(vec![])).is_err());
        }
        let s = file_store(&dir);
        let r = s.starter_reconcile(now()).unwrap();
        assert_eq!((r.counted_barred, r.released), (1, 0));
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.refund_barred), (UnitState::Counted, true));
        assert_eq!(ledger(&s, &rq).counted, 1);
        // The task, still SUBMITTED, ends; it never refunds, even with a
        // zero record from a rebuild, and settles at the full cap.
        finish_task(
            &s,
            "t1",
            TaskState::Failed,
            Some(("interrupted", FaultClass::BRuntime)),
            Some("0"),
            false,
        );
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.spent_pico), (UnitState::Settled, Some(CAP)));
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: CAP,
                reserved_pico: 0
            }
        );
        // And a second reconcile finds nothing to do.
        assert_eq!(s.starter_reconcile(now()).unwrap(), Reconciled::default());
    }

    #[test]
    fn crash_after_the_working_commit_settles_at_full_cap_with_no_refund() {
        let dir = tempfile::tempdir().unwrap();
        let rq = RequesterId::mint();
        {
            let s = file_store(&dir);
            s.crash_after_state(TaskState::Working);
            admit(&s, "t1", &rq);
            mark(&s, "t1");
            work(&s, "t1");
            // The commit stuck, every later write fails.
            assert!(matches!(
                s.update_task("t1", |_| Some(vec![])),
                Err(StoreError::Injected)
            ));
        }
        let s = file_store(&dir);
        assert_eq!(unit(&s, "t1").state, UnitState::Counted);
        assert_eq!(ledger(&s, &rq).counted, 1);
        // The task was running, not submitted anywhere: it ends interrupted
        // with zero stored totals and no final record. Counted, full cap.
        finish_task(
            &s,
            "t1",
            TaskState::Failed,
            Some(("interrupted", FaultClass::BRuntime)),
            None,
            false,
        );
        assert_eq!(unit(&s, "t1").state, UnitState::Counted);
        // Not yet: the bounded wait.
        assert_eq!(
            s.starter_settle_overdue(now().plus_seconds(599), 600)
                .unwrap(),
            0
        );
        assert_eq!(
            s.starter_settle_overdue(now().plus_seconds(600), 600)
                .unwrap(),
            1
        );
        let u = unit(&s, "t1");
        assert_eq!(
            (u.state, u.spent_pico, u.refund_barred),
            (UnitState::Settled, Some(CAP), true)
        );
        assert_eq!(ledger(&s, &rq).counted, 1);
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: CAP,
                reserved_pico: 0
            }
        );
    }

    #[test]
    fn crash_with_a_call_in_flight_a_resumed_task_settles_at_the_larger() {
        let dir = tempfile::tempdir().unwrap();
        let rq = RequesterId::mint();
        {
            let s = file_store(&dir);
            admit(&s, "t1", &rq);
            mark(&s, "t1");
            work(&s, "t1");
            s.crash_now();
        }
        let s = file_store(&dir);
        assert_eq!(s.starter_reconcile(now()).unwrap(), Reconciled::default());
        // Resumed after the restart: barred from now on.
        assert!(s.starter_bar_refund("t1").unwrap());
        // The final record of the resumed session is below the cap: the
        // cap stands; above it, the record does.
        for (id, cost, expect) in [("t1", "0", CAP), ("t2", "0.5", 500_000_000_000)] {
            if id == "t2" {
                admit(&s, id, &rq);
                mark(&s, id);
                work(&s, id);
                s.starter_bar_refund(id).unwrap();
            }
            finish_task(
                &s,
                id,
                TaskState::Failed,
                Some(("interrupted", FaultClass::BRuntime)),
                Some(cost),
                true,
            );
            assert_eq!(unit(&s, id).spent_pico, Some(expect), "{id}");
            assert_eq!(unit(&s, id).state, UnitState::Settled);
        }
    }

    #[test]
    fn reconcile_repairs_each_kind_of_leftover_unit() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        for id in [
            "gone",
            "gone-open",
            "ended",
            "ended-open",
            "live",
            "running",
            "counted-ended",
            "counted-gone",
        ] {
            admit(&s, id, &rq);
        }
        mark(&s, "gone-open");
        mark(&s, "ended-open");
        work(&s, "counted-ended");
        work(&s, "counted-gone");
        // The tasks are lost or ended behind the ledger's back.
        {
            let c = s.lock();
            c.execute(
                "DELETE FROM tasks WHERE task_id IN ('gone', 'gone-open', 'counted-gone')",
                [],
            )
            .unwrap();
            c.execute(
                "UPDATE tasks SET state = ?1, terminal_at = 1000000000 WHERE task_id IN ('ended', 'ended-open', 'counted-ended')",
                [TaskState::Failed.as_str()],
            )
            .unwrap();
            c.execute(
                "UPDATE tasks SET state = ?1 WHERE task_id = 'running'",
                [TaskState::Working.as_str()],
            )
            .unwrap();
        }
        let r = s.starter_reconcile(now()).unwrap();
        assert_eq!(
            r,
            Reconciled {
                released: 2,
                counted_barred: 2,
                counted_repaired: 1,
                settled: 4
            }
        );
        // Units whose task is gone are deleted in the same pass.
        for id in ["gone", "gone-open", "counted-gone"] {
            assert!(s.starter_unit(id).unwrap().is_none(), "{id}");
        }
        assert_eq!(unit(&s, "ended").state, UnitState::Released);
        for id in ["ended-open", "counted-ended"] {
            let u = unit(&s, id);
            assert_eq!(
                (u.state, u.spent_pico, u.refund_barred),
                (UnitState::Settled, Some(CAP), true),
                "{id}"
            );
        }
        assert_eq!(unit(&s, "running").state, UnitState::Counted);
        assert_eq!(unit(&s, "live").state, UnitState::Reserved);
        // The day holds exactly the live units' shares.
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 4 * CAP,
                reserved_pico: 2 * CAP
            }
        );
        assert_eq!(
            ledger(&s, &rq),
            StarterLedger {
                counted: 5,
                reserved: 1,
                spent_pico: 4 * CAP,
                reset_gen: 0
            }
        );
        // Idempotent.
        assert_eq!(s.starter_reconcile(now()).unwrap(), Reconciled::default());
    }

    fn pair(s: &TaskStore, rq: &RequesterId) {
        ensure_paired(s, rq);
    }

    #[test]
    fn an_unpair_deletes_the_pairs_rows_and_keeps_the_units_of_running_tasks() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        pair(&s, &rq);
        admit(&s, "done", &rq);
        work(&s, "done");
        finish_task(&s, "done", TaskState::Completed, None, Some("0.01"), true);
        admit(&s, "running", &rq);
        work(&s, "running");
        admit(&s, "queued", &rq);
        admit(&s, "released", &rq);
        finish_task(&s, "released", TaskState::Canceled, None, None, false);
        let before = day(&s);
        assert!(s.end_requester(&rq, now(), &[]).unwrap());
        assert!(s.starter_unit("done").unwrap().is_none());
        assert!(s.starter_unit("released").unwrap().is_none());
        assert_eq!(unit(&s, "running").state, UnitState::Counted);
        assert_eq!(unit(&s, "queued").state, UnitState::Reserved);
        assert_eq!(ledger(&s, &rq).counted, 0, "the ledger row is gone");
        assert_eq!(s.starter_streak(&rq).unwrap().0, 0);
        // The day is never lowered by an unpair.
        assert_eq!(day(&s), before);
        // The kept units still settle against the day; no ledger row comes
        // back for the ended requester.
        finish_task(
            &s,
            "running",
            TaskState::Completed,
            None,
            Some("0.02"),
            true,
        );
        finish_task(&s, "queued", TaskState::Canceled, None, None, false);
        assert_eq!(unit(&s, "running").state, UnitState::Settled);
        assert_eq!(unit(&s, "queued").state, UnitState::Released);
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 30_000_000_000,
                reserved_pico: 0
            }
        );
        assert_eq!(ledger(&s, &rq), StarterLedger::default());
        // A new pairing is a new requester with a fresh allowance.
        let again = RequesterId::mint();
        admit(&s, "fresh", &again);
        assert_eq!(ledger(&s, &again).reserved, 1);
    }

    #[test]
    fn the_unpair_and_the_ledger_cleanup_are_one_transaction() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        pair(&s, &rq);
        admit(&s, "done", &rq);
        work(&s, "done");
        finish_task(&s, "done", TaskState::Completed, None, Some("0.01"), true);
        // A failure in the ledger cleanup, after the mapping was ended.
        s.lock()
            .execute_batch(
                "CREATE TRIGGER fail_cleanup BEFORE DELETE ON starter_ledger
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        assert!(s.end_requester(&rq, now(), &[]).is_err());
        let device = device_for(rq.as_str());
        assert_eq!(s.requester_for_device(&device).unwrap().as_ref(), Some(&rq));
        assert_eq!(unit(&s, "done").state, UnitState::Settled);
        assert_eq!(ledger(&s, &rq).counted, 1);
    }

    #[test]
    fn a_purge_settles_what_is_open_and_deletes_the_units() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "settled", &rq);
        work(&s, "settled");
        finish_task(
            &s,
            "settled",
            TaskState::Completed,
            None,
            Some("0.01"),
            true,
        );
        admit(&s, "stuck", &rq);
        work(&s, "stuck");
        finish_task(
            &s,
            "stuck",
            TaskState::Failed,
            Some(("interrupted", FaultClass::BRuntime)),
            None,
            false,
        );
        admit(&s, "running", &rq);
        work(&s, "running");
        let gone = s
            .purge_expired(now().plus_seconds(crate::store::RETENTION_S + 1))
            .unwrap();
        assert_eq!(gone.len(), 2);
        assert!(s.starter_unit("settled").unwrap().is_none());
        assert!(s.starter_unit("stuck").unwrap().is_none());
        assert_eq!(unit(&s, "running").state, UnitState::Counted);
        // The stuck unit was settled at the cap before it went.
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 10_000_000_000 + CAP,
                reserved_pico: CAP
            }
        );
    }

    #[test]
    fn a_resubmission_writes_its_unit_only_when_it_is_accepted() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "old", &rq);
        work(&s, "old");
        finish_task(
            &s,
            "old",
            TaskState::Failed,
            Some(("interrupted", FaultClass::BRuntime)),
            Some("0"),
            true,
        );
        let new = task("new", Some(starter(&rq, 3, "2.00")), TaskState::Submitted);
        let declined = s.insert_resubmission("old", &new, &[], |_| None).unwrap();
        assert!(declined.is_none());
        assert!(s.task("new").unwrap().is_none() && s.starter_unit("new").unwrap().is_none());
        assert_eq!(ledger(&s, &rq).reserved, 0);
        let accepted = s
            .insert_resubmission("old", &new, &[], |o| {
                o.resubmitted_as = Some("new".into());
                Some(vec![])
            })
            .unwrap();
        assert!(accepted.is_some());
        assert_eq!(unit(&s, "new").state, UnitState::Reserved);
        assert_eq!(ledger(&s, &rq).reserved, 1);
        // The old task's own unit is unchanged by the link write.
        assert_eq!(unit(&s, "old").state, UnitState::Refunded);
    }

    #[test]
    fn a_task_without_a_starter_block_touches_nothing() {
        let s = TaskStore::open_in_memory().unwrap();
        s.insert_task(&task("p", None, TaskState::Submitted), &[])
            .unwrap();
        step(&s, "p", |t| t.state = TaskState::Working);
        step(&s, "p", |t| {
            t.state = TaskState::Completed;
            t.terminal_at = Some(t.updated_at);
        });
        let c = s.lock();
        for table in [
            "starter_units",
            "starter_ledger",
            "starter_days",
            "starter_requesters",
        ] {
            let n: i64 = c
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "{table}");
        }
    }

    #[test]
    fn a_version_11_store_takes_the_later_migrations_and_keeps_its_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tasks.db");
        {
            let c = rusqlite::Connection::open(&path).unwrap();
            for (i, m) in crate::store::MIGRATIONS[..11].iter().enumerate() {
                c.execute_batch(m).unwrap();
                c.pragma_update(None, "user_version", i64::try_from(i + 1).unwrap())
                    .unwrap();
            }
            // Data from before: a requester with a device, and a task.
            let old_rq = RequesterId::mint();
            let device = record("x", "x", TaskState::Submitted).requester;
            c.execute(
                "INSERT INTO requesters (requester_id, created_at) VALUES (?1, 1)",
                [old_rq.as_str()],
            )
            .unwrap();
            c.execute(
                "INSERT INTO requester_devices (device_id, requester_id, from_at) VALUES (?1, ?2, 1)",
                [device.as_str(), old_rq.as_str()],
            )
            .unwrap();
            let t = record("old", "m-old", TaskState::Working);
            c.execute(
                "INSERT INTO tasks (task_id, requester, message_id, grant_id, context_id, state,
                                    created_at, updated_at, terminal_at, record)
                 VALUES ('old', ?1, 'm-old', ?2, 'ctx', ?3, 1, 1, NULL, ?4)",
                rusqlite::params![
                    device.as_str(),
                    t.grant_id.as_str(),
                    t.state.as_str(),
                    serde_json::to_string(&t).unwrap()
                ],
            )
            .unwrap();
        }
        let s = TaskStore::open(&path).unwrap();
        assert_eq!(s.schema_version().unwrap(), 14);
        // The old task reads, with no starter block, and moves normally.
        let old = s.task("old").unwrap().unwrap();
        assert!(old.starter.is_none());
        step(&s, "old", |t| t.state = TaskState::InputRequired);
        assert_eq!(s.starter_reconcile(now()).unwrap(), Reconciled::default());
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        assert_eq!(ledger(&s, &rq).reserved, 1);
        // A build from before 14 cannot open a store with it: one-way.
        drop(s);
        let c = rusqlite::Connection::open(&path).unwrap();
        let v: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 14);
    }

    /// 100 random interleavings of admit, session marker (set and cleared),
    /// working, ends, resets, crashes (a reopen and reconcile) and unpairs
    /// keep the books true: counted plus reserved never passes the
    /// allowance, and the day's reserved share is exactly the cap of the
    /// live units.
    #[test]
    fn random_interleavings_keep_the_books() {
        const OF: u64 = 4;
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..100 {
            let dir = tempfile::tempdir().unwrap();
            let mut s = file_store(&dir);
            let mut rq = RequesterId::mint();
            ensure_paired(&s, &rq);
            let ids: Vec<String> = (0..6).map(|i| format!("r{round}-{i}")).collect();
            for _ in 0..30 {
                let id = &ids[usize::try_from(next(6)).unwrap()];
                let state = s.task(id).unwrap().map(|t| t.state);
                match (next(11), state) {
                    (0, None) => {
                        let r = s.insert_task(
                            &task(id, Some(starter(&rq, OF, "1.00")), TaskState::Submitted),
                            &[],
                        );
                        assert!(matches!(r, Ok(()) | Err(StoreError::StarterLimit)), "{r:?}");
                    }
                    (1, Some(TaskState::Submitted)) => {
                        let m = s.starter_mark_opened(id, now()).unwrap();
                        if let Mark::Marked(t) = m
                            && next(2) == 0
                        {
                            assert!(s.starter_clear_opened(id, t).unwrap());
                        }
                    }
                    (2, Some(TaskState::Submitted)) => work(&s, id),
                    (3, Some(st)) if !st.is_terminal() => {
                        finish_task(&s, id, TaskState::Canceled, None, None, false);
                    }
                    (4, Some(st)) if !st.is_terminal() => {
                        let fault = Some(("interrupted", FaultClass::BRuntime));
                        let cost = if next(2) == 0 { "0" } else { "0.1" };
                        finish_task(&s, id, TaskState::Failed, fault, Some(cost), next(2) == 0);
                    }
                    (5, _) => {
                        drop(s);
                        s = file_store(&dir);
                        s.starter_reconcile(now()).unwrap();
                    }
                    (6, Some(st)) if !st.is_terminal() => {
                        let _ = s.starter_bar_refund(id).unwrap();
                    }
                    (7, _) => {
                        s.starter_settle_overdue(now().plus_seconds(1000), 600)
                            .unwrap();
                    }
                    (8, _) => {
                        s.starter_reset(&rq, AGENT, now()).unwrap();
                    }
                    (9, _) => {
                        // Unpair; the next admissions are a new requester's.
                        assert!(s.end_requester(&rq, now(), &[]).unwrap());
                        rq = RequesterId::mint();
                        ensure_paired(&s, &rq);
                    }
                    _ => {}
                }
                let l = ledger(&s, &rq);
                assert!(l.counted + l.reserved <= OF, "{l:?}");
                let live: i64 = s
                    .lock()
                    .query_row(
                        "SELECT COALESCE(SUM(cap_pico), 0) FROM starter_units
                          WHERE state IN ('reserved', 'counted')",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    i64::try_from(day(&s).reserved_pico).unwrap(),
                    live,
                    "round {round}"
                );
                let units = s.starter_units_of(&rq, AGENT).unwrap();
                let held = units
                    .iter()
                    .filter(|u| u.state == UnitState::Reserved)
                    .count();
                assert_eq!(u64::try_from(held).unwrap(), l.reserved);
            }
        }
    }

    #[test]
    fn a_confirmed_rotation_keeps_the_ledger_the_spend_and_the_streak() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        pair(&s, &rq);
        let why = Some(("runtime_error", FaultClass::BKey));
        admit(&s, "refunded", &rq);
        work(&s, "refunded");
        finish_task(&s, "refunded", TaskState::Failed, why, Some("0"), true);
        admit(&s, "done", &rq);
        work(&s, "done");
        finish_task(&s, "done", TaskState::Completed, None, Some("0.01"), true);
        admit(&s, "queued", &rq);
        // Refund streak is 1 after "refunded", then the settle reset it:
        // make it 1 again so the test sees it kept.
        admit(&s, "again", &rq);
        work(&s, "again");
        finish_task(&s, "again", TaskState::Failed, why, Some("0"), true);
        let before = (
            ledger(&s, &rq),
            s.starter_streak(&rq).unwrap(),
            s.starter_units_of(&rq, AGENT).unwrap(),
            day(&s),
        );
        assert_eq!(before.1.0, 1);
        let old = device_for(rq.as_str());
        let new = fresh_device();
        assert!(s.commit_rotation(&rq, &old, &new, now(), &[]).unwrap());
        assert_eq!(s.requester_for_device(&new).unwrap().as_ref(), Some(&rq));
        let after = (
            ledger(&s, &rq),
            s.starter_streak(&rq).unwrap(),
            s.starter_units_of(&rq, AGENT).unwrap(),
            day(&s),
        );
        assert_eq!(before, after);
        assert_eq!(after.0.counted, 1);
        assert_eq!(after.0.reserved, 1);
    }

    #[test]
    fn a_crash_between_the_final_record_and_the_terminal_write_never_refunds() {
        let dir = tempfile::tempdir().unwrap();
        let rq = RequesterId::mint();
        {
            let s = file_store(&dir);
            admit(&s, "t1", &rq);
            mark(&s, "t1");
            work(&s, "t1");
            // The session's live final record is stored, the task is still
            // WORKING (the terminal write did not happen).
            step(&s, "t1", |t| {
                t.starter.as_mut().unwrap().live_final_seq = Some(9);
                t.consumption = Consumption {
                    record: Some(json!({"seq": 9, "final": true, "model": {"cost_usd": "0"}})),
                    ..Consumption::default()
                };
            });
            s.crash_now();
        }
        let s = file_store(&dir);
        s.starter_reconcile(now()).unwrap();
        assert!(unit(&s, "t1").refund_barred);
        // Ended after the restart as B's fault at $0: counted at full cap.
        step(&s, "t1", |t| {
            t.state = TaskState::Failed;
            t.terminal_at = Some(t.updated_at);
            let st = t.starter.as_mut().unwrap();
            st.end_reason = Some("interrupted".into());
            st.fault = Some(FaultClass::BRuntime);
        });
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.spent_pico), (UnitState::Settled, Some(CAP)));
        assert_eq!(ledger(&s, &rq).counted, 1);
    }

    #[test]
    fn only_the_live_records_own_seq_is_live() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        work(&s, "t1");
        let live = json!({"seq": 9, "final": true, "model": {"cost_usd": "0"}});
        let rebuilt = json!({"seq": 10, "final": true, "model": {"cost_usd": "0"}});
        // A mark without the record that has it is refused (12Q-S-11) ...
        assert!(
            s.update_task("t1", |t| {
                t.starter.as_mut().unwrap().live_final_seq = Some(9);
                Some(vec![])
            })
            .is_err()
        );
        // ... and so is a mark of 0, or of a seq the record does not hold.
        for n in [0, 8] {
            assert!(
                s.update_task("t1", |t| {
                    t.consumption.note(&live);
                    t.starter.as_mut().unwrap().live_final_seq = Some(n);
                    Some(vec![])
                })
                .is_err(),
                "{n}"
            );
        }
        // The helper takes the record and marks it together; a rebuild
        // stored after it clears the mark, so it is never read as live.
        step(&s, "t1", |t| assert!(t.note_usage_record(&live, true)));
        assert_eq!(
            s.task("t1")
                .unwrap()
                .unwrap()
                .starter
                .unwrap()
                .live_final_seq,
            Some(9)
        );
        step(&s, "t1", |t| {
            assert!(t.note_usage_record(&rebuilt, false));
            assert_eq!(t.starter.as_ref().unwrap().live_final_seq, None);
            // A record that is not newer is not taken and changes nothing.
            assert!(!t.note_usage_record(&live, true));
            assert_eq!(t.starter.as_ref().unwrap().live_final_seq, None);
            t.state = TaskState::Failed;
            t.terminal_at = Some(t.updated_at);
            let st = t.starter.as_mut().unwrap();
            st.end_reason = Some("runtime_error".into());
            st.fault = Some(FaultClass::BKey);
        });
        let u = unit(&s, "t1");
        assert_eq!((u.state, u.spent_pico), (UnitState::Settled, Some(CAP)));
        // No mark at all: the same.
        admit(&s, "t2", &rq);
        work(&s, "t2");
        finish_task(
            &s,
            "t2",
            TaskState::Failed,
            Some(("runtime_error", FaultClass::BKey)),
            Some("0"),
            false,
        );
        assert_eq!(unit(&s, "t2").state, UnitState::Settled);
        // A live record taken by the helper refunds.
        admit(&s, "t3", &rq);
        work(&s, "t3");
        step(&s, "t3", |t| {
            assert!(t.note_usage_record(&live, true));
            t.state = TaskState::Failed;
            t.terminal_at = Some(t.updated_at);
            let st = t.starter.as_mut().unwrap();
            st.end_reason = Some("runtime_error".into());
            st.fault = Some(FaultClass::BKey);
        });
        assert_eq!(unit(&s, "t3").state, UnitState::Refunded);
    }

    #[test]
    fn the_approval_flags_come_from_the_old_record_and_the_blockless_path_counts() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        // A reserved unit whose task was in a mid-task approval (flag in the
        // OLD record) and whose end write clears the flag: counted, barred.
        for (id, flag) in [("mid", "mid_task_approval"), ("ans", "answer_approval")] {
            admit(&s, id, &rq);
            step(&s, id, |t| {
                t.state = TaskState::AuthRequired;
                t.mid_task_approval = flag == "mid_task_approval";
                t.answer_approval = flag == "answer_approval";
            });
            step(&s, id, |t| {
                t.state = TaskState::Canceled;
                t.terminal_at = Some(t.updated_at);
                t.mid_task_approval = false;
                t.answer_approval = false;
            });
            let u = unit(&s, id);
            assert_eq!(
                (u.state, u.refund_barred),
                (UnitState::Counted, true),
                "{id}"
            );
        }
        // A pre-start approval is not running: released.
        admit(&s, "pre", &rq);
        step(&s, "pre", |t| t.state = TaskState::AuthRequired);
        finish_task(&s, "pre", TaskState::Canceled, None, None, false);
        assert_eq!(unit(&s, "pre").state, UnitState::Released);
        // The block-less terminal path applies the same rule.
        admit(&s, "bl", &rq);
        s.lock()
            .execute(
                "UPDATE tasks SET state = ?1 WHERE task_id = 'bl'",
                [TaskState::Working.as_str()],
            )
            .unwrap();
        step(&s, "bl", |t| {
            t.starter = None;
            t.state = TaskState::Failed;
            t.terminal_at = Some(t.updated_at);
        });
        let u = unit(&s, "bl");
        assert_eq!((u.state, u.refund_barred), (UnitState::Counted, true));
    }

    #[test]
    fn a_unit_is_billed_only_to_the_tasks_own_device_and_the_error_is_typed() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        ensure_paired(&s, &rq);
        let mut t = task("t1", Some(starter(&rq, 3, "2.00")), TaskState::Submitted);
        t.requester = fresh_device();
        assert!(matches!(
            s.insert_task(&t, &[]),
            Err(StoreError::NoCurrentDevice)
        ));
        assert!(s.task("t1").unwrap().is_none());
        let gone = RequesterId::mint();
        let r = s.insert_task(
            &task("t2", Some(starter(&gone, 3, "2.00")), TaskState::Submitted),
            &[],
        );
        assert!(matches!(r, Err(StoreError::NoCurrentDevice)));
    }

    #[test]
    fn after_the_fold_an_admission_for_the_repaired_day_sees_the_spend() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        ensure_paired(&s, &rq);
        // 2.00 budget: 7 tasks of 0.25 on the wrong future day.
        let mut far = starter(&rq, 20, "2.00");
        far.day = "2030-01-01".into();
        for i in 0..8 {
            s.insert_task(
                &task(&format!("f{i}"), Some(far.clone()), TaskState::Submitted),
                &[],
            )
            .unwrap();
        }
        assert_eq!(s.starter_reset_day(DAY, now()).unwrap(), 1);
        let mut today = starter(&rq, 20, "2.00");
        today.day = DAY.into();
        let r = s.insert_task(&task("t", Some(today), TaskState::Submitted), &[]);
        assert!(matches!(r, Err(StoreError::StarterLimit)), "{r:?}");
    }

    #[test]
    fn only_a_failed_task_is_refunded() {
        for (state, refunded) in [
            (TaskState::Failed, true),
            (TaskState::Canceled, false),
            (TaskState::Completed, false),
        ] {
            let s = TaskStore::open_in_memory().unwrap();
            let rq = RequesterId::mint();
            admit(&s, "t1", &rq);
            work(&s, "t1");
            finish_task(
                &s,
                "t1",
                state,
                Some(("runtime_error", FaultClass::BKey)),
                Some("0"),
                true,
            );
            let u = unit(&s, "t1");
            assert_eq!(u.state == UnitState::Refunded, refunded, "{state:?}");
            assert_eq!(ledger(&s, &rq).counted, u64::from(!refunded), "{state:?}");
        }
    }

    #[test]
    fn a_late_refund_after_an_unpair_leaves_no_row_and_no_count() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        pair(&s, &rq);
        admit(&s, "running", &rq);
        work(&s, "running");
        assert!(s.end_requester(&rq, now(), &[]).unwrap());
        finish_task(
            &s,
            "running",
            TaskState::Failed,
            Some(("runtime_error", FaultClass::BKey)),
            Some("0"),
            true,
        );
        assert_eq!(unit(&s, "running").state, UnitState::Refunded);
        let c = s.lock();
        for t in ["starter_requesters", "starter_ledger"] {
            let n: i64 = c
                .query_row(
                    &format!("SELECT COUNT(*) FROM {t} WHERE requester_id = ?1"),
                    [rq.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0, "{t}");
        }
        drop(c);
        // A new admission for the ended requester is refused: no device.
        let r = s.insert_task(
            &task("late", Some(starter(&rq, 3, "2.00")), TaskState::Submitted),
            &[],
        );
        assert!(r.is_err());
        assert!(s.task("late").unwrap().is_none());
    }

    #[test]
    fn final_units_with_no_task_are_deleted_at_start() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        finish_task(&s, "t1", TaskState::Canceled, None, None, false);
        assert_eq!(unit(&s, "t1").state, UnitState::Released);
        s.lock()
            .execute("DELETE FROM tasks WHERE task_id = 't1'", [])
            .unwrap();
        s.starter_reconcile(now()).unwrap();
        assert!(s.starter_unit("t1").unwrap().is_none());
    }

    #[test]
    fn a_reconcile_bars_everything_alive_and_counts_a_running_task_barred() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "running", &rq);
        work(&s, "running");
        admit(&s, "marked", &rq);
        mark(&s, "marked");
        admit(&s, "plain", &rq);
        // A reserved unit of a running task: counted by the repair, barred.
        admit(&s, "odd", &rq);
        s.lock()
            .execute(
                "UPDATE tasks SET state = ?1 WHERE task_id = 'odd'",
                [TaskState::Working.as_str()],
            )
            .unwrap();
        s.starter_reconcile(now()).unwrap();
        assert!(unit(&s, "running").refund_barred);
        assert!(unit(&s, "marked").refund_barred);
        assert!(!unit(&s, "plain").refund_barred);
        let odd = unit(&s, "odd");
        assert_eq!((odd.state, odd.refund_barred), (UnitState::Counted, true));
    }

    #[test]
    fn the_day_only_moves_forward_and_a_unit_settles_into_its_own_day() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        work(&s, "t1");
        // The clock moves to the next day: new admissions book there.
        let mut next_day = starter(&rq, 10, "5.00");
        next_day.day = "2026-11-28".into();
        s.insert_task(&task("t2", Some(next_day), TaskState::Submitted), &[])
            .unwrap();
        assert_eq!(
            s.starter_latest_day().unwrap().as_deref(),
            Some("2026-11-28")
        );
        // The old task settles into the day it was booked to.
        finish_task(&s, "t1", TaskState::Completed, None, Some("0.1"), true);
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 100_000_000_000,
                reserved_pico: 0
            }
        );
        assert_eq!(
            s.starter_day("2026-11-28").unwrap(),
            StarterDay {
                spent_pico: 0,
                reserved_pico: CAP
            }
        );
        // A clock set back books nothing.
        let r = s.insert_task(
            &task("t3", Some(starter(&rq, 10, "5.00")), TaskState::Submitted),
            &[],
        );
        assert!(matches!(r, Err(StoreError::StarterLimit)), "{r:?}");
        assert!(s.task("t3").unwrap().is_none());
    }

    #[test]
    fn reset_day_folds_a_forward_clock_back_and_keeps_spent_and_reserved() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "spent", &rq);
        work(&s, "spent");
        finish_task(&s, "spent", TaskState::Completed, None, Some("0.1"), true);
        // The clock was set forward to a wrong day.
        let mut far = starter(&rq, 10, "5.00");
        far.day = "2030-01-01".into();
        s.insert_task(&task("far", Some(far), TaskState::Submitted), &[])
            .unwrap();
        s.lock()
            .execute(
                "UPDATE starter_days SET spent_pico = 7 WHERE day = '2030-01-01'",
                [],
            )
            .unwrap();
        assert_eq!(s.starter_reset_day(DAY, now()).unwrap(), 1);
        assert_eq!(s.starter_latest_day().unwrap().as_deref(), Some(DAY));
        assert_eq!(unit(&s, "far").day, DAY);
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 100_000_000_000 + 7,
                reserved_pico: CAP
            }
        );
        assert_eq!(s.starter_day("2030-01-01").unwrap(), StarterDay::default());
        // The unit now settles into the repaired day.
        work(&s, "far");
        finish_task(&s, "far", TaskState::Completed, None, Some("0.05"), true);
        assert_eq!(
            day(&s),
            StarterDay {
                spent_pico: 150_000_000_000 + 7,
                reserved_pico: 0
            }
        );
        assert!(s.starter_reset_day("someday", now()).is_err());
    }

    #[test]
    fn a_terminal_write_without_the_starter_block_still_ends_the_unit() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "plain", &rq);
        admit(&s, "marked", &rq);
        mark(&s, "marked");
        for id in ["plain", "marked"] {
            step(&s, id, |t| {
                t.starter = None;
                t.state = TaskState::Canceled;
                t.terminal_at = Some(t.updated_at);
            });
        }
        assert_eq!(unit(&s, "plain").state, UnitState::Released);
        let m = unit(&s, "marked");
        assert_eq!((m.state, m.refund_barred), (UnitState::Counted, true));
    }

    #[test]
    fn a_task_that_was_running_is_never_released_when_it_ends() {
        // A resubmission carries started_at from its original: a canceled
        // one that never ran is still released.
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "resub", &rq);
        step(&s, "resub", |t| t.started_at = Some(t.updated_at));
        finish_task(&s, "resub", TaskState::Canceled, None, None, false);
        assert_eq!(unit(&s, "resub").state, UnitState::Released);
        // A unit that is somehow still reserved when its running task ends
        // is counted and barred.
        admit(&s, "odd", &rq);
        s.lock()
            .execute(
                "UPDATE tasks SET state = ?1 WHERE task_id = 'odd'",
                [TaskState::Working.as_str()],
            )
            .unwrap();
        finish_task(&s, "odd", TaskState::Failed, None, None, false);
        let u = unit(&s, "odd");
        assert_eq!((u.state, u.refund_barred), (UnitState::Counted, true));
    }

    #[test]
    fn an_unknown_fault_class_is_refused_on_read_not_by_the_table() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        admit(&s, "t1", &rq);
        s.lock()
            .execute(
                "UPDATE starter_units SET fault_class = 'ours' WHERE task_id = 't1'",
                [],
            )
            .unwrap();
        assert!(s.starter_unit("t1").is_err());
    }

    #[test]
    fn an_unpair_without_copies_ends_the_requester_and_its_ledger() {
        let s = TaskStore::open_in_memory().unwrap();
        let rq = RequesterId::mint();
        pair(&s, &rq);
        admit(&s, "t1", &rq);
        work(&s, "t1");
        finish_task(&s, "t1", TaskState::Completed, None, Some("0.01"), true);
        admit(&s, "t2", &rq);
        let device = device_for(rq.as_str());
        s.end_requester_of_device(&device, now()).unwrap();
        assert!(s.requester_for_device(&device).unwrap().is_none());
        // The ledger row is gone (only the kept unit is still counted open).
        let l = ledger(&s, &rq);
        assert_eq!(
            (l.counted, l.spent_pico, l.reset_gen, l.reserved),
            (0, 0, 0, 1)
        );
        assert!(s.starter_unit("t1").unwrap().is_none());
        // The running task's unit is kept until it settles.
        assert_eq!(unit(&s, "t2").state, UnitState::Reserved);
        // A device with no requester is a no-op.
        s.end_requester_of_device(&fresh_device(), now()).unwrap();
        // Re-paired, the device is a new requester with a fresh allowance.
        let again = s.ensure_requester(&device, now()).unwrap();
        assert_ne!(again, rq);
        assert_eq!(s.ensure_requester(&device, now()).unwrap(), again);
        assert_eq!(ledger(&s, &again), StarterLedger::default());
    }
}
