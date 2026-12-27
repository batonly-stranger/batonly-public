//! B's starter controls (starter-tasks.md § 9): the daily budget and the
//! pause flag that can change while the connector runs, the key-failed
//! mark, and the ledger reads and writes the control operations make.
//!
//! Nothing here reaches A: these are B's own numbers (the budget, today's
//! spend, the key's state), read only by the control API and the CLI.

use std::sync::atomic::Ordering::SeqCst;

use batonly_core::types::{Timestamp, Usd};
use serde::Serialize;

use super::Orchestrator;
use crate::audit::AuditEvent;
use crate::instances::ids::RequesterId;
use crate::store::StoreError;

/// One pair's ledger, for B's status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StarterPairView {
    /// The requester (`rq-...`).
    pub requester_id: String,
    /// The agent.
    pub agent_id: String,
    /// Tasks counted since the last reset.
    pub counted: u64,
    /// Tasks reserved (admitted, not yet counted).
    pub reserved: u64,
    /// The final records' costs summed, picodollars.
    pub spent_pico: u64,
}

/// B's daily starter budget, for B's status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StarterBudgetView {
    /// The budget now, USD.
    pub daily_budget_usd: String,
    /// Today's booked spend, picodollars.
    pub spent_pico: u64,
    /// Today's reservations, picodollars.
    pub reserved_pico: u64,
    /// The budget day (`YYYY-MM-DD`, B's local day).
    pub day: String,
    /// When the next budget day begins.
    pub resets_at: Timestamp,
    /// Starter tasks are paused (`starter.pause`, or a budget of "0").
    pub paused: bool,
    /// `ok`, `missing` (no key is bound) or `failed` (the key was refused
    /// and B has not acted).
    pub key: &'static str,
    /// The HTTP status of the refusal, when `key` is `failed` and it is
    /// known.
    pub key_status: Option<u16>,
}

impl StarterBudgetView {
    /// Today's spend plus reservations against the budget: `reached` at or
    /// over it, `low` at 80% or more, else `None`. A budget of 0 has no
    /// level (it is a pause).
    #[must_use]
    pub fn level(&self, budget: &Usd) -> Option<&'static str> {
        let b = budget.picodollars();
        let used = u128::from(self.spent_pico) + u128::from(self.reserved_pico);
        if b == 0 {
            None
        } else if used >= b {
            Some("reached")
        } else if used * 5 >= b * 4 {
            Some("low")
        } else {
            None
        }
    }
}

impl Orchestrator {
    /// B's daily starter budget now.
    #[must_use]
    pub fn starter_budget_usd(&self) -> Usd {
        self.inner
            .starter_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// `[starter] daily_budget_usd` as the connector was started with it.
    #[must_use]
    pub fn starter_config_budget_usd(&self) -> Usd {
        self.inner.config.starter_daily_budget_usd.clone()
    }

    /// Whether starter tasks are paused: B paused them, or the budget is
    /// "0". Admission and the start of an admitted task both read this.
    #[must_use]
    pub fn starter_paused(&self) -> bool {
        self.inner.starter_paused.load(SeqCst) || self.starter_budget_usd().picodollars() == 0
    }

    /// `starter.set_budget`: the budget for the next admission. Two facts
    /// hold starter tasks back: B's pause by hand (the flag) and a budget of
    /// 0; this changes only the second, so a pause B set holds whatever
    /// budget follows. Returns whether starter tasks are paused now.
    pub fn starter_set_budget(&self, budget: Usd) -> bool {
        *self
            .inner
            .starter_budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = budget;
        self.starter_paused()
    }

    /// `starter.pause` and `starter.resume`: the flag, not the budget.
    pub fn starter_set_paused(&self, paused: bool) {
        self.inner.starter_paused.store(paused, SeqCst);
    }

    /// Whether B's explicit pause flag is set (not the budget's zero).
    #[must_use]
    pub fn starter_pause_flag(&self) -> bool {
        self.inner.starter_paused.load(SeqCst)
    }

    /// At start: B's runtime settings from the last run (a budget set with
    /// `starter.set_budget`, a pause), before anything is admitted.
    pub fn starter_restore(&self, budget: Option<Usd>, paused: bool) {
        if let Some(b) = budget {
            *self
                .inner
                .starter_budget
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = b;
        }
        self.inner.starter_paused.store(paused, SeqCst);
    }

    /// The HTTP status that marked the key failed, while it is marked and
    /// the status is known.
    #[must_use]
    pub fn starter_key_status(&self) -> Option<u16> {
        match self.inner.starter_key_status.load(SeqCst) {
            0 => None,
            s if self.starter_key_failed() => Some(s),
            _ => None,
        }
    }

    /// Mark B's starter key failed with `status`, as a refused call would
    /// (for tests of the controls that clear it). Built only for tests and
    /// the `test-util` feature (#359); its only effect is to switch free tasks
    /// off until `starter.resume`.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn test_mark_starter_key_failed(&self, status: u16) {
        self.inner.starter_key_status.store(status, SeqCst);
        self.inner.starter_key_failed.store(true, SeqCst);
    }

    /// Hold the connector's own end claim on a task until the returned guard
    /// drops, as a cap kill does while it stops the runtime (for tests of
    /// the enders that must leave such a task alone). While the guard is
    /// held a cancel finds nothing to cancel and a cap kill returns at once,
    /// so the connector cannot end the task at all. Only with the `test-util`
    /// feature.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn test_hold_end(&self, task_id: &str) -> Option<impl Send + 'static> {
        self.claim_end(task_id)
    }

    /// Drop the starter session mark of a task as a stopped session would,
    /// without ending the task (for tests of the orphan pass). Only with the
    /// `test-util` feature; it only makes the tick treat the task as
    /// session-less.
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-util"))]
    pub fn test_forget_starter_session(&self, task_id: &str) {
        self.forget_starter_session(task_id);
    }

    /// B's budget state now, read from the store.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub fn starter_budget_view(&self) -> Result<StarterBudgetView, StoreError> {
        let now = self.now();
        let day = self.starter_day(now);
        let d = self.inner.store.starter_day(&day)?;
        let c = &self.inner.config;
        let offset = if c.starter_local_offset {
            crate::starter::local_utc_offset_s(now)
        } else {
            c.starter_utc_offset_s
        };
        let key = if !self.starter_bound() {
            "missing"
        } else if self.starter_key_failed() {
            "failed"
        } else {
            "ok"
        };
        Ok(StarterBudgetView {
            daily_budget_usd: self.starter_budget_usd().to_string(),
            spent_pico: d.spent_pico,
            reserved_pico: d.reserved_pico,
            day,
            resets_at: crate::starter::next_day_start(now, offset),
            paused: self.starter_paused(),
            key,
            key_status: self.starter_key_status(),
        })
    }

    /// Every pair with a ledger, for B's status.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub fn starter_pairs_view(&self) -> Result<Vec<StarterPairView>, StoreError> {
        Ok(self
            .inner
            .store
            .starter_pairs()?
            .into_iter()
            .map(|(r, agent, l)| StarterPairView {
                requester_id: r.to_string(),
                agent_id: agent,
                counted: l.counted,
                reserved: l.reserved,
                spent_pico: l.spent_pico,
            })
            .collect())
    }

    /// `starter.reset` for one pair: `counted` falls to 0, open
    /// reservations stay, today's budget record is not touched. Returns
    /// `(counted before, new reset generation)`, or `None` when the pair has
    /// no ledger (nothing was ever admitted for it).
    ///
    /// # Errors
    ///
    /// Store errors.
    pub fn starter_reset_pair(
        &self,
        requester: &RequesterId,
        agent: &str,
    ) -> Result<Option<(u64, u64)>, StoreError> {
        // The count before comes out of the reset's own transaction.
        self.inner
            .store
            .starter_reset_counted(requester, agent, self.now())
    }

    /// `starter.reset_day`: the budget record moves back to the clock's
    /// current local day, which is read here and never taken from input (an
    /// earlier day would let today's budget be spent again). Returns the day
    /// and how many later day rows were folded into it.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub fn starter_reset_to_today(&self) -> Result<(String, usize), StoreError> {
        let now = self.now();
        let day = self.starter_day(now);
        let n = self.inner.store.starter_reset_day(&day, now)?;
        Ok((day, n))
    }

    /// Write `event` into the connector-level audit file
    /// (`<connector dir>/connector-audit.jsonl`): the record of B's own
    /// connector-wide starter changes, B's alone (never a grant's log, never
    /// exported, never sent to A). The same format and integrity as a
    /// grant's log: a hash chain, `seq`, an advisory lock on
    /// `connector-audit.jsonl.lock`, and a head kept in the task store as
    /// the anchor. The file is created, owner-only, by its first entry. A
    /// torn last line is cut off by opening it. A file that does not verify
    /// (against the anchor too) is started again by the grant logs'
    /// mechanism, without the failure count: a plan
    /// (`connector-audit.jsonl.restart`, a `log_restarted` record) is
    /// written and marked in the store before anything moves; the earlier
    /// file is moved to `connector-audit.jsonl.set-aside-<unix ms>` (refused
    /// when that name is taken); the new file begins with the planned
    /// record; and only then is the stored head replaced, in one step, so
    /// a failure anywhere is finished by the next write and the link to the
    /// earlier file is never lost. `Ok(None)`: written; `Ok(Some(note))`:
    /// written, and a restart happened that B should be told about. Also
    /// `Ok(None)` when the connector keeps no such directory (a harness).
    ///
    /// # Errors
    ///
    /// The file could not be opened, verified, started again or written, or
    /// the store could not give its anchor; the event was not written.
    pub fn audit_connector(
        &self,
        event: AuditEvent,
    ) -> Result<Option<String>, crate::audit::AuditError> {
        use crate::audit::{AuditError, AuditLog, RestartCause};
        let Some(dir) = &self.inner.config.connector_dir else {
            return Ok(None);
        };
        let id: batonly_core::types::Uuid7 = crate::audit::CONNECTOR_LOG_ID
            .parse()
            .map_err(|_| AuditError::Serialize("the connector log id".to_owned()))?;
        let path = crate::audit::connector_log_path(dir);
        let store_err = |e: crate::store::StoreError| AuditError::Store(e.to_string());
        // One writer at a time in this process (the same mutex the grants'
        // logs use); another process is kept out by the file lock.
        let _guard = self
            .inner
            .audit_logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        private_audit_file(&path)?;
        private_audit_file(&crate::audit::lock_path(&path))?;
        let now = self.now();
        let mut note = None;
        // A restart under way (its plan on disk, marked in the store, and
        // naming the head stored now) is finished first.
        let anchor = self.inner.store.audit_head(&id).map_err(store_err)?;
        let marked = self
            .inner
            .store
            .audit_restart_marked(&id)
            .map_err(store_err)?;
        if let Some(plan) = crate::audit::read_restart_plan(&path, &id).filter(|p| {
            (marked || anchor.is_none())
                && matches!(p, AuditEvent::LogRestarted { prior_head, .. } if *prior_head == anchor)
        }) {
            self.finish_connector_restart(dir, &path, &id, &plan, now)?;
            note = Some(restart_note(&plan, None));
        }
        let anchor = self.inner.store.audit_head(&id).map_err(store_err)?;
        let mut log = match AuditLog::open(&path, &id, anchor.as_ref()) {
            Ok(l) => l,
            Err(e) if RestartCause::of(&e, false) == RestartCause::ChainMismatch => {
                batonly_core::elog!(
                    "batonly-connector: warning: the connector audit file does not verify ({e}); it is set aside and a new one started"
                );
                let earlier =
                    std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file() || m.len() > 0);
                let name = format!(
                    "{}.set-aside-{}",
                    crate::audit::CONNECTOR_LOG_FILE,
                    now.unix_millis()
                );
                if earlier && std::fs::symlink_metadata(dir.join(&name)).is_ok() {
                    return Err(AuditError::Io(std::io::Error::other(
                        "the planned set-aside name is taken",
                    )));
                }
                let plan = AuditEvent::LogRestarted {
                    set_aside: earlier.then_some(name),
                    failed_attempts: 1,
                    cause: RestartCause::ChainMismatch,
                    prior_head: anchor,
                    set_aside_sha256: earlier.then(|| crate::audit::file_sha256(&path)).flatten(),
                };
                if let Err(e) = crate::audit::write_restart_plan(&path, &plan) {
                    self.inner
                        .store
                        .clear_audit_restart(&id)
                        .map_err(store_err)?;
                    return Err(e);
                }
                // Before anything moves: the store says a restart is under way.
                self.inner
                    .store
                    .mark_audit_restart(&id)
                    .map_err(store_err)?;
                self.finish_connector_restart(dir, &path, &id, &plan, now)?;
                note = Some(restart_note(&plan, Some(&e.to_string())));
                let anchor = self.inner.store.audit_head(&id).map_err(store_err)?;
                AuditLog::open(&path, &id, anchor.as_ref())?
            }
            Err(e) => return Err(e),
        };
        let head = log.append(now, event)?;
        if let Err(e) = self.inner.store.set_audit_head(&id, Some(&head)) {
            // The record is on disk; the stored head lags, which a later
            // open still checks the file against.
            batonly_core::elog!(
                "batonly-connector: warning: the head of the connector audit file could not be stored: {e}"
            );
        }
        Ok(note)
    }

    /// Carry out the planned restart of the connector audit file: move the
    /// earlier file aside (only if one is there and the name is free), begin
    /// the new file with the plan's record, replace the stored head with
    /// that record's in one step, and drop the plan. Every step can be
    /// repeated: a failure leaves a state the next call finishes.
    fn finish_connector_restart(
        &self,
        dir: &std::path::Path,
        path: &std::path::Path,
        id: &batonly_core::types::Uuid7,
        plan: &AuditEvent,
        now: Timestamp,
    ) -> Result<(), crate::audit::AuditError> {
        use crate::audit::AuditError;
        if super::holds_other_log(path, plan) {
            let name = super::set_aside_free(dir, plan).ok_or_else(|| {
                AuditError::Io(std::io::Error::other("the planned set-aside name is taken"))
            })?;
            std::fs::rename(path, dir.join(name))?;
        }
        private_audit_file(path)?;
        let mut fresh = crate::audit::AuditLog::open(path, id, None)?;
        let head = match fresh.head().cloned() {
            Some(h) => h,
            None => fresh.append(now, plan.clone())?,
        };
        self.inner
            .store
            .set_audit_head(id, Some(&head))
            .map_err(|e| AuditError::Store(e.to_string()))?;
        let _ = std::fs::remove_file(crate::audit::restart_plan_path(path));
        Ok(())
    }

    /// Write a starter control entry into `grant_id`'s audit log.
    ///
    /// # Errors
    ///
    /// The audit log could not be written.
    pub fn audit_starter(
        &self,
        grant_id: &batonly_core::types::Uuid7,
        event: AuditEvent,
    ) -> Result<(), crate::audit::AuditError> {
        self.audit(grant_id, event)
    }
}

/// Create `p` owner-only if it is not there, and check it is a regular file
/// of ours (Unix: mode 0600; on Windows owner-only rests on the data
/// directory's ACL).
fn private_audit_file(p: &std::path::Path) -> Result<(), crate::audit::AuditError> {
    batonly_relay_client::device_dir::private_file(p)
        .map_err(|e| crate::audit::AuditError::Io(std::io::Error::other(e.to_string())))
}

/// What B is told when the connector audit file was started again: `why`
/// is the verify error that began it, `None` when an earlier restart that
/// had stopped part way was finished.
fn restart_note(plan: &AuditEvent, why: Option<&str>) -> String {
    let aside = match plan {
        AuditEvent::LogRestarted {
            set_aside: Some(n), ..
        } => format!("the earlier file is kept as {n}"),
        _ => "there was no earlier file content to keep".to_owned(),
    };
    match why {
        Some(why) => format!(
            "the connector audit file did not verify ({why}), so a new one was started and {aside}; check it with `batonly connector audit`"
        ),
        None => format!(
            "an earlier restart of the connector audit file had stopped part way and was finished: {aside}; check it with `batonly connector audit`"
        ),
    }
}
