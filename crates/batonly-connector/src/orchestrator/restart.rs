//! Restart reconciliation (task-lifecycle.md § When B's machine restarts
//! mid-task). Runtime-specific detection lives in the adapters; automatic
//! resubmission is plugged in through [`super::InterruptHook`].

use batonly_core::a2a::TaskState;
use batonly_core::types::Mode;

use futures_util::StreamExt as _;

use super::{Orchestrator, OrchestratorError};

/// How many lost tasks reconciliation asks the adapter about at a time.
const FOLLOW_AT_ONCE: usize = 4;
use crate::runtime::{Readiness, SessionRecovery, TaskPresence};

/// What [`Orchestrator::reconcile_on_start`] did, by task ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// The runtime still knew the task (or is running its resumed turn and
    /// the adapter follows it): reattached, `WORKING` with `reattached`.
    pub reattached: Vec<String>,
    /// Ended `FAILED` with `reason: "interrupted"`.
    pub interrupted: Vec<String>,
    /// Admitted but never started: started now.
    pub started: Vec<String>,
    /// Canceled before the restart; A's notice was sent now.
    pub cancel_finished: Vec<String>,
    /// Grants whose revocation was cut short and is finished now.
    pub revocations_finished: Vec<String>,
    /// Left as they were (`INPUT_REQUIRED`, `AUTH_REQUIRED` before start).
    pub untouched: Vec<String>,
    /// B had paused sharing (#389): canceled with `sharing_paused` before
    /// anything was started or reattached.
    pub paused_canceled: Vec<String>,
}

/// The `reconciling` flag, set while this lives.
struct Reconciling<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> Reconciling<'a> {
    fn set(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for Reconciling<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Orchestrator {
    /// Run once when the connector starts, before serving requests:
    ///
    /// 1. Wait until the runtime can actually run turns
    ///    ([`Readiness::Ready`]; a health check alone is not enough).
    /// 2. Send queued payloads that did not go out before the restart.
    /// 3. Finish cancels and revocations that were cut short.
    /// 4. For each task the checkpoint shows as running (`WORKING`, or
    ///    `AUTH_REQUIRED` raised by the runtime): reattach if the runtime
    ///    still knows it, or if it resumed the turn and the adapter can
    ///    follow it; otherwise end it `FAILED` / `interrupted`, with
    ///    `runtime_may_continue` when the adapter cannot rule a resumed turn
    ///    out, and `resubmittable` unless the grant, caps or attempt limit
    ///    forbid it.
    /// 5. Start tasks that were admitted but never started. Tasks waiting
    ///    for A's input or B's approval stay as they are.
    ///
    /// Before step 2, the [`super::InterruptHook`] runs for tasks
    /// interrupted before the restart whose resubmission decision was not
    /// made.
    ///
    /// # Errors
    ///
    /// [`OrchestratorError::RuntimeNotReady`] if the runtime is not ready
    /// within [`super::Config::ready_wait`]; nothing is changed then, and the
    /// caller retries. Store failures.
    pub async fn reconcile_on_start(&self) -> Result<ReconcileReport, OrchestratorError> {
        self.wait_ready().await?;
        // Before anything is admitted, started or reattached: every unit
        // still alive crossed this restart, so none is refundable, and a
        // unit left half-way is repaired (12Q-A-02). The start fails if it
        // cannot, rather than run with a ledger it did not check.
        // Once per process: a repeat (the daemon retries a failed start)
        // would bar and count units whose session this process opened.
        let repaired = if self
            .inner
            .starter_reconciled
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            crate::store::Reconciled::default()
        } else {
            let r = self
                .inner
                .store
                .starter_reconcile(self.now())
                .map_err(OrchestratorError::from)?;
            self.inner
                .starter_reconciled
                .store(true, std::sync::atomic::Ordering::SeqCst);
            r
        };
        if repaired != crate::store::Reconciled::default() {
            batonly_core::elog!(
                "batonly-connector: starter ledger repaired at start: {} released, {} counted for a session that may have opened, {} counted, {} settled",
                repaired.released,
                repaired.counted_barred,
                repaired.counted_repaired,
                repaired.settled
            );
        }
        let report = {
            // Cleared on every way out, a cancelled or panicking pass
            // included (#350).
            let _reconciling = Reconciling::set(&self.inner.reconciling);
            Box::pin(self.reconcile()).await
        };
        let mut report = report?;
        // Attempts the hook made while reconciling, started once now.
        for t in self.inner.store.open_tasks()? {
            if t.state == TaskState::Submitted
                && t.connector_resubmission
                && !report.started.contains(&t.task_id)
            {
                report.started.push(t.task_id.clone());
                self.start_task(&t.task_id).await;
            }
        }
        self.flush().await;
        Ok(report)
    }

    #[allow(clippy::too_many_lines)] // one linear restart pass
    async fn reconcile(&self) -> Result<ReconcileReport, OrchestratorError> {
        // A ceiling lowered while the connector was stopped: open tasks
        // take it (and A is told) before any is started, reattached or
        // given a Mode 2 proxy session, which takes the task's caps.
        self.sync_wall_clock_caps();
        // Paused (#389): every open task ends before anything is started,
        // reattached or resubmitted; the passes below then find none.
        let paused_canceled = self.cancel_open_while_paused().await?;
        // Interruptions whose resubmission decision the last run did not
        // finish, before anything queued goes out: a FAILED still queued
        // then reaches A together with its link to the new attempt.
        // (A full scan of FAILED tasks; an index on the mark is a later
        // item if the store grows.)
        for t in self.inner.store.tasks_in_states(&[TaskState::Failed])? {
            if t.auto_resubmit_due {
                self.run_interrupt_hook(&t).await;
            }
        }
        self.flush().await;
        let mut report = ReconcileReport {
            paused_canceled,
            ..ReconcileReport::default()
        };

        for t in self.inner.store.tasks_in_states(&[TaskState::Canceled])? {
            if t.cancel_pending {
                // The runtime lost the task in the restart, or is stopped
                // now (OpenClaw's session recovery may be re-running the
                // turn); either way A gets the notice, with what the stop
                // achieved.
                let outcome = self.stop_everything(&t).await;
                self.finish_cancel(&t.task_id, outcome)?;
                report.cancel_finished.push(t.task_id);
            }
        }
        // Tasks whose stored record does not parse are left out of every
        // pass below: they end here (audit CN-10).
        if let Err(e) = self.end_unreadable_tasks().await {
            batonly_core::elog!("batonly-connector: ending unreadable tasks: {e}");
        }
        report.revocations_finished = self.resume_pending_revocations().await?;

        // Tasks the runtime lost: what became of their turns is asked of
        // the adapter for up to `FOLLOW_AT_ONCE` of them at a time, since a
        // check may wait (the Hermes adapter stops a queued or running turn
        // first, up to its `stop_wait`, #214) and the connector serves
        // nothing until this returns; not more, as an OpenClaw check starts
        // a CLI process.
        let mut lost = Vec::new();
        // Tasks that were admitted but never started wait for the pass over
        // the running ones: a start takes its profile's proxy slot (the
        // shared profile's, or its copy's), and a task still running from
        // before the restart (resumed, reattached or interrupted below)
        // must be dealt with first, or the new session would be charged its
        // calls (12Q-P-05). The start itself then waits only for turns on
        // its own profile ([`Orchestrator::holds_start_of`]): one copy's
        // lost turn holds that copy's next task, never another copy's.
        let mut to_start = Vec::new();
        for t in self.inner.store.open_tasks()? {
            let running = t.state == TaskState::Working
                || (t.state == TaskState::AuthRequired && t.awaits_runtime_request());
            // A Mode 3 turn ran in its attempt's own gateway, which this
            // process does not have: the task is never looked up on B's
            // own runtime, and one waiting for A's answer has no attempt
            // left to take it. Both end here; the attempt's leftovers go
            // with the Mode 3 startup sweep.
            if t.mode == Mode::AHostsExecution && (running || t.state == TaskState::InputRequired) {
                self.interrupt(&t.task_id, t.runtime.maybe_submitted())
                    .await?;
                report.interrupted.push(t.task_id);
                continue;
            }
            // A metered task (a starter one, or Mode 2) waiting for A's
            // answer, or for B's approval of one, lost its session in the
            // restart: its next turn would run with none, charged to
            // whichever session runs then (12Q-B-01). It ends `interrupted` (its unit is counted and
            // barred by the reconcile that ran first), like a running one
            // that cannot be resumed (12Q-A-13).
            if self.on_shared_profile(&t)
                && (t.state == TaskState::InputRequired
                    || (t.state == TaskState::AuthRequired && t.answer_approval))
            {
                self.interrupt(&t.task_id, false).await?;
                report.interrupted.push(t.task_id);
                continue;
            }
            if !running {
                if t.state == TaskState::Submitted {
                    to_start.push(t.task_id);
                } else {
                    report.untouched.push(t.task_id);
                }
                continue;
            }
            let presence = match &t.runtime.handle {
                Some(h) => self
                    .inner
                    .adapter
                    .lookup(h)
                    .await
                    .unwrap_or(TaskPresence::Unknown),
                None => TaskPresence::Unknown,
            };
            if let (TaskPresence::Known(_), Some(h)) = (presence, &t.runtime.handle) {
                if self.resume_mode1(&t, h).await? {
                    self.reattach(&t.task_id, h.clone());
                    report.reattached.push(t.task_id);
                } else {
                    report.interrupted.push(t.task_id);
                }
                continue;
            }
            lost.push(t);
        }
        // Boxed with a named type: an iterator of borrowing async closures
        // trips the compiler's `Send` check in the daemon's spawned future.
        let checks: Vec<std::pin::Pin<Box<dyn Future<Output = SessionRecovery> + Send + '_>>> =
            lost.iter()
                .map(|t| Box::pin(self.follow_lost(t)) as _)
                .collect();
        let recoveries: Vec<SessionRecovery> = futures_util::stream::iter(checks)
            .buffered(FOLLOW_AT_ONCE)
            .collect()
            .await;
        for (t, recovery) in lost.into_iter().zip(recoveries) {
            match recovery {
                SessionRecovery::Following(h) => {
                    if self.resume_mode1(&t, &h).await? {
                        self.reattach(&t.task_id, h);
                        report.reattached.push(t.task_id);
                    } else {
                        report.interrupted.push(t.task_id);
                    }
                }
                SessionRecovery::NotRunning => {
                    self.interrupt(&t.task_id, false).await?;
                    report.interrupted.push(t.task_id);
                }
                SessionRecovery::Unknown => {
                    self.interrupt(&t.task_id, true).await?;
                    report.interrupted.push(t.task_id);
                }
            }
        }
        // Every running task is settled: now the queued ones start.
        for id in to_start {
            report.started.push(id.clone());
            self.start_task(&id).await;
        }
        self.flush().await;
        Ok(report)
    }

    /// What became of the turn of `t`, a running task the runtime lost.
    async fn follow_lost(&self, t: &crate::store::TaskRecord) -> SessionRecovery {
        match &t.runtime.session_key {
            Some(k) => self
                .inner
                .adapter
                .follow_task(k, t.runtime.handle.as_ref())
                .await
                .unwrap_or(SessionRecovery::Unknown),
            // Submission started but no handle or key came back: the
            // runtime may be running it and nothing can tell.
            None if t.runtime.submit_started => SessionRecovery::Unknown,
            // Never submitted: the runtime cannot be running it.
            None => SessionRecovery::NotRunning,
        }
    }

    async fn wait_ready(&self) -> Result<(), OrchestratorError> {
        let deadline = tokio::time::Instant::now() + self.inner.config.ready_wait;
        // Said once, and again whenever the reason changes: the start waits
        // here for up to `ready_wait`, and a start that says nothing for five
        // minutes cannot be told from a hung one.
        let mut announced: Option<String> = None;
        loop {
            let readiness = self.inner.adapter.readiness().await;
            self.saw_readiness(&readiness);
            match readiness {
                Readiness::Ready { since } => {
                    self.set_ready_since(since);
                    return Ok(());
                }
                r => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(OrchestratorError::RuntimeNotReady(format!("{r:?}")));
                    }
                    let why = format!("{r:?}");
                    if announced.as_deref() != Some(why.as_str()) {
                        batonly_core::elog!(
                            "batonly-connector: start-up is waiting for the runtime: {}",
                            batonly_core::log::untrusted(&why)
                        );
                        announced = Some(why);
                    }
                }
            }
            tokio::time::sleep(self.inner.config.ready_poll).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Reconciling;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn the_reconciling_flag_is_cleared_when_the_pass_unwinds() {
        let flag = AtomicBool::new(false);
        {
            let _g = Reconciling::set(&flag);
            assert!(flag.load(Ordering::SeqCst));
        }
        assert!(!flag.load(Ordering::SeqCst));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = Reconciling::set(&flag);
            panic!("pass failed");
        }));
        assert!(r.is_err());
        assert!(!flag.load(Ordering::SeqCst), "a panic left it set");
    }
}
