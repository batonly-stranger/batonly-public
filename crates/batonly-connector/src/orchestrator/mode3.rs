//! Mode 3 (A hosts execution in a sandbox, B's agent runs against it).
//!
//! The orchestrator owns the task; the attempt (the tunnel record, the
//! per-attempt Hermes home and gateway, the attach server and the master
//! supervisor) belongs to a [`Mode3Host`] the daemon installs. This module is
//! the seam between them and compiles on every platform: the host that does
//! the work is Unix only (`mode3::host`).
//!
//! What the orchestrator does for a Mode 3 task, and where:
//!
//! - **Start** ([`Orchestrator::start_mode3`], from `start_task_now`): the
//!   task stays `SUBMITTED` while the host builds the attempt. A task never
//!   goes to the base runtime: with no host or with the switch off it fails
//!   closed.
//! - **The turn** ([`Orchestrator::mode3_start_turn`], called by the host once
//!   the tunnel is up and the gateway is gated): the model session on the
//!   attempt's own proxy profile, `WORKING`, then the one submission path
//!   every task uses, which asks the host ([`Mode3Host::check_before_turn`])
//!   before every submit.
//! - **The end** ([`Orchestrator::mode3_fail`]): the turn is stopped, the
//!   task ends `FAILED sandbox_unavailable` (resubmittable), and the host
//!   tears the attempt down.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use batonly_core::a2a::TaskState;
use batonly_core::mode3::CloseReason;
use batonly_core::protocol::TaskReason;
use batonly_core::types::Mode;
use serde_json::json;

use super::Orchestrator;
use crate::store::TaskRecord;

/// The detail of a Mode 3 task that fails for want of its model session
/// (the proxy has no key for it, or refused it).
const MODEL_SESSION_FAILED: &str = "B could not start the model session";

/// The attempt side of Mode 3, installed by the daemon
/// ([`Orchestrator::set_mode3_host`]).
#[async_trait]
pub trait Mode3Host: Send + Sync + 'static {
    /// Start the attempt of a `SUBMITTED` Mode 3 task, or leave the one
    /// already running alone: the tick calls this again while the task waits,
    /// so it is idempotent per task. It returns without waiting for the
    /// sandbox; the host calls [`Orchestrator::mode3_start_turn`] when the
    /// attempt is ready and [`Orchestrator::mode3_fail`] when it cannot be.
    async fn begin(&self, orch: &Orchestrator, task: &TaskRecord);

    /// The re-check before every turn (a first submission, an answer, any
    /// retry of a failed submission): the attempt's home, the shims, the
    /// gateway's port owner. `Err` carries a short reason; the task fails.
    async fn check_before_turn(&self, task_id: &str) -> Result<(), String>;

    /// The peer's `tunnel.close` for an attempt this host may be running. The
    /// host ends the task and tears the attempt down.
    async fn peer_closed(
        &self,
        orch: &Orchestrator,
        attempt: &str,
        task_id: &str,
        reason: CloseReason,
    );

    /// The periodic sweep: stray directories, records past the start window,
    /// records of tasks that ended. The host ends the tasks of the records it
    /// ends.
    async fn sweep(&self, orch: &Orchestrator);

    /// At startup, after the orchestrator's reconciliation: whatever a
    /// previous process left (homes, gateways, records) is removed.
    async fn startup(&self, orch: &Orchestrator);
}

/// How [`Orchestrator::mode3_start_turn`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode3Turn {
    /// The task is `WORKING` and its turn was submitted (or is following).
    Started,
    /// The task is no longer waiting to start (it ended, or was started).
    Gone,
    /// The turn could not start; the task was failed.
    Failed,
}

impl Orchestrator {
    /// Install the Mode 3 host. Without one, a Mode 3 task is never started
    /// and [`Self::serves_mode3`] is false.
    pub fn set_mode3_host(&self, host: Arc<dyn Mode3Host>) {
        *self
            .inner
            .mode3_host
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(host);
    }

    pub(super) fn mode3_host(&self) -> Option<Arc<dyn Mode3Host>> {
        self.inner
            .mode3_host
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether the relay offers the stream feature right now (from its
    /// hello). Admission reads it live; false refuses a Mode 3 task.
    pub fn set_relay_stream(&self, available: bool) {
        self.inner.relay_stream.store(available, Ordering::Release);
    }

    /// Whether this connector serves Mode 3 now: the switch
    /// ([`super::Config::mode3_served`]) is on and a host is installed. The
    /// one place the admission context reads it.
    #[must_use]
    pub fn serves_mode3(&self) -> bool {
        self.inner.config.mode3_served && self.mode3_host().is_some()
    }

    /// A Mode 3 task's start, from `start_task_now` after the checks every
    /// start runs. The base runtime is never used for it.
    pub(super) async fn start_mode3(&self, t: &TaskRecord) {
        let host = if self.inner.config.mode3_served {
            self.mode3_host()
        } else {
            None
        };
        let Some(host) = host else {
            // Admission refuses a Mode 3 task while not served; a task that
            // got here anyway (a switch turned off, a restart) never runs.
            let _ = self
                .fail_driven(
                    &t.task_id,
                    TaskReason::SandboxUnavailable,
                    true,
                    json!({
                        "detail": "B does not run sandbox tasks now",
                        "side_effects_possible": false,
                    }),
                )
                .await;
            self.flush().await;
            return;
        };
        // The attempt runs on A's key through the proxy: a task whose key
        // the proxy does not hold (lost in a restart while it waited for
        // approval, #802) fails before any attempt is built
        // (`tunnel.request`, a gateway), as its turn's start would.
        if !self.inner.proxy.has_credential(&t.task_id) {
            self.mode3_fail(&t.task_id, MODEL_SESSION_FAILED, false)
                .await;
            return;
        }
        // Nor is an attempt built on a key that has run out, or that is
        // within the renewal margin (#802): the task stays `SUBMITTED`, A
        // is asked once for a renewal (`expiring`), and the key's timers
        // end it `key_expired` at `expires_at` if none comes. A renewal
        // lets it begin at the next tick.
        let Some(c) = &t.credential else {
            self.mode3_fail(&t.task_id, MODEL_SESSION_FAILED, false)
                .await;
            return;
        };
        let now = self.now();
        if c.expires_at.unix_millis() - now.unix_millis() < super::mode2::RENEW_BEFORE_S * 1000 {
            if now < c.expires_at {
                self.request_credential(t, "expiring");
            }
            return;
        }
        host.begin(self, t).await;
    }

    /// Whether the connector is ending `task_id` itself right now (a kill,
    /// a failure): the attempt host waits for that end to be recorded
    /// before it tears the attempt down (mode3.md § 7.6).
    #[must_use]
    pub fn ending(&self, task_id: &str) -> bool {
        self.is_ending(task_id)
    }

    /// Hold the connector's end claim on `task_id`, as a kill does, until
    /// the returned value is dropped (tests of the host's end order; the
    /// host is Unix only).
    #[cfg(all(test, unix))]
    pub(crate) fn hold_end_for_test(&self, task_id: &str) -> Option<impl Drop> {
        self.claim_end(task_id)
    }

    /// The host's attempt is ready: start the task's turn. The model session
    /// on the attempt's profile, `SUBMITTED` → `WORKING` (the wall clock
    /// starts here), then the submission.
    pub async fn mode3_start_turn(&self, task_id: &str) -> Mode3Turn {
        let t = match self.inner.store.task(task_id) {
            Ok(Some(t)) => t,
            Ok(None) => return Mode3Turn::Gone,
            // Not known to be gone: the task must not stay `SUBMITTED`
            // with no attempt (the caller fails it and ends the attempt).
            Err(e) => {
                batonly_core::elog!("batonly-connector: task {task_id}: not readable: {e}");
                return Mode3Turn::Failed;
            }
        };
        if t.mode != Mode::AHostsExecution || t.state != TaskState::Submitted {
            return Mode3Turn::Gone;
        }
        // Checked again now: the attempt took its time to come up.
        if self.cancel_if_paused(task_id).await
            || self.cancel_if_unverified(task_id, &t.requester).await
            || self.cancel_if_not_own_device(&t).await
        {
            return Mode3Turn::Gone;
        }
        // The connector is ending the task (a key expiry, a cap): that end
        // gives the reason, and no turn may start under it (#802).
        if self.is_ending(task_id) {
            return Mode3Turn::Gone;
        }
        let now = self.now();
        let Some(created) = self.begin_mode2(&t, now).await else {
            // A kill that claimed the end after the check above closed the
            // proxy's keys: its reason stands, and A is told `task_ended`.
            if self.is_ending(task_id)
                || matches!(self.inner.store.task(task_id), Ok(Some(t)) if t.state.is_terminal())
            {
                return Mode3Turn::Gone;
            }
            // The proxy refused (it failed the task itself) or has no key:
            // the attempt cannot run without its model session.
            self.mode3_fail(task_id, MODEL_SESSION_FAILED, false).await;
            return Mode3Turn::Failed;
        };
        let started = self.transition(task_id, |t| {
            (t.state == TaskState::Submitted && !self.is_ending(task_id)).then(|| {
                t.started_at = t.started_at.or(Some(now));
                let mut tr = super::Transition::new(TaskState::Working, json!({}), None);
                tr.fields = Self::first_event_fields(t);
                tr
            })
        });
        let Ok(Some(_)) = started else {
            if created {
                self.inner.proxy.stop_session(task_id).await;
            }
            return Mode3Turn::Gone;
        };
        self.flush().await;
        self.submit_and_drive(task_id).await;
        Mode3Turn::Started
    }

    /// End a Mode 3 task `FAILED sandbox_unavailable` (resubmittable): the
    /// turn is stopped first (the proxy session, then the runtime turn), then
    /// the failure is recorded and sent. `side_effects_possible` is true when
    /// the turn may have changed anything in the sandbox; a task whose
    /// submission began counts as so whatever the caller says. A task that
    /// already ended, or is being ended, is left as it is.
    ///
    /// The caller tears the attempt down after this returns, and not before:
    /// the turn is stopped through the attempt's adapter.
    pub async fn mode3_fail(&self, task_id: &str, detail: &str, side_effects_possible: bool) {
        let Some(_claim) = self.claim_end(task_id) else {
            return;
        };
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if t.state.is_terminal() {
            return;
        }
        self.stop_driver(task_id);
        let stopped = self.stop_everything(&t).await;
        let mut extra = super::control::outcome_fields(stopped);
        extra["detail"] = json!(detail);
        extra["side_effects_possible"] =
            json!(side_effects_possible || t.runtime.maybe_submitted());
        let _ = self
            .fail(task_id, TaskReason::SandboxUnavailable, true, extra)
            .await;
        self.flush().await;
    }

    /// The check before a Mode 3 submission. `false`: the task failed and
    /// nothing is sent. With no host the check fails (nothing runs a Mode 3
    /// turn without one).
    pub(super) async fn mode3_turn_allowed(&self, t: &TaskRecord) -> bool {
        // Own devices only, before every turn (§ 14.2): the first, and
        // each one an answer of A's starts.
        if self.cancel_if_not_own_device(t).await {
            return false;
        }
        let checked = match self.mode3_host() {
            Some(host) => host.check_before_turn(&t.task_id).await,
            None => Err("B's sandbox attempt is not running".to_owned()),
        };
        match checked {
            Ok(()) => true,
            Err(why) => {
                batonly_core::elog!(
                    "batonly-connector: task {}: the sandbox attempt failed its check before the turn ({}); the turn is not sent",
                    t.task_id,
                    batonly_core::log::untrusted(&why)
                );
                self.mode3_fail(
                    &t.task_id,
                    "B's sandbox attempt failed its check before the turn",
                    t.runtime.maybe_submitted(),
                )
                .await;
                false
            }
        }
    }

    /// The peer's `tunnel.close`: whether a host handled it.
    pub async fn mode3_peer_closed(
        &self,
        attempt: &str,
        task_id: &str,
        reason: CloseReason,
    ) -> bool {
        let Some(host) = self.mode3_host() else {
            return false;
        };
        host.peer_closed(self, attempt, task_id, reason).await;
        true
    }

    /// The periodic Mode 3 sweep: whether a host ran it.
    pub async fn mode3_sweep(&self) -> bool {
        let Some(host) = self.mode3_host() else {
            return false;
        };
        host.sweep(self).await;
        true
    }

    /// The startup clean-up of what a previous process left: whether a host
    /// ran it.
    pub async fn mode3_startup(&self) -> bool {
        let Some(host) = self.mode3_host() else {
            return false;
        };
        host.startup(self).await;
        true
    }
}
