//! The OpenClaw [`CopyRouter`] (12c PR 6a2 B3b, instances.md § 3.1, § 4.9):
//! the connector's task path for per-requester copies on OpenClaw.
//!
//! - **Start.** Every recorded (unpurged) copy goes to **one**
//!   [`OpenClawInstances::sync_all`] with what its record expects (a peer for
//!   a `ready` copy, none for any other), never a per-copy create: a single
//!   copy's write is checked against the whole template, and a kept copy's
//!   entry is in OpenClaw's config. A copy the sync could not take in is
//!   reported, and only it stops serving; a whole-sync failure is the start's
//!   (it is retried, nothing is served meanwhile). The dead end's leftovers
//!   (`rh-none` sessions) are swept before anything is served.
//! - **Profiles (B1A-05).** The copy's proxy profile is enabled here at
//!   [`CopyRouter::turn_started`] and disabled at [`CopyRouter::turn_ended`]
//!   when it was the copy's last open task, and by nobody else: a turn that
//!   was never started leaves the profile disabled and the copy's token
//!   refused. A copy the runtime holds as suspended or failed is never
//!   enabled.
//! - **Adapters.** [`CopyRouter::adapter`] hands out the copy's
//!   [`CopyTurns`]: its turns run in its own agent, with `check_session`
//!   before each result.
//! - **Failures.** A copy a live check suspended is handed to the daemon's
//!   tick ([`CopyRouter::pending_failures`]) until the manager has recorded it
//!   ([`CopyRouter::failure_handled`]).

use std::sync::Arc;

use async_trait::async_trait;

use super::OpenClawAdapter;
use super::copy_turns::{CopyShared, CopyTurns, HOLD_FOR};
use super::instances::{OpenClawInstances, PeerExpect, skills_changed_files};
use crate::daemon::{ContextOwner, CopyExpect, CopyRouter, ServingProbe, StartReport, TurnGate};
use crate::instances::store::InstanceRecord;
use crate::instances::{Failure, FailureCode, InstanceId, InstanceSpec};
use crate::runtime::RuntimeAdapter;

/// The task's reason in the log when a copy's skill files changed outside the
/// connector (the task itself fails `runtime_unavailable`, as Hermes').
const SKILLS_CHANGED_OUTSIDE: &str = "skills_changed_outside";

/// The task path of OpenClaw's copies.
pub struct OpenClawCopyRouter {
    adapter: Arc<OpenClawAdapter>,
    copies: Arc<OpenClawInstances>,
    shared: Arc<CopyShared>,
    /// The watch that removes kept database files once nothing holds them
    /// (C101): started by the first [`CopyRouter::start`], aborted at
    /// [`CopyRouter::shutdown`].
    kept_watch: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for OpenClawCopyRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenClawCopyRouter").finish_non_exhaustive()
    }
}

impl OpenClawCopyRouter {
    /// The router for `copies` behind `adapter` (which must have been
    /// started [`OpenClawAdapter::start_with_instances`] with the same
    /// `copies`). The daemon hands the router its serving probe and its
    /// context lookup before the start ([`CopyRouter::set_probe`],
    /// [`CopyRouter::set_contexts`]); until it does, no copy serves.
    #[must_use]
    pub fn new(adapter: Arc<OpenClawAdapter>, copies: Arc<OpenClawInstances>) -> Self {
        Self::with_hold(adapter, copies, HOLD_FOR)
    }

    /// [`Self::new`] with another bound for a result held for
    /// `check_session` (tests; the connector uses [`HOLD_FOR`]).
    #[must_use]
    pub fn with_hold(
        adapter: Arc<OpenClawAdapter>,
        copies: Arc<OpenClawInstances>,
        hold_for: std::time::Duration,
    ) -> Self {
        Self {
            adapter,
            copies,
            shared: Arc::new(CopyShared::new(hold_for)),
            kept_watch: std::sync::Mutex::new(None),
        }
    }

    /// What the runtime is asked to hold for `rec`: its directory is its
    /// workspace.
    fn spec_of(&self, rec: &InstanceRecord) -> InstanceSpec {
        InstanceSpec {
            instance_id: rec.instance_id.clone(),
            agent_id: rec.agent_id.clone(),
            dir: self.copies.workspace(&rec.instance_id),
            payer: rec.payer,
            skills: rec.skills.clone(),
        }
    }

    /// The results being held for `check_session` now (tests).
    #[must_use]
    pub fn held_results(&self) -> usize {
        self.shared.held()
    }
}

#[async_trait]
impl CopyRouter for OpenClawCopyRouter {
    async fn start(&self, copies: &[CopyExpect]) -> Result<StartReport, String> {
        // Before sharing starts: database files kept while a gateway held
        // them go now if nothing holds them, and are watched for until they
        // do (C101). Never a call to the gateway, never a stop.
        self.copies.remove_kept_files().await;
        {
            let mut w = self
                .kept_watch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if w.is_none() {
                *w = Some(self.copies.watch_kept_files());
            }
        }
        let specs: Vec<(InstanceSpec, PeerExpect)> = copies
            .iter()
            .map(|c| {
                (
                    self.spec_of(&c.record),
                    if c.peer_present {
                        PeerExpect::Present
                    } else {
                        PeerExpect::Absent
                    },
                )
            })
            .collect();
        let report = self
            .copies
            .sync_all(&specs)
            .await
            .map_err(|e| format!("OpenClaw's copies could not be synced: {e}"))?;
        // Before anything is served: what a peer without its binding left in
        // the dead end. Not fatal: it is retried by every sweep.
        if let Err(e) = self.copies.sweep_dead_end().await {
            batonly_core::elog!(
                "batonly-connector: warning: the dead end's leftovers could not be cleared yet ({e}); the sweep tries again"
            );
        }
        Ok(StartReport {
            failed: report
                .failed
                .into_iter()
                .map(|(id, e)| (id, e.to_string()))
                .collect(),
        })
    }

    async fn runtime_status(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!({
            "runtime": "openclaw",
            "serving": self.copies.is_synced(),
            "dead_end_verified": self.copies.dead_end_verified(),
            // Item 963: whether OpenClaw's gateway has named its version; not
            // serving before it has means the copies wait for OpenClaw.
            "openclaw_ready": self.adapter.gateway_version_known(),
        }))
    }

    fn set_probe(&self, probe: ServingProbe) {
        self.shared.set_probe(probe);
    }

    fn set_contexts(&self, contexts: ContextOwner) {
        self.shared.set_contexts(contexts);
    }

    /// A copy the runtime does not hold, or holds as suspended or failed,
    /// fails its task (it cannot run); a runtime whose copies are not all
    /// taken in yet makes it wait.
    async fn before_turn(&self, rec: &InstanceRecord, _task_id: &str) -> TurnGate {
        if !self.copies.is_synced() {
            return TurnGate::Wait {
                waiting_on: "runtime_starting",
                until: None,
            };
        }
        if !self.copies.may_serve(&rec.instance_id) {
            return TurnGate::Fail("the copy is not served by the runtime".to_owned());
        }
        // Instances.md § 2.4: the copy's skill files are the approved set
        // before every turn. A change fails this copy and this task only.
        if self.copies.check_skills(&rec.instance_id).await.is_err() {
            return TurnGate::Fail(SKILLS_CHANGED_OUTSIDE.to_owned());
        }
        TurnGate::Go
    }

    async fn turn_started(&self, rec: &InstanceRecord, _task_id: &str) -> Result<(), String> {
        self.copies.set_profile_enabled(&rec.instance_id, true)
    }

    async fn turn_ended(&self, instance: &InstanceId, _task_id: &str, last: bool) {
        if !last {
            return;
        }
        if let Err(e) = self.copies.set_profile_enabled(instance, false) {
            // The profile stays enabled with no task: a session needs a
            // started task to spend, and the next end tries again.
            batonly_core::elog!(
                "batonly-connector: warning: copy {instance}: its proxy profile could not be disabled ({e})"
            );
        }
    }

    fn pending_failures(&self) -> Vec<(InstanceId, String)> {
        self.copies.suspended_copies()
    }

    fn failure_handled(&self, instance: &InstanceId) {
        self.copies.failure_handled(instance);
    }

    /// A changed skill file is `skills_changed_outside {files}`; any other
    /// suspension keeps the default (a config that differs).
    fn failure_for(&self, _instance: &InstanceId, fields: &str) -> Option<Failure> {
        Some(match skills_changed_files(fields) {
            Some(files) => Failure {
                code: FailureCode::SkillsChangedOutside,
                params: serde_json::Map::from_iter([(
                    "files".to_owned(),
                    serde_json::json!(files),
                )]),
            },
            None => Failure {
                code: FailureCode::RuntimeVerifyFailed,
                params: serde_json::Map::from_iter([
                    (
                        "detail_code".to_owned(),
                        serde_json::json!("config_mismatch"),
                    ),
                    ("fields".to_owned(), serde_json::json!(fields)),
                ]),
            },
        })
    }

    /// The connector stops: the kept-files watch ends (C101).
    async fn shutdown(&self) {
        if let Some(h) = self
            .kept_watch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            h.abort();
        }
    }

    fn adapter(&self, instance: &InstanceId) -> Option<Arc<dyn RuntimeAdapter>> {
        Some(Arc::new(CopyTurns::new(
            Arc::clone(&self.adapter),
            Arc::clone(&self.copies),
            instance.clone(),
            Arc::clone(&self.shared),
        )))
    }
}
