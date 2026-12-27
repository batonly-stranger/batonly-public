//! The instance lifecycle (instances.md § 4): create at the first grant,
//! reattach, suspend and drain at a grant end, the rotation hold, purge,
//! reset, export, runtime contexts per instance, and the sweep.
//!
//! **Locks (§ 4.2).** Every lifecycle call takes a [`GrantOps`] proof that
//! the caller holds `grant_ops`, the connector-wide mutex that serializes
//! grant publication, revocation and rotation. Task-path calls
//! ([`InstanceManager::task_path`], [`InstanceManager::record_task`],
//! [`InstanceManager::measure`]) take the instance's own lock, re-read the
//! record and compare `generation`: if a transition happened since the
//! caller decided to act, they do nothing. A purge takes both. The order is
//! always `grant_ops`, then the instance lock, then whatever the runtime
//! locks inside its calls (OpenClaw's `config_lock`, a Hermes home's
//! write); nothing takes them in another order.
//!
//! **Write-ahead (§ 4.2).** Every transition writes the record first (its
//! target or intermediate state, or a [`PendingOp`] marker, with
//! `generation + 1`), then calls the runtime (idempotent, keyed by instance
//! ID), then marks it done. A crash in between leaves a record that
//! [`InstanceManager::sweep`] finishes or undoes (§ 4.9 step 1).
//!
//! **Two deadlines, stored apart.** A copy's `keep_until` is its *own*
//! retention deadline, set only by its own end (revoke, expiry, a failure
//! under an ended grant) and never later than first set. A key rotation's
//! deadline is the requester's alone (`requesters.rotation_until`): no
//! rotation event writes a copy's `keep_until`. A copy is purged at
//! `min(own, rotation)` where both exist: its own date purges it alone, the
//! rotation's declines the requester.
//!
//! **Key rotation (§ 4.7).** A rotation's window starts when the rotation
//! arrives ([`InstanceManager::hold_for_rotation`], only for a requester with
//! a current device) and runs `retain_after_expiry_days`, whatever the
//! copies are (held, still draining, failed, retained, or none), not from
//! the end of a drain. When the window runs out unconfirmed, the rotation is
//! declined: every copy of the requester is purged and its devices stop
//! mapping to it, in one transaction, so both keys pair as new requesters.
//! A confirm waits (`Busy`) while a copy is still draining for the rotation.
//! **B's single-copy exit:** `instance purge --force` on a copy still
//! draining for a rotation, with no open task, purges that copy only; the
//! rotation goes on for the requester's other copies and can then be
//! confirmed. (`--force` on a held copy declines the whole rotation,
//! § 4.8.) A confirm with no grant to re-issue (the old one expired while
//! the rotation waited) moves the key and keeps the copies as after an
//! expiry, reviving none.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use batonly_core::grant::{Grant, GrantStatus};
use batonly_core::types::{DeviceId, Mode, Timestamp, Uuid7};
use serde_json::{Map, Value, json};

use super::ids::{InstanceId, RequesterId};
use super::paths::{Namespace, make_private_dir};
use super::runtime::{InstanceRuntime, InstanceSpec, RuntimeError, RuntimeRecord, RuntimeToken};
use super::settings::{InstanceSettings, SettingsError};
use super::store::{
    CarriedSkills, EndReason, Ended, Failure, FailureCode, InstanceRecord, InstanceState, Payer,
    PendingOp, Recreate,
};
use crate::store::{StoreError, TaskStore};

/// Proof that the caller holds `grant_ops` (§ 4.2): the guard of the
/// mutex the manager was built with ([`InstanceManager::new`]). Every
/// lifecycle call checks that the guard is of that very mutex, so a guard of
/// any other mutex is refused ([`InstanceError::WrongGrantOps`]).
#[derive(Debug)]
pub struct GrantOps<'a>(tokio::sync::MutexGuard<'a, ()>);

impl<'a> GrantOps<'a> {
    /// Wrap the held guard.
    #[must_use]
    pub fn new(guard: tokio::sync::MutexGuard<'a, ()>) -> Self {
        Self(guard)
    }
}

/// Whether a copy needs to exist for a grant's modes (§ 4.3): only Modes 1
/// and 2 run in a copy. A Mode-3-only grant creates none.
#[must_use]
pub fn needs_copy(modes: &[Mode]) -> bool {
    modes
        .iter()
        .any(|m| matches!(m, Mode::BHosts | Mode::APaysTokens))
}

/// A grant as the caller (the daemon) knows it now, for the sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantLiveness {
    /// Active, with its expiry.
    Live {
        /// `expires_at`.
        expires_at: Option<Timestamp>,
    },
    /// Revoked at this time.
    Revoked {
        /// The revocation's `issued_at`.
        at: Timestamp,
    },
    /// Not stored (never published, or forgotten).
    Missing,
}

impl GrantLiveness {
    fn live_at(self, now: Timestamp) -> bool {
        matches!(self, Self::Live { expires_at } if expires_at.is_none_or(|t| t > now))
    }
}

/// The grant's state couldn't be read: the sweep does nothing for a copy
/// it would decide on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("grant state unknown")]
pub struct GrantUnknown;

/// What the manager needs from the rest of the connector, without
/// reaching into the orchestrator.
pub trait InstanceHost: Send + Sync {
    /// Open (non-terminal) Mode 1 and 2 tasks that run in this copy, under
    /// any of its grants (a rotation's or a re-grant's earlier grant
    /// included): counted by instance, never by the copy's current grant.
    fn open_tasks(&self, instance: &InstanceId) -> u32;
    /// The grant's liveness.
    ///
    /// # Errors
    ///
    /// [`GrantUnknown`] when it can't be read; the sweep then leaves the
    /// copy as it is and reports it. [`GrantLiveness::Missing`] is a definite answer, but
    /// as a lookup that may be wrong it never purges at once: the sweep
    /// suspends a ready copy with the expiry retention (§ 4.9 step 2), and
    /// leaves an unfinished create `failed` with that retention (and
    /// reports it in [`SweepReport::grant_unknown`]). With
    /// `retain_after_expiry_days = 0` that retention is none, so a missing
    /// grant's copy is purged once drained, as an expired one would be.
    fn grant(&self, grant_id: &Uuid7) -> Result<GrantLiveness, GrantUnknown>;
    /// Free space, in MiB, on the volume holding `path`.
    ///
    /// # Errors
    ///
    /// I/O errors.
    fn free_disk_mb(&self, path: &Path) -> std::io::Result<u64>;
}

/// `cause {code, params}` of an event (§ 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cause {
    /// The code.
    pub code: String,
    /// Its params.
    pub params: Map<String, Value>,
}

impl Cause {
    fn of(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            params: Map::new(),
        }
    }
}

/// An event for B's control API (§ 9), without the transport's `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceEvent {
    /// `instance.state_changed`.
    StateChanged {
        /// The instance.
        instance_id: InstanceId,
        /// Its agent.
        agent_id: String,
        /// Its requester.
        requester_id: RequesterId,
        /// Its generation after the change.
        generation: u64,
        /// The state before (`None` for a new record).
        from: Option<InstanceState>,
        /// The state after.
        to: InstanceState,
        /// Why.
        cause: Cause,
        /// `ended`.
        ended: Option<Ended>,
        /// `failed`.
        failed: Option<Failure>,
        /// `keep_until`.
        keep_until: Option<Timestamp>,
    },
    /// `instances.orphan_found`.
    OrphanFound {
        /// The quarantine directory it was moved to.
        path: PathBuf,
        /// When it will be deleted.
        delete_after: Timestamp,
    },
}

/// Where events go.
pub trait EventSink: Send + Sync {
    /// Record one event.
    fn emit(&self, event: InstanceEvent);
}

/// Events kept in memory, in order (tests; a later PR's control API reads
/// the same shapes).
#[derive(Debug, Default)]
pub struct VecSink(Mutex<Vec<InstanceEvent>>);

impl VecSink {
    /// Take the events so far.
    pub fn take(&self) -> Vec<InstanceEvent> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl EventSink for VecSink {
    fn emit(&self, event: InstanceEvent) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }
}

/// What does work on a copy that `instance purge` or `instance reset` just
/// refused as `not_ended` in `state` (instances.md § 4.8).
pub(super) fn not_ended_step(state: InstanceState) -> &'static str {
    match state {
        InstanceState::Ready => {
            "it is serving. To delete it, end the sharing first (`batonly grant revoke <peer>`): once its tasks have finished, `batonly-connector instance purge <peer>` deletes it (or it goes by itself when its keep period ends)"
        }
        InstanceState::Suspended => {
            "its sharing ended and it is still draining. If a device key change holds it, `batonly-connector instance purge <peer> --force` deletes this copy once no task is open; if a drain after a revoke, an expiry or a switch to `shared` never finishes, `--force` works once its keep date has passed"
        }
        InstanceState::Held => {
            "it is held for a device key change. If the other person's key changed, re-check it (`batonly pair confirm <new device ID>`). If this computer's own key changed, there is nothing to confirm: the connector brings the copy back when it issues the grant again under the new key. To delete it instead, `batonly-connector instance purge <peer> --force` once no task is open; that counts as declining the change and deletes every copy this person has"
        }
        InstanceState::Retained | InstanceState::Failed => {
            "its sharing has ended: `batonly-connector instance purge <peer>` deletes it once no task is open"
        }
        InstanceState::Creating => "it is still being made: try again shortly",
        InstanceState::Purging | InstanceState::Purged => {
            "it is being deleted or already is: see `batonly-connector instance list`"
        }
    }
}

/// A lifecycle call that didn't happen, with the § 9 code it maps to.
#[derive(Debug, thiserror::Error)]
pub enum InstanceError {
    /// The task store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The instance namespace on disk failed.
    #[error("instance namespace: {0}")]
    Io(#[from] std::io::Error),
    /// A runtime call failed; the record says what is left to do.
    #[error("instance runtime: {0}")]
    Runtime(#[from] RuntimeError),
    /// No such instance or requester.
    #[error("no such instance")]
    NotFound,
    /// `not_ended {state}`: purge of a copy whose grant is live.
    #[error("not_ended: the copy is {}: {}", state.as_str(), not_ended_step(*state))]
    NotEnded {
        /// Its state.
        state: InstanceState,
    },
    /// `rotation_held {keep_until}`.
    #[error(
        "rotation_held until {}: this copy is kept for a device key change; wait, or purge it with `--force`, which declines that key change",
        keep_until.map_or_else(|| "that change is settled".to_owned(), |t| t.to_string())
    )]
    RotationHeld {
        /// When the hold ends.
        keep_until: Option<Timestamp>,
    },
    /// `has_open_tasks {open_tasks}`.
    #[error(
        "has_open_tasks: {open_tasks} of this copy's tasks are still open; try again once they have ended"
    )]
    HasOpenTasks {
        /// How many.
        open_tasks: u32,
    },
    /// `disk_low {free_mb, min_free_mb}` (grant family).
    #[error("disk_low: {free_mb} MB free, {min_free_mb} needed")]
    DiskLow {
        /// Free.
        free_mb: u64,
        /// The guard.
        min_free_mb: u64,
    },
    /// `create_failed {code, params}` (grant family).
    #[error("create_failed: {:?}", failure.code)]
    CreateFailed {
        /// The § 4.1 failure.
        failure: Failure,
    },
    /// `export_failed {detail_code}`.
    #[error("export_failed: {detail_code}")]
    ExportFailed {
        /// What failed.
        detail_code: String,
    },
    /// `out_dir_unsafe {path}`.
    #[error("out_dir_unsafe: {}", path.display())]
    OutDirUnsafe {
        /// The path.
        path: PathBuf,
    },
    /// The copy is in a state this call doesn't act on (a transition in
    /// progress, tasks draining, or a failed copy B must reset or purge).
    #[error("the copy is {}", state.as_str())]
    Busy {
        /// Its state.
        state: InstanceState,
    },
    /// The record changed under the call (its generation moved).
    #[error("the instance changed meanwhile")]
    Stale,
    /// The [`GrantOps`] guard is not of the manager's `grant_ops` mutex.
    #[error("the call does not hold the connector's grant_ops")]
    WrongGrantOps,
    /// The requester was unpaired or its rotation declined: none of its
    /// copies is ever reattached, and a later pairing is a new requester
    /// (§ 2.2, § 4.6, § 4.7 step 4).
    #[error("the requester was unpaired or its rotation declined")]
    RequesterEnded,
    /// A confirm named a grant expiry later than now.
    #[error("the grant's expiry is in the future")]
    ExpiryInFuture,
    /// [`InstanceManager::reattach_held`] failed and rolling back some of
    /// the copies it had marked failed too. They stay `held` (never
    /// `ready`); the sweep clears their markers.
    #[error("the reattach failed ({cause}) and {} copies were not rolled back: {}", stuck.len(), stuck.join("; "))]
    RollbackIncomplete {
        /// Why the reattach failed.
        cause: String,
        /// Each copy that could not be rolled back, and why.
        stuck: Vec<String>,
    },
    /// [`InstanceManager::reattach_held`] refused; nothing was changed.
    #[error("the held copies were not reattached: {}", reason.as_str())]
    ReattachRefused {
        /// Why.
        reason: ReattachRefusal,
    },
    /// `[instances]` settings out of range.
    #[error(transparent)]
    Settings(#[from] SettingsError),
}

/// What [`InstanceManager::reattach_held`] did, and what undoes it.
#[derive(Debug, Clone)]
pub struct Reattached {
    /// The copies that are `ready` again.
    pub copies: Vec<InstanceRecord>,
    /// Puts everything back: [`InstanceManager::undo_reattach`].
    pub undo: HeldUndo,
}

/// The records and window a reattach replaced, with the generation it left
/// each at.
#[derive(Debug, Clone)]
pub struct HeldUndo {
    requester: RequesterId,
    until: Timestamp,
    /// Each record as it was, and the generation the reattach wrote.
    before: Vec<(InstanceRecord, u64)>,
    /// How many of them are `ready` now (the first ones): they have a token.
    revived: usize,
}

/// Why [`InstanceManager::reattach_held`] changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReattachRefusal {
    /// The new grant is for another requester device than the one named.
    OtherRequester,
    /// The new grant is not active, has expired, or its state is unknown.
    GrantNotLive,
    /// No rotation hold window stands for the requester.
    NoHold,
    /// The hold window already ended (the unconfirmed-window rule decides).
    WindowEnded,
    /// An unpair or a declined rotation ended the requester.
    RequesterEnded,
    /// A copy is still draining for the rotation.
    Draining,
    /// Every held copy has an earlier end (revoke, expiry, switch to
    /// `shared`): none is revived.
    EarlierEnd,
    /// No held copy to reattach.
    NothingHeld,
}

impl ReattachRefusal {
    /// A short code, for logs and the journal row.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OtherRequester => "other_requester",
            Self::GrantNotLive => "grant_not_live",
            Self::NoHold => "no_hold",
            Self::WindowEnded => "window_ended",
            Self::RequesterEnded => "requester_ended",
            Self::Draining => "draining",
            Self::EarlierEnd => "earlier_end",
            Self::NothingHeld => "nothing_held",
        }
    }
}

impl InstanceError {
    /// The control-API code (§ 9), where one applies.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        Some(match self {
            Self::NotEnded { .. } => "not_ended",
            Self::RotationHeld { .. } => "rotation_held",
            Self::HasOpenTasks { .. } => "has_open_tasks",
            Self::DiskLow { .. } => "disk_low",
            Self::CreateFailed { .. } => "create_failed",
            Self::ExportFailed { .. } => "export_failed",
            Self::OutDirUnsafe { .. } => "out_dir_unsafe",
            _ => return None,
        })
    }
}

/// What [`InstanceManager::context`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextLookup {
    /// The runtime context in this instance.
    pub runtime_context_id: String,
    /// The requester used this `context_id` under an earlier copy, or it was
    /// retired in this one: the conversation starts over (§ 6.1).
    pub restarted: bool,
}

/// What [`InstanceManager::export`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// The new `0700` directory.
    pub path: PathBuf,
    /// Bytes written.
    pub bytes: u64,
}

/// What a task-path operation found (§ 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskPath<T> {
    /// The generation had moved (or the record is gone): nothing ran.
    Stale,
    /// It ran. `still_current` is false when a transition happened while it
    /// ran; the caller then undoes it (a gateway it started is stopped).
    Ran {
        /// Its result.
        value: T,
        /// Whether the generation was unchanged afterwards.
        still_current: bool,
    },
}

/// What a sweep did (§ 4.9).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Unfinished transitions finished or undone (step 1).
    pub finished: Vec<InstanceId>,
    /// Missed grant ends suspended (step 2).
    pub suspended: Vec<InstanceId>,
    /// Purged in this sweep.
    pub purged: Vec<InstanceId>,
    /// Unrecorded runtime objects removed (step 4).
    pub orphans_removed: Vec<InstanceId>,
    /// Unrecorded directories moved to the quarantine (step 4).
    pub orphans_quarantined: Vec<InstanceId>,
    /// Named like a copy, in the runtime or on disk, but no record ever held
    /// the ID: left alone, never removed or moved (B5I-01). Reported by ID
    /// only, at every sweep while it lasts.
    pub orphans_unknown: Vec<InstanceId>,
    /// Quarantine folders no record of the connector names (placed by hand
    /// or by a build from before the records): left alone, never deleted,
    /// reported by folder name only (B5I SF-A).
    pub quarantine_unknown: Vec<String>,
    /// Quarantine directories deleted after their time (step 4).
    pub quarantine_deleted: Vec<PathBuf>,
    /// Recorded quarantine entries deleted (the folder may stay, with
    /// something else in it).
    pub quarantine_entries_deleted: Vec<PathBuf>,
    /// What failed; the next sweep retries it.
    pub errors: Vec<String>,
    /// Copies left as they were because their grant's state couldn't be
    /// read ([`GrantUnknown`]); reported at every sweep while it lasts.
    pub grant_unknown: Vec<InstanceId>,
    /// What purges left in the runtime that belongs to no one copy
    /// ([`InstanceRuntime::sweep_residuals`]), still left after this sweep:
    /// its detail code, for B's status.
    pub residuals: Option<String>,
}

type InstanceLocks = Mutex<HashMap<InstanceId, Arc<tokio::sync::Mutex<()>>>>;

/// The per-requester instances of one connector, over a runtime.
pub struct InstanceManager<R: InstanceRuntime> {
    store: Arc<TaskStore>,
    runtime: R,
    ns: Namespace,
    settings: InstanceSettings,
    host: Arc<dyn InstanceHost>,
    events: Arc<dyn EventSink>,
    locks: InstanceLocks,
    grant_ops: Arc<tokio::sync::Mutex<()>>,
}

impl<R: InstanceRuntime> std::fmt::Debug for InstanceManager<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceManager")
            .field("namespace", &self.ns)
            .finish_non_exhaustive()
    }
}

fn failure(code: FailureCode, params: Value) -> Failure {
    Failure {
        code,
        params: match params {
            Value::Object(m) => m,
            _ => Map::new(),
        },
    }
}

fn runtime_failure(e: &RuntimeError) -> Failure {
    match e {
        RuntimeError::Write { detail_code } => failure(
            FailureCode::RuntimeWriteFailed,
            json!({ "detail_code": detail_code }),
        ),
        RuntimeError::Verify { fields } => failure(
            FailureCode::RuntimeVerifyFailed,
            json!({ "fields": fields }),
        ),
        RuntimeError::SkillCopy { skill } => {
            failure(FailureCode::SkillCopyFailed, json!({ "skill": skill }))
        }
    }
}

fn runtime_record(rec: &InstanceRecord) -> RuntimeRecord {
    RuntimeRecord {
        instance_id: rec.instance_id.clone(),
        data: rec.runtime.clone().unwrap_or(Value::Null),
    }
}

/// The end a purge records for the copy: one that purges at once (an
/// unpair, a declined rotation) wins, else the copy's own end a rotation
/// replaced, else its current end.
fn recorded_end(rec: &InstanceRecord) -> Option<Ended> {
    match rec.ended {
        Some(e) if e.reason.purges_at_once() => Some(e),
        e => rec.prior_end.or(e),
    }
}

/// A new `keep_until` that never extends the one a copy already has: a
/// copy's retention or rotation clock is never restarted by a later end.
fn not_later(old: Option<Timestamp>, new: Option<Timestamp>) -> Option<Timestamp> {
    match (old, new) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// The stronger of two ends of the same copy: an unpair or a declined
/// rotation (purge at once) beats a pending rotation (hold), which beats a
/// revoke or expiry (retention).
fn rank(r: EndReason) -> u8 {
    match r {
        EndReason::Unpaired | EndReason::RotationDeclined | EndReason::Reset => 3,
        EndReason::RotationPending => 2,
        EndReason::IsolationShared => 1,
        EndReason::Revoked | EndReason::Expired => 0,
    }
}

impl<R: InstanceRuntime> InstanceManager<R> {
    /// A manager over `store` and `runtime`, with instance directories in
    /// `ns`. `grant_ops` is the daemon's connector-wide mutex: every
    /// lifecycle call must hold a guard of exactly it.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Settings`] for settings out of range.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<TaskStore>,
        runtime: R,
        ns: Namespace,
        settings: InstanceSettings,
        host: Arc<dyn InstanceHost>,
        events: Arc<dyn EventSink>,
        grant_ops: Arc<tokio::sync::Mutex<()>>,
    ) -> Result<Self, InstanceError> {
        settings.validate()?;
        Ok(Self {
            store,
            runtime,
            ns,
            settings,
            host,
            events,
            locks: Mutex::default(),
            grant_ops,
        })
    }

    /// Refuse a guard that is not of this manager's `grant_ops`.
    fn check_ops(&self, ops: &GrantOps<'_>) -> Result<(), InstanceError> {
        if std::ptr::eq(
            tokio::sync::MutexGuard::mutex(&ops.0),
            Arc::as_ptr(&self.grant_ops),
        ) {
            Ok(())
        } else {
            Err(InstanceError::WrongGrantOps)
        }
    }

    /// The namespace.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.ns
    }

    /// The runtime.
    #[must_use]
    pub fn runtime(&self) -> &R {
        &self.runtime
    }

    /// How many instance locks are kept (tests: purged copies leave none).
    #[cfg(test)]
    pub(crate) fn lock_count(&self) -> usize {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn instance_lock(&self, id: &InstanceId) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(id.clone())
            .or_default()
            .clone()
    }

    /// The instance's lock, only for a copy that exists and isn't purged: a
    /// purged or unknown ID never gets a lock entry.
    fn live_lock(
        &self,
        id: &InstanceId,
    ) -> Result<Option<Arc<tokio::sync::Mutex<()>>>, InstanceError> {
        Ok(match self.store.instance(id)? {
            Some(r) if r.state != InstanceState::Purged => Some(self.instance_lock(id)),
            _ => None,
        })
    }

    /// Drop a lock entry once its copy is purged or gone (a call that
    /// raced the purge may have made it again).
    fn forget_lock(&self, id: &InstanceId) {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
    }

    fn load(&self, id: &InstanceId) -> Result<InstanceRecord, InstanceError> {
        self.store.instance(id)?.ok_or(InstanceError::NotFound)
    }

    fn open_tasks(&self, rec: &InstanceRecord) -> u32 {
        self.host.open_tasks(&rec.instance_id)
    }

    fn emit_new(&self, rec: &InstanceRecord, cause: &str) {
        self.events.emit(InstanceEvent::StateChanged {
            instance_id: rec.instance_id.clone(),
            agent_id: rec.agent_id.clone(),
            requester_id: rec.requester_id.clone(),
            generation: rec.generation,
            from: None,
            to: rec.state,
            cause: Cause::of(cause),
            ended: rec.ended,
            failed: rec.failed.clone(),
            keep_until: self.shown_keep_until(rec),
        });
    }

    /// One lifecycle write: apply `f`, bump the generation, write it if the
    /// stored generation is still the one read, and report a state change.
    fn commit(
        &self,
        rec: &mut InstanceRecord,
        cause: &str,
        f: impl FnOnce(&mut InstanceRecord),
    ) -> Result<(), InstanceError> {
        let from = rec.state;
        let expected = rec.generation;
        let mut next = rec.clone();
        f(&mut next);
        if from != next.state && !from.can_become(next.state) {
            return Err(InstanceError::Busy { state: from });
        }
        next.generation = expected + 1;
        if !self.store.write_instance(&next, expected)? {
            return Err(InstanceError::Stale);
        }
        *rec = next;
        self.emit_change(from, rec, cause);
        Ok(())
    }

    /// The date B's views show: a held copy goes at the earlier of its own
    /// date and the requester's rotation window.
    fn shown_keep_until(&self, rec: &InstanceRecord) -> Option<Timestamp> {
        if rec.state == InstanceState::Held {
            not_later(
                rec.keep_until,
                self.store.rotation_until(&rec.requester_id).ok().flatten(),
            )
        } else {
            rec.keep_until
        }
    }

    fn emit_change(&self, from: InstanceState, rec: &InstanceRecord, cause: &str) {
        if from != rec.state {
            self.events.emit(InstanceEvent::StateChanged {
                instance_id: rec.instance_id.clone(),
                agent_id: rec.agent_id.clone(),
                requester_id: rec.requester_id.clone(),
                generation: rec.generation,
                from: Some(from),
                to: rec.state,
                cause: Cause::of(cause),
                ended: rec.ended,
                failed: rec.failed.clone(),
                keep_until: self.shown_keep_until(rec),
            });
        }
    }

    // ---- Requesters (§ 2.2) ----

    /// The requester a device currently maps to.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub fn requester_for(&self, device: &DeviceId) -> Result<Option<RequesterId>, InstanceError> {
        Ok(self.store.requester_for_device(device)?)
    }

    /// The requester for the first grant to a paired device: the one the
    /// device maps to while its pairing stands (the same key paired again
    /// keeps it), else a new one.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub fn mint_requester(
        &self,
        ops: &GrantOps<'_>,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<RequesterId, InstanceError> {
        self.check_ops(ops)?;
        if let Some(r) = self.store.requester_for_device(device)? {
            return Ok(r);
        }
        // The same helper the starter admission uses, so two racing mints
        // end with one row (a unique-index `Duplicate` is read again).
        Ok(self.store.ensure_requester(device, now)?)
    }

    /// [`Self::mint_requester`], and whether this call inserted the
    /// requester (#786, K6A-26).
    ///
    /// # Errors
    ///
    /// As [`Self::mint_requester`].
    pub fn mint_requester_noting(
        &self,
        ops: &GrantOps<'_>,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<(RequesterId, bool), InstanceError> {
        self.check_ops(ops)?;
        Ok(self.store.ensure_requester_noting(device, now)?)
    }

    /// At an unpair (§ 4.6): every copy of the device's requester ends
    /// `unpaired` (suspended, then purged once drained, without retention),
    /// and the device's mapping ends, so a later pairing of the same key is
    /// a new requester.
    ///
    /// During a pending rotation the requester still maps through its
    /// **old** device (the new one joins only at the confirm), so an unpair
    /// then must name the old device (the wiring PR, 6, passes it).
    ///
    /// # Errors
    ///
    /// [`InstanceError::NotFound`] for a device that maps to no requester,
    /// and store, namespace or runtime errors; the sweep finishes what is
    /// left.
    pub async fn forget_device(
        &self,
        ops: &GrantOps<'_>,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<(), InstanceError> {
        self.check_ops(ops)?;
        let ended = Ended {
            reason: EndReason::Unpaired,
            at: now,
        };
        let Some(r) = self.store.requester_for_device(device)? else {
            return Err(InstanceError::NotFound);
        };
        self.end_requester(ops, &r, ended, now).await
    }

    // ---- Create and reattach (§ 4.3, § 4.5) ----

    /// At a grant to `requester` for `agent_id` (in `publish_grant`, under
    /// `grant_ops`, before anything is stored or sent; only when
    /// [`needs_copy`]): reattach the retained copy, keep a ready one, or
    /// create a new one. With `fresh`, an existing copy is purged first and
    /// a new one (new ID, new epoch) is created.
    ///
    /// # Errors
    ///
    /// [`InstanceError::DiskLow`] and [`InstanceError::CreateFailed`] (the
    /// record is left `failed`), [`InstanceError::RotationHeld`] while the
    /// requester's key rotation is pending (no copy is created or
    /// reattached until the confirm or the decline),
    /// [`InstanceError::Busy`] for a copy in transition, draining or
    /// failed, [`InstanceError::HasOpenTasks`] for `fresh` with tasks open,
    /// and store, namespace or runtime errors.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_reattach(
        &self,
        ops: &GrantOps<'_>,
        requester: &RequesterId,
        agent_id: &str,
        grant_id: &Uuid7,
        payer: Payer,
        skills: CarriedSkills,
        fresh: bool,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        // No copy is created or reattached while the requester's key
        // rotation is pending (§ 4.7): the confirm or the decline decides.
        if let Some(until) = self.store.rotation_until(requester)? {
            return Err(InstanceError::RotationHeld {
                keep_until: Some(until),
            });
        }
        let Some(mut rec) = self.store.live_instance(requester, agent_id)? else {
            return self
                .create_new(requester, agent_id, grant_id, payer, skills, now)
                .await;
        };
        // A copy ended by an unpair or a declined rotation is never
        // reattached, whatever its state: it is purged, and its requester is
        // done (§ 4.6, § 4.7 step 4).
        if let Some(e) = rec.ended.filter(|e| e.reason.ends_requester()) {
            // The mapping first: a purge error can't skip it.
            self.store.end_requester(requester, now, &[])?;
            if matches!(
                rec.state,
                InstanceState::Retained | InstanceState::Held | InstanceState::Failed
            ) {
                self.purge_now(ops, rec, e, None, now).await?;
            }
            return Err(InstanceError::RequesterEnded);
        }
        // A retained copy past its `keep_until` is never revived: it is
        // purged (as the sweep would have) and a fresh copy is created.
        // A copy switched to `shared` (§ 6.1) is never reattached either.
        let retired = rec
            .ended
            .is_some_and(|e| e.reason == EndReason::IsolationShared);
        if rec.state == InstanceState::Retained
            && (retired || rec.keep_until.is_some_and(|k| k <= now))
        {
            let ended = rec.ended.unwrap_or(Ended {
                reason: EndReason::Revoked,
                at: now,
            });
            self.purge_now(ops, rec, ended, None, now).await?;
            return self
                .create_new(requester, agent_id, grant_id, payer, skills, now)
                .await;
        }
        match rec.state {
            InstanceState::Retained | InstanceState::Ready | InstanceState::Failed if fresh => {
                let open = self.open_tasks(&rec);
                if open > 0 {
                    return Err(InstanceError::HasOpenTasks { open_tasks: open });
                }
                let recreate = Recreate {
                    grant_id: grant_id.clone(),
                    payer,
                    skills,
                };
                let ended = rec.ended.unwrap_or(Ended {
                    reason: EndReason::Reset,
                    at: now,
                });
                match self.purge_now(ops, rec, ended, Some(recreate), now).await? {
                    Some(next) => self.run_create(next).await,
                    None => Err(InstanceError::RequesterEnded),
                }
            }
            InstanceState::Retained => self.reattach(rec, grant_id, payer).await,
            InstanceState::Ready => {
                if rec.grant_id != *grant_id || rec.payer != payer {
                    self.commit(&mut rec, "grant_changed", |r| {
                        r.grant_id = grant_id.clone();
                        r.payer = payer;
                    })?;
                }
                Ok(rec)
            }
            InstanceState::Held => Err(InstanceError::RotationHeld {
                keep_until: self.shown_keep_until(&rec),
            }),
            state => Err(InstanceError::Busy { state }),
        }
    }

    async fn create_new(
        &self,
        requester: &RequesterId,
        agent_id: &str,
        grant_id: &Uuid7,
        payer: Payer,
        skills: CarriedSkills,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        let rec = self.insert_fresh(|id| {
            InstanceRecord::creating(
                id,
                requester.clone(),
                agent_id,
                grant_id.clone(),
                payer,
                skills.clone(),
                now,
            )
        })?;
        self.emit_new(&rec, "grant_issued");
        self.run_create(rec).await
    }

    /// Insert a record under a freshly minted ID; an ID ever used (a
    /// tombstone's included) is refused by the primary key and minted again.
    fn insert_fresh(
        &self,
        make: impl Fn(InstanceId) -> InstanceRecord,
    ) -> Result<InstanceRecord, InstanceError> {
        for _ in 0..8 {
            let rec = make(InstanceId::mint());
            match self.store.insert_instance(&rec) {
                Ok(true) => return Ok(rec),
                Ok(false) => return Err(InstanceError::RequesterEnded),
                Err(StoreError::Duplicate) if self.store.instance(&rec.instance_id)?.is_some() => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(InstanceError::Store(StoreError::Duplicate))
    }

    /// Steps 2-5 of § 4.3 on a `creating` record; re-run by the sweep.
    async fn run_create(&self, mut rec: InstanceRecord) -> Result<InstanceRecord, InstanceError> {
        let min = self.settings.min_free_disk_mb;
        let free = match self
            .ns
            .ensure_root()
            .and_then(|()| self.host.free_disk_mb(self.ns.root()))
        {
            Ok(free) => free,
            Err(e) => {
                let f = failure(
                    FailureCode::RuntimeWriteFailed,
                    json!({ "detail_code": format!("disk_{:?}", e.kind()).to_lowercase() }),
                );
                return self.fail_create(rec, f);
            }
        };
        if free < min {
            let f = failure(
                FailureCode::DiskLow,
                json!({ "free_mb": free, "min_free_mb": min }),
            );
            return match self.fail_create(rec, f) {
                Err(InstanceError::CreateFailed { .. }) => Err(InstanceError::DiskLow {
                    free_mb: free,
                    min_free_mb: min,
                }),
                other => other,
            };
        }
        let dir = match self.ns.create_instance_dir(&rec.instance_id) {
            Ok(d) => d,
            Err(e) => {
                let f = failure(
                    FailureCode::RuntimeWriteFailed,
                    json!({ "detail_code": format!("dir_{:?}", e.kind()).to_lowercase() }),
                );
                return self.fail_create(rec, f);
            }
        };
        let spec = InstanceSpec {
            instance_id: rec.instance_id.clone(),
            agent_id: rec.agent_id.clone(),
            dir,
            payer: rec.payer,
            skills: rec.skills.clone(),
        };
        let rr = match self.runtime.create(&spec).await {
            Ok(rr) => rr,
            Err(e) => return self.fail_create(rec, runtime_failure(&e)),
        };
        // What the runtime made, before anything else: a purge after a
        // crash finds it.
        self.commit(&mut rec, "runtime_created", |r| {
            r.runtime = Some(rr.data.clone());
        })?;
        if let Err(e) = self.runtime.verify(&rr, &spec).await {
            return self.fail_create(rec, runtime_failure(&e));
        }
        let token = RuntimeToken::mint();
        if let Err(e) = self.runtime.add_token(&rr, &token).await {
            // A partial add may have left the token in the runtime: a failed
            // copy holds none; if the removal fails too, the sweep retries.
            let pending = self.runtime.remove_token(&rr).await.is_err();
            return self.fail_create_pending(rec, runtime_failure(&e), pending);
        }
        debug_assert!(!rr.holds_token(&token), "a runtime record holds a token");
        drop(token);
        self.commit(&mut rec, "created", |r| {
            r.state = InstanceState::Ready;
            r.op = None;
        })?;
        Ok(rec)
    }

    /// The record goes `failed` with `f`; the call fails `create_failed`.
    fn fail_create(
        &self,
        rec: InstanceRecord,
        f: Failure,
    ) -> Result<InstanceRecord, InstanceError> {
        self.fail_create_pending(rec, f, false)
    }

    /// As [`Self::fail_create`], noting a token removal still to do.
    fn fail_create_pending(
        &self,
        mut rec: InstanceRecord,
        f: Failure,
        token_pending: bool,
    ) -> Result<InstanceRecord, InstanceError> {
        self.commit(&mut rec, "create_failed", |r| {
            r.state = InstanceState::Failed;
            r.failed = Some(f.clone());
            r.op = None;
            r.token_pending = token_pending;
        })?;
        Err(InstanceError::CreateFailed { failure: f })
    }

    /// § 4.5: a retained copy back to `ready` under the new grant, with a
    /// fresh token and the same epoch.
    async fn reattach(
        &self,
        mut rec: InstanceRecord,
        grant_id: &Uuid7,
        payer: Payer,
    ) -> Result<InstanceRecord, InstanceError> {
        self.commit(&mut rec, "reattach", |r| {
            r.op = Some(PendingOp::Reattach {
                grant_id: grant_id.clone(),
                payer,
            });
        })?;
        self.finish_reattach(rec, grant_id, payer).await
    }

    async fn finish_reattach(
        &self,
        mut rec: InstanceRecord,
        grant_id: &Uuid7,
        payer: Payer,
    ) -> Result<InstanceRecord, InstanceError> {
        let rr = runtime_record(&rec);
        if let Err(e) = self.runtime.add_token(&rr, &RuntimeToken::mint()).await {
            let pending = self.runtime.remove_token(&rr).await.is_err();
            self.commit(&mut rec, "reattach_failed", |r| {
                r.op = None;
                r.token_pending |= pending;
            })?;
            return Err(e.into());
        }
        self.commit(&mut rec, "reattached", |r| {
            r.token_pending = false;
            r.state = InstanceState::Ready;
            r.grant_id = grant_id.clone();
            r.payer = payer;
            r.ended = None;
            r.keep_until = None;
            r.op = None;
        })?;
        Ok(rec)
    }

    // ---- Grant end (§ 4.4, § 4.6, § 4.7) ----

    /// When a copy ended this way is purged. The end's time is clamped to
    /// `now`, so an end dated in the future never stretches the retention.
    fn keep_until_for(&self, ended: Ended, now: Timestamp) -> Option<Timestamp> {
        let at = ended.at.min(now);
        match ended.reason {
            EndReason::Revoked => Some(at.plus_seconds(self.settings.after_revoke_s())),
            EndReason::Expired | EndReason::IsolationShared => {
                Some(at.plus_seconds(self.settings.after_expiry_s()))
            }
            // A pending rotation is no end of the copy's own: its deadline is
            // the requester's window ([`Self::rotation_window`]).
            EndReason::RotationPending
            | EndReason::Unpaired
            | EndReason::RotationDeclined
            | EndReason::Reset => None,
        }
    }

    /// When a pending rotation replaces a copy's own end (a revoke, an
    /// expiry, a switch to `shared`), that end is not lost: it is kept in
    /// `prior_end`, and it sets the copy's own `keep_until` as it would have
    /// (never later), so the copy still goes at its own date and a rotation
    /// can't be timed to keep it.
    fn keep_own_end(
        &self,
        rec: &InstanceRecord,
        n: &mut InstanceRecord,
        ended: Ended,
        now: Timestamp,
    ) {
        if ended.reason != EndReason::RotationPending {
            return;
        }
        if let Some(own) = rec
            .ended
            .filter(|e| e.reason != EndReason::RotationPending && !e.reason.purges_at_once())
        {
            n.prior_end = Some(own);
            n.keep_until = not_later(rec.keep_until, self.keep_until_for(own, now));
        }
    }

    /// A rotation arriving now runs until this.
    fn rotation_window(&self, now: Timestamp) -> Timestamp {
        now.plus_seconds(self.settings.after_expiry_s())
    }

    /// The record with `ended` applied (§ 4.4, § 4.6, § 4.7), with its
    /// generation bumped, or `None` when nothing changes: a ready copy is
    /// suspended (with a write-ahead marker for its token); on a copy that
    /// already ended, a stronger end replaces the reason; a failed copy gets
    /// its `keep_until`; an unpair or a declined rotation is also recorded
    /// on a copy being created or purged, and drops a purge's follow-up
    /// copy, so nothing is ever created or recreated for that requester.
    fn ended_record(
        &self,
        rec: &InstanceRecord,
        ended: Ended,
        now: Timestamp,
    ) -> Option<InstanceRecord> {
        let stronger = rec
            .ended
            .is_none_or(|e| rank(ended.reason) > rank(e.reason));
        let at_once = ended.reason.purges_at_once();
        let ends_requester = ended.reason.ends_requester();
        let pending_rotation = rec
            .ended
            .is_some_and(|e| e.reason == EndReason::RotationPending);
        let own_end = matches!(
            ended.reason,
            EndReason::Revoked | EndReason::Expired | EndReason::IsolationShared
        );
        let mut n = rec.clone();
        match rec.state {
            // An own end (revoke, expiry, switch to `shared`) arriving after a
            // rotation: recorded beside it, with its own date (never later),
            // so a confirm can't serve the copy past that end.
            InstanceState::Suspended | InstanceState::Held | InstanceState::Failed
                if pending_rotation && own_end =>
            {
                if rec
                    .prior_end
                    .is_none_or(|p| rank(ended.reason) >= rank(p.reason))
                {
                    n.prior_end = Some(ended);
                }
                n.keep_until = not_later(rec.keep_until, self.keep_until_for(ended, now));
            }
            InstanceState::Ready => {
                n.state = InstanceState::Suspended;
                n.ended = Some(ended);
                n.op = Some(PendingOp::Suspend);
            }
            // A second own end on a draining copy: the first one's date is
            // set now, and the second can only shorten it (an
            // `isolation_shared` after a revoke can't stretch 0 days to 30; a
            // revoke after an expiry still shortens). The stronger reason is
            // kept.
            InstanceState::Suspended
                if own_end
                    && rec.ended.is_some_and(|e| {
                        matches!(
                            e.reason,
                            EndReason::Revoked | EndReason::Expired | EndReason::IsolationShared
                        )
                    }) =>
            {
                let first = rec.ended.and_then(|e| self.keep_until_for(e, now));
                n.keep_until = not_later(
                    not_later(rec.keep_until, first),
                    self.keep_until_for(ended, now),
                );
                if stronger {
                    n.ended = Some(ended);
                }
            }
            // A copy at rest (kept, or failed) that ends again: the new end
            // can only shorten its own date (a revoke after an expiry is
            // purged as a revoke is), and replaces the reason if stronger. A
            // switch to `shared` is recorded so the copy is never
            // reattached (§ 6.1).
            InstanceState::Retained | InstanceState::Failed if own_end && !pending_rotation => {
                n.keep_until = not_later(rec.keep_until, self.keep_until_for(ended, now));
                if stronger {
                    n.ended = Some(ended);
                }
            }
            InstanceState::Suspended if stronger => {
                self.keep_own_end(rec, &mut n, ended, now);
                n.ended = Some(ended);
            }
            // A pending rotation holds a copy that is draining; a copy at
            // rest keeps its retention unless it is to be purged at once.
            InstanceState::Retained | InstanceState::Held if stronger && at_once => {
                n.ended = Some(ended);
            }
            InstanceState::Failed if stronger => {
                self.keep_own_end(rec, &mut n, ended, now);
                n.ended = Some(ended);
                // Only an own end sets the copy's own deadline, never later
                // than first set; a rotation leaves it alone.
                if ended.reason != EndReason::RotationPending {
                    n.keep_until = not_later(rec.keep_until, self.keep_until_for(ended, now));
                }
            }
            // A create cut short, then the agent switched to `shared` or the
            // requester ended: recorded, so the sweep abandons the create.
            InstanceState::Creating
                if ends_requester || ended.reason == EndReason::IsolationShared =>
            {
                n.ended = Some(ended);
            }
            InstanceState::Purging
                if ends_requester || ended.reason == EndReason::IsolationShared =>
            {
                n.ended = Some(ended);
                n.op = Some(PendingOp::Purge { recreate: None });
            }
            _ => return None,
        }
        if n == *rec {
            return None;
        }
        n.generation = rec.generation + 1;
        Some(n)
    }

    /// A copy that doesn't serve keeps no token and no running session. A
    /// removal that fails sets `token_pending`, in any state, and the sweep
    /// retries it; one that succeeds clears it.
    async fn scrub(&self, rec: &mut InstanceRecord) -> Result<(), InstanceError> {
        let rr = runtime_record(rec);
        let removed = self.runtime.remove_token(&rr).await;
        let aborted = self.runtime.abort_sessions(&rr).await;
        let pending = removed.is_err() || aborted.is_err();
        if pending != rec.token_pending {
            self.commit(rec, "token_removed", |r| r.token_pending = pending)?;
        }
        Ok(())
    }

    /// The grant ended (§ 4.4): a ready copy goes `suspended` (token
    /// removed, sessions aborted; a failed removal leaves `token_pending`
    /// for the sweep). For an expiry, `ended.at` is `expires_at`. On a copy
    /// that already ended, a stronger end replaces the reason (an unpair or
    /// declined rotation over a pending rotation over a revoke or expiry).
    /// A failed copy gets the `keep_until` a retained one would (none for an
    /// unpair or a declined rotation). Nothing is purged here: the caller
    /// calls [`Self::drained`] once the tasks have ended, and a retained,
    /// held or failed copy ended by an unpair or a declined rotation is
    /// purged by the caller's next step or the sweep (§ 4.9 step 1).
    ///
    /// # Errors
    ///
    /// Store errors (a failed token removal is recorded, not returned).
    pub async fn suspend(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        ended: Ended,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let rec = self.load(id)?;
        self.record_end(rec, ended, now, None).await
    }

    /// A `ready` copy fails (the runtime could not take it in again at the
    /// start): it goes `failed` with `failure` and serves nothing, its token
    /// removed and sessions aborted (a failed removal is recorded for the
    /// sweep). Only that copy; the rest of its requester's copies and every
    /// other requester are untouched. A way back from `failed` is 12c PR
    /// 6a2 B1b's `retry`.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Busy`] for a copy that isn't `ready` (it is left
    /// as it is), [`InstanceError::NotFound`], and store errors.
    pub async fn fail(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        failure: Failure,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let mut rec = self.load(id)?;
        if rec.state != InstanceState::Ready {
            return Err(InstanceError::Busy { state: rec.state });
        }
        self.commit(&mut rec, "start_failed", |r| {
            r.state = InstanceState::Failed;
            r.failed = Some(failure);
            // Written with the state, so a stop before the scrub leaves a
            // marker the sweep retries; the scrub clears it.
            r.token_pending = true;
        })?;
        self.scrub(&mut rec).await?;
        Ok(rec)
    }

    /// B's `instance retry` (§ 8; 12c PR 6a2 B1b), and the start's retry of
    /// a copy that failed in an earlier run: a `failed` copy goes through the
    /// create steps again, **verify included** ([`Self::run_create`]: the
    /// runtime's `create` is a re-run that converges, then `verify`, then a
    /// fresh token), and becomes `ready` only if all of it succeeds. With
    /// `skills`, the copy carries that set (re-derived from today's
    /// approvals) instead of the one it failed with. **The runtime's `verify`
    /// is the whole check of a retried copy** (B1B-05): it must cover what the
    /// runtime's start checks per copy, because a retried copy does not go
    /// through the router's `start` again before it serves. OpenClaw's
    /// `verify` reads the file and the live copy part, the skills on disk,
    /// the gateway's `skills.status` and `tools.catalog` for the copy
    /// (a test pins the skills). A copy whose grant ended
    /// (it has an end), or whose requester's key rotation is pending, is not
    /// retried.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Busy`] for a copy that is not `failed` (or has
    /// ended), [`InstanceError::RotationHeld`], [`InstanceError::NotFound`],
    /// [`InstanceError::CreateFailed`] / [`InstanceError::DiskLow`] when the
    /// steps fail again (the copy is `failed` again, with the new failure),
    /// and store errors.
    pub async fn retry(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        skills: Option<CarriedSkills>,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let Some(lock) = self.live_lock(id)? else {
            return Err(InstanceError::NotFound);
        };
        let _held = lock.lock().await;
        let mut rec = self.load(id)?;
        if rec.state != InstanceState::Failed || rec.ended.is_some() {
            return Err(InstanceError::Busy { state: rec.state });
        }
        if let Some(until) = self.store.rotation_until(&rec.requester_id)? {
            return Err(InstanceError::RotationHeld {
                keep_until: Some(until),
            });
        }
        // A token the failure left behind goes first; if it cannot be
        // removed the copy stays failed (the sweep retries the removal).
        if rec.token_pending {
            self.scrub(&mut rec).await?;
            if rec.token_pending {
                return Err(InstanceError::Busy { state: rec.state });
            }
        }
        self.commit(&mut rec, "retry", |r| {
            r.state = InstanceState::Creating;
            r.op = Some(PendingOp::Retry);
            r.failed = None;
            if let Some(s) = skills {
                r.skills = s;
            }
        })?;
        self.run_create(rec).await
    }

    /// The skills a copy carries become `skills` (re-derived from today's
    /// approvals and the grant at the connector's start, § 2.4): written
    /// whatever the copy's state (a kept, held or failed copy is re-synced
    /// before it can become `ready`), unless it is being created or purged.
    /// A `ready` copy's write bumps its generation (as `grant_changed`
    /// does). Returns the record, and whether it changed.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Busy`] for a copy in `creating`, `purging` or
    /// `purged`, [`InstanceError::NotFound`], store errors.
    pub async fn set_skills(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        skills: CarriedSkills,
    ) -> Result<(InstanceRecord, bool), InstanceError> {
        self.check_ops(ops)?;
        let Some(lock) = self.live_lock(id)? else {
            return Err(InstanceError::NotFound);
        };
        let _held = lock.lock().await;
        let mut rec = self.load(id)?;
        if matches!(
            rec.state,
            InstanceState::Creating | InstanceState::Purging | InstanceState::Purged
        ) {
            return Err(InstanceError::Busy { state: rec.state });
        }
        if rec.skills == skills {
            return Ok((rec, false));
        }
        self.commit(&mut rec, "skills_resynced", |r| r.skills = skills)?;
        Ok((rec, true))
    }

    /// End one copy as a grant end does, with no other copy of its
    /// requester touched (#786): [`Self::suspend`], then, with no task
    /// open, [`Self::drained`] (retained, or purged at once when its
    /// retention is 0). A copy with tasks open drains when they end (the
    /// sweep).
    ///
    /// # Errors
    ///
    /// As [`Self::suspend`] and [`Self::drained`]; a copy that is still
    /// draining is not an error.
    pub async fn end_copy(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        ended: Ended,
        now: Timestamp,
    ) -> Result<(), InstanceError> {
        self.suspend(ops, id, ended, now).await?;
        self.settle(ops, id, now).await
    }

    /// Apply `ended` to the copy (see [`Self::suspend`]); with `rotation`,
    /// the requester's rotation window starts in the same transaction.
    async fn record_end(
        &self,
        mut rec: InstanceRecord,
        ended: Ended,
        now: Timestamp,
        rotation: Option<Timestamp>,
    ) -> Result<InstanceRecord, InstanceError> {
        let Some(next) = self.ended_record(&rec, ended, now) else {
            if let Some(until) = rotation {
                self.store.start_rotation(&rec.requester_id, until)?;
            }
            if rec.state == InstanceState::Failed {
                self.scrub(&mut rec).await?;
            }
            return Ok(rec);
        };
        let from = rec.state;
        if !self
            .store
            .write_instance_with_rotation(&next, rec.generation, rotation)?
        {
            return Err(InstanceError::Stale);
        }
        rec = next;
        self.emit_change(from, &rec, ended.reason.as_str());
        match from {
            InstanceState::Ready => self.drop_token(rec).await,
            InstanceState::Failed => {
                self.scrub(&mut rec).await?;
                Ok(rec)
            }
            _ => Ok(rec),
        }
    }

    /// Remove the token and abort the sessions of a suspended copy, then
    /// clear the write-ahead marker; a failure sets `token_pending`.
    async fn drop_token(&self, mut rec: InstanceRecord) -> Result<InstanceRecord, InstanceError> {
        let rr = runtime_record(&rec);
        let removed = self.runtime.remove_token(&rr).await;
        let aborted = self.runtime.abort_sessions(&rr).await;
        let pending = removed.is_err() || aborted.is_err();
        self.commit(&mut rec, "token_removed", |r| {
            r.op = None;
            r.token_pending = pending;
        })?;
        Ok(rec)
    }

    /// A suspended copy's tasks have ended (§ 4.4): it becomes `retained`
    /// until `keep_until` (a revoke: now-ish plus `retain_after_revoke_days`;
    /// an expiry: `expires_at` plus `retain_after_expiry_days`), or `held`
    /// for a pending rotation, or is purged at once for an unpair or a
    /// declined rotation. A `keep_until` already past (retention 0) purges
    /// it now. A pending token removal is retried first.
    ///
    /// # Errors
    ///
    /// [`InstanceError::HasOpenTasks`] while tasks are open,
    /// [`InstanceError::Busy`] for a copy that isn't suspended, the token
    /// removal still failing, and store, namespace or runtime errors.
    pub async fn drained(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let mut rec = self.load(id)?;
        match rec.state {
            InstanceState::Suspended => {}
            InstanceState::Retained | InstanceState::Held | InstanceState::Purged => {
                return Ok(rec);
            }
            state => return Err(InstanceError::Busy { state }),
        }
        if rec.op.is_some() || rec.token_pending {
            rec = self.drop_token(rec).await?;
            if rec.token_pending {
                return Err(InstanceError::Runtime(RuntimeError::Write {
                    detail_code: "token_pending".into(),
                }));
            }
        }
        let open = self.open_tasks(&rec);
        if open > 0 {
            return Err(InstanceError::HasOpenTasks { open_tasks: open });
        }
        let ended = rec.ended.unwrap_or(Ended {
            reason: EndReason::Revoked,
            at: now,
        });
        if ended.reason.purges_at_once() {
            self.purge_now(ops, rec, ended, None, now).await?;
            return self.load(id);
        }
        let keep = self.keep_until_for(ended, now);
        let to = if ended.reason == EndReason::RotationPending {
            InstanceState::Held
        } else {
            InstanceState::Retained
        };
        self.commit(&mut rec, "drained", |r| {
            r.state = to;
            r.ended = Some(ended);
            r.keep_until = not_later(r.keep_until, keep);
        })?;
        if rec.keep_until.is_some_and(|k| k <= now) {
            // Its own date already passed (a revoke with 0 days, also under a
            // rotation): purged now, under its own end.
            let e = rec.prior_end.unwrap_or(ended);
            self.purge_now(ops, rec, e, None, now).await?;
            return self.load(id);
        }
        Ok(rec)
    }

    /// After an end was recorded: a suspended copy with no open task is
    /// drained; a copy at rest ended by an unpair or a declined rotation is
    /// purged.
    async fn settle(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        now: Timestamp,
    ) -> Result<(), InstanceError> {
        let rec = self.load(id)?;
        match rec.state {
            InstanceState::Suspended if self.open_tasks(&rec) == 0 => {
                self.drained(ops, id, now).await?;
            }
            InstanceState::Retained | InstanceState::Held | InstanceState::Failed => {
                if let Some(e) = rec.ended.filter(|e| e.reason.purges_at_once()) {
                    self.purge_now(ops, rec, e, None, now).await?;
                }
            }
            InstanceState::Purging => {
                if self.recreate_waits(&rec)? {
                    self.purge_runtime_locked(&rec).await?;
                } else {
                    self.finish_purge_locked(&rec, now).await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// A key rotation arrived (§ 4.7 step 1): the copy goes `suspended`
    /// (token removed, sessions aborted), then `held` once its tasks have
    /// ended. The requester's rotation window starts now and runs
    /// `retain_after_expiry_days` (only for a requester with a current
    /// device: one with none has no rotation to wait for); no copy's own
    /// `keep_until` is touched. A copy
    /// already draining from a revoke is held instead of retained.
    ///
    /// # Errors
    ///
    /// Store, namespace or runtime errors.
    pub async fn hold_for_rotation(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let ended = Ended {
            reason: EndReason::RotationPending,
            at: now,
        };
        let rec = self.load(id)?;
        // The rotation's window is the requester's: it runs out whatever
        // the copies are (a retained one carries no mark of it). It starts
        // in the transaction that marks the copy.
        // A requester with no current device has no rotation to wait for.
        let until = self
            .store
            .requester_has_device(&rec.requester_id)?
            .then(|| self.rotation_window(now));
        match rec.state {
            InstanceState::Ready | InstanceState::Suspended | InstanceState::Failed => {
                self.record_end(rec, ended, now, until).await?;
                self.settle(ops, id, now).await?;
                self.load(id)
            }
            _ => {
                if let Some(until) = until {
                    self.store.start_rotation(&rec.requester_id, until)?;
                }
                Ok(rec)
            }
        }
    }

    /// A key rotation arrived for the requester `device` maps to (§ 4.7
    /// step 1), for every copy of it at once (#694 follow-up 1): in one
    /// transaction every serving, draining or failed copy is marked
    /// `rotation_pending` and the requester's rotation window starts (only
    /// for a requester with a current device). Then each copy's token is
    /// removed and its sessions aborted, and what has drained is held. While
    /// the window is set, no runtime context of the requester resolves
    /// ([`Self::context`]). A device that maps to no requester (never
    /// granted a copy) is nothing to hold.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Stale`] if a copy changed meanwhile (nothing
    /// written), and store, namespace or runtime errors.
    pub async fn hold_requester_for_rotation(
        &self,
        ops: &GrantOps<'_>,
        device: &DeviceId,
        now: Timestamp,
    ) -> Result<(), InstanceError> {
        self.check_ops(ops)?;
        let Some(requester) = self.store.requester_for_device(device)? else {
            return Ok(());
        };
        let ended = Ended {
            reason: EndReason::RotationPending,
            at: now,
        };
        let until = self
            .store
            .requester_has_device(&requester)?
            .then(|| self.rotation_window(now));
        let copies = self.store.instances_of(&requester)?;
        let next: Vec<(InstanceRecord, u64)> = copies
            .iter()
            .filter(|r| {
                matches!(
                    r.state,
                    InstanceState::Ready | InstanceState::Suspended | InstanceState::Failed
                )
            })
            .filter_map(|r| self.ended_record(r, ended, now).map(|n| (n, r.generation)))
            .collect();
        if !self.store.hold_requester(&requester, until, &next)? {
            return Err(InstanceError::Stale);
        }
        for (n, _) in &next {
            let from = copies
                .iter()
                .find(|c| c.instance_id == n.instance_id)
                .map_or(n.state, |c| c.state);
            self.emit_change(from, n, ended.reason.as_str());
            match from {
                InstanceState::Ready => {
                    self.drop_token(n.clone()).await?;
                }
                InstanceState::Failed => self.scrub(&mut n.clone()).await?,
                _ => {}
            }
        }
        for rec in &copies {
            if rec.state != InstanceState::Purged {
                self.settle(ops, &rec.instance_id, now).await?;
            }
        }
        Ok(())
    }

    /// B confirmed the rotation (§ 4.7 step 2): the new device joins the
    /// same requester and the old one's mapping ends; every held copy moves
    /// to the re-issued grant with a fresh token and is `ready`. Runtime
    /// contexts are keyed by instance, so conversations continue. A failure
    /// part way reverts everything: the copies stay `held`, the device rows
    /// don't change.
    ///
    /// # Errors
    ///
    /// [`InstanceError::NotFound`] if the old device maps to no requester,
    /// [`InstanceError::RequesterEnded`] if any copy of the requester was
    /// ended by an unpair or a declined rotation (those copies are purged
    /// and the requester's devices stop mapping to it; an expired hold
    /// counts as a decline, § 4.7 step 5), [`InstanceError::Busy`] while a
    /// copy is still draining for the rotation (nothing written),
    /// [`StoreError::Duplicate`] if the new device maps to a requester
    /// already (checked before anything is written or purged), and store or
    /// runtime errors (after the revert). A failed copy's pending rotation
    /// is cleared and its grant moved, so a re-grant or reset can use it;
    /// it gets back its own earlier end, if it had one. A held copy whose own
    /// end a rotation replaced is not revived (it stays `retained` to its own
    /// date). `expired` (the grant that expired, and its `expires_at`) comes
    /// from the caller, who must check it against `InstanceHost::grant`
    /// first (the wiring PR, 6); an expiry later than now is refused.
    #[allow(clippy::too_many_lines)]
    pub async fn confirm_rotation(
        &self,
        ops: &GrantOps<'_>,
        old_device: &DeviceId,
        new_device: &DeviceId,
        new_grant_id: Option<&Uuid7>,
        expired: Option<(&Uuid7, Timestamp)>,
        now: Timestamp,
    ) -> Result<Vec<InstanceRecord>, InstanceError> {
        self.check_ops(ops)?;
        if expired.is_some_and(|(_, at)| at > now) {
            return Err(InstanceError::ExpiryInFuture);
        }
        let requester = self
            .store
            .requester_for_device(old_device)?
            .ok_or(InstanceError::NotFound)?;
        // Before anything is written or purged: the new key must not be
        // another requester's.
        if self.store.requester_for_device(new_device)?.is_some() {
            return Err(InstanceError::Store(StoreError::Duplicate));
        }
        let copies = self.store.instances_of(&requester)?;
        if copies
            .iter()
            .any(|r| r.ended.is_some_and(|e| e.reason.ends_requester()))
        {
            self.store.end_requester(&requester, now, &[])?;
            for rec in &copies {
                self.settle(ops, &rec.instance_id, now).await?;
            }
            return Err(InstanceError::RequesterEnded);
        }
        // A rotation window that ran out unconfirmed is a decline (§ 4.7
        // step 5), for every copy of the requester and its devices, in one
        // transaction, and the new key pairs as a new requester.
        if self
            .store
            .rotation_until(&requester)?
            .is_some_and(|u| u <= now)
        {
            let ended = Ended {
                reason: EndReason::RotationDeclined,
                at: now,
            };
            self.end_requester(ops, &requester, ended, now).await?;
            return Err(InstanceError::RequesterEnded);
        }
        // A copy still draining for this rotation would be stranded: the
        // confirm waits until every such copy is held (or failed).
        if let Some(r) = copies.iter().find(|r| {
            r.ended
                .is_some_and(|e| e.reason == EndReason::RotationPending)
                && !matches!(r.state, InstanceState::Held | InstanceState::Failed)
        }) {
            return Err(InstanceError::Busy { state: r.state });
        }
        // A failed copy's pending rotation ends with the confirm, so a
        // re-grant or a reset can use it again.
        let failed_pending: Vec<InstanceRecord> = copies
            .iter()
            .filter(|r| {
                r.state == InstanceState::Failed
                    && r.ended
                        .is_some_and(|e| e.reason == EndReason::RotationPending)
            })
            .cloned()
            .collect();
        let Some(new_grant_id) = new_grant_id else {
            return self
                .confirm_without_grant(&requester, old_device, new_device, &copies, expired, now);
        };
        // A held copy with an own end beside the rotation (revoked,
        // expired, switched to `shared`) is not revived by the confirm: it
        // becomes an ordinary `retained` copy under that end, to its own
        // date. A re-grant may reattach a revoked or expired one within that
        // date (§ 4.5); one switched to `shared` is never reattached.
        let owned_end: Vec<InstanceRecord> = copies
            .iter()
            .filter(|r| r.state == InstanceState::Held && r.prior_end.is_some())
            .cloned()
            .collect();
        let mut held: Vec<InstanceRecord> = copies
            .into_iter()
            .filter(|r| r.state == InstanceState::Held && r.prior_end.is_none())
            .collect();
        for rec in &mut held {
            self.commit(rec, "confirm", |r| {
                r.op = Some(PendingOp::Confirm {
                    grant_id: new_grant_id.clone(),
                    new_device: new_device.clone(),
                });
            })?;
        }
        let mut failed = None;
        for rec in &held {
            if let Err(e) = self
                .runtime
                .add_token(&runtime_record(rec), &RuntimeToken::mint())
                .await
            {
                failed = Some(InstanceError::Runtime(e));
                break;
            }
        }
        let mut next: Vec<(InstanceRecord, u64)> = held
            .iter()
            .map(|rec| {
                let mut n = rec.clone();
                n.token_pending = false;
                n.state = InstanceState::Ready;
                n.grant_id = new_grant_id.clone();
                n.ended = None;
                n.keep_until = None;
                n.op = None;
                n.generation = rec.generation + 1;
                (n, rec.generation)
            })
            .collect();
        let revived = next.len();
        next.extend(failed_pending.iter().map(|rec| {
            let mut n = rec.clone();
            n.grant_id = new_grant_id.clone();
            // Its own end, if it had one, comes back; its own deadline, if
            // any, stays: no rotation event moves it.
            n.ended = rec.prior_end;
            n.prior_end = None;
            n.generation = rec.generation + 1;
            (n, rec.generation)
        }));
        next.extend(owned_end.iter().map(|rec| {
            let mut n = rec.clone();
            n.state = InstanceState::Retained;
            n.ended = rec.prior_end;
            n.prior_end = None;
            n.generation = rec.generation + 1;
            (n, rec.generation)
        }));
        if failed.is_none() {
            match self
                .store
                .commit_rotation(&requester, old_device, new_device, now, &next)
            {
                Ok(true) => {
                    for ((n, _), old) in next.iter().take(revived).zip(&held) {
                        self.events.emit(InstanceEvent::StateChanged {
                            instance_id: n.instance_id.clone(),
                            agent_id: n.agent_id.clone(),
                            requester_id: n.requester_id.clone(),
                            generation: n.generation,
                            from: Some(old.state),
                            to: n.state,
                            cause: Cause::of("rotation_confirmed"),
                            ended: None,
                            failed: n.failed.clone(),
                            keep_until: None,
                        });
                    }
                    for (n, _) in next.iter().skip(revived) {
                        if n.state == InstanceState::Retained {
                            self.emit_change(InstanceState::Held, n, "rotation_confirmed");
                        }
                    }
                    return Ok(next.into_iter().take(revived).map(|(n, _)| n).collect());
                }
                Ok(false) => failed = Some(InstanceError::Stale),
                Err(e) => failed = Some(e.into()),
            }
        }
        for rec in held {
            self.undo_confirm(rec).await?;
        }
        Err(failed.unwrap_or(InstanceError::Stale))
    }

    /// B's OWN device key changed (#279 step 6a held the requester's copies
    /// with the rotation hold) and the grant is re-issued to the SAME
    /// requester device (step 8; #786). No device moves, so
    /// [`Self::confirm_rotation`] does not apply. Every copy of the
    /// requester that is `held` for the rotation with no earlier end moves
    /// to `new_grant` and is `ready` again with a fresh runtime token (as a
    /// reattach), and the requester's hold window is cleared, in one
    /// transaction. A held copy with an earlier end (revoked, expired,
    /// switched to `shared`) is not revived: it becomes `retained` under
    /// that end, as a confirm leaves it; a failed copy's pending rotation is
    /// cleared as a confirm clears it. Returns the reattached copies.
    ///
    /// Fails closed, writing nothing, and the copies stay held: when
    /// `new_grant.requester` is not `requester_device`, when the grant is
    /// not active, has expired, is known revoked or its state cannot be
    /// read, when no hold window stands or it ended by `now` (an unconfirmed
    /// window still ends the copies by the rules of a decline), when an
    /// unpair or a decline ended the requester, when a copy still drains for
    /// the rotation, and when no held copy is free of an earlier end. A
    /// failure after the first write reverts: the copies stay held. The
    /// grant is passed whole because the caller calls this before the grant
    /// is stored (a refused re-issue stores nothing).
    ///
    /// # Errors
    ///
    /// [`InstanceError::ReattachRefused`] for the refusals above,
    /// [`InstanceError::NotFound`] if `requester_device` maps to no
    /// requester, and store or runtime errors.
    #[allow(clippy::too_many_lines)]
    pub async fn reattach_held(
        &self,
        ops: &GrantOps<'_>,
        requester_device: &DeviceId,
        new_grant: &Grant,
        now: Timestamp,
    ) -> Result<Reattached, InstanceError> {
        self.check_ops(ops)?;
        let refuse = |reason| Err(InstanceError::ReattachRefused { reason });
        if new_grant.requester != *requester_device {
            return refuse(ReattachRefusal::OtherRequester);
        }
        let live = new_grant.status == GrantStatus::Active
            && !new_grant.is_expired_at(now)
            && match self.host.grant(&new_grant.grant_id) {
                // Not stored yet (the usual case), or stored and live: the
                // host's own expiry counts too.
                Ok(GrantLiveness::Missing) => true,
                Ok(l @ GrantLiveness::Live { .. }) => l.live_at(now),
                Ok(GrantLiveness::Revoked { .. }) | Err(_) => false,
            };
        if !live {
            return refuse(ReattachRefusal::GrantNotLive);
        }
        let requester = self
            .store
            .requester_for_device(requester_device)?
            .ok_or(InstanceError::NotFound)?;
        let until = match self.store.rotation_until(&requester)? {
            None => return refuse(ReattachRefusal::NoHold),
            Some(u) if u <= now => return refuse(ReattachRefusal::WindowEnded),
            Some(u) => u,
        };
        let copies = self.store.instances_of(&requester)?;
        if copies
            .iter()
            .any(|r| r.ended.is_some_and(|e| e.reason.ends_requester()))
        {
            return refuse(ReattachRefusal::RequesterEnded);
        }
        if copies.iter().any(|r| {
            r.ended
                .is_some_and(|e| e.reason == EndReason::RotationPending)
                && !matches!(r.state, InstanceState::Held | InstanceState::Failed)
        }) {
            return refuse(ReattachRefusal::Draining);
        }
        let held_all: Vec<&InstanceRecord> = copies
            .iter()
            .filter(|r| r.state == InstanceState::Held)
            .collect();
        let mut held: Vec<InstanceRecord> = held_all
            .iter()
            .filter(|r| r.prior_end.is_none())
            .map(|r| (*r).clone())
            .collect();
        if held.is_empty() {
            return refuse(if held_all.is_empty() {
                ReattachRefusal::NothingHeld
            } else {
                ReattachRefusal::EarlierEnd
            });
        }
        let id = &new_grant.grant_id;
        // Each copy is marked, then given its token; a failure at any step
        // undoes every copy marked so far, so none is left half done.
        let mut marked = 0;
        let mut failed = None;
        for rec in &mut held {
            if let Err(e) = self.commit(rec, "reattach_held", |r| {
                r.op = Some(PendingOp::Confirm {
                    grant_id: id.clone(),
                    new_device: requester_device.clone(),
                });
            }) {
                failed = Some(e);
                break;
            }
            marked += 1;
            if let Err(e) = self
                .runtime
                .add_token(&runtime_record(rec), &RuntimeToken::mint())
                .await
            {
                failed = Some(InstanceError::Runtime(e));
                break;
            }
        }
        let mut next: Vec<(InstanceRecord, u64)> = held
            .iter()
            .map(|rec| {
                let mut n = rec.clone();
                n.token_pending = false;
                n.state = InstanceState::Ready;
                n.grant_id = id.clone();
                n.ended = None;
                n.keep_until = None;
                n.op = None;
                n.generation = rec.generation + 1;
                (n, rec.generation)
            })
            .collect();
        let revived = next.len();
        next.extend(
            copies
                .iter()
                .filter(|r| {
                    r.state == InstanceState::Failed
                        && r.ended
                            .is_some_and(|e| e.reason == EndReason::RotationPending)
                })
                .map(|rec| {
                    let mut n = rec.clone();
                    n.grant_id = id.clone();
                    n.ended = rec.prior_end;
                    n.prior_end = None;
                    n.generation = rec.generation + 1;
                    (n, rec.generation)
                }),
        );
        next.extend(
            held_all
                .iter()
                .filter(|r| r.prior_end.is_some())
                .map(|rec| {
                    let mut n = (*rec).clone();
                    n.state = InstanceState::Retained;
                    n.ended = rec.prior_end;
                    n.prior_end = None;
                    n.generation = rec.generation + 1;
                    (n, rec.generation)
                }),
        );
        if failed.is_none() {
            match self.store.commit_reattach_held(&requester, now, &next) {
                Ok(true) => {
                    for ((n, _), old) in next.iter().take(revived).zip(&held) {
                        self.events.emit(InstanceEvent::StateChanged {
                            instance_id: n.instance_id.clone(),
                            agent_id: n.agent_id.clone(),
                            requester_id: n.requester_id.clone(),
                            generation: n.generation,
                            from: Some(old.state),
                            to: n.state,
                            cause: Cause::of("rotation_reattached"),
                            ended: None,
                            failed: n.failed.clone(),
                            keep_until: None,
                        });
                    }
                    for (n, _) in next.iter().skip(revived) {
                        if n.state == InstanceState::Retained {
                            self.emit_change(InstanceState::Held, n, "rotation_reattached");
                        }
                    }
                    let before = next
                        .iter()
                        .filter_map(|(n, _)| {
                            copies
                                .iter()
                                .find(|c| c.instance_id == n.instance_id)
                                .map(|c| (c.clone(), n.generation))
                        })
                        .collect();
                    let undo = HeldUndo {
                        requester,
                        until,
                        before,
                        revived,
                    };
                    let copies = next.into_iter().take(revived).map(|(n, _)| n).collect();
                    return Ok(Reattached { copies, undo });
                }
                Ok(false) => failed = Some(InstanceError::Stale),
                Err(e) => failed = Some(e.into()),
            }
        }
        // Every marked copy is rolled back, whatever happens to the others.
        let mut stuck = Vec::new();
        for rec in held.into_iter().take(marked) {
            let id = rec.instance_id.clone();
            if let Err(e) = self.undo_confirm(rec).await {
                stuck.push(format!("{id}: {e}"));
            }
        }
        let cause = failed.unwrap_or(InstanceError::Stale);
        if stuck.is_empty() {
            Err(cause)
        } else {
            Err(InstanceError::RollbackIncomplete {
                cause: cause.to_string(),
                stuck,
            })
        }
    }

    /// Put back what [`Self::reattach_held`] did, because the grant it was
    /// for was not stored: the copies are `held` again as they were and the
    /// hold window is set again. Without this a copy would serve on a grant
    /// that does not exist.
    ///
    /// Order: the records first, then the runtime tokens. The records are
    /// written in one transaction, each compared on the generation the
    /// reattach left, and each revived copy is written with its token marked
    /// for removal; only then is each token removed and, if it went, the mark
    /// this undo set cleared. A token that can't be removed, or whose mark
    /// can't be cleared, is left to the sweep (a `held` copy with the mark).
    /// An earlier mark is kept even when the removal worked: the sweep's
    /// scrub also ends sessions and clears it.
    ///
    /// Stale rule, per copy: a copy that moved since (a later step of the
    /// same publish ended or reattached it) is left exactly as it is, with
    /// no runtime side effect, and the other copies are still restored. If
    /// none could be restored the call fails with [`InstanceError::Stale`],
    /// and nothing at all changed; if only some, with
    /// [`InstanceError::RollbackIncomplete`] naming the others (the restored
    /// ones are held again).
    ///
    /// # Errors
    ///
    /// [`InstanceError::Stale`], [`InstanceError::RollbackIncomplete`], and
    /// store errors.
    pub async fn undo_reattach(
        &self,
        ops: &GrantOps<'_>,
        undo: &HeldUndo,
    ) -> Result<(), InstanceError> {
        self.check_ops(ops)?;
        // The records first, in one transaction that checks each copy's
        // generation: a copy that moved stays exactly as it is (no record
        // change, no token removal), the others are written back and the
        // window is set again. Each restored revived copy is written back
        // with its token marked for removal, so a token that can't be
        // removed now is found by the sweep (a `held` copy with the mark).
        let mut restore: Vec<(InstanceRecord, u64)> = Vec::new();
        for (i, (orig, after)) in undo.before.iter().enumerate() {
            let mut r = orig.clone();
            if i < undo.revived {
                r.token_pending = true;
            }
            r.generation = after + 1;
            restore.push((r, *after));
        }
        let done = self
            .store
            .restore_held(&undo.requester, undo.until, &restore)?;
        if !done.iter().any(|d| *d) {
            return Err(InstanceError::Stale);
        }
        for (i, (r, _)) in restore.iter().enumerate().take(undo.revived) {
            if done[i] {
                self.emit_change(InstanceState::Ready, r, "reattach_undone");
            }
        }
        for (i, ((orig, _), (r, _))) in undo
            .before
            .iter()
            .zip(&restore)
            .enumerate()
            .take(undo.revived)
        {
            if !done[i] {
                continue;
            }
            if self
                .runtime
                .remove_token(&runtime_record(orig))
                .await
                .is_ok()
                && !orig.token_pending
            {
                let mut cur = r.clone();
                if let Err(e) = self.commit(&mut cur, "token_removed", |c| c.token_pending = false)
                {
                    batonly_core::elog!(
                        "batonly-connector: the mark of a removed token on {} was not cleared: {e}; the sweep does",
                        orig.instance_id
                    );
                }
            }
        }
        let stuck: Vec<String> = undo
            .before
            .iter()
            .zip(&done)
            .filter(|(_, d)| !**d)
            .map(|((o, _), _)| format!("{}: changed since the reattach", o.instance_id))
            .collect();
        if stuck.is_empty() {
            Ok(())
        } else {
            Err(InstanceError::RollbackIncomplete {
                cause: "the undo of a reattach".to_owned(),
                stuck,
            })
        }
    }

    /// A confirm with no re-issue (the old grant expired while the rotation
    /// waited; `daemon/peers.rs` finishes such a rotation without a grant):
    /// the new key joins the requester and the old one's mapping ends, the
    /// rotation ends, and the copies are kept as after an expiry (held ones
    /// become `retained`). `expired` names the grant that expired and its
    /// `expires_at` (never later than now): a copy of that grant ends then
    /// and keeps its own deadline `expires_at + retain_after_expiry_days`, a
    /// fixed date; any other copy (or all, without `expired`) keeps the
    /// rotation's deadline as its own. Either way a copy's own deadline is
    /// never moved later. Nothing is revived: there is no grant to serve.
    fn confirm_without_grant(
        &self,
        requester: &RequesterId,
        old_device: &DeviceId,
        new_device: &DeviceId,
        copies: &[InstanceRecord],
        expired: Option<(&Uuid7, Timestamp)>,
        now: Timestamp,
    ) -> Result<Vec<InstanceRecord>, InstanceError> {
        let window = self
            .store
            .rotation_until(requester)?
            .unwrap_or_else(|| self.rotation_window(now));
        let next: Vec<(InstanceRecord, u64)> = copies
            .iter()
            .filter(|r| {
                r.state == InstanceState::Held
                    || (r.state == InstanceState::Failed
                        && r.ended
                            .is_some_and(|e| e.reason == EndReason::RotationPending))
            })
            .map(|rec| {
                let (ended, own) = match expired {
                    Some((grant, at)) if *grant == rec.grant_id => {
                        let ended = Ended {
                            reason: EndReason::Expired,
                            at,
                        };
                        (ended, self.keep_until_for(ended, now))
                    }
                    _ => (
                        Ended {
                            reason: EndReason::Expired,
                            at: now,
                        },
                        Some(window),
                    ),
                };
                let mut n = rec.clone();
                if n.state == InstanceState::Held {
                    n.state = InstanceState::Retained;
                }
                n.ended = rec.prior_end.or(Some(ended));
                n.prior_end = None;
                n.keep_until = not_later(rec.keep_until, own);
                // A marker left by an earlier confirm with a grant may have a
                // token behind it: the sweep removes it.
                if n.op.take().is_some() {
                    n.token_pending = true;
                }
                n.generation = rec.generation + 1;
                (n, rec.generation)
            })
            .collect();
        if !self
            .store
            .commit_rotation(requester, old_device, new_device, now, &next)?
        {
            return Err(InstanceError::Stale);
        }
        for (n, _) in &next {
            if n.state == InstanceState::Retained {
                self.emit_change(InstanceState::Held, n, "rotation_confirmed");
            }
        }
        Ok(Vec::new())
    }

    async fn undo_confirm(&self, mut rec: InstanceRecord) -> Result<(), InstanceError> {
        // Best effort: a token left behind is removed by the next sweep,
        // which finds the marker if this write doesn't land.
        let pending = self
            .runtime
            .remove_token(&runtime_record(&rec))
            .await
            .is_err();
        self.commit(&mut rec, "confirm_reverted", |r| {
            r.op = None;
            r.token_pending |= pending;
        })
    }

    /// B declined the rotation (§ 4.7 step 4): every copy of the old
    /// device's requester is purged at once (`rotation_declined`; a copy
    /// with tasks still draining is purged when they end), and the old
    /// device's mapping ends, so nothing can reattach the copy.
    ///
    /// # Errors
    ///
    /// [`InstanceError::NotFound`] for an unknown device, and store,
    /// namespace or runtime errors.
    pub async fn decline_rotation(
        &self,
        ops: &GrantOps<'_>,
        old_device: &DeviceId,
        now: Timestamp,
    ) -> Result<(), InstanceError> {
        self.check_ops(ops)?;
        let requester = self
            .store
            .requester_for_device(old_device)?
            .ok_or(InstanceError::NotFound)?;
        let ended = Ended {
            reason: EndReason::RotationDeclined,
            at: now,
        };
        self.end_requester(ops, &requester, ended, now).await
    }

    /// An unpair or a declined rotation. In one transaction, the end is
    /// recorded on every copy and every current device of the requester
    /// stops mapping to it, so no failure or crash afterwards can leave a
    /// copy that a later grant reattaches or a re-pair that keeps the
    /// requester. Then the tokens are removed and what has drained is
    /// purged; the sweep finishes whatever fails.
    async fn end_requester(
        &self,
        ops: &GrantOps<'_>,
        requester: &RequesterId,
        ended: Ended,
        now: Timestamp,
    ) -> Result<(), InstanceError> {
        let copies = self.store.instances_of(requester)?;
        let next: Vec<(InstanceRecord, u64)> = copies
            .iter()
            .filter_map(|r| self.ended_record(r, ended, now).map(|n| (n, r.generation)))
            .collect();
        if !self.store.end_requester(requester, now, &next)? {
            return Err(InstanceError::Stale);
        }
        for (n, _) in &next {
            let from = copies
                .iter()
                .find(|c| c.instance_id == n.instance_id)
                .map_or(n.state, |c| c.state);
            self.emit_change(from, n, ended.reason.as_str());
            match from {
                InstanceState::Ready => {
                    self.drop_token(n.clone()).await?;
                }
                InstanceState::Failed => self.scrub(&mut n.clone()).await?,
                _ => {}
            }
        }
        for rec in &copies {
            self.settle(ops, &rec.instance_id, now).await?;
        }
        Ok(())
    }

    // ---- Purge, reset, export (§ 4.8) ----

    /// B's `instance purge` (§ 4.8): only a `retained` or `failed` copy; a
    /// `held` one past its own `keep_until` (purged alone) or the
    /// requester's rotation window (a decline), or with `force`; a `suspended` one
    /// only for an unpair or a declined rotation once drained, or with
    /// `force` for a copy still draining for a rotation (no open task), or
    /// one ended by a revoke, expiry or switch to `shared` whose own date
    /// passed and whose drain never ends. `force` on a
    /// held copy declines the pending rotation: every copy of the requester
    /// is purged and its devices stop mapping to it, so a confirm afterwards
    /// fails and a later pairing is a new requester.
    ///
    /// Nothing is deleted while a session may be alive or a token may still
    /// be live. While aborting the copy's sessions keeps failing, or its
    /// token can't be removed, the copy stays `purging` with its directory
    /// and runtime state, and nothing in this library overrides that,
    /// `--force` included. B's way out is to stop or restart the runtime
    /// (OpenClaw's gateway, or the Hermes copy's gateway); the next sweep
    /// then finishes the purge.
    ///
    /// # Errors
    ///
    /// [`InstanceError::NotEnded`], [`InstanceError::RotationHeld`],
    /// [`InstanceError::HasOpenTasks`], and store, namespace or runtime
    /// errors (the copy stays `purging` for the sweep).
    pub async fn purge(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        force: bool,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let rec = self.load(id)?;
        let mut ended = recorded_end(&rec).unwrap_or(Ended {
            reason: EndReason::Revoked,
            at: now,
        });
        let mut declines = false;
        match rec.state {
            InstanceState::Purged => return Ok(rec),
            InstanceState::Purging => {
                if self.recreate_waits(&rec)? {
                    // The copy's runtime state goes now in any case. With
                    // `--force` the follow-up copy is dropped and the purge
                    // finishes; without it, the follow-up waits for the
                    // rotation.
                    if !force {
                        self.purge_runtime_locked(&rec).await?;
                        return Err(InstanceError::Busy { state: rec.state });
                    }
                    let mut cur = rec.clone();
                    self.commit(&mut cur, "recreate_dropped", |r| {
                        r.op = Some(PendingOp::Purge { recreate: None });
                    })?;
                    self.finish_purge_locked(&cur, now).await?;
                    return self.load(id);
                }
                self.finish_purge_locked(&rec, now).await?;
                return self.load(id);
            }
            InstanceState::Retained | InstanceState::Failed => {}
            InstanceState::Held => {
                // The copy goes at min(own, rotation): its own date purges
                // it alone; the rotation's window, or `--force`, declines
                // the rotation for the whole requester.
                let window = self.store.rotation_until(&rec.requester_id)?;
                let window_over = window.is_some_and(|w| w <= now);
                let own_due = rec.keep_until.is_some_and(|k| k <= now);
                if !force && !window_over && !own_due {
                    return Err(InstanceError::RotationHeld {
                        keep_until: not_later(rec.keep_until, window),
                    });
                }
                if force || window_over {
                    declines = true;
                    ended = Ended {
                        reason: EndReason::RotationDeclined,
                        at: now,
                    };
                }
            }
            InstanceState::Suspended if rec.ended.is_some_and(|e| e.reason.purges_at_once()) => {}
            // B's single-copy exit from a stuck drain: this copy only, with
            // no open task; the rotation goes on for the rest.
            InstanceState::Suspended
                if force
                    && rec
                        .ended
                        .is_some_and(|e| e.reason == EndReason::RotationPending) => {}
            // A drain that never ends (its token removal or abort keeps
            // failing) after a revoke, expiry or switch to `shared`: with
            // `--force`, once the copy's own date has passed, that copy alone
            // is marked `purging`. The purge itself still removes the token
            // and aborts the sessions first, and deletes nothing until both
            // succeed: while they keep failing the copy stays `purging`, and
            // B's way out is to stop or restart the runtime, after which the
            // next sweep finishes the purge.
            InstanceState::Suspended
                if force
                    && rec.ended.is_some_and(|e| {
                        matches!(
                            e.reason,
                            EndReason::Revoked | EndReason::Expired | EndReason::IsolationShared
                        ) && rec
                            .keep_until
                            .or_else(|| self.keep_until_for(e, now))
                            .is_some_and(|k| k <= now)
                    }) => {}
            state => return Err(InstanceError::NotEnded { state }),
        }
        let open = self.open_tasks(&rec);
        if open > 0 {
            return Err(InstanceError::HasOpenTasks { open_tasks: open });
        }
        if declines {
            // `--force` declines the pending rotation (§ 4.8): every copy of
            // the requester ends and its devices stop mapping to it, in one
            // transaction, as at a declined rotation (§ 4.7 step 4).
            self.end_requester(ops, &rec.requester_id, ended, now)
                .await?;
        } else {
            self.purge_now(ops, rec, ended, None, now).await?;
        }
        self.load(id)
    }

    /// A purge followed by a fresh copy waits while the requester's key
    /// rotation is pending, everywhere it can be finished (B's purge, the
    /// settle step, the sweep).
    fn recreate_waits(&self, rec: &InstanceRecord) -> Result<bool, InstanceError> {
        Ok(
            matches!(rec.op, Some(PendingOp::Purge { recreate: Some(_) }))
                && !rec.ended.is_some_and(|e| {
                    e.reason.ends_requester() || e.reason == EndReason::IsolationShared
                })
                && self.store.rotation_until(&rec.requester_id)?.is_some(),
        )
    }

    /// A purge's runtime steps, token first: the token is removed, then
    /// sessions aborted, then the runtime's config and sessions purged and
    /// the directory deleted. The abort is attempted even when the token
    /// removal fails (a failed removal is recorded, `token_pending`). The
    /// purge and the directory delete run only once both succeeded: nothing
    /// is deleted while a session may still be alive or a token may still
    /// be live, so the record stays `purging` and the next attempt retries.
    /// Returns the first error.
    async fn purge_steps(&self, rec: &mut InstanceRecord) -> Result<(), InstanceError> {
        let rr = runtime_record(rec);
        let removed = self.runtime.remove_token(&rr).await;
        let aborted = self.runtime.abort_sessions(&rr).await;
        if removed.is_err() && !rec.token_pending {
            self.commit(rec, "token_pending", |r| r.token_pending = true)?;
        }
        removed?;
        aborted?;
        match self.runtime.purge(&rr).await {
            Ok(()) => {}
            // The copy itself is gone; what is left is the runtime's, for
            // every copy, and its own sweep retries it: the copy's
            // directory, tombstone and any follow-up copy go ahead.
            Err(e) if e.is_residual() => batonly_core::elog!(
                "batonly-connector: a purged copy's runtime left something to clean up ({}); the connector tries again at every sweep",
                e.detail_code()
            ),
            Err(e) => return Err(e.into()),
        }
        self.ns.remove_instance_dir(&rec.instance_id)?;
        Ok(())
    }

    /// The idempotent destructive steps of a purge (sessions aborted and
    /// deleted, the runtime's config and token removed, the directory
    /// deleted), under the instance lock, without the tombstone: for a purge
    /// whose follow-up copy waits for a rotation.
    async fn purge_runtime_locked(&self, rec: &InstanceRecord) -> Result<(), InstanceError> {
        let lock = self.instance_lock(&rec.instance_id);
        let _held = lock.lock().await;
        let cur = self.load(&rec.instance_id)?;
        if cur.generation != rec.generation || cur.state != InstanceState::Purging {
            return Err(InstanceError::Stale);
        }
        let mut cur = cur;
        self.purge_steps(&mut cur).await
    }

    /// Finish a purge already marked `purging` (a retry), under the
    /// instance lock, if the record is still that one.
    async fn finish_purge_locked(
        &self,
        rec: &InstanceRecord,
        now: Timestamp,
    ) -> Result<Option<InstanceRecord>, InstanceError> {
        let lock = self.instance_lock(&rec.instance_id);
        let _held = lock.lock().await;
        let cur = self.load(&rec.instance_id)?;
        if cur.generation != rec.generation || cur.state != InstanceState::Purging {
            return Err(InstanceError::Stale);
        }
        self.finish_purge(cur, now, true).await
    }

    /// Purge without the rules (they were checked): under the instance
    /// lock, mark `purging`, then [`Self::finish_purge`]. Returns the copy
    /// created after it, for `recreate`.
    async fn purge_now(
        &self,
        _ops: &GrantOps<'_>,
        rec: InstanceRecord,
        ended: Ended,
        recreate: Option<Recreate>,
        now: Timestamp,
    ) -> Result<Option<InstanceRecord>, InstanceError> {
        let lock = self.instance_lock(&rec.instance_id);
        let _held = lock.lock().await;
        let mut cur = self.load(&rec.instance_id)?;
        if cur.generation != rec.generation {
            return Err(InstanceError::Stale);
        }
        self.commit(&mut cur, ended.reason.as_str(), |r| {
            r.state = InstanceState::Purging;
            r.ended = Some(ended);
            r.op = Some(PendingOp::Purge { recreate });
        })?;
        self.finish_purge(cur, now, false).await
    }

    /// The purge steps (§ 4.8), each idempotent: abort and delete sessions,
    /// remove the runtime's config, delete the directory, then the
    /// tombstone (record and contexts), with the follow-up copy inserted in
    /// the same transaction.
    ///
    /// `from_sweep`: a follow-up copy is created only if its grant is still
    /// live (the call that wrote it may have died before publishing it).
    async fn finish_purge(
        &self,
        rec: InstanceRecord,
        now: Timestamp,
        from_sweep: bool,
    ) -> Result<Option<InstanceRecord>, InstanceError> {
        let mut rec = rec;
        self.purge_steps(&mut rec).await?;
        let recreate = match &rec.op {
            Some(PendingOp::Purge { recreate: Some(r) })
                if !rec.ended.is_some_and(|e| {
                    e.reason.ends_requester() || e.reason == EndReason::IsolationShared
                }) && (!from_sweep
                    || self.host.grant(&r.grant_id).is_ok_and(|g| g.live_at(now))) =>
            {
                Some(r.clone())
            }
            _ => None,
        };
        let next = match recreate {
            Some(r) => Some(self.mint_free(|id| {
                InstanceRecord::creating(
                    id,
                    rec.requester_id.clone(),
                    &rec.agent_id,
                    r.grant_id.clone(),
                    r.payer,
                    r.skills.clone(),
                    now,
                )
            })?),
            None => None,
        };
        let mut tomb = rec.clone();
        tomb.state = InstanceState::Purged;
        tomb.skills = CarriedSkills::default();
        tomb.runtime = None;
        tomb.failed = None;
        tomb.op = None;
        tomb.prior_end = None;
        tomb.token_pending = false;
        tomb.generation = rec.generation + 1;
        let next = match self
            .store
            .tombstone_instance(&tomb, rec.generation, next.as_ref(), now)?
        {
            None => return Err(InstanceError::Stale),
            Some(true) => next,
            Some(false) => None,
        };
        // A purged copy's lock is never needed again; whoever holds it
        // keeps its `Arc`, and re-reads `purged`.
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&tomb.instance_id);
        self.events.emit(InstanceEvent::StateChanged {
            instance_id: tomb.instance_id.clone(),
            agent_id: tomb.agent_id.clone(),
            requester_id: tomb.requester_id.clone(),
            generation: tomb.generation,
            from: Some(rec.state),
            to: tomb.state,
            cause: Cause::of("purged"),
            ended: tomb.ended,
            failed: None,
            keep_until: tomb.keep_until,
        });
        if let Some(n) = &next {
            self.emit_new(n, "recreated");
        }
        Ok(next)
    }

    /// A record under an ID that no record, tombstones included, has used.
    fn mint_free(
        &self,
        make: impl Fn(InstanceId) -> InstanceRecord,
    ) -> Result<InstanceRecord, InstanceError> {
        for _ in 0..8 {
            let rec = make(InstanceId::mint());
            if self.store.instance(&rec.instance_id)?.is_none() {
                return Ok(rec);
            }
        }
        Err(InstanceError::Store(StoreError::Duplicate))
    }

    /// B's `instance reset` (§ 4.8): purge and create under one hold, with a
    /// new instance ID and a new epoch, keeping the grant. Only for a
    /// `ready` or `failed` copy with no open task.
    ///
    /// # Errors
    ///
    /// [`InstanceError::HasOpenTasks`], [`InstanceError::NotEnded`] for a
    /// copy whose grant ended (renew instead), the create's errors, and
    /// store, namespace or runtime errors.
    pub async fn reset(
        &self,
        ops: &GrantOps<'_>,
        id: &InstanceId,
        now: Timestamp,
    ) -> Result<InstanceRecord, InstanceError> {
        self.check_ops(ops)?;
        let rec = self.load(id)?;
        if rec.ended.is_some_and(|e| e.reason.ends_requester()) {
            return Err(InstanceError::RequesterEnded);
        }
        // Only a copy whose grant is live: a reset keeps the grant, and an
        // ended one has none to keep (renew instead).
        if rec.ended.is_some() || !matches!(rec.state, InstanceState::Ready | InstanceState::Failed)
        {
            return Err(InstanceError::NotEnded { state: rec.state });
        }
        let open = self.open_tasks(&rec);
        if open > 0 {
            return Err(InstanceError::HasOpenTasks { open_tasks: open });
        }
        let recreate = Recreate {
            grant_id: rec.grant_id.clone(),
            payer: rec.payer,
            skills: rec.skills.clone(),
        };
        let ended = Ended {
            reason: EndReason::Reset,
            at: now,
        };
        match self.purge_now(ops, rec, ended, Some(recreate), now).await? {
            Some(next) => self.run_create(next).await,
            None => Err(InstanceError::RequesterEnded),
        }
    }

    /// B's `instance export` (§ 4.8): the copy's workspace and transcripts
    /// into `out_dir`, which must not exist and is created `0700`.
    ///
    /// # Errors
    ///
    /// [`InstanceError::OutDirUnsafe`], [`InstanceError::ExportFailed`].
    pub async fn export(&self, id: &InstanceId, out_dir: &Path) -> Result<Export, InstanceError> {
        let Some(lock) = self.live_lock(id)? else {
            let rec = self.load(id)?;
            return Err(InstanceError::ExportFailed {
                detail_code: format!("copy_{}", rec.state.as_str()),
            });
        };
        let _held = lock.lock().await;
        let rec = self.load(id)?;
        if rec.state == InstanceState::Purged {
            self.forget_lock(id);
        }
        if matches!(
            rec.state,
            InstanceState::Purged | InstanceState::Purging | InstanceState::Creating
        ) {
            return Err(InstanceError::ExportFailed {
                detail_code: format!("copy_{}", rec.state.as_str()),
            });
        }
        let unsafe_dir = || InstanceError::OutDirUnsafe {
            path: out_dir.to_owned(),
        };
        match std::fs::symlink_metadata(out_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(unsafe_dir()),
        }
        match make_private_dir(out_dir, false) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(unsafe_dir()),
            Err(e) => {
                return Err(InstanceError::ExportFailed {
                    detail_code: format!("out_dir_{:?}", e.kind()).to_lowercase(),
                });
            }
        }
        match std::fs::symlink_metadata(out_dir) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => return Err(unsafe_dir()),
        }
        let bytes = self
            .runtime
            .export(&runtime_record(&rec), out_dir)
            .await
            .map_err(|e| InstanceError::ExportFailed {
                detail_code: e.detail_code().to_owned(),
            })?;
        Ok(Export {
            path: out_dir.to_owned(),
            bytes,
        })
    }

    // ---- Contexts (§ 2.3, § 6.1) ----

    /// The runtime context for A's `context_id` in this instance, minted on
    /// first use, only while the copy is `ready` (checked in the same
    /// transaction as the mapping, so a purge racing it never leaves a live
    /// context row on a tombstone). Always scoped by `id`: a `context_id` from another
    /// requester's copy never resolves to that copy's runtime context.
    /// `restarted` when the requester used it under an earlier copy of the
    /// same agent, or it was retired in this one.
    ///
    /// # Errors
    ///
    /// [`InstanceError::Busy`] for a copy that isn't `ready`, and store
    /// errors.
    pub fn context(
        &self,
        id: &InstanceId,
        context_id: &str,
    ) -> Result<ContextLookup, InstanceError> {
        match self
            .store
            .resolve_instance_context(id, context_id, &crate::ids::new_id())?
        {
            Some((runtime_context_id, restarted)) => Ok(ContextLookup {
                runtime_context_id,
                restarted,
            }),
            None => Err(InstanceError::Busy {
                state: self.load(id)?.state,
            }),
        }
    }

    // ---- Task path (§ 4.2) ----

    /// Run a task-path operation (a gateway start or idle stop, a skill sync
    /// or payer switch at an idle point) under the instance's lock, if the
    /// record's generation is still `generation`; report whether it still is
    /// afterwards.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn task_path<T, F, Fut>(
        &self,
        id: &InstanceId,
        generation: u64,
        f: F,
    ) -> Result<TaskPath<T>, InstanceError>
    where
        F: FnOnce(InstanceRecord) -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let Some(lock) = self.live_lock(id)? else {
            return Ok(TaskPath::Stale);
        };
        let _held = lock.lock().await;
        let Some(rec) = self.store.instance(id)? else {
            self.forget_lock(id);
            return Ok(TaskPath::Stale);
        };
        if rec.state == InstanceState::Purged {
            self.forget_lock(id);
        }
        if rec.generation != generation {
            return Ok(TaskPath::Stale);
        }
        let value = f(rec).await;
        let still_current = self
            .store
            .instance(id)?
            .is_some_and(|r| r.generation == generation);
        Ok(TaskPath::Ran {
            value,
            still_current,
        })
    }

    /// Note a task's time on a ready copy, if `generation` is current.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn record_task(
        &self,
        id: &InstanceId,
        generation: u64,
        at: Timestamp,
    ) -> Result<bool, InstanceError> {
        let Some(lock) = self.live_lock(id)? else {
            return Ok(false);
        };
        let _held = lock.lock().await;
        if !matches!(self.store.instance(id)?, Some(r) if r.state != InstanceState::Purged) {
            self.forget_lock(id);
            return Ok(false);
        }
        Ok(self.store.note_instance_task(id, generation, at)?)
    }

    /// Measure the copy and note its size, if `generation` is current.
    /// Returns the bytes, or `None` when stale.
    ///
    /// # Errors
    ///
    /// Store or runtime errors.
    pub async fn measure(
        &self,
        id: &InstanceId,
        generation: u64,
    ) -> Result<Option<u64>, InstanceError> {
        let Some(lock) = self.live_lock(id)? else {
            return Ok(None);
        };
        // The copy's lock only around the two store reads, never around the
        // walk of its tree (D-02): a long walk must not hold up the copy's
        // lifecycle calls (a revoke, a rotation hold) behind it.
        let rr = {
            let _held = lock.lock().await;
            let Some(rec) = self.store.instance(id)? else {
                self.forget_lock(id);
                return Ok(None);
            };
            if rec.state == InstanceState::Purged {
                self.forget_lock(id);
                return Ok(None);
            }
            if rec.generation != generation {
                return Ok(None);
            }
            runtime_record(&rec)
        };
        let bytes = self.runtime.measure(&rr).await?;
        // The size is stored under the lock with the generation check: a
        // copy that changed or was purged meanwhile keeps what it has.
        let _held = lock.lock().await;
        Ok(self
            .store
            .note_instance_bytes(id, generation, bytes)?
            .then_some(bytes))
    }

    // ---- The sweep (§ 4.9) ----

    /// The sweep, in § 4.9's order: unfinished transitions, missed grant
    /// ends, retention, then orphans in the namespace. Nothing outside the
    /// namespace is touched. Errors are collected and retried at the next
    /// sweep.
    pub async fn sweep(&self, ops: &GrantOps<'_>, now: Timestamp) -> SweepReport {
        let mut report = SweepReport::default();
        if let Err(e) = self.check_ops(ops) {
            report.errors.push(e.to_string());
            return report;
        }
        let note = |report: &mut SweepReport, id: &InstanceId, e: &InstanceError| {
            report.errors.push(format!("{id}: {e}"));
        };
        // 1. Unfinished transitions.
        match self.store.unpurged_instances() {
            Ok(all) => {
                for rec in all {
                    let id = rec.instance_id.clone();
                    match self
                        .finish_transition(ops, rec, now, &mut report.grant_unknown)
                        .await
                    {
                        Ok(true) => report.finished.push(id),
                        Ok(false) => {}
                        Err(e) => note(&mut report, &id, &e),
                    }
                }
            }
            Err(e) => report.errors.push(e.to_string()),
        }
        // 2. Grant ends the connector missed.
        match self.store.unpurged_instances() {
            Ok(all) => {
                for rec in all {
                    let id = rec.instance_id.clone();
                    match self
                        .missed_end(ops, rec, now, &mut report.grant_unknown)
                        .await
                    {
                        Ok(true) => report.suspended.push(id),
                        Ok(false) => {}
                        Err(e) => note(&mut report, &id, &e),
                    }
                }
            }
            Err(e) => report.errors.push(e.to_string()),
        }
        // 3. Retention, and rotations whose window ran out.
        self.sweep_retention(ops, now, &mut report).await;
        // 4. Orphans in the namespace.
        self.sweep_orphans(now, &mut report).await;
        // Last: what purges left in the runtime (not on any copy's record),
        // this sweep's purges included; a stopped gateway delays nothing
        // above.
        if let Err(e) = self.runtime.sweep_residuals().await {
            report.residuals = Some(e.detail_code().to_owned());
        }
        report
    }

    /// Whether the copy has no token removal left to do: a sweep step that
    /// left `token_pending` set did not finish.
    fn cleared(&self, id: &InstanceId) -> Result<bool, InstanceError> {
        Ok(!self.load(id)?.token_pending)
    }

    /// § 4.9 step 3: a copy past its own `keep_until` is purged alone; a
    /// requester whose rotation window ran out is declined, every copy. Each
    /// record is re-read first: one an earlier step purged or changed is
    /// left; the siblings a decline purged are reported too.
    async fn sweep_retention(&self, ops: &GrantOps<'_>, now: Timestamp, report: &mut SweepReport) {
        let mut declined = Vec::new();
        match self.store.unpurged_instances() {
            Ok(all) => {
                for listed in all {
                    let id = listed.instance_id.clone();
                    let rec = match self.store.instance(&id) {
                        Ok(Some(r))
                            if r.state != InstanceState::Purged
                                && r.generation == listed.generation =>
                        {
                            r
                        }
                        Ok(_) => continue,
                        Err(e) => {
                            report.errors.push(format!("{id}: {e}"));
                            continue;
                        }
                    };
                    // A copy waiting for a rotation the requester has no
                    // window for: declined (defensive; unreachable today,
                    // since every path that marks a copy `rotation_pending`
                    // starts the window or the requester has no device).
                    if rec
                        .ended
                        .is_some_and(|e| e.reason == EndReason::RotationPending)
                        && matches!(self.store.rotation_until(&rec.requester_id), Ok(None))
                    {
                        declined.push(rec.requester_id.clone());
                        continue;
                    }
                    let due = matches!(
                        rec.state,
                        InstanceState::Retained | InstanceState::Held | InstanceState::Failed
                    ) && rec.keep_until.is_some_and(|k| k <= now);
                    if !due {
                        continue;
                    }
                    let ended = recorded_end(&rec).unwrap_or(Ended {
                        reason: EndReason::Revoked,
                        at: now,
                    });
                    match self.purge_now(ops, rec, ended, None, now).await {
                        Ok(_) => report.purged.push(id),
                        Err(e) => report.errors.push(format!("{id}: {e}")),
                    }
                }
            }
            Err(e) => report.errors.push(e.to_string()),
        }
        match self.store.rotations_due(now) {
            Ok(due) => declined.extend(due),
            Err(e) => report.errors.push(e.to_string()),
        }
        declined.sort();
        declined.dedup();
        for requester in declined {
            let before: Vec<InstanceId> = match self.store.instances_of(&requester) {
                Ok(c) => c.into_iter().map(|r| r.instance_id).collect(),
                Err(e) => {
                    report.errors.push(e.to_string());
                    continue;
                }
            };
            // An unconfirmed rotation: a decline, for the whole requester
            // (§ 4.7 step 5).
            let ended = Ended {
                reason: EndReason::RotationDeclined,
                at: now,
            };
            if let Err(e) = self.end_requester(ops, &requester, ended, now).await {
                report.errors.push(format!("{requester}: {e}"));
            }
            for id in before {
                if matches!(self.store.instance(&id), Ok(Some(r)) if r.state == InstanceState::Purged)
                    && !report.purged.contains(&id)
                {
                    report.purged.push(id);
                }
            }
        }
    }

    /// § 4.9 step 1 for one record. Returns whether it acted. A grant
    /// whose state can't be read leaves the record as it is.
    #[allow(clippy::too_many_lines)]
    async fn finish_transition(
        &self,
        ops: &GrantOps<'_>,
        mut rec: InstanceRecord,
        now: Timestamp,
        unknown: &mut Vec<InstanceId>,
    ) -> Result<bool, InstanceError> {
        let id = rec.instance_id.clone();
        let requester_end = rec.ended.filter(|e| e.reason.ends_requester());
        let rotation_pending = self.store.rotation_until(&rec.requester_id)?.is_some();
        // An unpaired or declined requester's devices stop mapping to it,
        // whatever else happened (§ 2.2).
        if requester_end.is_some() {
            self.store.end_requester(&rec.requester_id, now, &[])?;
        }
        // A token removal that failed on a copy at rest: retried until it
        // succeeds (a suspended copy's is retried below).
        let mut scrubbed = false;
        if rec.token_pending
            && matches!(
                rec.state,
                InstanceState::Retained | InstanceState::Held | InstanceState::Failed
            )
        {
            self.scrub(&mut rec).await?;
            scrubbed = !rec.token_pending;
        }
        match (rec.state, rec.op.clone()) {
            // A retry the connector stopped in the middle (12c PR 6a2 B1b):
            // the copy holds a person's conversations, so unlike a first
            // create it is never purged at once. While its grant is live it
            // is finished; otherwise it goes back to `failed` with the end
            // the grant had (and that end's retention, D5), as it was.
            (InstanceState::Creating, Some(PendingOp::Retry)) => {
                // The requester's end, or the agent switched to `shared`
                // while the retry ran (recorded on the creating copy, D-01):
                // either way the retry is not finished, the copy goes back
                // to `failed` with that end and its retention.
                let abandon =
                    requester_end.or(rec.ended.filter(|e| e.reason == EndReason::IsolationShared));
                let grant = if let Some(e) = abandon {
                    Ok(GrantLiveness::Revoked { at: e.at })
                } else {
                    self.host.grant(&rec.grant_id)
                };
                match grant {
                    Err(GrantUnknown) => {
                        unknown.push(id);
                        return Ok(false);
                    }
                    Ok(g) if g.live_at(now) && abandon.is_none() => {
                        if rotation_pending {
                            return Ok(false);
                        }
                        match self.run_create(rec).await {
                            Ok(_)
                            | Err(
                                InstanceError::CreateFailed { .. } | InstanceError::DiskLow { .. },
                            ) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(g) => {
                        let pending = self
                            .runtime
                            .remove_token(&runtime_record(&rec))
                            .await
                            .is_err();
                        let ended = rec.ended.unwrap_or(match g {
                            GrantLiveness::Revoked { at } => Ended {
                                reason: EndReason::Revoked,
                                at,
                            },
                            GrantLiveness::Live {
                                expires_at: Some(at),
                            } => Ended {
                                reason: EndReason::Expired,
                                at,
                            },
                            _ => Ended {
                                reason: EndReason::Expired,
                                at: now,
                            },
                        });
                        let keep = rec.keep_until.or(self.keep_until_for(ended, now));
                        let f = failure(
                            FailureCode::RuntimeWriteFailed,
                            json!({ "detail_code": "retry_interrupted" }),
                        );
                        self.commit(&mut rec, "retry_reverted", |r| {
                            r.state = InstanceState::Failed;
                            r.token_pending |= pending;
                            r.failed = Some(f);
                            r.ended = Some(ended);
                            r.keep_until = keep;
                            r.op = None;
                        })?;
                        // An unpaired or declined requester's copy at rest is
                        // purged now, not one sweep later (D-04).
                        self.settle(ops, &id, now).await?;
                    }
                }
                self.cleared(&id)
            }
            (InstanceState::Creating, _) => {
                // An unpaired or declined requester, or an agent switched to
                // `shared`: the create is abandoned.
                let abandon =
                    requester_end.or(rec.ended.filter(|e| e.reason == EndReason::IsolationShared));
                let grant = match abandon {
                    Some(e) => Ok(GrantLiveness::Revoked { at: e.at }),
                    None => self.host.grant(&rec.grant_id),
                };
                match grant {
                    Err(GrantUnknown) => {
                        unknown.push(id);
                        return Ok(false);
                    }
                    // Nothing is created while the requester's key rotation
                    // is pending: the create waits for the confirm or the
                    // decline.
                    Ok(g) if g.live_at(now) && rotation_pending => return Ok(false),
                    Ok(g) if g.live_at(now) => match self.run_create(rec).await {
                        Ok(_)
                        | Err(InstanceError::CreateFailed { .. } | InstanceError::DiskLow { .. }) =>
                            {}
                        Err(e) => return Err(e),
                    },
                    Ok(GrantLiveness::Missing) => {
                        // A lookup that may be wrong: failed, kept with the
                        // expiry retention, never purged at once.
                        let pending = self
                            .runtime
                            .remove_token(&runtime_record(&rec))
                            .await
                            .is_err();
                        let ended = Ended {
                            reason: EndReason::Expired,
                            at: now,
                        };
                        let keep = self.keep_until_for(ended, now);
                        let f = failure(
                            FailureCode::RuntimeWriteFailed,
                            json!({ "detail_code": "abandoned" }),
                        );
                        self.commit(&mut rec, "create_abandoned", |r| {
                            r.state = InstanceState::Failed;
                            r.token_pending |= pending;
                            r.failed = Some(f);
                            r.ended = Some(ended);
                            r.keep_until = keep;
                            r.op = None;
                        })?;
                    }
                    Ok(_) => {
                        // Remove whatever the record names, mark it failed,
                        // then purge.
                        let _ = self.runtime.purge(&runtime_record(&rec)).await;
                        let f = failure(
                            FailureCode::RuntimeWriteFailed,
                            json!({ "detail_code": "abandoned" }),
                        );
                        self.commit(&mut rec, "create_abandoned", |r| {
                            r.state = InstanceState::Failed;
                            r.failed = Some(f);
                            r.op = None;
                        })?;
                        let ended = abandon.unwrap_or(Ended {
                            reason: EndReason::Revoked,
                            at: now,
                        });
                        self.purge_now(ops, rec, ended, None, now).await?;
                    }
                }
                self.cleared(&id)
            }
            (InstanceState::Purging, op) => {
                if let Some(PendingOp::Purge { recreate: Some(r) }) = &op
                    && requester_end.is_none()
                {
                    // A purge followed by a fresh copy: its destructive steps
                    // run now; only the follow-up copy (and the tombstone
                    // with it) waits while the requester's key rotation is
                    // pending, or while its grant can't be read.
                    if rotation_pending || self.host.grant(&r.grant_id).is_err() {
                        self.purge_runtime_locked(&rec).await?;
                    }
                    if self.host.grant(&r.grant_id).is_err() {
                        unknown.push(id);
                        return Ok(false);
                    }
                    if rotation_pending {
                        return Ok(false);
                    }
                }
                if let Some(next) = self.finish_purge_locked(&rec, now).await? {
                    match self.run_create(next).await {
                        Ok(_)
                        | Err(InstanceError::CreateFailed { .. } | InstanceError::DiskLow { .. }) =>
                            {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(true)
            }
            (InstanceState::Retained, Some(PendingOp::Reattach { grant_id, payer })) => {
                // A reattach is reverted while the requester's key rotation
                // is pending; the confirm or the decline decides.
                // As `create_or_reattach`: a copy switched to `shared`, or
                // past its own date, is never reattached.
                let unfit = rec
                    .ended
                    .is_some_and(|e| e.reason == EndReason::IsolationShared)
                    || rec.keep_until.is_some_and(|k| k <= now);
                let live = if requester_end.is_some() || rotation_pending || unfit {
                    Ok(false)
                } else {
                    self.host.grant(&grant_id).map(|g| g.live_at(now))
                };
                match live {
                    Err(GrantUnknown) => {
                        unknown.push(id);
                        return Ok(false);
                    }
                    Ok(true) => {
                        self.finish_reattach(rec, &grant_id, payer).await?;
                    }
                    Ok(false) => {
                        let pending = self
                            .runtime
                            .remove_token(&runtime_record(&rec))
                            .await
                            .is_err();
                        self.commit(&mut rec, "reattach_reverted", |r| {
                            r.op = None;
                            r.token_pending |= pending;
                        })?;
                        self.settle(ops, &id, now).await?;
                    }
                }
                self.cleared(&id)
            }
            (InstanceState::Held, Some(PendingOp::Confirm { .. })) => {
                self.undo_confirm(rec).await?;
                self.settle(ops, &id, now).await?;
                self.cleared(&id)
            }
            (InstanceState::Retained | InstanceState::Held | InstanceState::Failed, None)
                if rec.ended.is_some_and(|e| e.reason.purges_at_once()) =>
            {
                self.settle(ops, &id, now).await?;
                Ok(true)
            }
            (InstanceState::Suspended, _) => {
                let mut acted = false;
                if rec.op.is_some() || rec.token_pending {
                    rec = self.drop_token(rec).await?;
                    acted = !rec.token_pending;
                }
                if !rec.token_pending && self.open_tasks(&rec) == 0 {
                    self.drained(ops, &id, now).await?;
                    acted = true;
                }
                Ok(acted)
            }
            (state, Some(_)) => {
                // A marker no step leaves on this state: clear it. A copy
                // that doesn't serve keeps no token the marked step may
                // have added.
                let pending = state != InstanceState::Ready
                    && self
                        .runtime
                        .remove_token(&runtime_record(&rec))
                        .await
                        .is_err();
                self.commit(&mut rec, "marker_cleared", |r| {
                    r.op = None;
                    r.token_pending |= pending;
                })?;
                self.cleared(&id)
            }
            _ => Ok(requester_end.is_some() || scrubbed),
        }
    }

    /// § 4.9 step 2 for one record: a ready copy whose grant expired or was
    /// revoked while the connector was down is suspended (retention counted
    /// from `expires_at`); a failed copy whose grant ended gets its
    /// `keep_until`. A grant the host doesn't know ([`GrantLiveness::Missing`])
    /// counts as an expiry now, with the expiry retention, never as a revoke
    /// that would purge at once; one whose state can't be read is left (and
    /// reported). **Exception:** with `retain_after_expiry_days = 0`, a
    /// missing grant's copy is purged once drained, as an expiry with 0
    /// days is: B chose no retention after a grant ends.
    async fn missed_end(
        &self,
        ops: &GrantOps<'_>,
        rec: InstanceRecord,
        now: Timestamp,
        unknown: &mut Vec<InstanceId>,
    ) -> Result<bool, InstanceError> {
        if !matches!(rec.state, InstanceState::Ready | InstanceState::Failed) {
            return Ok(false);
        }
        let ended = match self.host.grant(&rec.grant_id) {
            Err(GrantUnknown) => {
                if !unknown.contains(&rec.instance_id) {
                    unknown.push(rec.instance_id.clone());
                }
                return Ok(false);
            }
            Ok(GrantLiveness::Live { expires_at: None }) => return Ok(false),
            Ok(GrantLiveness::Live {
                expires_at: Some(t),
            }) if t > now => return Ok(false),
            Ok(GrantLiveness::Live {
                expires_at: Some(t),
            }) => Ended {
                reason: EndReason::Expired,
                at: t,
            },
            Ok(GrantLiveness::Revoked { at }) => Ended {
                reason: EndReason::Revoked,
                at,
            },
            Ok(GrantLiveness::Missing) => Ended {
                reason: EndReason::Expired,
                at: now,
            },
        };
        let id = rec.instance_id.clone();
        match rec.state {
            InstanceState::Ready => {
                self.suspend(ops, &id, ended, now).await?;
                self.settle(ops, &id, now).await?;
                Ok(true)
            }
            InstanceState::Failed if rec.keep_until.is_none() => {
                self.suspend(ops, &id, ended, now).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// § 4.9 step 4: runtime objects and directories named `rh-req-*` that
    /// no live record names. Runtime objects are removed; directories are
    /// moved to the quarantine and deleted only after
    /// `retain_after_expiry_days`. Names that aren't instance IDs are never
    /// touched.
    #[allow(clippy::too_many_lines)] // the sweep's steps, in the order they run
    async fn sweep_orphans(&self, now: Timestamp, report: &mut SweepReport) {
        let recorded = |id: &InstanceId| -> bool {
            matches!(self.store.instance(id), Ok(Some(r)) if r.state != InstanceState::Purged)
                // A store error: act on nothing.
                || self.store.instance(id).is_err()
        };
        // The connector's records ever held this ID (a row in any state, a
        // tombstone included). Only then is a leftover named for it the
        // connector's to remove: a name and a shape prove nothing, and a
        // store error claims nothing (B5I-01).
        let held = |id: &InstanceId| -> bool { matches!(self.store.instance(id), Ok(Some(_))) };
        match self.runtime.list_namespace().await {
            Ok(entries) => {
                for e in entries {
                    if recorded(&e.instance_id) {
                        continue;
                    }
                    if !held(&e.instance_id) {
                        report.orphans_unknown.push(e.instance_id);
                        continue;
                    }
                    match self.runtime.remove_orphan(&e.instance_id).await {
                        Ok(()) => report.orphans_removed.push(e.instance_id),
                        Err(err) => report.errors.push(format!("{}: {err}", e.instance_id)),
                    }
                }
            }
            Err(e) => report.errors.push(format!("list_namespace: {e}")),
        }
        let delete_after = now.plus_seconds(self.settings.after_expiry_s());
        match self.ns.instance_dirs() {
            Ok(dirs) => {
                for (id, _) in dirs {
                    if recorded(&id) {
                        continue;
                    }
                    if !held(&id) {
                        if !report.orphans_unknown.contains(&id) {
                            report.orphans_unknown.push(id);
                        }
                        continue;
                    }
                    // Recorded before the move: only a directory the records
                    // say the connector quarantined is ever deleted from it.
                    let entry = now.unix_millis().to_string();
                    if let Err(e) = self.store.record_quarantine(&entry, &id, now) {
                        report.errors.push(format!("{id}: quarantine record: {e}"));
                        continue;
                    }
                    match self.ns.quarantine(&id, now) {
                        Ok(path) => {
                            self.events
                                .emit(InstanceEvent::OrphanFound { path, delete_after });
                            report.orphans_quarantined.push(id);
                        }
                        Err(e) => report.errors.push(format!("{id}: {e}")),
                    }
                }
            }
            Err(e) => report.errors.push(format!("instance dirs: {e}")),
        }
        match self.ns.quarantined() {
            Ok(qs) => {
                for q in qs {
                    let Some(name) = q
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_owned)
                    else {
                        continue;
                    };
                    let recorded_ids = match self.store.quarantine_records(&name) {
                        Ok(r) => r,
                        Err(e) => {
                            report.errors.push(format!("quarantine {name}: {e}"));
                            continue;
                        }
                    };
                    // A folder no record names was not made by this
                    // connector (a person, or a build from before the
                    // records): left alone and reported by name only.
                    if recorded_ids.is_empty() {
                        report.quarantine_unknown.push(name);
                        continue;
                    }
                    if q.at.plus_seconds(self.settings.after_expiry_s()) > now {
                        continue;
                    }
                    let mut all = true;
                    for id in recorded_ids {
                        // The records must also have held the ID itself.
                        if !held(&id) {
                            all = false;
                            continue;
                        }
                        match self.ns.remove_quarantined_entry(&q, &id) {
                            Ok(_folder_gone) => {
                                report
                                    .quarantine_entries_deleted
                                    .push(q.path.join(id.as_str()));
                                if let Err(e) = self.store.forget_quarantine(&name, &id) {
                                    report.errors.push(format!("quarantine {name}: {e}"));
                                }
                            }
                            Err(e) => {
                                all = false;
                                report.errors.push(format!("{}: {e}", q.path.display()));
                            }
                        }
                    }
                    // The folder is reported only when it is actually gone
                    // (a stray file keeps it; its entries are reported
                    // above).
                    if all && !q.path.exists() {
                        report.quarantine_deleted.push(q.path);
                    }
                }
            }
            Err(e) => report.errors.push(format!("quarantine: {e}")),
        }
    }
}
