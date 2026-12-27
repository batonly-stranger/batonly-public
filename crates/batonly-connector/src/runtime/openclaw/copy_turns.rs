//! The adapter of one per-requester copy on OpenClaw (12c PR 6a2 B3b,
//! instances.md § 3.1, § 4.6): a requester's turns run in **that requester's
//! own copy** (its agent `rh-req-*`, its peer and task token, its session
//! `agent:<id>:a2a:default:direct:<id>:<context>`) and nowhere else.
//!
//! Modelled on [`super::slot_turns::SlotTurns`]: the shared
//! [`OpenClawAdapter`]'s send, poll, stop and follow helpers are used with the
//! copy's agent, peer and token. What differs is the gate on a result:
//!
//! - **The runtime's own flag, before a submit and before every result**
//!   ([`OpenClawInstances::may_serve`]): a copy the runtime does not hold, one
//!   a live check suspended or a sync failed, or a runtime whose whole sync
//!   failed serves nothing. The store's state is the commit gate's business
//!   (B1b); this is the runtime's: for up to one tick (60 s) after a suspend
//!   the store still says `ready`, and only this flag knows.
//! - **`check_session` before each result** ([`OpenClawInstances::check_session`]),
//!   not once per copy or per session. A result (an A2A task in a final state
//!   that carries content, or a followed turn's reply) is held (the task
//!   reports `working`) until `check_session` has said yes for its session;
//!   "not yet" is held for at most [`CopyShared::hold_for`] (60 s) counted
//!   from the first held read of that result, and never past the task's own
//!   life; past it, and on any mismatch, the turn is stopped and the task
//!   fails without the result. Nothing is delivered unchecked.
//! - **A handle that is not this copy's is `NotFound`**; a submission that
//!   names another agent, another copy's context, or Mode 3 is `Unsupported`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::types::Mode;

use super::instances::{OpenClawInstances, instance_session_key, parse_instance_session_key};
use super::{FirstRead, Lane, OpenClawAdapter};
use crate::daemon::{ContextOwner, ServingProbe};
use crate::instances::InstanceId;
use crate::runtime::{
    AdapterCapabilities, AdapterError, CancelOutcome, FileLimits, LiveCheck, Readiness,
    RuntimeAdapter, RuntimeFailure, RuntimeHandle, RuntimeInfo, RuntimeState, RuntimeSubmission,
    RuntimeUpdate, SessionRecovery,
};

/// How long a result waits for `check_session` to say yes (D28): a copy's
/// session is not known to the gateway the moment its turn ends, so "not
/// yet" is read again, but never for long.
pub const HOLD_FOR: Duration = Duration::from_secs(60);

/// What every copy's adapter shares: the serving probe, the context lookup
/// and the bookkeeping of the results being held. One per router.
pub struct CopyShared {
    probe: Mutex<Option<ServingProbe>>,
    contexts: Mutex<Option<ContextOwner>>,
    hold_for: Duration,
    /// Runtime task ID (or followed turn's) -> when its result was first
    /// held: the bound runs from there, not from each poll. Dropped when the
    /// result is delivered or refused, or the task ends.
    holds: Mutex<HashMap<String, tokio::time::Instant>>,
    /// Runtime task ID -> whether the A-facing task is still live (from the
    /// submission): a result of a task that ended is not held on, it is
    /// refused at once.
    lives: Mutex<HashMap<String, LiveCheck>>,
    /// Runtime task IDs whose live check said no once at the last prune
    /// (D-02): forgotten only when it says no again, so one passing store
    /// error does not drop another task's hold and restart its bound.
    suspect: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for CopyShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopyShared")
            .field("hold_for", &self.hold_for)
            .finish_non_exhaustive()
    }
}

impl CopyShared {
    /// With the hold bound.
    #[must_use]
    pub fn new(hold_for: Duration) -> Self {
        Self {
            probe: Mutex::new(None),
            contexts: Mutex::new(None),
            hold_for,
            holds: Mutex::new(HashMap::new()),
            lives: Mutex::new(HashMap::new()),
            suspect: Mutex::new(HashSet::new()),
        }
    }

    /// The check each result passes first ([`crate::daemon::CopyRouter::set_probe`]).
    pub fn set_probe(&self, probe: ServingProbe) {
        *lock(&self.probe) = Some(probe);
    }

    /// Which copy minted a context ([`crate::daemon::CopyRouter::set_contexts`]).
    pub fn set_contexts(&self, contexts: ContextOwner) {
        *lock(&self.contexts) = Some(contexts);
    }

    /// The copy that minted `context`; no lookup set is an error (fail
    /// closed).
    fn owner_of(&self, context: &str) -> Result<Option<InstanceId>, String> {
        let f = lock(&self.contexts).clone();
        match f {
            Some(f) => f(context),
            None => Err("no context lookup is set".to_owned()),
        }
    }

    /// Whether the store says copy `id` may serve (`None` probe: no, fail
    /// closed).
    fn probe(&self, id: &InstanceId) -> bool {
        lock(&self.probe).as_ref().is_some_and(|p| p(id))
    }

    /// How many results are being held now (tests).
    #[must_use]
    pub fn held(&self) -> usize {
        lock(&self.holds).len()
    }

    /// Drop what is kept for submitted tasks that are no longer live
    /// (R844-05): a task that ended some other way than a final status (poll
    /// errors, a route that refused before this adapter) would keep its
    /// entries for the life of the process, and a hold start left over would
    /// make a later result of the same task refuse at once. Only tasks with a
    /// live entry (those [`CopyTurns::submit`] sent) are covered: a file
    /// turn's or a followed turn's hold has none, and is dropped by its own
    /// gate when it is delivered or refused (D-04). A task is forgotten on
    /// its second "not live" in a row (D-02): the check may read the store,
    /// and one passing error must not restart another task's bound.
    fn prune(&self) {
        let not_live: HashSet<String> = lock(&self.lives)
            .iter()
            .filter(|(_, l)| !l.is_live())
            .map(|(k, _)| k.clone())
            .collect();
        let dead: Vec<String> = {
            let mut suspect = lock(&self.suspect);
            let dead = not_live.intersection(&suspect).cloned().collect();
            *suspect = not_live;
            dead
        };
        for k in dead {
            self.forget(&k);
        }
    }

    /// Forget what is kept for the runtime task `task_id`.
    fn forget(&self, task_id: &str) {
        lock(&self.holds).remove(task_id);
        lock(&self.lives).remove(task_id);
        lock(&self.suspect).remove(task_id);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One copy's turns. Cheap to build: the router makes one per call.
pub struct CopyTurns {
    adapter: Arc<OpenClawAdapter>,
    copies: Arc<OpenClawInstances>,
    id: InstanceId,
    shared: Arc<CopyShared>,
}

impl std::fmt::Debug for CopyTurns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopyTurns")
            .field("copy", &self.id)
            .finish_non_exhaustive()
    }
}

fn unavailable(why: &str) -> AdapterError {
    AdapterError::Unavailable(why.to_owned())
}

impl CopyTurns {
    /// The turns of copy `id`.
    #[must_use]
    pub fn new(
        adapter: Arc<OpenClawAdapter>,
        copies: Arc<OpenClawInstances>,
        id: InstanceId,
        shared: Arc<CopyShared>,
    ) -> Self {
        Self {
            adapter,
            copies,
            id,
            shared,
        }
    }

    /// Whether this copy may serve now, by the runtime's own flag and the
    /// store's probe: held by the runtime, not failed, the whole sync good.
    /// Read before a submit, before every result, again once a result's
    /// check has passed (B3A-05, B2-06), and at each poll of a file turn
    /// (D-01).
    pub(super) fn servable(&self) -> Result<(), AdapterError> {
        if !self.copies.may_serve(&self.id) {
            return Err(unavailable(
                "the requester's copy is not served by the runtime (suspended, failed or not taken in)",
            ));
        }
        if !self.shared.probe(&self.id) {
            return Err(unavailable("the requester's copy is not serving"));
        }
        Ok(())
    }

    /// [`Self::servable`] and the copy's skill files still the approved set
    /// (instances.md § 2.4: checked before every turn and every result). A
    /// change fails this copy alone, not the runtime
    /// ([`OpenClawInstances::check_skills`]).
    pub(super) async fn intact(&self) -> Result<(), AdapterError> {
        self.servable()?;
        self.copies
            .check_skills(&self.id)
            .await
            .map_err(|_| unavailable("the requester's copy was changed outside"))
    }

    /// `handle` must be one of this copy's turns: its session key is this
    /// copy's own, in the handle's own context.
    fn own(&self, handle: &RuntimeHandle) -> Result<(), AdapterError> {
        let ok = handle
            .session_key
            .as_deref()
            .and_then(parse_instance_session_key)
            .is_some_and(|(id, ctx)| id == self.id && ctx == handle.context_id);
        if ok {
            Ok(())
        } else {
            Err(AdapterError::NotFound)
        }
    }

    /// The copy's task token, read from OpenClaw's config (the connector
    /// keeps none, § 10.2), off the async threads.
    async fn token(&self) -> Result<String, AdapterError> {
        let (copies, id) = (Arc::clone(&self.copies), self.id.clone());
        tokio::task::spawn_blocking(move || copies.task_token(&id))
            .await
            .ok()
            .flatten()
            .ok_or_else(|| unavailable("the requester's copy has no task token"))
    }

    /// The gate on one result of `handle`'s session: `check_session`, read
    /// for this result (never cached), held for at most the bound counted
    /// from the first held read, and never past the task's own life. A
    /// result of a copy the runtime stopped serving is refused whatever the
    /// session says.
    pub(super) async fn gate(&self, handle: &RuntimeHandle) -> FirstRead {
        let refuse = |why: String| {
            self.shared.forget(&handle.task_id);
            FirstRead::Refused(why)
        };
        let Some(key) = handle.session_key.as_deref() else {
            return refuse("the handle names no session".to_owned());
        };
        if let Err(e) = self.servable() {
            return refuse(e.to_string());
        }
        // A task that ended while its result was held: no more waiting.
        let live = lock(&self.shared.lives)
            .get(&handle.task_id)
            .is_none_or(LiveCheck::is_live);
        if !live {
            return refuse("the task ended before its result was checked".to_owned());
        }
        // Whatever is kept for tasks that ended without a final status, a
        // cancel or a refusal (R844-05).
        self.shared.prune();
        // Reads of different sessions queue on the live-check lock (#722),
        // so no result passes while another's check is still running.
        let _one = self.adapter.live_lock.lock().await;
        match self.copies.check_session(&self.id, key).await {
            Ok(true) => {
                lock(&self.shared.holds).remove(&handle.task_id);
                FirstRead::Confirmed
            }
            Ok(false) => {
                let since = *lock(&self.shared.holds)
                    .entry(handle.task_id.clone())
                    .or_insert_with(tokio::time::Instant::now);
                if since.elapsed() >= self.shared.hold_for {
                    refuse(format!(
                        "no read of the session's tools and provider within {:.1} s",
                        self.shared.hold_for.as_secs_f64()
                    ))
                } else {
                    FirstRead::Hold
                }
            }
            // A mismatch (field names only), or a check that could not run:
            // refused at once, never delivered unchecked.
            Err(e) => refuse(e.to_string()),
        }
    }

    /// A refused result: the turn is stopped (it may still be spending) and
    /// the task fails without it, naming only that the copy's check refused.
    async fn refused(&self, handle: &RuntimeHandle, why: &str) -> RuntimeUpdate {
        let stopped = matches!(
            self.adapter.stop_turn_of(self.id.as_str(), handle).await,
            Ok(o) if o.runtime_stopped
        );
        self.shared.forget(&handle.task_id);
        self.adapter.backoff.forget(&handle.task_id);
        batonly_core::elog!(
            "batonly-connector: warning: copy {} task {}: {}; its turn is {} and the task fails without its result",
            self.id,
            handle.task_id,
            batonly_core::log::untrusted(why),
            if stopped {
                "stopped"
            } else {
                "not seen to stop"
            }
        );
        RuntimeUpdate::state(RuntimeState::Failed(RuntimeFailure::Refused {
            runtime_may_continue: !stopped,
        }))
    }

    /// Whether `update` carries something that reaches A: a result, a
    /// question, a failure's message or artifacts.
    fn carries_content(update: &RuntimeUpdate) -> bool {
        matches!(
            update.state,
            RuntimeState::Completed | RuntimeState::InputRequired
        ) || update.message.is_some()
            || !update.artifacts.is_empty()
    }
}

#[async_trait]
impl RuntimeAdapter for CopyTurns {
    fn info(&self) -> RuntimeInfo {
        self.adapter.info()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.adapter.capabilities()
    }

    async fn readiness(&self) -> Readiness {
        self.adapter.readiness().await
    }

    fn one_turn_per_context(&self) -> bool {
        true
    }

    fn session_key(&self, submission: &RuntimeSubmission) -> Option<String> {
        Some(instance_session_key(
            &self.id,
            &submission.runtime_context_id,
        ))
    }

    async fn submit(&self, submission: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        // Fail closed: this adapter serves one copy's Modes 1 and 2 turns.
        if !matches!(submission.mode, Mode::BHosts | Mode::APaysTokens) {
            return Err(AdapterError::Unsupported("a Mode 3 task in a copy"));
        }
        if submission.agent_id != self.id.as_str() {
            return Err(AdapterError::Unsupported(
                "a submission for another agent than this copy",
            ));
        }
        // The context must be one this copy minted: another copy's context
        // (or none a copy minted) is never sent here.
        match self.shared.owner_of(&submission.runtime_context_id) {
            Ok(Some(owner)) if owner == self.id => {}
            Ok(_) => {
                return Err(AdapterError::Unsupported(
                    "a runtime context this copy did not mint",
                ));
            }
            Err(e) => {
                return Err(AdapterError::Unavailable(format!(
                    "the context's copy can't be looked up: {e}"
                )));
            }
        }
        self.intact().await?;
        let a = &self.adapter;
        let (mut message, file_turns) =
            OpenClawAdapter::wire_message(&submission, a.file_turns_for(submission.mode))?;
        let token = self.token().await?;
        let still_live = submission.still_live.clone();
        let handle = a
            .send_turn(
                (self.id.as_str(), self.id.as_str(), &token),
                submission,
                &mut message,
                &file_turns,
                &Lane::Copy(self),
            )
            .await?;
        // The task's own life, for a result held at the end of it.
        lock(&self.shared.lives).insert(handle.task_id.clone(), still_live);
        Ok(handle)
    }

    async fn status(&self, handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        self.own(handle)?;
        // The runtime's own flag first: a suspended copy's turn is stopped
        // at once and its task fails truthfully (R844-02), not left to
        // poll errors until the tick fails the copy.
        if let Err(e) = self.intact().await {
            return Ok(self.refused(handle, &e.to_string()).await);
        }
        let a = &self.adapter;
        // OC-06: a refused live check (the copies are part of it) stops the
        // turn; its result is not read.
        if a.live_refusal().await {
            let update = a.stop_refused_of(self.id.as_str(), handle).await;
            self.shared.forget(&handle.task_id);
            return Ok(update);
        }
        let followed = handle.task_id.starts_with(super::FOLLOW_PREFIX);
        let update = if followed {
            a.read_followed(handle).await
        } else {
            let token = self.token().await?;
            a.read_task(handle, self.id.as_str(), &token).await
        };
        let update = match update {
            Ok(u) => u,
            Err(e) => {
                if e == AdapterError::NotFound {
                    self.shared.forget(&handle.task_id);
                }
                return Err(e);
            }
        };
        if Self::carries_content(&update) {
            // Before this result: `check_session` for its session, then the
            // runtime's flag once more (the hold can last a minute).
            match self.gate(handle).await {
                FirstRead::Confirmed => {
                    if let Err(e) = self.intact().await {
                        return Ok(self.refused(handle, &e.to_string()).await);
                    }
                }
                FirstRead::Hold => return Ok(RuntimeUpdate::state(RuntimeState::Working)),
                FirstRead::Refused(why) => return Ok(self.refused(handle, &why).await),
            }
        }
        let backoff = if followed {
            &a.follow_backoff
        } else {
            &a.backoff
        };
        a.mark_seen(backoff, handle, update.state);
        if update.state.is_final() {
            self.shared.forget(&handle.task_id);
        }
        Ok(update)
    }

    async fn cancel(&self, handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        self.own(handle)?;
        let out = self.adapter.stop_turn_of(self.id.as_str(), handle).await;
        // The task ended: nothing of it is held any more.
        self.shared.forget(&handle.task_id);
        out
    }

    async fn follow_session(&self, session_key: &str) -> Result<SessionRecovery, AdapterError> {
        // A key that is not this copy's is never followed here.
        let Some((id, context)) = parse_instance_session_key(session_key) else {
            return Ok(SessionRecovery::Unknown);
        };
        if id != self.id {
            return Ok(SessionRecovery::Unknown);
        }
        self.servable()?;
        self.adapter.follow_in(session_key, context).await
    }

    async fn context_idle(
        &self,
        session_key: Option<&str>,
        handle: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        let key = session_key.or_else(|| handle.and_then(|h| h.session_key.as_deref()))?;
        let (id, _) = parse_instance_session_key(key)?;
        if id != self.id {
            return None;
        }
        super::idle_in_history(&self.adapter.control.chat_history(key, 1).await)
    }

    fn file_limits(&self) -> Option<FileLimits> {
        self.adapter.file_limits()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// D-02 (#425 B5c): one "not live" (a store error passing by) keeps
    /// another task's hold and its bound; a second one in a row drops it,
    /// and a "live" in between clears the first.
    #[test]
    fn prune_drops_a_task_only_on_its_second_not_live_in_a_row() {
        let shared = CopyShared::new(HOLD_FOR);
        // Answers, in order: no, yes, no, no.
        let calls = Arc::new(AtomicU32::new(0));
        let c = Arc::clone(&calls);
        let answers = [false, true, false, false];
        lock(&shared.lives).insert(
            "t1".to_owned(),
            LiveCheck::new(move || answers[c.fetch_add(1, Ordering::SeqCst) as usize]),
        );
        let start = tokio::time::Instant::now();
        lock(&shared.holds).insert("t1".to_owned(), start);
        // A task that is always live is never touched.
        lock(&shared.lives).insert("t2".to_owned(), LiveCheck::default());
        lock(&shared.holds).insert("t2".to_owned(), start);

        shared.prune(); // no: suspect, kept
        assert_eq!(lock(&shared.holds).get("t1"), Some(&start));
        shared.prune(); // yes: cleared
        shared.prune(); // no: suspect again, kept
        assert_eq!(
            lock(&shared.holds).get("t1"),
            Some(&start),
            "the bound is not restarted"
        );
        shared.prune(); // no again: dropped
        assert!(!lock(&shared.holds).contains_key("t1"));
        assert!(!lock(&shared.lives).contains_key("t1"));
        assert!(lock(&shared.suspect).is_empty());
        assert_eq!(shared.held(), 1, "t2 kept");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }
}
