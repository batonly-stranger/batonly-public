//! The adapter of one per-requester copy on Hermes (12c PR 6a2 B4,
//! instances.md § 3.2, § 4.6): a requester's turns run in **that requester's
//! own copy** (its home, its gateway, its task token) and nowhere else.
//!
//! The gateway is not the adapter's: the router started the task's turn
//! ([`HermesCopyRouter`](super::router::HermesCopyRouter)) and kept the
//! gateway the pool handed back for that task ([`CopyLink::turn`]). The
//! adapter uses **that handle only**, and only while it is still the copy's
//! current gateway ([`CopyLink::current`]): after a stop and a new start the
//! old handle's turn is lost, never sent to the new gateway.
//!
//! What a result passes before it reaches the orchestrator (G2; Hermes has no
//! `check_session` analogue, its proxy refuses any model call that offers a
//! tool, so no tool call can precede a result):
//!
//! - [`CopyLink::servable`], before a submit, before **every** status and
//!   again after it, and before **each** update of a stream: the connector
//!   is not shutting down, nothing marks the copy as failed, the store's
//!   probe says the copy serves, and its `SOUL.md` is still what was written;
//! - the gateway of the turn is still the copy's current one.
//!
//! A status that fails either check stops the turn and fails the task
//! without a result. The store's own state is the commit gate's business
//! (B1b); these are the runtime-side early exits.
//!
//! **A turn lost to a replaced gateway ends `runtime_unavailable`** (a
//! refusal: the turn is stopped and the task fails without a result), not
//! `interrupted` with a fresh conversation as plan 3.3 item 5 says (decided
//! in B4a, R848-09). A copy's gateway changes under an open task only by a
//! lifecycle step (suspend, token change, purge) or a crash; nothing of the
//! task resumes and the task is resubmittable. The core gives a requester a
//! fresh conversation (`lost_turn_blocks_context`) only for a task it ends
//! `interrupted`, not for a refusal (R848-10): after a refusal the next task
//! continues in the same conversation, on the copy's new gateway and its own
//! home. The restart introspection path ([`RuntimeAdapter::lookup`] and the
//! follow calls) keeps the `interrupted` rule.
//!
//! **A handle that is not this copy's is `NotFound`**: the table of started
//! turns is keyed by (copy, runtime task), so another copy's handle never
//! finds an entry here. A submission naming another agent, a context another
//! copy minted, or Mode 3 is `Unsupported`.
//!
//! **The handle's context is the copy's runtime context.** Hermes rotates its
//! own conversation (`<context>-r<id>`) after its turn cap; the handle the
//! orchestrator keeps names the context the copy minted, so the daemon
//! still routes it to this copy. The real handle stays here, per task.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use batonly_core::types::{DeviceId, Mode, Timestamp};
use tokio::sync::mpsc;

use super::pool::InstanceGateway;
use super::{HermesInstances, SoulCheck};
use crate::daemon::{ContextOwner, ServingProbe};
use crate::instances::InstanceId;
use crate::runtime::{
    AdapterCapabilities, AdapterError, CancelOutcome, FileLimits, Readiness, RuntimeAdapter,
    RuntimeFailure, RuntimeHandle, RuntimeInfo, RuntimeState, RuntimeSubmission, RuntimeUpdate,
    SessionRecovery, TaskPresence,
};

/// How many updates a copy's stream holds between the gateway and the
/// orchestrator: few, so a copy that stops serving has little in flight.
const PUMP_BUFFER: usize = 4;

/// What the copies' adapters and the shared front say of the runtime itself.
#[derive(Debug, Clone)]
pub struct CopyFacts {
    /// Runtime kind and version.
    pub info: RuntimeInfo,
    /// What the Hermes adapter supports.
    pub capabilities: AdapterCapabilities,
    /// The files it takes, for the card.
    pub file_limits: Option<FileLimits>,
    /// When the copies' runtime came up.
    pub since: Timestamp,
}

/// How an adapter reaches a gateway: `Some(device)` for a submission (the
/// requester's task token is set for it), `None` for a call that sends no
/// message.
pub type GatewayOpener = Arc<
    dyn Fn(&InstanceGateway, Option<&DeviceId>) -> Result<Arc<dyn RuntimeAdapter>, String>
        + Send
        + Sync,
>;

/// The real gateways' adapters ([`InstanceGateway::adapter_for`]).
#[must_use]
pub fn real_opener() -> GatewayOpener {
    Arc::new(|gw, device| match device {
        Some(d) => gw
            .adapter_for(d)
            .map(|a| Arc::new(a) as Arc<dyn RuntimeAdapter>),
        None => gw
            .adapter()
            .map(|a| Arc::new(a.clone()) as Arc<dyn RuntimeAdapter>)
            .ok_or_else(|| "no gateway process".to_owned()),
    })
}

/// Why the runtime stopped serving a copy by itself, until the manager has
/// recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyFault {
    /// Its `SOUL.md` is not what the connector wrote.
    SoulChanged,
    /// Its `SOUL.md` could not be read (an I/O error, not a difference).
    SoulUnreadable,
    /// Its gateway would not start (the starts tried, what failed last).
    GatewayStart(u32, String),
}

/// A task's started turn: the copy and the gateway the pool handed back.
#[derive(Clone)]
pub struct Turn {
    /// The copy the turn runs in.
    pub instance: InstanceId,
    /// The gateway the pool handed back for the task.
    pub gw: InstanceGateway,
}

/// A turn a copy's adapter sent: where it runs and the handle the gateway
/// knows it by.
#[derive(Clone)]
struct Bound {
    a_task: String,
    /// The copy's runtime context the handle names (not Hermes's own, which
    /// may be a rotation of it).
    context: String,
    gw: InstanceGateway,
    adapter: Arc<dyn RuntimeAdapter>,
    real: RuntimeHandle,
}

/// What the router and its adapters share.
pub struct CopyLink {
    copies: Arc<HermesInstances>,
    /// What the runtime says of itself.
    pub facts: CopyFacts,
    opener: GatewayOpener,
    probe: Mutex<Option<ServingProbe>>,
    contexts: Mutex<Option<ContextOwner>>,
    /// A-facing task ID -> its started turn.
    turns: Mutex<HashMap<String, Turn>>,
    /// (copy, runtime task ID) -> the turn sent for it.
    bound: Mutex<HashMap<(InstanceId, String), Bound>>,
    faults: Mutex<BTreeMap<InstanceId, CopyFault>>,
    down: AtomicBool,
}

impl std::fmt::Debug for CopyLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CopyLink").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn unavailable(why: &str) -> AdapterError {
    AdapterError::Unavailable(why.to_owned())
}

impl CopyLink {
    /// The link over `copies`, reaching its gateways through `opener`.
    #[must_use]
    pub fn new(copies: Arc<HermesInstances>, facts: CopyFacts, opener: GatewayOpener) -> Self {
        Self {
            copies,
            facts,
            opener,
            probe: Mutex::new(None),
            contexts: Mutex::new(None),
            turns: Mutex::new(HashMap::new()),
            bound: Mutex::new(HashMap::new()),
            faults: Mutex::new(BTreeMap::new()),
            down: AtomicBool::new(false),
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

    /// Whether the connector is shutting down: nothing starts or serves.
    #[must_use]
    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::SeqCst)
    }

    /// The connector is shutting down.
    pub fn set_down(&self) {
        self.down.store(true, Ordering::SeqCst);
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

    /// The started turn of the task, if any.
    #[must_use]
    pub fn turn(&self, task_id: &str) -> Option<Turn> {
        lock(&self.turns).get(task_id).cloned()
    }

    /// The task's turn started in a copy, on the gateway the pool handed back.
    pub fn add_turn(&self, task_id: &str, turn: Turn) {
        lock(&self.turns).insert(task_id.to_owned(), turn);
    }

    /// The task's turn ended: what was kept for it is dropped, and the turn
    /// (if it had started) is returned.
    pub fn end_turn(&self, task_id: &str) -> Option<Turn> {
        lock(&self.bound).retain(|_, b| b.a_task != task_id);
        lock(&self.turns).remove(task_id)
    }

    /// Forget every turn (the connector stops).
    pub fn clear(&self) {
        lock(&self.turns).clear();
        lock(&self.bound).clear();
    }

    /// Why the runtime stopped serving copy `id`, if it did.
    #[must_use]
    pub fn fault(&self, id: &InstanceId) -> Option<CopyFault> {
        lock(&self.faults).get(id).cloned()
    }

    /// Every copy the runtime stopped serving, with why.
    #[must_use]
    pub fn faults(&self) -> Vec<(InstanceId, CopyFault)> {
        lock(&self.faults)
            .iter()
            .map(|(i, f)| (i.clone(), f.clone()))
            .collect()
    }

    /// The runtime stopped serving copy `id` (the first cause is kept).
    pub fn set_fault(&self, id: &InstanceId, fault: CopyFault) {
        lock(&self.faults).entry(id.clone()).or_insert(fault);
    }

    /// The manager recorded the copy, or it is healthy again.
    pub fn clear_fault(&self, id: &InstanceId) {
        lock(&self.faults).remove(id);
    }

    /// Whether `gw` is still copy `id`'s gateway.
    ///
    /// # Errors
    ///
    /// It was stopped or replaced.
    pub fn current(&self, id: &InstanceId, gw: &InstanceGateway) -> Result<(), AdapterError> {
        if self.copies.gateway(id).is_some_and(|g| g.same(gw)) {
            Ok(())
        } else {
            Err(unavailable(
                "the copy's gateway was stopped or replaced; its turn is lost",
            ))
        }
    }

    /// Whether copy `id` may serve now: the connector is running, nothing
    /// marks the copy as failed, the store's probe says it serves (a missing
    /// probe is no), and its `SOUL.md` is still what the connector wrote (a
    /// change marks the copy for the manager). Read before a submit, before
    /// every result and again after it.
    ///
    /// # Errors
    ///
    /// It may not.
    pub fn servable(&self, id: &InstanceId) -> Result<(), AdapterError> {
        if self.is_down() {
            return Err(unavailable("the connector is shutting down"));
        }
        if let Some(f) = self.fault(id) {
            // The pool's phase is the authority for a failed gateway start:
            // the mark is only a copy of it, and goes the moment a `verify`
            // (B's retry) has cleared the phase. The other marks stay until
            // the manager has recorded the copy (`clear_fault`) or the
            // router's tick finds the cause gone.
            if matches!(f, CopyFault::GatewayStart(..)) && self.copies.start_failure(id).is_none() {
                self.clear_fault(id);
            } else {
                return Err(unavailable(
                    "the requester's copy is not served by the runtime",
                ));
            }
        }
        // The probe reads the store: cloned out of the lock first, so no
        // copy's check queues behind another's read.
        let probe = lock(&self.probe).clone();
        if !probe.as_ref().is_some_and(|p| p(id)) {
            return Err(unavailable("the requester's copy is not serving"));
        }
        // An I/O error is read once more before the copy is failed: one
        // passing transient error does not fail a copy (R852-06).
        let soul = match self.copies.soul_check(id) {
            SoulCheck::Unreadable => self.copies.soul_check(id),
            other => other,
        };
        match soul {
            SoulCheck::Intact => {}
            SoulCheck::Changed => {
                batonly_core::elog!(
                    "batonly-connector: copy {id}: its SOUL.md is not what the connector wrote (instance.skills_tampered); the copy is failed"
                );
                self.set_fault(id, CopyFault::SoulChanged);
                return Err(unavailable("the requester's copy was changed outside"));
            }
            SoulCheck::Unreadable => {
                batonly_core::elog!(
                    "batonly-connector: copy {id}: its SOUL.md could not be read; the copy is failed"
                );
                self.set_fault(id, CopyFault::SoulUnreadable);
                return Err(unavailable("the requester's copy could not be checked"));
            }
        }
        Ok(())
    }

    fn open(
        &self,
        gw: &InstanceGateway,
        device: Option<&DeviceId>,
    ) -> Result<Arc<dyn RuntimeAdapter>, AdapterError> {
        (self.opener)(gw, device).map_err(|e| {
            batonly_core::elog!(
                "batonly-connector: a copy's gateway adapter: {}",
                batonly_core::log::untrusted(&e)
            );
            unavailable("the requester's copy has no gateway adapter")
        })
    }
}

/// One copy's turns. Cheap to build: the router makes one per call.
pub struct HermesCopyAdapter {
    link: Arc<CopyLink>,
    id: InstanceId,
}

impl std::fmt::Debug for HermesCopyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesCopyAdapter")
            .field("copy", &self.id)
            .finish_non_exhaustive()
    }
}

impl HermesCopyAdapter {
    /// The turns of copy `id` over `link`.
    #[must_use]
    pub fn new(link: Arc<CopyLink>, id: InstanceId) -> Self {
        Self { link, id }
    }

    /// The turn this copy sent for `handle`; another copy's handle (its task
    /// ID may be the same, its context is not), and one of no turn sent in
    /// this process, finds none.
    fn bound(&self, handle: &RuntimeHandle) -> Result<Bound, AdapterError> {
        lock(&self.link.bound)
            .get(&(self.id.clone(), handle.task_id.clone()))
            .filter(|b| b.context == handle.context_id)
            .cloned()
            .ok_or(AdapterError::NotFound)
    }

    /// Whether a handle with no turn of this copy's in this process is not
    /// this copy's: another copy sent the turn it names, or the context it
    /// names was not minted by this copy (the same lookup `submit` uses; a
    /// lookup that is missing or fails says no).
    fn foreign(&self, handle: &RuntimeHandle) -> bool {
        let sent_by_another = lock(&self.link.bound)
            .keys()
            .any(|(id, task)| *task == handle.task_id && *id != self.id);
        sent_by_another
            || !matches!(
                self.link.owner_of(&handle.context_id),
                Ok(Some(owner)) if owner == self.id
            )
    }

    /// The handle Hermes knows the turn by, rebuilt from the session key the
    /// handle kept (`hermes:<conversation>:<gateway identity>`): the
    /// conversation may be a rotation of the copy's context, and Hermes's stop
    /// and lost-turn logic compare the two. Used only when the key names the
    /// handle's own context or a rotation of it; otherwise the handle is
    /// passed as it is.
    fn real_handle(handle: &RuntimeHandle) -> RuntimeHandle {
        let rotated = handle
            .session_key
            .as_deref()
            .and_then(|k| k.strip_prefix("hermes:"))
            .and_then(|k| k.rsplit_once(':'))
            .map(|(ctx, _)| ctx)
            .filter(|ctx| {
                *ctx == handle.context_id
                    || ctx
                        .strip_prefix(handle.context_id.as_str())
                        .is_some_and(|rest| rest.starts_with("-r"))
            });
        match rotated {
            Some(ctx) => RuntimeHandle {
                context_id: ctx.to_owned(),
                ..handle.clone()
            },
            None => handle.clone(),
        }
    }

    fn ok_to_serve(&self, b: &Bound) -> Result<(), AdapterError> {
        // The gateway first: a sync or a re-run create stops it before it
        // rewrites `SOUL.md` and its record, so a half-written pair is never
        // read as tampering.
        self.link.current(&self.id, &b.gw)?;
        self.link.servable(&self.id)
    }

    /// The adapter of the copy's current gateway for a call that sends no
    /// message and carries no result (restart introspection, a stop): the
    /// copy's own gateway, or `None` while it runs none.
    fn current_adapter(&self) -> Option<Arc<dyn RuntimeAdapter>> {
        let gw = self.link.copies.gateway(&self.id)?;
        self.link.open(&gw, None).ok()
    }

    /// A refused result: the turn is stopped (it may still be spending) and
    /// the task fails without it, naming only that the copy's check refused.
    async fn refused(&self, b: &Bound, why: &str) -> RuntimeUpdate {
        let stopped = matches!(b.adapter.cancel(&b.real).await, Ok(o) if o.runtime_stopped);
        batonly_core::elog!(
            "batonly-connector: warning: copy {} task {}: {}; its turn is {} and the task fails without its result",
            self.id,
            b.a_task,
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
}

#[async_trait]
impl RuntimeAdapter for HermesCopyAdapter {
    fn info(&self) -> RuntimeInfo {
        self.link.facts.info.clone()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.link.facts.capabilities.clone()
    }

    async fn readiness(&self) -> Readiness {
        front_readiness(&self.link)
    }

    fn one_turn_per_context(&self) -> bool {
        true
    }

    fn lost_turn_blocks_context(&self) -> bool {
        true
    }

    fn session_key(&self, submission: &RuntimeSubmission) -> Option<String> {
        let turn = self.link.turn(&submission.task_id)?;
        if turn.instance != self.id {
            return None;
        }
        self.link
            .open(&turn.gw, Some(&submission.peer))
            .ok()?
            .session_key(submission)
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
        match self.link.owner_of(&submission.runtime_context_id) {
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
        // The gateway the pool handed back for this task, and only it.
        let turn = self
            .link
            .turn(&submission.task_id)
            .filter(|t| t.instance == self.id)
            .ok_or_else(|| unavailable("the task's turn has not started in this copy"))?;
        self.link.current(&self.id, &turn.gw)?;
        self.link.servable(&self.id)?;
        let adapter = self.link.open(&turn.gw, Some(&submission.peer))?;
        let (a_task, base) = (
            submission.task_id.clone(),
            submission.runtime_context_id.clone(),
        );
        let real = adapter.submit(submission).await?;
        let outer = RuntimeHandle {
            task_id: real.task_id.clone(),
            context_id: base,
            session_key: real.session_key.clone(),
        };
        lock(&self.link.bound).insert(
            (self.id.clone(), real.task_id.clone()),
            Bound {
                a_task,
                context: outer.context_id.clone(),
                gw: turn.gw,
                adapter,
                real,
            },
        );
        Ok(outer)
    }

    async fn status(&self, handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        let b = self.bound(handle)?;
        if let Err(e) = self.ok_to_serve(&b) {
            return Ok(self.refused(&b, &e.to_string()).await);
        }
        let update = b.adapter.status(&b.real).await?;
        // The answer may have waited: the copy is read again before it is
        // handed on.
        if let Err(e) = self.ok_to_serve(&b) {
            return Ok(self.refused(&b, &e.to_string()).await);
        }
        Ok(update)
    }

    async fn subscribe(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<Option<mpsc::Receiver<RuntimeUpdate>>, AdapterError> {
        let b = self.bound(handle)?;
        self.ok_to_serve(&b)?;
        let Some(mut rx) = b.adapter.subscribe(&b.real).await? else {
            return Ok(None);
        };
        let (tx, out) = mpsc::channel(PUMP_BUFFER);
        let (link, id, gw) = (Arc::clone(&self.link), self.id.clone(), b.gw);
        tokio::spawn(async move {
            loop {
                // The orchestrator dropping its end ends the pump at once.
                let u = tokio::select! {
                    () = tx.closed() => break,
                    u = rx.recv() => match u {
                        Some(u) => u,
                        None => break,
                    },
                };
                // Read before each update, after it waited in the gateway's
                // stream: a change ends the stream, and the orchestrator
                // falls back to `status`, which refuses.
                if link.current(&id, &gw).is_err() || link.servable(&id).is_err() {
                    break;
                }
                if tx.send(u).await.is_err() {
                    break;
                }
            }
        });
        Ok(Some(out))
    }

    async fn cancel(&self, handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        // Works for a copy that no longer serves: its tasks must end.
        if let Ok(b) = self.bound(handle) {
            return b.adapter.cancel(&b.real).await;
        }
        if self.foreign(handle) {
            return Err(AdapterError::NotFound);
        }
        match self.current_adapter() {
            Some(a) => a.cancel(&Self::real_handle(handle)).await,
            // No gateway runs: nothing can be stopped, nor ruled out.
            None => Ok(CancelOutcome::NOT_STOPPED),
        }
    }

    async fn lookup(&self, handle: &RuntimeHandle) -> Result<TaskPresence, AdapterError> {
        // Restart introspection asks the copy's own gateway, if one runs.
        match self.bound(handle) {
            Ok(b) => b.adapter.lookup(&b.real).await,
            Err(_) if self.foreign(handle) => Ok(TaskPresence::Unknown),
            Err(_) => match self.current_adapter() {
                Some(a) => a.lookup(&Self::real_handle(handle)).await,
                None => Ok(TaskPresence::Unknown),
            },
        }
    }

    /// Without the task nothing can be ruled out.
    async fn follow_session(&self, session_key: &str) -> Result<SessionRecovery, AdapterError> {
        let _ = session_key;
        Ok(SessionRecovery::Unknown)
    }

    async fn follow_task(
        &self,
        session_key: &str,
        handle: Option<&RuntimeHandle>,
    ) -> Result<SessionRecovery, AdapterError> {
        let Some(h) = handle else {
            return Ok(SessionRecovery::Unknown);
        };
        match self.bound(h) {
            Ok(b) => b.adapter.follow_task(session_key, Some(&b.real)).await,
            Err(_) if self.foreign(h) => Ok(SessionRecovery::Unknown),
            Err(_) => match self.current_adapter() {
                Some(a) => {
                    a.follow_task(session_key, Some(&Self::real_handle(h)))
                        .await
                }
                None => Ok(SessionRecovery::Unknown),
            },
        }
    }

    async fn after_unrequested_cancel(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<SessionRecovery, AdapterError> {
        match self.bound(handle) {
            Ok(b) => b.adapter.after_unrequested_cancel(&b.real).await,
            Err(_) if self.foreign(handle) => Ok(SessionRecovery::Unknown),
            Err(_) => match self.current_adapter() {
                Some(a) => a.after_unrequested_cancel(&Self::real_handle(handle)).await,
                None => Ok(SessionRecovery::Unknown),
            },
        }
    }

    async fn context_idle(
        &self,
        session_key: Option<&str>,
        handle: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        let h = handle?;
        match self.bound(h) {
            Ok(b) => b.adapter.context_idle(session_key, Some(&b.real)).await,
            Err(_) if self.foreign(h) => None,
            Err(_) => {
                self.current_adapter()?
                    .context_idle(session_key, Some(&Self::real_handle(h)))
                    .await
            }
        }
    }

    async fn drop_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        // The copy's task token is the manager's (`remove_token`).
        let _ = peer;
        Ok(())
    }

    fn file_limits(&self) -> Option<FileLimits> {
        self.link.facts.file_limits.clone()
    }
}

fn front_readiness(link: &CopyLink) -> Readiness {
    if link.is_down() {
        Readiness::Unavailable("the connector is shutting down".to_owned())
    } else {
        Readiness::Ready {
            since: link.facts.since,
        }
    }
}

/// What the daemon's shared adapter is for a `per_requester` Hermes agent
/// (D33): **no shared gateway runs**, so readiness, capabilities and the
/// card's limits come from the copies' pool (gateways start at a copy's
/// first task, so the runtime is ready while the connector runs), and a
/// task sent here, which no copy minted, is refused.
pub struct HermesPoolFront {
    link: Arc<CopyLink>,
}

impl std::fmt::Debug for HermesPoolFront {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesPoolFront").finish_non_exhaustive()
    }
}

impl HermesPoolFront {
    /// The front over `link`.
    #[must_use]
    pub fn new(link: Arc<CopyLink>) -> Self {
        Self { link }
    }
}

#[async_trait]
impl RuntimeAdapter for HermesPoolFront {
    fn info(&self) -> RuntimeInfo {
        self.link.facts.info.clone()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.link.facts.capabilities.clone()
    }

    async fn readiness(&self) -> Readiness {
        front_readiness(&self.link)
    }

    fn one_turn_per_context(&self) -> bool {
        true
    }

    fn lost_turn_blocks_context(&self) -> bool {
        true
    }

    /// No gateway of the front's own runs a turn: nothing can be ruled out.
    async fn after_unrequested_cancel(
        &self,
        _handle: &RuntimeHandle,
    ) -> Result<SessionRecovery, AdapterError> {
        Ok(SessionRecovery::Unknown)
    }

    async fn submit(&self, _submission: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        Err(unavailable(
            "no shared Hermes agent runs: this agent runs in each requester's own copy",
        ))
    }

    async fn status(&self, _handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        Err(AdapterError::NotFound)
    }

    async fn cancel(&self, _handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        Err(AdapterError::NotFound)
    }

    fn file_limits(&self) -> Option<FileLimits> {
        self.link.facts.file_limits.clone()
    }
}
