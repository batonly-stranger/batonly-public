//! The Hermes [`CopyRouter`] (12c PR 6a2 B4, instances.md § 3.2, § 4.9): the
//! connector's task path for per-requester copies on Hermes. Dark: nothing
//! builds it before the refusal is lifted (B5).
//!
//! - **Start.** For **every** recorded copy that has a home (any state): a
//!   gateway an earlier connector left on the home is stopped by its spawn
//!   record, and the copy's proxy profile is registered (once per process;
//!   the proxy keeps profiles in memory, and the pool refuses a start for a
//!   copy not registered, so a held or kept copy that becomes `ready` later
//!   in the same run still serves). Each `ready` copy is then
//!   [`InstanceRuntime::verify`]'d: its pins against the approved set and
//!   the whole lockdown ([`super::check_home`]). **What this start checks of
//!   a copy is `create` plus `verify`, nothing else** (B1B-05): the manager's
//!   retry of a failed copy and B's `instance retry` run exactly those two,
//!   so a copy that failed here and is retried passes the same checks before
//!   it serves. A copy that fails goes into [`StartReport::failed`] and only
//!   it stops serving. **No gateway starts here**: a copy's gateway starts at
//!   its first task.
//! - **A task's turn.** [`CopyRouter::before_turn`] asks the pool for the
//!   copy's gateway (a start waits as `runtime_starting` or `runtime_busy`;
//!   it is never asked again for a task whose turn started);
//!   [`CopyRouter::turn_started`] takes the gateway the pool hands back for
//!   *that task*, which its adapter uses and no other; [`CopyRouter::turn_ended`]
//!   gives it back, **once** per started turn. A copy whose gateway would
//!   not start, or whose `SOUL.md` changed outside, is handed to the daemon's
//!   tick ([`CopyRouter::pending_failures`]) and stops serving at once.
//! - **Bounds (B1A-07).** [`CopyRouter::tick`] runs the pool's housekeeping
//!   as a task of its own, waits for it at most [`TICK_BOUND`], and never
//!   stacks a second beside one still running, so a slow stop cannot stall
//!   the daemon's tick (a skipped tick is logged once per stretch).
//!   [`CopyRouter::shutdown`] first refuses every start (`before_turn`,
//!   `turn_started`, `start`, new adapters), lets a start in flight finish,
//!   then stops every gateway, all within [`SHUTDOWN_BOUND`]; a gateway that
//!   was starting is stopped by the pool (its epoch), and the pool, closed by
//!   the shutdown, starts nothing after it.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;

use super::copy_adapter::{
    CopyFacts, CopyFault, CopyLink, GatewayOpener, HermesCopyAdapter, HermesPoolFront, Turn,
    real_opener,
};
use super::pool::{PoolEvent, StartState, WaitingOn};
use super::{HermesHome, HermesInstances, SoulCheck, per_requester_supported};
use crate::daemon::{ContextOwner, CopyExpect, CopyRouter, ServingProbe, StartReport, TurnGate};
use crate::instances::InstanceId;
use crate::instances::runtime::{InstanceRuntime, InstanceSpec, RuntimeError, RuntimeRecord};
use crate::instances::store::{Failure, FailureCode, InstanceRecord, InstanceState};
use crate::runtime::RuntimeAdapter;

/// How long the daemon's tick waits for the pool's housekeeping.
pub const TICK_BOUND: Duration = Duration::from_secs(20);

/// How long a shutdown waits for every gateway to stop.
pub const SHUTDOWN_BOUND: Duration = Duration::from_secs(60);

/// A wait that goes on unchanged is said again after this long.
pub const GUARDS_REPEAT: Duration = Duration::from_secs(600);

/// Resets a flag when dropped, however the task holding it ends.
struct Reset(Arc<AtomicBool>);

impl Drop for Reset {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Run `f` as a task of its own and wait for it at most `bound`: a task that
/// is not done by then goes on (it is never cancelled mid-step). Whether it
/// finished.
async fn within<F>(bound: Duration, what: &str, f: F) -> bool
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut task = tokio::spawn(f);
    match tokio::time::timeout(bound, &mut task).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            batonly_core::elog!("batonly-connector: warning: Hermes copies: {what} failed");
            true
        }
        Err(_) => {
            if bound < Duration::from_secs(1) {
                batonly_core::elog!(
                    "batonly-connector: warning: Hermes copies: less than a second was left for {what}; it goes on in the background"
                );
            } else {
                batonly_core::elog!(
                    "batonly-connector: warning: Hermes copies: {what} is taking longer than {} s; it goes on in the background",
                    bound.as_secs()
                );
            }
            false
        }
    }
}

/// The task path of Hermes' copies.
pub struct HermesCopyRouter {
    copies: Arc<HermesInstances>,
    link: Arc<CopyLink>,
    /// Held for reading across a gateway start's request, for writing by
    /// the shutdown: after it, no start can begin.
    lifecycle: tokio::sync::RwLock<()>,
    ticking: Arc<AtomicBool>,
    /// A tick was skipped because the housekeeping of an earlier one still
    /// runs, and that was logged: said once per such stretch (R852-06).
    skip_logged: AtomicBool,
    tick_bound: Duration,
    shutdown_bound: Duration,
    /// What the last [`CopyRouter::pending_failures`] named, with how each
    /// is recorded: [`CopyRouter::failure_for`] answers from it, so the name
    /// and the failure come from one read of the copy's fault (R852-03).
    named: std::sync::Mutex<std::collections::HashMap<InstanceId, Failure>>,
    /// Where the guards line goes (the log; a test's list).
    guard_log: Arc<dyn Fn(&str) + Send + Sync>,
    /// What the guards line last said: said again only on a change.
    last_wait: std::sync::Mutex<Option<(WaitNote, std::time::Instant)>>,
}

/// Which limit holds a task that waits (§ 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitLimit {
    /// `hermes_max_running` gateways run.
    GatewaySlots,
    /// Free memory is under `hermes_min_free_memory_mb`.
    FreeMemory,
    /// Only this copy's own start is under way.
    OwnStart,
}

impl WaitLimit {
    fn as_str(self) -> &'static str {
        match self {
            Self::GatewaySlots => "hermes_max_running",
            Self::FreeMemory => "hermes_min_free_memory_mb",
            Self::OwnStart => "the copy's own start",
        }
    }
}

/// What a guards line says; two equal notes are one line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WaitNote {
    on: &'static str,
    running: u32,
    max: u32,
    limit: WaitLimit,
}

impl std::fmt::Debug for HermesCopyRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesCopyRouter").finish_non_exhaustive()
    }
}

impl HermesCopyRouter {
    /// The router for `copies`. The daemon hands it its serving probe and
    /// context lookup before the start ([`CopyRouter::set_probe`],
    /// [`CopyRouter::set_contexts`]); until it does, no copy serves.
    #[must_use]
    pub fn new(copies: Arc<HermesInstances>, facts: CopyFacts) -> Self {
        Self::with_parts(copies, facts, real_opener(), TICK_BOUND, SHUTDOWN_BOUND)
    }

    /// [`Self::new`] with the way gateways are reached and the bounds given.
    #[must_use]
    pub fn with_parts(
        copies: Arc<HermesInstances>,
        facts: CopyFacts,
        opener: GatewayOpener,
        tick_bound: Duration,
        shutdown_bound: Duration,
    ) -> Self {
        let link = Arc::new(CopyLink::new(Arc::clone(&copies), facts, opener));
        Self::with_link(copies, link, tick_bound, shutdown_bound)
    }

    /// A router over a link that exists already (its adapters and the
    /// front share it).
    #[must_use]
    pub fn with_link(
        copies: Arc<HermesInstances>,
        link: Arc<CopyLink>,
        tick_bound: Duration,
        shutdown_bound: Duration,
    ) -> Self {
        Self {
            copies,
            link,
            lifecycle: tokio::sync::RwLock::new(()),
            ticking: Arc::new(AtomicBool::new(false)),
            skip_logged: AtomicBool::new(false),
            tick_bound,
            shutdown_bound,
            named: std::sync::Mutex::new(std::collections::HashMap::new()),
            guard_log: Arc::new(|l| batonly_core::elog!("{l}")),
            last_wait: std::sync::Mutex::new(None),
        }
    }

    /// Where the guards line is written (default: the log).
    #[must_use]
    pub fn with_guard_log(mut self, log: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        self.guard_log = log;
        self
    }

    /// A task waits `on`: say why, once per change (running x of max, free
    /// memory, which limit). Counts and limits only: no copy content, token
    /// or path.
    async fn note_wait(&self, on: &'static str) {
        let g = self.copies.guards().await;
        let limit = if on == WaitingOn::RuntimeStarting.as_str() {
            // This copy's own gateway is coming up: no limit holds it.
            WaitLimit::OwnStart
        } else if g.running >= g.max_running {
            WaitLimit::GatewaySlots
        } else if g
            .available_memory_mb
            .is_some_and(|m| m < g.min_free_memory_mb)
        {
            WaitLimit::FreeMemory
        } else {
            WaitLimit::OwnStart
        };
        let note = WaitNote {
            on,
            running: g.running,
            max: g.max_running,
            limit,
        };
        {
            let mut last = self
                .last_wait
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last
                .as_ref()
                .is_some_and(|(n, at)| *n == note && at.elapsed() < GUARDS_REPEAT)
            {
                return;
            }
            *last = Some((note, std::time::Instant::now()));
        }
        let mem = g
            .available_memory_mb
            .map_or_else(|| "unknown".to_owned(), |m| format!("{m} MiB"));
        (self.guard_log)(&format!(
            "batonly-connector: Hermes copies: a task waits ({on}): {} of {} gateways running, free memory {mem} (needs {} MiB), limit: {}",
            g.running,
            g.max_running,
            g.min_free_memory_mb,
            limit.as_str()
        ));
    }

    fn named(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<InstanceId, Failure>> {
        self.named
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What the daemon's shared adapter is for a `per_requester` agent: no
    /// shared gateway runs (D33), see [`HermesPoolFront`].
    #[must_use]
    pub fn front(&self) -> Arc<dyn RuntimeAdapter> {
        Arc::new(HermesPoolFront::new(Arc::clone(&self.link)))
    }

    /// The runtime's record of `rec`, if it was ever built.
    fn runtime_record(rec: &InstanceRecord) -> Option<RuntimeRecord> {
        Some(RuntimeRecord {
            instance_id: rec.instance_id.clone(),
            data: rec.runtime.clone()?,
        })
    }

    fn spec_of(&self, rec: &InstanceRecord) -> Result<InstanceSpec, RuntimeError> {
        let dir = HermesHome::instance_root_for(
            &self.copies.config().connector_dir,
            rec.instance_id.as_str(),
        )
        .map_err(|_| super::write_err("home"))?;
        Ok(InstanceSpec {
            instance_id: rec.instance_id.clone(),
            agent_id: rec.agent_id.clone(),
            dir,
            payer: rec.payer,
            skills: rec.skills.clone(),
        })
    }

    /// One copy's part of the start; the error is what to tell B (no value
    /// of the copy's home).
    async fn take_in(&self, c: &CopyExpect) -> Result<(), RuntimeError> {
        let rec = &c.record;
        let Some(rt) = Self::runtime_record(rec) else {
            // Never built: it has no home to take in (its create does).
            return Ok(());
        };
        // A gateway an earlier connector left on the home (by its spawn
        // record only).
        self.copies.abort_sessions(&rt).await?;
        match self.copies.register_profile(&rt) {
            Ok(()) => {}
            // Registered in this process already (created, retried, or an
            // earlier try of this start): the profile is there.
            Err(RuntimeError::Write { detail_code }) if detail_code == "already_registered" => {}
            Err(e) => return Err(e),
        }
        if rec.state == InstanceState::Ready {
            self.copies.verify(&rt, &self.spec_of(rec)?).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl CopyRouter for HermesCopyRouter {
    async fn runtime_status(&self) -> Option<serde_json::Value> {
        let g = self.copies.guards().await;
        Some(serde_json::json!({
            "runtime": "hermes",
            "running": g.running,
            "max_running": g.max_running,
            "available_memory_mb": g.available_memory_mb,
            "min_free_memory_mb": g.min_free_memory_mb,
        }))
    }

    async fn start(&self, copies: &[CopyExpect]) -> Result<StartReport, String> {
        if self.link.is_down() {
            return Err("the Hermes copies' runtime was shut down".to_owned());
        }
        if !copies.is_empty() {
            per_requester_supported().map_err(str::to_owned)?;
        }
        let mut failed = Vec::new();
        for c in copies {
            match self.take_in(c).await {
                Ok(()) => self.link.clear_fault(&c.record.instance_id),
                Err(e) => failed.push((c.record.instance_id.clone(), e.to_string())),
            }
        }
        // A shutdown that came meanwhile: nothing is served.
        if self.link.is_down() {
            return Err("the Hermes copies' runtime was shut down while it started".to_owned());
        }
        Ok(StartReport { failed })
    }

    /// Rewrite the copy's `SOUL.md` to the approved set; the start's
    /// `verify` then checks it.
    async fn sync_skills(
        &self,
        rec: &InstanceRecord,
        skills: &crate::instances::CarriedSkills,
    ) -> Result<(), String> {
        self.copies
            .sync_skills(&rec.instance_id, skills)
            .await
            .map_err(|e| e.to_string())
    }

    fn set_probe(&self, probe: ServingProbe) {
        self.link.set_probe(probe);
    }

    fn set_contexts(&self, contexts: ContextOwner) {
        self.link.set_contexts(contexts);
    }

    async fn before_turn(&self, rec: &InstanceRecord, task_id: &str) -> TurnGate {
        let id = &rec.instance_id;
        // A task whose turn started is prepared again at every tick while it
        // stays `SUBMITTED`: it is not asked of the pool again (that would
        // reserve the gateway again).
        if self.link.turn(task_id).is_some_and(|t| t.instance == *id) {
            return TurnGate::Go;
        }
        if let Err(e) = self.link.servable(id) {
            return TurnGate::Fail(e.to_string());
        }
        let state = {
            let _open = self.lifecycle.read().await;
            if self.link.is_down() {
                return TurnGate::Fail("shutting_down".to_owned());
            }
            self.copies.ensure_running(id, task_id).await
        };
        match state {
            StartState::Ready(_) => TurnGate::Go,
            StartState::Waiting { on, until } => {
                self.note_wait(on.as_str()).await;
                TurnGate::Wait {
                    waiting_on: on.as_str(),
                    until,
                }
            }
            StartState::Unavailable {
                code,
                attempts,
                detail_code,
            } => {
                // The starts keep failing: the copy fails with it (§ 4.1).
                if code == "gateway_start_failed" {
                    self.link
                        .set_fault(id, CopyFault::GatewayStart(attempts, detail_code));
                }
                TurnGate::Fail(code.to_owned())
            }
        }
    }

    async fn turn_started(&self, rec: &InstanceRecord, task_id: &str) -> Result<(), String> {
        let id = &rec.instance_id;
        if self.link.is_down() {
            return Err("the Hermes copies' runtime was shut down (no turn starts)".to_owned());
        }
        if self.link.turn(task_id).is_some_and(|t| t.instance == *id) {
            return Ok(());
        }
        // The gateway for this task, or nothing changed (a restart leaves no
        // gateway: a task left open is ended by the start's own pass).
        let gw = self
            .copies
            .task_started(id, task_id)
            .map_err(|e| e.to_string())?;
        // Whatever the pool hands back must be this copy's own gateway: given
        // back at once, and nothing recorded.
        if gw.home().agent() != id.as_str() {
            self.copies.task_ended(id).await;
            return Err("the gateway handed back is not this copy's".to_owned());
        }
        self.link.add_turn(
            task_id,
            Turn {
                instance: id.clone(),
                gw,
            },
        );
        Ok(())
    }

    async fn turn_ended(&self, instance: &InstanceId, task_id: &str, _last: bool) {
        // Once per started turn: a task that never started, or one given
        // back already, takes nothing from another task's count.
        if self
            .link
            .end_turn(task_id)
            .is_some_and(|t| t.instance == *instance)
        {
            self.copies.task_ended(instance).await;
        }
    }

    async fn waiter_gone(&self, task_id: &str) {
        self.copies.forget_waiter(task_id);
    }

    async fn tick(&self) {
        if self.link.is_down() {
            return;
        }
        if self.ticking.swap(true, Ordering::SeqCst) {
            // An earlier tick's housekeeping still runs: not stacked, and
            // said once (not at every tick) until a tick runs again.
            if !self.skip_logged.swap(true, Ordering::SeqCst) {
                batonly_core::elog!(
                    "batonly-connector: warning: Hermes copies: the housekeeping of an earlier tick still runs; idle stops and memory checks wait until it ends"
                );
            }
            return;
        }
        if self.skip_logged.swap(false, Ordering::SeqCst) {
            batonly_core::elog!("batonly-connector: Hermes copies: housekeeping runs again");
        }
        let (copies, reset) = (Arc::clone(&self.copies), Reset(Arc::clone(&self.ticking)));
        within(self.tick_bound, "its housekeeping", async move {
            let _reset = reset;
            copies.tick().await;
        })
        .await;
    }

    fn pending_failures(&self) -> Vec<(InstanceId, String)> {
        let mut out = Vec::new();
        let mut named = std::collections::HashMap::new();
        for (id, fault) in self.link.faults() {
            // A copy the runtime no longer holds as failed (a retry made it
            // healthy) is not named.
            let holds = match &fault {
                CopyFault::SoulChanged | CopyFault::SoulUnreadable => {
                    self.copies.soul_check(&id) != SoulCheck::Intact
                }
                CopyFault::GatewayStart(..) => self.copies.start_failure(&id).is_some(),
            };
            if !holds {
                self.link.clear_fault(&id);
                continue;
            }
            let fields = match fault {
                CopyFault::SoulChanged | CopyFault::SoulUnreadable => "SOUL.md".to_owned(),
                CopyFault::GatewayStart(..) => "gateway".to_owned(),
            };
            named.insert(id.clone(), failure_of(&fault));
            out.push((id, fields));
        }
        *self.named() = named;
        out
    }

    fn failure_handled(&self, instance: &InstanceId) {
        self.named().remove(instance);
        self.link.clear_fault(instance);
    }

    /// The failure of `instance` as the last [`Self::pending_failures`]
    /// named it: the same read as its name. `None`: it was not named.
    fn failure_for(&self, instance: &InstanceId, _fields: &str) -> Option<Failure> {
        self.named().get(instance).cloned()
    }

    async fn shutdown(&self) {
        // Not to be cancelled part way (no caller wraps it in a timeout):
        // the pool is closed only once the lock wait below has ended.
        // Nothing starts from here on; a gateway start already requested is
        // let finish its request, then every gateway is stopped. One bound
        // for the whole of it (R852-06): the wait for that request and the
        // stops share [`SHUTDOWN_BOUND`]. A start the wait gave up on finds
        // the pool closed and stops what it made (R859-01).
        self.link.set_down();
        let deadline = tokio::time::Instant::now() + self.shutdown_bound;
        let _no_start = tokio::time::timeout_at(deadline, self.lifecycle.write())
            .await
            .ok();
        // Closed here, before any await can let a held start run on: not
        // only when the stop task below is first polled.
        self.copies.close();
        // What is left of the bound (possibly nothing: the stops then begin
        // in the background, and a connector that exits at once leaves a
        // gateway to the next start's spawn-record stop).
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let copies = Arc::clone(&self.copies);
        within(left, "its shutdown", async move {
            copies.shutdown().await;
        })
        .await;
        self.link.clear();
    }

    fn adapter(&self, instance: &InstanceId) -> Option<Arc<dyn RuntimeAdapter>> {
        if self.link.is_down() {
            return None;
        }
        Some(Arc::new(HermesCopyAdapter::new(
            Arc::clone(&self.link),
            instance.clone(),
        )))
    }
}

/// How the manager records a copy failed for `fault`: never a value of the
/// copy's home.
fn failure_of(fault: &CopyFault) -> Failure {
    let params = |pairs: &[(&str, serde_json::Value)]| {
        serde_json::Map::from_iter(pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())))
    };
    match fault {
        CopyFault::SoulChanged => Failure {
            code: FailureCode::SkillsChangedOutside,
            params: params(&[("files", serde_json::json!(["SOUL.md"]))]),
        },
        CopyFault::SoulUnreadable => Failure {
            code: FailureCode::RuntimeVerifyFailed,
            params: params(&[
                ("detail_code", serde_json::json!("soul_unreadable")),
                ("fields", serde_json::json!("SOUL.md")),
            ]),
        },
        CopyFault::GatewayStart(attempts, detail) => Failure {
            code: FailureCode::GatewayStartFailed,
            params: params(&[
                ("attempts", serde_json::json!(attempts)),
                ("detail_code", serde_json::json!(detail)),
            ]),
        },
    }
}

/// The pool's events (`instance.process_changed`, the § 7.2 warnings) as log
/// lines: the copy's ID, the codes and counts, never a token, task text,
/// context or requester name.
pub fn log_pool_event(e: &PoolEvent) {
    match e {
        PoolEvent::ProcessChanged {
            instance_id,
            from,
            to,
            cause,
        } => batonly_core::elog!(
            "batonly-connector: Hermes copy {instance_id}: gateway {} -> {} ({})",
            from.as_str(),
            to.as_str(),
            cause.as_str()
        ),
        PoolEvent::Warning { code, params } => {
            batonly_core::elog!("batonly-connector: warning: Hermes copies: {code} {params}");
        }
        PoolEvent::WarningCleared { code } => {
            batonly_core::elog!("batonly-connector: Hermes copies: {code} cleared");
        }
    }
}
