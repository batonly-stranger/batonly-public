//! The Hermes copies' gateway pool (instances.md § 3.2, § 7.2): one
//! [`GatewaySupervisor`] per running copy, each in its own process group
//! with its own spawn record in its home and a cleared environment.
//!
//! - **Lazy start, idle stop.** A copy's gateway starts at its first task
//!   ([`Pool::ensure_running`]) and stops after `hermes_idle_stop_s` with no
//!   open task ([`Pool::tick`]).
//! - **A port per start.** Each start picks a free loopback port, writes it
//!   to the home's `.env`, and waits for readiness: the supervisor's gate
//!   (the process it started identified itself on the home's control
//!   channel), the copy's own control token accepted and a random one
//!   refused on the port, the card naming this start's listener, and a
//!   probe turn (answered by the proxy itself, so it doesn't prove the
//!   model, § 5.3). A port another process took meanwhile fails readiness,
//!   and the start is tried again on a new port, up to
//!   `port_attempts` (3) times; then `gateway_start_failed`.
//! - **Guards.** At most `hermes_max_running` copy gateways run (starting
//!   or stopping ones count): the least recently used idle one is stopped to
//!   make room, else the task waits (`runtime_busy`) until
//!   `hermes_start_wait_s` has passed (`waiting_until`), then the start is
//!   `runtime_unavailable`. A start needs `hermes_min_free_memory_mb`
//!   available (`memory_low`, handled the same way). A gateway over
//!   `hermes_max_rss_mb` is stopped at its next idle point, so its next task
//!   starts it fresh (`rss_restart`).
//! - **Lifecycle stops win.** A token change, a suspend or a purge stops the
//!   copy's gateway ([`Pool::stop`]) and waits for a start in flight to
//!   give up: a start that loses that race stops the gateway it started
//!   (§ 4.2, "a gateway start races a suspend").
//!
//! Mode 3's per-attempt gateways are not counted: they have their own
//! `[mode3] max_concurrent`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use batonly_core::types::{DeviceId, Timestamp};
use tokio::sync::watch;
use tokio::time::Instant;

use super::super::profile::{CONNECTOR_PEER_NAME, HermesHome, PeerToken};
use super::super::supervisor::GatewaySupervisor;
use super::super::{HermesAdapter, HermesConfig};
use super::{HermesInstancesConfig, HomeExpectations, check_home, profile_id};
use crate::instances::{InstanceId, Payer};
use crate::runtime::{Readiness, RuntimeAdapter as _};

/// Why a task waits in `SUBMITTED` (the open `waiting_on` set, § 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitingOn {
    /// The copy's gateway is starting.
    RuntimeStarting,
    /// Every gateway slot is busy, or memory is low (§ 7.2).
    RuntimeBusy,
}

impl WaitingOn {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeStarting => "runtime_starting",
            Self::RuntimeBusy => "runtime_busy",
        }
    }
}

/// What a task's start request says now.
#[derive(Debug, Clone)]
pub enum StartState {
    /// The copy's gateway is ready.
    Ready(InstanceGateway),
    /// The task waits in `SUBMITTED`.
    Waiting {
        /// `waiting_on`.
        on: WaitingOn,
        /// `waiting_until` (a busy wait's deadline).
        until: Option<Timestamp>,
    },
    /// The task fails `runtime_unavailable` (resubmittable).
    Unavailable {
        /// `gateway_start_failed` (the copy goes `failed`, § 4.1),
        /// `runtime_busy` (the wait ran out) or `no_task_token` / `no_home`
        /// (the copy can't serve).
        code: &'static str,
        /// Starts tried.
        attempts: u32,
        /// What failed last.
        detail_code: String,
    },
}

/// A copy's gateway process, as `instance.process_changed` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    /// None runs.
    Stopped,
    /// Started, not ready yet.
    Starting,
    /// Ready.
    Running,
}

impl ProcessState {
    /// The control-API value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
        }
    }
}

/// Why a copy's gateway started or stopped (`cause`, § 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayCause {
    /// A task needed it.
    FirstTask,
    /// No open task for `hermes_idle_stop_s`.
    IdleStop,
    /// Stopped to make room for another copy's start.
    LruStop,
    /// Over `hermes_max_rss_mb` at an idle point.
    RssRestart,
    /// Its starts failed (`gateway_start_failed`).
    StartFailed,
    /// A lifecycle step: token change, suspend, purge, shutdown.
    Lifecycle,
}

impl GatewayCause {
    /// The control-API value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FirstTask => "first_task",
            Self::IdleStop => "idle_stop",
            Self::LruStop => "lru_stop",
            Self::RssRestart => "rss_restart",
            Self::StartFailed => "start_failed",
            Self::Lifecycle => "lifecycle",
        }
    }
}

/// `guards.hermes.gateways_busy` (§ 7.2, § 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaysBusy {
    /// Copy gateways running (starting and stopping ones included).
    pub running: u32,
    /// `hermes_max_running`.
    pub max: u32,
    /// Tasks waiting `runtime_busy`.
    pub waiting_tasks: u32,
    /// When the last of them stops waiting.
    pub wait_ends_at: Timestamp,
}

/// `guards.hermes` (§ 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HermesGuards {
    /// Copy gateways running.
    pub running: u32,
    /// `hermes_max_running`.
    pub max_running: u32,
    /// `hermes_idle_stop_s`.
    pub idle_stop_s: u64,
    /// Available memory now (`None`: unknown on this machine).
    pub available_memory_mb: Option<u64>,
    /// `hermes_min_free_memory_mb`.
    pub min_free_memory_mb: u64,
    /// Set while a task waits for a slot.
    pub gateways_busy: Option<GatewaysBusy>,
}

/// What the pool reports (`instance.process_changed`, and the § 7.2
/// warnings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolEvent {
    /// `instance.process_changed`.
    ProcessChanged {
        /// The copy.
        instance_id: InstanceId,
        /// Before.
        from: ProcessState,
        /// After.
        to: ProcessState,
        /// Why.
        cause: GatewayCause,
    },
    /// A warning appeared (`memory_low`, `gateways_busy`, `rss_restart`),
    /// with its params as JSON.
    Warning {
        /// The code.
        code: &'static str,
        /// Its params.
        params: serde_json::Value,
    },
    /// A warning cleared.
    WarningCleared {
        /// The code.
        code: &'static str,
    },
}

/// A copy's running gateway: its adapter and supervisor. Clones share it.
///
/// **PR 6 uses the handle [`Pool::task_started`] returns for that task, and
/// only it**: never a clone kept from an earlier task. After a stop and a
/// new start the copy has a new gateway (a new port, a new control token),
/// and an old handle's adapter talks to nothing, or to whatever took its
/// port, whose token check then refuses it.
#[derive(Clone)]
pub struct InstanceGateway {
    inner: Arc<Gw>,
}

struct Gw {
    real: Option<Real>,
    home: HermesHome,
    port: u16,
    /// Tests: what a stop of a fake gateway does, and how long it takes.
    on_stop: Option<Arc<dyn Fn() + Send + Sync>>,
    stop_takes: Duration,
}

struct Real {
    adapter: HermesAdapter,
    supervisor: GatewaySupervisor,
}

impl std::fmt::Debug for InstanceGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceGateway")
            .field("home", &self.inner.home.root())
            .field("port", &self.inner.port)
            .finish_non_exhaustive()
    }
}

impl InstanceGateway {
    /// The adapter, with the copy's task token for requests from `device`
    /// (read from the home's `.env`: the connector keeps no other copy,
    /// § 10.2).
    ///
    /// # Errors
    ///
    /// The home has no task token (suspended, or never granted), or this is
    /// a test's fake gateway.
    pub fn adapter_for(&self, device: &DeviceId) -> Result<HermesAdapter, String> {
        let real = self
            .inner
            .real
            .as_ref()
            .ok_or_else(|| "no gateway process".to_owned())?;
        let id = self.inner.home.agent();
        let t = self
            .inner
            .home
            .peer_tokens()
            .into_iter()
            .find(|t| t.name == id)
            .ok_or_else(|| "the copy has no task token".to_owned())?;
        real.adapter.set_peer(device.clone(), t);
        Ok(real.adapter.clone())
    }

    /// The adapter (no requester token set); `None` for a test's fake.
    #[must_use]
    pub fn adapter(&self) -> Option<&HermesAdapter> {
        self.inner.real.as_ref().map(|r| &r.adapter)
    }

    /// The supervisor; `None` for a test's fake.
    #[must_use]
    pub fn supervisor(&self) -> Option<&GatewaySupervisor> {
        self.inner.real.as_ref().map(|r| &r.supervisor)
    }

    /// The A2A port this start got.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.inner.port
    }

    /// The copy's home.
    #[must_use]
    pub fn home(&self) -> &HermesHome {
        &self.inner.home
    }

    /// Whether two handles are the same start of a gateway.
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// A gateway with no process (tests of the pool's decisions).
    #[cfg(all(any(test, feature = "test-util"), not(windows)))]
    pub fn fake(
        home: HermesHome,
        port: u16,
        stop_takes: Duration,
        on_stop: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(Gw {
                real: None,
                home,
                port,
                on_stop: Some(on_stop),
                stop_takes,
            }),
        }
    }

    async fn stop(&self) {
        if let Some(r) = &self.inner.real {
            r.adapter.stop().await;
            r.supervisor.stop().await;
        }
        if let Some(f) = &self.inner.on_stop {
            tokio::time::sleep(self.inner.stop_takes).await;
            f();
        }
    }
}

#[derive(Debug, Clone)]
enum Phase {
    Stopped,
    /// A start runs; its receiver turns `true` when it has settled.
    Starting(watch::Receiver<bool>),
    Ready {
        gw: InstanceGateway,
        /// The tasks this gateway was handed to (or started for) that
        /// haven't started their turn yet, each until when: no LRU, idle or
        /// RSS stop takes it while one holds. Set once per task, never
        /// renewed; a task clears only its own.
        reserved: BTreeMap<String, Instant>,
    },
    /// Being stopped (a running gateway, or a start being called off);
    /// stays so until that has settled, then `Stopped`. Counts toward
    /// `hermes_max_running`, and no start begins on the home meanwhile.
    Stopping(watch::Receiver<bool>),
    Failed {
        attempts: u32,
        detail: String,
    },
}

impl Phase {
    fn counts(&self) -> bool {
        matches!(
            self,
            Self::Starting(_) | Self::Ready { .. } | Self::Stopping(_)
        )
    }
}

#[derive(Debug)]
struct Slot {
    phase: Phase,
    payer: Option<Payer>,
    open_tasks: u32,
    last_used: Instant,
    idle_since: Option<Instant>,
    /// Bumped by every stop: a start that began under an earlier epoch
    /// stops what it started.
    epoch: u64,
    /// Lifecycle steps in progress ([`Fence`]): no start while any.
    fences: u32,
    /// When the stopped home was last swept (HM-07).
    swept: Option<Instant>,
}

impl Slot {
    fn new() -> Self {
        Self {
            phase: Phase::Stopped,
            payer: None,
            open_tasks: 0,
            last_used: Instant::now(),
            idle_since: None,
            epoch: 0,
            fences: 0,
            swept: None,
        }
    }

    fn reserved_now(&self, now: Instant) -> bool {
        matches!(&self.phase, Phase::Ready { reserved, .. } if reserved.values().any(|u| *u > now))
    }
}

#[derive(Debug, Clone)]
struct Waiter {
    instance: InstanceId,
    on: WaitingOn,
    /// When the task last asked: a waiter not heard from for
    /// [`WAITER_STALE`] keeps no place ahead of others.
    polled: Instant,
    /// Fixed at the task's first call: `hermes_start_wait_s` from then.
    until: Timestamp,
}

#[derive(Debug, Default)]
struct State {
    slots: HashMap<InstanceId, Slot>,
    waiters: HashMap<String, Waiter>,
    memory_low: bool,
    memory_unknown: bool,
    /// The `gateways_busy` params last shown (waiting tasks, end).
    busy_shown: Option<(u32, Timestamp)>,
    rss_warned: BTreeMap<InstanceId, u64>,
    /// Set by [`Pool::close`] and [`Pool::stop_all`] (the connector's
    /// shutdown), under this lock, before anything is stopped, and never
    /// cleared: no start begins
    /// after it ([`Pool::ensure_running`] refuses `shutting_down`), and a
    /// start in flight never publishes its gateway ([`Pool::run_start`]
    /// stops what it made). This holds whatever the caller's own exclusion
    /// did: a `before_turn` queued behind the shutdown, or one whose lock
    /// wait the shutdown gave up on (R859-01, R852-01).
    closed: bool,
}

/// A test's stand-in for a gateway start.
#[cfg(all(any(test, feature = "test-util"), not(windows)))]
pub type FakeStart = Arc<
    dyn Fn(
            InstanceId,
            HermesHome,
        ) -> futures_util::future::BoxFuture<'static, Result<InstanceGateway, String>>
        + Send
        + Sync,
>;

struct Shared {
    cfg: HermesInstancesConfig,
    events: Arc<dyn Fn(PoolEvent) + Send + Sync>,
    tokens: Arc<Mutex<BTreeMap<InstanceId, super::Registered>>>,
    state: Mutex<State>,
    #[cfg(all(any(test, feature = "test-util"), not(windows)))]
    fake_start: Mutex<Option<FakeStart>>,
}

/// The pool. Clones share it.
#[derive(Clone)]
pub struct Pool {
    shared: Arc<Shared>,
}

/// A lifecycle step on a copy ([`Pool::fence`]): while one is held, the
/// pool starts no gateway on the copy's home. Dropped, it lifts.
pub struct Fence {
    pool: Pool,
    id: InstanceId,
}

impl Drop for Fence {
    fn drop(&mut self) {
        if let Some(s) = self.pool.lock().slots.get_mut(&self.id) {
            s.fences = s.fences.saturating_sub(1);
        }
    }
}

/// How long readiness may keep saying `Unavailable` once the supervisor's
/// gate verified the gateway, before the start is tried on another port: a
/// port another process holds fails the token or card check at once.
const UNAVAILABLE_GRACE: Duration = Duration::from_secs(10);
/// How often a start looks at readiness.
const READY_POLL: Duration = Duration::from_millis(250);
/// How long a gateway handed to a waiting task stays reserved for it, if the
/// task neither starts its turn nor is forgotten.
const RESERVE_FOR: Duration = Duration::from_secs(120);
/// A waiter not heard from for this long no longer goes ahead of other
/// copies' starts (its task likely ended without [`Pool::forget_waiter`]).
const WAITER_STALE: Duration = Duration::from_secs(30);
/// How often a stopped copy's home is swept of old records (HM-07).
const STOPPED_SWEEP_EVERY: Duration = Duration::from_hours(24);

/// Stop a gateway an earlier connector process left on `home`, by its spawn
/// record only (never a pid that merely looks like Hermes).
pub async fn stop_leftover(home: &HermesHome, grace: Duration) {
    let _ = super::super::supervisor::stop_recorded_gateway(home, grace).await;
}

/// Whether anything still serves `home`: a gateway answers on its control
/// channel, or (Unix) the group its spawn record names is alive, or its
/// record can't be read (it may name a live group).
pub async fn still_serving(home: &HermesHome) -> bool {
    if super::super::control::identify_gateway(home.root(), Duration::from_secs(2))
        .await
        .is_ok()
    {
        return true;
    }
    #[cfg(unix)]
    match super::super::supervisor::recorded_group_checked(home) {
        Ok(Some(g)) if super::super::supervisor::group_alive(g).await => return true,
        Ok(_) => {}
        // A record that can't be read may name a live group.
        Err(_) => return true,
    }
    #[cfg(windows)]
    if std::fs::symlink_metadata(home.spawn_record_path()).is_ok() {
        return true;
    }
    false
}

/// A stop begun under the lock.
struct Begun {
    /// The running gateway to stop.
    gw: Option<InstanceGateway>,
    /// A start or stop in flight to wait for first.
    wait: Option<watch::Receiver<bool>>,
    /// Ours to settle: `Stopping` becomes `Stopped`, then this is sent.
    done: Option<watch::Sender<bool>>,
    /// What it was, for the event.
    from: ProcessState,
}

impl Pool {
    pub(super) fn new(
        cfg: HermesInstancesConfig,
        events: Arc<dyn Fn(PoolEvent) + Send + Sync>,
        tokens: Arc<Mutex<BTreeMap<InstanceId, super::Registered>>>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                cfg,
                events,
                tokens,
                state: Mutex::new(State::default()),
                #[cfg(all(any(test, feature = "test-util"), not(windows)))]
                fake_start: Mutex::new(None),
            }),
        }
    }

    #[cfg(all(any(test, feature = "test-util"), not(windows)))]
    pub fn set_fake_start(&self, f: FakeStart) {
        *self
            .shared
            .fake_start
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(f);
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn emit(&self, e: PoolEvent) {
        (self.shared.events)(e);
    }

    /// Turn copy `id`'s proxy profile on or off. Called with the pool's lock
    /// held, so the decision and the call can't interleave with another
    /// task's (the proxy's own call takes only its own short lock).
    fn set_profile(&self, payer: Option<Payer>, id: &InstanceId, on: bool) -> bool {
        let Some(r) = payer.and_then(|p| self.shared.cfg.route(p).ok()) else {
            return false;
        };
        let Ok(pid) = profile_id(id) else {
            return false;
        };
        r.profiles.set_profile_enabled(&pid, on).is_ok()
    }

    pub(super) fn set_payer(&self, id: &InstanceId, payer: Payer) {
        self.lock()
            .slots
            .entry(id.clone())
            .or_insert_with(Slot::new)
            .payer = Some(payer);
    }

    /// Hold off starts on copy `id` for a lifecycle step (token change,
    /// suspend, purge); see [`Fence`].
    pub fn fence(&self, id: &InstanceId) -> Fence {
        self.lock()
            .slots
            .entry(id.clone())
            .or_insert_with(Slot::new)
            .fences += 1;
        Fence {
            pool: self.clone(),
            id: id.clone(),
        }
    }

    pub(super) fn ids(&self) -> Vec<InstanceId> {
        self.lock()
            .slots
            .iter()
            .filter(|(_, s)| s.phase.counts())
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Forget copy `id` (purged). Its fences stay counted until dropped.
    pub(super) fn forget(&self, id: &InstanceId) {
        let mut st = self.lock();
        if let Some(s) = st.slots.get_mut(id) {
            let fences = s.fences;
            *s = Slot::new();
            s.fences = fences;
        }
        st.waiters.retain(|_, w| &w.instance != id);
        st.rss_warned.remove(id);
        self.busy_warning(&mut st);
    }

    pub(super) fn gateway(&self, id: &InstanceId) -> Option<InstanceGateway> {
        match &self.lock().slots.get(id)?.phase {
            Phase::Ready { gw, .. } => Some(gw.clone()),
            _ => None,
        }
    }

    /// Why copy `id`'s gateway start failed, while it stays failed (until
    /// [`Self::clear_failure`]): the starts tried and what failed last.
    pub(super) fn start_failure(&self, id: &InstanceId) -> Option<(u32, String)> {
        match &self.lock().slots.get(id)?.phase {
            Phase::Failed { attempts, detail } => Some((*attempts, detail.clone())),
            _ => None,
        }
    }

    pub(super) fn clear_failure(&self, id: &InstanceId) {
        if let Some(s) = self.lock().slots.get_mut(id)
            && matches!(s.phase, Phase::Failed { .. })
        {
            s.phase = Phase::Stopped;
        }
    }

    /// Task `task_id` no longer waits (it ended otherwise): its waiter and
    /// any gateway reserved for it are let go.
    pub(super) fn forget_waiter(&self, task_id: &str) {
        let mut st = self.lock();
        st.waiters.remove(task_id);
        for s in st.slots.values_mut() {
            if let Phase::Ready { reserved, .. } = &mut s.phase {
                reserved.remove(task_id);
            }
        }
        self.busy_warning(&mut st);
    }

    /// Emit `gateways_busy` when it appears or its params change, and clear
    /// it when nothing waits busy.
    fn busy_warning(&self, st: &mut State) {
        let now = Self::busy_of(st, &self.shared.cfg);
        let key = now.as_ref().map(|g| (g.waiting_tasks, g.wait_ends_at));
        if key == st.busy_shown {
            return;
        }
        st.busy_shown = key;
        match now {
            Some(g) => self.emit(PoolEvent::Warning {
                code: "gateways_busy",
                params: serde_json::json!({
                    "running": g.running,
                    "max": g.max,
                    "waiting_tasks": g.waiting_tasks,
                    "wait_ends_at": g.wait_ends_at.to_string(),
                }),
            }),
            None => self.emit(PoolEvent::WarningCleared {
                code: "gateways_busy",
            }),
        }
    }

    fn running(st: &State) -> u32 {
        u32::try_from(st.slots.values().filter(|s| s.phase.counts()).count()).unwrap_or(u32::MAX)
    }

    fn busy_of(st: &State, cfg: &HermesInstancesConfig) -> Option<GatewaysBusy> {
        let busy: Vec<&Waiter> = st
            .waiters
            .values()
            .filter(|w| w.on == WaitingOn::RuntimeBusy)
            .collect();
        let ends = busy.iter().map(|w| w.until).max()?;
        Some(GatewaysBusy {
            running: Self::running(st),
            max: cfg.settings.hermes_max_running,
            waiting_tasks: u32::try_from(busy.len()).unwrap_or(u32::MAX),
            wait_ends_at: ends,
        })
    }

    /// `guards.hermes`.
    pub async fn guards(&self) -> HermesGuards {
        let mem = self.shared.cfg.probe.available_memory_mb().await;
        let st = self.lock();
        let s = &self.shared.cfg.settings;
        HermesGuards {
            running: Self::running(&st),
            max_running: s.hermes_max_running,
            idle_stop_s: s.hermes_idle_stop_s,
            available_memory_mb: mem,
            min_free_memory_mb: s.hermes_min_free_memory_mb,
            gateways_busy: Self::busy_of(&st, &self.shared.cfg),
        }
    }

    /// The waiter for `task_id`: made at its first call, with the deadline
    /// `now + hermes_start_wait_s`, which later calls never move.
    fn waiter(&self, st: &mut State, task_id: &str, id: &InstanceId, on: WaitingOn) -> Waiter {
        let now = self.shared.cfg.clock.now();
        let wait = i64::try_from(self.shared.cfg.settings.hermes_start_wait_s).unwrap_or(i64::MAX);
        let w = st
            .waiters
            .entry(task_id.to_owned())
            .or_insert_with(|| Waiter {
                instance: id.clone(),
                on,
                polled: Instant::now(),
                until: now.plus_seconds(wait),
            });
        w.on = on;
        w.polled = Instant::now();
        w.clone()
    }

    fn unavailable_locked(
        &self,
        st: &mut State,
        task_id: &str,
        code: &'static str,
        attempts: u32,
        detail: &str,
    ) -> StartState {
        st.waiters.remove(task_id);
        self.busy_warning(st);
        StartState::Unavailable {
            code,
            attempts,
            detail_code: detail.to_owned(),
        }
    }

    fn unavailable(
        &self,
        task_id: &str,
        code: &'static str,
        attempts: u32,
        detail: &str,
    ) -> StartState {
        let mut st = self.lock();
        self.unavailable_locked(&mut st, task_id, code, attempts, detail)
    }

    /// The memory reading against `hermes_min_free_memory_mb`: low or not,
    /// with `memory_low` shown and cleared. A failed reading lets the start
    /// go ahead, with a one-line warning when it starts failing.
    fn memory_gate(&self, st: &mut State, mem: Option<u64>) -> bool {
        let min = self.shared.cfg.settings.hermes_min_free_memory_mb;
        if mem.is_none() && !st.memory_unknown {
            batonly_core::elog!(
                "batonly-connector: warning: could not read the free memory; Hermes copies start without the hermes_min_free_memory_mb check until it can be read again"
            );
        }
        st.memory_unknown = mem.is_none();
        let low = mem.is_some_and(|m| m < min);
        if low != st.memory_low {
            st.memory_low = low;
            self.emit(if low {
                PoolEvent::Warning {
                    code: "memory_low",
                    params: serde_json::json!({
                        "available_mb": mem,
                        "min_free_memory_mb": min,
                    }),
                }
            } else {
                PoolEvent::WarningCleared { code: "memory_low" }
            });
        }
        low
    }

    /// Where copy `id`'s gateway stands for task `task_id`, starting it
    /// when it may. Every decision is taken under one hold of the pool's
    /// lock, so two tasks of one cold copy never start two gateways on its
    /// home:
    /// - running: [`StartState::Ready`], and the gateway is reserved for this
    ///   task until [`Self::task_started`] or [`Self::forget_waiter`] (no
    ///   LRU stop takes it meanwhile);
    /// - starting, or a lifecycle step holds it: `Waiting { runtime_starting }`;
    /// - stopping: `Waiting { runtime_busy }` (no start on that home until
    ///   the stop has settled);
    /// - stopped, with a free slot, memory, and no task with an earlier
    ///   deadline waiting for another copy: a start begins (in the
    ///   background), `Waiting { runtime_starting }`;
    /// - stopped otherwise: the least recently used idle, unreserved gateway
    ///   is stopped (one at a time), and the task waits `runtime_busy` until
    ///   its deadline (`hermes_start_wait_s` from its first call, kept across
    ///   calls), then `Unavailable { runtime_busy }`;
    /// - its starts failed: `Unavailable { gateway_start_failed }` until
    ///   [`Self::clear_failure`].
    ///
    /// A copy whose home has no task token (suspended) is never started.
    #[allow(clippy::too_many_lines)] // one decision, in order
    pub async fn ensure_running(&self, id: &InstanceId, task_id: &str) -> StartState {
        // Before anything is started: the home and its task token.
        let home = match HermesHome::instance_at(&self.shared.cfg.connector_dir, id.as_str()) {
            Ok(h) if h.root().is_dir() => h.with_lookup(self.shared.cfg.copy_lookup(id)),
            _ => return self.unavailable(task_id, "no_home", 0, "no_home"),
        };
        if !home.peer_tokens().iter().any(|t| t.name == id.as_str()) {
            return self.unavailable(task_id, "no_task_token", 0, "no_task_token");
        }
        // The memory reading, before the lock (a child process).
        let mem = self.shared.cfg.probe.available_memory_mb().await;
        let now = Instant::now();
        let now_ts = self.shared.cfg.clock.now();
        let max = self.shared.cfg.settings.hermes_max_running;
        let mut st = self.lock();
        if st.closed {
            return self.unavailable_locked(&mut st, task_id, "shutting_down", 0, "shutting_down");
        }
        let memory_low = self.memory_gate(&mut st, mem);
        // Waiters past their deadline hold no place in the queue.
        st.waiters.retain(|t, w| t == task_id || w.until >= now_ts);
        let slot = st.slots.entry(id.clone()).or_insert_with(Slot::new);
        if slot.fences > 0 {
            self.waiter(&mut st, task_id, id, WaitingOn::RuntimeStarting);
            self.busy_warning(&mut st);
            return StartState::Waiting {
                on: WaitingOn::RuntimeStarting,
                until: None,
            };
        }
        match &mut slot.phase {
            Phase::Ready { gw, reserved } => {
                let gw = gw.clone();
                reserved
                    .entry(task_id.to_owned())
                    .or_insert(now + RESERVE_FOR);
                st.waiters.remove(task_id);
                self.busy_warning(&mut st);
                return StartState::Ready(gw);
            }
            Phase::Starting(_) => {
                self.waiter(&mut st, task_id, id, WaitingOn::RuntimeStarting);
                self.busy_warning(&mut st);
                return StartState::Waiting {
                    on: WaitingOn::RuntimeStarting,
                    until: None,
                };
            }
            Phase::Failed { attempts, detail } => {
                let (a, d) = (*attempts, detail.clone());
                return self.unavailable_locked(&mut st, task_id, "gateway_start_failed", a, &d);
            }
            Phase::Stopping(_) | Phase::Stopped => {}
        }
        let stopping_self = matches!(st.slots.get(id).map(|s| &s.phase), Some(Phase::Stopping(_)));
        let w = self.waiter(&mut st, task_id, id, WaitingOn::RuntimeBusy);
        if now_ts > w.until {
            return self.unavailable_locked(&mut st, task_id, "runtime_busy", 0, "start_wait");
        }
        let full = Self::running(&st) >= max;
        // Fairness: a task waiting longer for another stopped copy goes
        // first, so no queued task is starved past its deadline.
        let earlier = st.waiters.iter().any(|(t, o)| {
            t != task_id
                && o.on == WaitingOn::RuntimeBusy
                && o.polled.elapsed() < WAITER_STALE
                && o.instance != *id
                && o.until < w.until
                && st
                    .slots
                    .get(&o.instance)
                    .is_none_or(|s| matches!(s.phase, Phase::Stopped))
        });
        if full || memory_low || stopping_self || earlier {
            // Make room: the least recently used idle, unreserved gateway,
            // one at a time (a stop in flight already makes room).
            let stopping = st
                .slots
                .values()
                .any(|s| matches!(s.phase, Phase::Stopping(_)));
            let victim = if (full || memory_low) && !stopping && !stopping_self {
                st.slots
                    .iter()
                    .filter(|(vid, s)| {
                        *vid != id
                            && matches!(s.phase, Phase::Ready { .. })
                            && s.open_tasks == 0
                            && !s.reserved_now(now)
                    })
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(vid, _)| vid.clone())
            } else {
                None
            };
            let begun = victim.and_then(|v| self.begin_stop(&mut st, &v, true).map(|b| (v, b)));
            self.busy_warning(&mut st);
            drop(st);
            if let Some((v, b)) = begun {
                let me = self.clone();
                tokio::spawn(async move { me.run_stop(&v, b, GatewayCause::LruStop).await });
            }
            return StartState::Waiting {
                on: WaitingOn::RuntimeBusy,
                until: Some(w.until),
            };
        }
        // Start it, still under the same hold of the lock.
        let Some(slot) = st.slots.get_mut(id) else {
            return self.unavailable_locked(&mut st, task_id, "no_home", 0, "no_slot");
        };
        let (tx, rx) = watch::channel(false);
        slot.phase = Phase::Starting(rx);
        let epoch = slot.epoch;
        let payer = slot.payer;
        self.waiter(&mut st, task_id, id, WaitingOn::RuntimeStarting);
        self.busy_warning(&mut st);
        drop(st);
        self.emit(PoolEvent::ProcessChanged {
            instance_id: id.clone(),
            from: ProcessState::Stopped,
            to: ProcessState::Starting,
            cause: GatewayCause::FirstTask,
        });
        let me = self.clone();
        let id2 = id.clone();
        tokio::spawn(async move {
            me.run_start(&id2, home, payer, epoch).await;
            let _ = tx.send(true);
        });
        StartState::Waiting {
            on: WaitingOn::RuntimeStarting,
            until: None,
        }
    }

    /// Poll [`Self::ensure_running`] until it is ready or unavailable, or
    /// `within` passes (then the last `Waiting`).
    pub async fn wait_running(
        &self,
        id: &InstanceId,
        task_id: &str,
        within: Duration,
    ) -> StartState {
        let deadline = Instant::now() + within;
        loop {
            let s = self.ensure_running(id, task_id).await;
            if !matches!(s, StartState::Waiting { .. }) || Instant::now() >= deadline {
                return s;
            }
            tokio::time::sleep(READY_POLL).await;
        }
    }

    fn epoch_is(&self, id: &InstanceId, epoch: u64) -> bool {
        let st = self.lock();
        !st.closed
            && st
                .slots
                .get(id)
                .is_some_and(|s| s.epoch == epoch && matches!(s.phase, Phase::Starting(_)))
    }

    /// The start: up to `port_attempts` tries, each on a fresh port.
    async fn run_start(&self, id: &InstanceId, home: HermesHome, payer: Option<Payer>, epoch: u64) {
        let attempts = self.shared.cfg.port_attempts.max(1);
        let mut last = String::from("not_started");
        let mut tried = 0;
        for _ in 0..attempts {
            if !self.epoch_is(id, epoch) {
                return;
            }
            tried += 1;
            match self.start_one(id, &home, payer, epoch).await {
                Ok(gw) => {
                    let won = {
                        let mut st = self.lock();
                        // Reserved at once for this copy's waiting tasks,
                        // under this lock: no other copy's waiter can stop
                        // it before they poll.
                        let until = Instant::now() + RESERVE_FOR;
                        let reserved: BTreeMap<String, Instant> = st
                            .waiters
                            .iter()
                            .filter(|(_, w)| &w.instance == id && w.polled.elapsed() < WAITER_STALE)
                            .map(|(t, _)| (t.clone(), until))
                            .collect();
                        let closed = st.closed;
                        match st.slots.get_mut(id) {
                            Some(s)
                                if !closed
                                    && s.epoch == epoch
                                    && s.fences == 0
                                    && matches!(s.phase, Phase::Starting(_)) =>
                            {
                                s.phase = Phase::Ready {
                                    gw: gw.clone(),
                                    reserved,
                                };
                                s.last_used = Instant::now();
                                s.idle_since = Some(Instant::now());
                                true
                            }
                            _ => false,
                        }
                    };
                    if won {
                        self.emit(PoolEvent::ProcessChanged {
                            instance_id: id.clone(),
                            from: ProcessState::Starting,
                            to: ProcessState::Running,
                            cause: GatewayCause::FirstTask,
                        });
                    } else {
                        // A lifecycle stop or the shutdown came first
                        // (§ 4.2): stop what this start made.
                        gw.stop().await;
                    }
                    return;
                }
                Err(StartError::Cancelled) => return,
                Err(StartError::Fatal(d)) => {
                    last = d;
                    break;
                }
                Err(StartError::Retry(d)) => last = d,
            }
        }
        let failed = {
            let mut st = self.lock();
            match st.slots.get_mut(id) {
                Some(s) if s.epoch == epoch && matches!(s.phase, Phase::Starting(_)) => {
                    s.phase = Phase::Failed {
                        attempts: tried,
                        detail: last.clone(),
                    };
                    true
                }
                _ => false,
            }
        };
        if failed {
            batonly_core::elog!(
                "batonly-connector: Hermes copy {id}: its gateway did not become ready after {tried} start(s) ({last}): gateway_start_failed"
            );
            self.emit(PoolEvent::ProcessChanged {
                instance_id: id.clone(),
                from: ProcessState::Starting,
                to: ProcessState::Stopped,
                cause: GatewayCause::StartFailed,
            });
        }
    }

    /// One start: a test's fake, or [`Self::start_once`].
    async fn start_one(
        &self,
        id: &InstanceId,
        home: &HermesHome,
        payer: Option<Payer>,
        epoch: u64,
    ) -> Result<InstanceGateway, StartError> {
        #[cfg(all(any(test, feature = "test-util"), not(windows)))]
        {
            let fake = self
                .shared
                .fake_start
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(f) = fake {
                let hash = self
                    .shared
                    .tokens
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(id)
                    .map(|r| r.token_sha256.clone());
                if let (Some(p), Some(h)) = (payer, hash) {
                    self.rotate_probe(id, home, p, &h).await?;
                }
                return f(id.clone(), home.clone()).await.map_err(StartError::Retry);
            }
        }
        self.start_once(id, home, payer, epoch).await
    }

    /// A fresh probe secret for this start (the last one may sit in the
    /// copy's `state.db`, and so in an export): the copy's proxy profile is
    /// registered again with it, with the token its home holds (checked
    /// against the registered hash), disabled. Only while the profile has no
    /// session and no call in flight, and the copy no open task: otherwise
    /// the current secret stays (a session is never ended by a start). A
    /// rotation drops the profile's memory of its last session's end, so a
    /// late call with its token then gets `403 task_ended` rather than that
    /// session's own reason: still refused, nothing upstream. Returns the
    /// probe turn's text.
    async fn rotate_probe(
        &self,
        id: &InstanceId,
        home: &HermesHome,
        payer: Payer,
        hash: &str,
    ) -> Result<String, StartError> {
        let route = self
            .shared
            .cfg
            .route(payer)
            .map_err(|_| StartError::Fatal("no_proxy_route".into()))?;
        let token = super::config_api_key(home)
            .filter(|t| super::sha256_hex(t.as_bytes()) == hash)
            .ok_or_else(|| StartError::Fatal("lockdown: model".into()))?;
        let pid = profile_id(id).map_err(|_| StartError::Fatal("profile_id".into()))?;
        // Never under a session: re-registering would end it. While the
        // copy has a task open, or its profile a session or a call in
        // flight, the current secret stays.
        let open = self.lock().slots.get(id).is_some_and(|s| s.open_tasks > 0);
        if open || route.profiles.profile_busy(&pid) {
            let current = self
                .shared
                .tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(id)
                .map(|r| super::probe_text(r.probe.expose()));
            return current.ok_or_else(|| StartError::Fatal("not_registered".into()));
        }
        match route.profiles.remove_profile(&pid).await {
            Ok(()) | Err(batonly_proxy::ProxyError::UnknownProfile(_)) => {}
            Err(_) => return Err(StartError::Retry("proxy_remove_profile".into())),
        }
        let probe = batonly_proxy::Secret::generate_probe();
        route
            .profiles
            .add_profile(
                pid,
                batonly_proxy::ProfileSpec {
                    token: batonly_proxy::Secret::new(token),
                    payer: super::proxy_payer(payer),
                    refuse_tools: true,
                    allowed_tools: self.shared.cfg.proxy_tools_allowed(),
                    probe_secret: Some(probe.clone()),
                    // A Hermes gateway fails the turn on a 403.
                    idle_refusal: batonly_proxy::IdleRefusal::Forbidden,
                },
            )
            .map_err(|_| StartError::Fatal("proxy_add_profile".into()))?;
        let text = super::probe_text(probe.expose());
        if let Some(r) = self
            .shared
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(id)
        {
            r.probe = probe;
        }
        Ok(text)
    }

    /// One start on a fresh port: the lockdown on the home, then the
    /// gateway under its own supervisor, then readiness.
    #[allow(clippy::too_many_lines)] // one sequence, in order
    async fn start_once(
        &self,
        id: &InstanceId,
        home: &HermesHome,
        payer: Option<Payer>,
        epoch: u64,
    ) -> Result<InstanceGateway, StartError> {
        let cfg = &self.shared.cfg;
        let payer = payer.ok_or_else(|| StartError::Fatal("no_payer".into()))?;
        let route = cfg
            .route(payer)
            .map_err(|_| StartError::Fatal("no_proxy_route".into()))?;
        let port = super::free_loopback_port()
            .map_err(|e| StartError::Retry(format!("port_{:?}", e.kind()).to_lowercase()))?;
        set_port(home, port).map_err(StartError::Fatal)?;
        // The lockdown before every start (the supervisor's own checks run
        // again at the spawn).
        let hash = self
            .shared
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(|r| r.token_sha256.clone());
        // Registered (create or `register_profile`) before any start.
        let Some(hash) = hash else {
            return Err(StartError::Fatal("not_registered".into()));
        };
        let probe = self.rotate_probe(id, home, payer, &hash).await?;
        let hash = Some(hash);
        let keys: Vec<String> = cfg
            .model_keys
            .iter()
            .map(|k| k.expose().to_owned())
            .collect();
        // The lockdown reads every file of the home: off the async threads.
        let (h2, id2, route2) = (home.clone(), id.clone(), route.clone());
        tokio::task::spawn_blocking(move || {
            let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            super::refresh_model_address(&h2, &id2, &route2)?;
            check_home(
                &h2,
                &HomeExpectations {
                    instance_id: &id2,
                    route: &route2,
                    token_sha256: hash.as_deref(),
                    // The skills were checked when written; before a start
                    // the `SOUL.md` record is what counts.
                    skills: None,
                    model_keys: &keys,
                },
            )
        })
        .await
        .map_err(|e| StartError::Fatal(format!("lockdown: {e}")))?
        .map_err(|e| StartError::Fatal(format!("lockdown: {e}")))?;
        let mut hc =
            HermesConfig::from_home(home).map_err(|e| StartError::Fatal(format!("config: {e}")))?;
        hc.probe_text = probe;
        hc.mode2 = payer == Payer::Requester;
        hc.mode1_file_turns = crate::runtime::hermes::COPY_MODE1_FILE_TURNS;
        let adapter = HermesAdapter::new(hc, Arc::new(crate::clock::SystemClock))
            .map_err(|e| StartError::Fatal(format!("adapter: {e}")))?;
        let supervisor = GatewaySupervisor::start_checked(
            home.clone(),
            cfg.hermes_bin.clone(),
            cfg.supervisor.clone(),
            cfg.version_gate.clone(),
        );
        adapter.set_gate(supervisor.gate(), supervisor.connection_check());
        let (probe_adapter, probe_sup) = (adapter.clone(), supervisor.clone());
        let gw = InstanceGateway {
            inner: Arc::new(Gw {
                real: Some(Real {
                    adapter,
                    supervisor,
                }),
                home: home.clone(),
                port,
                on_stop: None,
                stop_takes: Duration::ZERO,
            }),
        };
        let deadline = Instant::now() + cfg.start_attempt_timeout;
        let mut unavailable_since: Option<Instant> = None;
        let mut last = String::from("timeout");
        loop {
            if !self.epoch_is(id, epoch) {
                gw.stop().await;
                return Err(StartError::Cancelled);
            }
            match probe_adapter.readiness().await {
                // Before it serves (its profile still off): what a crash
                // left queued or started in the home is ended (#425 R-B).
                Readiness::Ready { .. } => match probe_adapter.drain_admissions().await {
                    Ok(_) => return Ok(gw),
                    Err(e) => {
                        gw.stop().await;
                        batonly_core::elog!(
                            "batonly-connector: Hermes copy {id}: the gateway on port {port} kept admissions from before its start ({e}); trying another port"
                        );
                        return Err(StartError::Retry(
                            super::super::control::STALE_ADMISSION.into(),
                        ));
                    }
                },
                Readiness::WarmingUp => unavailable_since = None,
                Readiness::Unavailable(why) => {
                    last = why;
                    let verified = probe_sup.status().verified.is_some();
                    if verified {
                        let since = *unavailable_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= UNAVAILABLE_GRACE {
                            break;
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(READY_POLL).await;
        }
        gw.stop().await;
        batonly_core::elog!(
            "batonly-connector: Hermes copy {id}: the gateway on port {port} did not become ready ({last}); trying another port"
        );
        Err(StartError::Retry("not_ready".into()))
    }

    /// A task of copy `id` starts its turn (§ 5.3): under the pool's lock,
    /// the copy must be running with no lifecycle step in progress, its open
    /// count goes up, any reservation is let go, and its proxy profile is
    /// enabled. Returns the gateway for this task: **PR 6 sends the turn
    /// through this handle only** ([`InstanceGateway`]).
    ///
    /// # Errors
    ///
    /// The copy has no running gateway (it stopped meanwhile, or is being
    /// suspended), or the proxy refused; nothing changed then.
    pub(super) fn task_started(
        &self,
        id: &InstanceId,
        task_id: &str,
    ) -> Result<InstanceGateway, crate::instances::RuntimeError> {
        let mut st = self.lock();
        st.waiters.remove(task_id);
        let Some(s) = st.slots.get_mut(id) else {
            return Err(super::write_err("not_running"));
        };
        let gw = match (&mut s.phase, s.fences) {
            (Phase::Ready { gw, reserved }, 0) => {
                reserved.remove(task_id);
                gw.clone()
            }
            _ => return Err(super::write_err("not_running")),
        };
        let payer = s.payer;
        if !self.set_profile(payer, id, true) {
            // Leave it as it was: disabled unless another task runs.
            if s.open_tasks == 0 {
                self.set_profile(payer, id, false);
            }
            return Err(super::write_err("proxy_enable"));
        }
        if let Some(s) = st.slots.get_mut(id) {
            s.open_tasks += 1;
            s.last_used = Instant::now();
            s.idle_since = None;
        }
        self.busy_warning(&mut st);
        Ok(gw)
    }

    /// A task of copy `id` ended: under the pool's lock, the last one
    /// disables the proxy profile (never while another task runs), and a
    /// gateway over `hermes_max_rss_mb` is restarted now, at this idle
    /// point.
    pub(super) async fn task_ended(&self, id: &InstanceId) {
        {
            let mut st = self.lock();
            let Some(s) = st.slots.get_mut(id) else {
                return;
            };
            s.open_tasks = s.open_tasks.saturating_sub(1);
            s.last_used = Instant::now();
            if s.open_tasks > 0 {
                return;
            }
            s.idle_since = Some(Instant::now());
            let payer = s.payer;
            self.set_profile(payer, id, false);
        }
        self.rss_check(id).await;
    }

    /// Stop copy `id`'s gateway if it is idle and over `hermes_max_rss_mb`.
    async fn rss_check(&self, id: &InstanceId) {
        let Some(gw) = self.gateway(id) else {
            return;
        };
        let pid = gw
            .supervisor()
            .and_then(|s| s.status().verified.map(|v| v.pid));
        let Some(rss) = self.shared.cfg.probe.gateway_rss_mb(gw.home(), pid).await else {
            return;
        };
        let max = self.shared.cfg.settings.hermes_max_rss_mb;
        if rss <= max {
            return;
        }
        let begun = {
            let mut st = self.lock();
            // The same gateway, still idle and unreserved (checked again
            // in `begin_stop`).
            let same = matches!(&st.slots.get(id).map(|s| &s.phase), Some(Phase::Ready { gw: g, .. }) if g.same(&gw));
            if !same {
                return;
            }
            let b = self.begin_stop(&mut st, id, true);
            if b.is_some() {
                st.rss_warned.insert(id.clone(), rss);
            }
            b
        };
        let Some(b) = begun else {
            return;
        };
        self.emit(PoolEvent::Warning {
            code: "rss_restart",
            params: serde_json::json!({
                "instance_id": id.as_str(),
                "rss_mb": rss,
                "max_rss_mb": max,
            }),
        });
        self.run_stop(id, b, GatewayCause::RssRestart).await;
    }

    /// Idle stop (`hermes_idle_stop_s`), the RSS check, and (HM-07) a daily
    /// sweep of every stopped copy's home of records past the retention
    /// period, idle session stores included.
    pub(super) async fn tick(&self) {
        let idle_for = Duration::from_secs(self.shared.cfg.settings.hermes_idle_stop_s);
        let now = Instant::now();
        let (stale, check): (Vec<(InstanceId, Begun)>, Vec<InstanceId>) = {
            let mut st = self.lock();
            let mut stale_ids = Vec::new();
            let mut check = Vec::new();
            for (id, s) in &st.slots {
                if !matches!(s.phase, Phase::Ready { .. }) || s.open_tasks > 0 {
                    continue;
                }
                if s.idle_since.is_some_and(|t| t.elapsed() >= idle_for) && !s.reserved_now(now) {
                    stale_ids.push(id.clone());
                } else {
                    check.push(id.clone());
                }
            }
            let stale = stale_ids
                .into_iter()
                .filter_map(|id| self.begin_stop(&mut st, &id, true).map(|b| (id, b)))
                .collect();
            (stale, check)
        };
        for (id, b) in stale {
            self.run_stop(&id, b, GatewayCause::IdleStop).await;
        }
        for id in check {
            self.rss_check(&id).await;
        }
        self.sweep_stopped().await;
    }

    /// HM-07 for copies whose gateway doesn't run: each home is swept at
    /// most once a day, under a fence (no start meanwhile).
    async fn sweep_stopped(&self) {
        let root = {
            let mut p = self.shared.cfg.connector_dir.clone();
            p.extend(super::super::profile::HERMES_INSTANCE_HOMES_DIR.split('/'));
            p
        };
        // Listed off the async threads.
        let Ok(Ok(ids)) = tokio::task::spawn_blocking(move || {
            std::fs::read_dir(&root).map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str()?.parse::<InstanceId>().ok())
                    .collect::<Vec<_>>()
            })
        })
        .await
        else {
            return;
        };
        for id in ids {
            // Only a recorded copy (registered with its proxy, or one the
            // pool knows): nothing is made for a directory no record names
            // (the instance sweep quarantines those).
            let known = self
                .shared
                .tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&id);
            // Its lifecycle fence, taken here under the lock; skipped while
            // anything else holds one, or while its gateway runs.
            let fence = {
                let mut st = self.lock();
                if !known && !st.slots.contains_key(&id) {
                    continue;
                }
                let s = st.slots.entry(id.clone()).or_insert_with(Slot::new);
                let due = s.swept.is_none_or(|t| t.elapsed() >= STOPPED_SWEEP_EVERY);
                if !due || s.fences > 0 || !matches!(s.phase, Phase::Stopped | Phase::Failed { .. })
                {
                    continue;
                }
                s.swept = Some(Instant::now());
                s.fences += 1;
                Fence {
                    pool: self.clone(),
                    id: id.clone(),
                }
            };
            let Ok(home) = HermesHome::instance_at(&self.shared.cfg.connector_dir, id.as_str())
                .map(|h| h.with_lookup(self.shared.cfg.copy_lookup(&id)))
            else {
                continue;
            };
            let swept = tokio::task::spawn_blocking(move || {
                let now = std::time::SystemTime::now();
                home.sweep_stopped(now)
            })
            .await;
            if let Ok(Err(e)) = swept {
                batonly_core::elog!(
                    "batonly-connector: warning: Hermes copy {id}: could not sweep its home of old records ({e}); tried again tomorrow"
                );
            }
            drop(fence);
        }
    }

    /// Under the lock: a running gateway becomes `Stopping` (the epoch
    /// moves on, and its proxy profile is disabled). With `only_idle` (LRU,
    /// idle and RSS stops) only a gateway with no open task and no
    /// reservation, checked here under the lock.
    fn begin_stop(&self, st: &mut State, id: &InstanceId, only_idle: bool) -> Option<Begun> {
        let now = Instant::now();
        let s = st.slots.get_mut(id)?;
        let Phase::Ready { gw, .. } = &s.phase else {
            return None;
        };
        if only_idle && (s.open_tasks > 0 || s.reserved_now(now)) {
            return None;
        }
        let gw = gw.clone();
        s.epoch += 1;
        let (tx, rx) = watch::channel(false);
        s.phase = Phase::Stopping(rx);
        let payer = s.payer;
        self.set_profile(payer, id, false);
        Some(Begun {
            gw: Some(gw),
            wait: None,
            done: Some(tx),
            from: ProcessState::Running,
        })
    }

    /// Stop copy `id`'s gateway, if one runs or starts, and wait until it
    /// has. A start in flight is called off: the slot stays `Stopping` until
    /// that start has settled (and stopped what it made), so no other start
    /// begins on the home meanwhile. Its proxy profile is disabled (a
    /// lifecycle stop disables it even under an open task: the copy is
    /// being suspended or purged). A failed start's mark stays whatever
    /// stops: only a passing verify clears it ([`Self::clear_failure`], B's
    /// `instance retry`), so a token change or a skills sync between a
    /// failed start and the daemon's tick never loses it (R852-03).
    pub async fn stop(&self, id: &InstanceId, cause: GatewayCause) {
        let lifecycle = cause == GatewayCause::Lifecycle;
        let begun = {
            let mut st = self.lock();
            let Some(s) = st.slots.get_mut(id) else {
                return;
            };
            let payer = s.payer;
            if lifecycle {
                self.set_profile(payer, id, false);
            }
            let Some(s) = st.slots.get_mut(id) else {
                return;
            };
            match &s.phase {
                Phase::Ready { .. } => self.begin_stop(&mut st, id, !lifecycle),
                Phase::Starting(srx) => {
                    let srx = srx.clone();
                    s.epoch += 1;
                    let (tx, rx) = watch::channel(false);
                    s.phase = Phase::Stopping(rx);
                    Some(Begun {
                        gw: None,
                        wait: Some(srx),
                        done: Some(tx),
                        from: ProcessState::Starting,
                    })
                }
                Phase::Stopping(orx) => Some(Begun {
                    gw: None,
                    wait: Some(orx.clone()),
                    done: None,
                    from: ProcessState::Running,
                }),
                Phase::Failed { .. } | Phase::Stopped => None,
            }
        };
        if let Some(b) = begun {
            self.run_stop(id, b, cause).await;
        }
    }

    /// Run a begun stop to its end in a task of its own, and wait for it.
    /// A caller that is dropped meanwhile (a canceled request, a timeout)
    /// leaves the stop running: the slot never stays `Stopping`, and those
    /// waiting on it are woken only once it has really finished.
    async fn run_stop(&self, id: &InstanceId, b: Begun, cause: GatewayCause) {
        let me = self.clone();
        let id = id.clone();
        let _ = tokio::spawn(async move { me.finish_stop(&id, b, cause).await }).await;
    }

    /// The rest of a stop, without the lock: wait for what is in flight,
    /// stop the gateway, then (if this stop owns the `Stopping`) settle it.
    async fn finish_stop(&self, id: &InstanceId, b: Begun, cause: GatewayCause) {
        if let Some(mut rx) = b.wait {
            let _ = rx.wait_for(|d| *d).await;
        }
        if let Some(g) = &b.gw {
            g.stop().await;
        }
        let Some(tx) = b.done else {
            return;
        };
        {
            let mut st = self.lock();
            if let Some(s) = st.slots.get_mut(id)
                && matches!(s.phase, Phase::Stopping(_))
            {
                s.phase = Phase::Stopped;
                s.idle_since = None;
            }
        }
        let _ = tx.send(true);
        self.emit(PoolEvent::ProcessChanged {
            instance_id: id.clone(),
            from: b.from,
            to: ProcessState::Stopped,
            cause,
        });
    }

    /// Close the pool for good: no start begins after this, and a start in
    /// flight publishes nothing ([`State::closed`]). Synchronous, so the
    /// shutdown closes the pool itself before anything else can run, not
    /// only once its stop task is first polled.
    pub(super) fn close(&self) {
        self.lock().closed = true;
    }

    /// Stop every copy gateway, for good: the pool is closed first, under
    /// its lock, so nothing starts after this ([`State::closed`]).
    pub(super) async fn stop_all(&self) {
        let ids: Vec<InstanceId> = {
            let mut st = self.lock();
            st.closed = true;
            st.slots.keys().cloned().collect()
        };
        for id in ids {
            self.stop(&id, GatewayCause::Lifecycle).await;
        }
    }
}

enum StartError {
    /// Try again on another port.
    Retry(String),
    /// Not a port problem: stop trying.
    Fatal(String),
    /// A lifecycle stop came first.
    Cancelled,
}

/// Write `port` into the home's `.env`, keeping its tokens.
fn set_port(home: &HermesHome, port: u16) -> Result<(), String> {
    let facts = home.gateway_facts().map_err(|e| format!("env: {e}"))?;
    let peers: Vec<PeerToken> = home
        .peer_tokens()
        .into_iter()
        .filter(|t| t.name != CONNECTOR_PEER_NAME)
        .collect();
    let env = super::super::profile::GatewayEnv {
        port,
        connector: PeerToken {
            name: CONNECTOR_PEER_NAME.into(),
            token: facts.connector_token,
        },
        peers,
        max_turns: super::super::profile::HERMES_MAX_TURNS_CAP,
        reply_timeout_s: super::REPLY_TIMEOUT_S,
        drain_timeout_s: super::DRAIN_TIMEOUT_S,
    };
    home.write_env(&env).map_err(|e| format!("env: {e}"))
}
