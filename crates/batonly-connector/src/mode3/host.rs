//! B's Mode 3 attempt host ([mode3.md § 7.2], § 7.6): the one place that
//! runs an attempt from `tunnel.request` to teardown, on Hermes (a gateway
//! per attempt, described first) or on OpenClaw (a slot of B's gateway,
//! "OpenClaw" below).
//!
//! The orchestrator owns the task and calls this through
//! [`crate::orchestrator::Mode3Host`]; the host owns everything of the
//! attempt. For a task that has passed admission (and approval) it:
//!
//! 1. begins the tunnel record and queues `tunnel.request`
//!    ([`Tunnels::begin_attempt`]); the task stays `SUBMITTED`;
//! 2. registers the attempt's own proxy profile ([`AttemptProxy`]), builds
//!    its Hermes home ([`AttemptHome`]) and starts its gateway, while A
//!    prepares the sandbox (the gateway takes 10 s or more, and that time
//!    counts against the start window);
//! 3. waits for A's offer until the start window's deadline;
//! 4. creates the socket directory, binds the attach socket with
//!    `[mode3] max_stream_bytes`, publishes the attempt for the master's
//!    `tunnel attach`, and starts the master under its supervisor;
//! 5. waits for the master and for the gateway's gate, marks the record
//!    `running`, and only then starts the turn
//!    ([`Orchestrator::mode3_start_turn`]), which submits through the one
//!    path every task uses and so asks [`Mode3Host::check_before_turn`]
//!    before every submit.
//!
//! The adapter that sends to the gateway is registered with the
//! [`Mode3Router`] under the task and was given the supervisor's gate and
//! connection check ([`HermesAdapter::set_gate`]) before anything can be
//! sent: it never sends to a port the supervisor has not shown to be its
//! gateway's own (M3-09).
//!
//! **One owner per attempt.** Each attempt has one task that runs the steps
//! above, then watches it (the 60 s detach rule, the master supervisor, the
//! task) and ends it. Every other trigger (A's `tunnel.close`, the sweep)
//! only asks that task to end ([`Entry::request`]); the first request wins.
//! The end is the same for all of them:
//!
//! 1. the turn is stopped and the task ended `FAILED`
//!    `sandbox_unavailable` (resubmittable) when it is still open
//!    ([`Orchestrator::mode3_fail`]; the terminal event is sent there);
//! 2. the attempt's adapter is unregistered and stopped;
//! 3. the master and the attach socket are stopped, then the gateway's
//!    process group, the shims and the attempt's directory;
//! 4. the record is ended and `tunnel.close` is queued
//!    ([`Tunnels::teardown`]), with the socket directory and the stream
//!    secret removed;
//! 5. the attempt's proxy token is ended.
//!
//! This differs from § 7.6's list in one place: the record's step (close,
//! then deleting the attempt's directory) comes after the gateway is
//! stopped, since the directory is the gateway's home. Every step is
//! bounded and a failed one leaves its leftovers to the sweep.
//!
//! **A cancel's stop comes first.** A cancel (A's, a revocation, the
//! own-device mark withdrawn) marks the task `CANCELED` and only then
//! stops its turn, through this attempt's adapter and gateway
//! ([`Orchestrator::cancel_task`]). The owner sees the ended task within
//! a second, so without a wait it would unregister the adapter and drain
//! the gateway under that stop: the stop is then refused (a draining
//! Hermes gateway answers its session WebSocket with HTTP 403) or never
//! tried, and A is told the turn may still run when the teardown is about
//! to end it. So while the task's cancel has not recorded its outcome, the
//! end cuts the tunnel at once (the master and the attach socket, step 3's
//! first half) and then waits for it, at most
//! [`HostConfig::cancel_stop_wait`], before step 2.
//!
//! **OpenClaw** ([`AttemptHost::new_openclaw`]). The attempt has no gateway
//! and no home of its own: it runs in one of the slot agents of B's
//! gateway ([`crate::runtime::openclaw::slots`]). The steps that differ:
//!
//! - nothing of the attempt is written into OpenClaw's config before A's
//!   offer. After it, the attempt's own proxy profile is registered, the
//!   master started and the record marked `running`; then the slot is
//!   assigned ([`OpenClawAdapter::assign_slot`]: the workspace from the
//!   approved template, the entry and its provider in one patch, the
//!   read-back, `sandbox explain`, `tools.catalog`, the skills) and a
//!   [`SlotTurns`] adapter registered with the router;
//! - before every turn, [`OpenClawAdapter::check_slot_before_turn`]: the
//!   reviewed release (no opt-in), the lockdown of the file and of what the
//!   gateway runs, and the slot's whole read-back again;
//! - at the end, after a cancel's stop was waited for (above; it goes
//!   through the attempt's [`SlotTurns`] to the slot's session) and the
//!   master is stopped, the slot is released
//!   ([`OpenClawAdapter::release_slot`]): unbound for the wrapper, written
//!   idle with its provider removed, its sessions stopped and deleted, and
//!   then free or quarantined. Only then the record is ended; the attempt
//!   directory is deleted only once the workspace is gone, which needs the
//!   slot confirmed idle (else the sweep finishes it).
//!
//! [mode3.md § 7.2]: ../../../../docs/protocol/mode3.md

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::mode3::CloseReason;
use batonly_core::types::Timestamp;
use tokio::sync::watch;
use tokio::time::Instant;

use super::detach::{DETACH_END, LinkSource, watch_detach};
use super::diagnostics;
use super::hermes_home::{
    self, AttemptHome, AttemptProxy, AttemptSpec, GatewayListen, free_loopback_port,
};
use super::master::{
    ConnHook, MasterProcess, MasterSpec, SupervisorError, SupervisorHandle, supervise,
};
use super::policy::RestartPolicy;
use super::record::{BeginAttempt, TunnelEnd, Tunnels};
use super::registry::LiveAttempt;
use super::sockdir::SocketDir;
use super::tunnel::{AttachServer, TunnelStream, TunnelTransport};
use super::{AttemptName, CallLimits, Mode3Runtime};
use crate::clock::Clock;
use crate::mode2::ProxyMode2;
use crate::orchestrator::{Mode3Host, Mode3Turn, Orchestrator};
use crate::runtime::hermes::identity::GateState;
use crate::runtime::hermes::profile::{CONNECTOR_PEER_NAME, HERMES_MAX_TURNS_CAP, PeerToken};
use crate::runtime::hermes::supervisor::{GatewaySupervisor, SupervisorConfig, resolve_bin};
use crate::runtime::hermes::{HermesAdapter, HermesConfig};
use crate::runtime::mode3_router::Mode3Router;
use crate::runtime::openclaw::OpenClawAdapter;
use crate::runtime::openclaw::slot_turns::SlotTurns;
use crate::runtime::openclaw::slots::{SlotLease, SlotRelease, SlotRequest};
use crate::runtime::{AdapterError, RuntimeAdapter};
use crate::store::{TaskRecord, TunnelState};

/// How often the host looks at the store while it waits (for the offer, for
/// the gateway) and while it watches a running attempt.
const POLL: Duration = Duration::from_millis(500);
/// How often a running attempt is looked at.
const WATCH_EVERY: Duration = Duration::from_secs(1);
/// How long stopping the master may take.
const MASTER_STOP_WAIT: Duration = Duration::from_secs(30);
/// How long the master may take to come up, beyond its own start timeout.
const MASTER_MARGIN: Duration = Duration::from_secs(30);
/// How long copying a failed attempt's gateway logs may take
/// (`[mode3] keep_failure_logs`) before the teardown goes on without it.
const KEEP_LOGS_WAIT: Duration = Duration::from_secs(5);
/// How often the end looks whether a cancel of its task has finished.
const CANCEL_POLL: Duration = Duration::from_millis(50);
/// How long ending the attempt's proxy token may take.
const PROXY_END_WAIT: Duration = Duration::from_secs(30);

/// What the host needs from the daemon.
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// The data directory (absolute).
    pub data_dir: PathBuf,
    /// `<data>/connector`, where the approved templates are.
    pub connector_dir: PathBuf,
    /// The Hermes program (a name or a path; resolved at each start).
    pub hermes_bin: PathBuf,
    /// The `batonly-ssh` wrapper the shims run.
    pub wrapper: PathBuf,
    /// The running connector's executable, for the master's `ProxyCommand`.
    pub connector_program: PathBuf,
    /// How the gateway's supervisor backs off and stops.
    pub supervisor: SupervisorConfig,
    /// `[mode3] max_stream_bytes`.
    pub max_stream_bytes: u64,
    /// The start window (§ 5), seconds.
    pub start_window_s: u64,
    /// The per-call limits the wrapper enforces (§ 7.7).
    pub limits: CallLimits,
    /// Toolsets the running Hermes registers beyond the known ones.
    pub extra_toolsets: Vec<String>,
    /// How long stopping a gateway's process group may take.
    pub teardown_grace: Duration,
    /// How long the master may take to start.
    pub master_start_timeout: Duration,
    /// `[mode3] keep_failure_logs`: keep a failed attempt's gateway logs
    /// ([`super::diagnostics`]). Off by default.
    pub keep_failure_logs: bool,
    /// How long the end of an attempt waits for a cancel of its task that
    /// is still stopping the turn, before it takes the adapter and the
    /// gateway away (the module docs). Past the slowest stop of either
    /// runtime, so a stop that can finish does: OpenClaw's is up to 20 s
    /// for the stop plus up to 20 s to settle (`SlotTurns::cancel`),
    /// Hermes's up to 20 s. Under the core's `cancel_timeout` (45 s) for the
    /// runtime cancel itself; the core's stop may first wait up to another
    /// `cancel_timeout` for a start that is inside its submit.
    pub cancel_stop_wait: Duration,
    /// How long the end of an attempt waits for the connector's own end of
    /// its task (a key expiry or cap kill) to be recorded before it sends
    /// `tunnel.close` and ends the proxy profile (#802). Past the kill's
    /// slowest step: the proxy waits at most 100 s for an aborted call's
    /// cost (usage.md § Ending), beside the runtime stop.
    pub end_wait: Duration,
    /// Tests only: the SSH user (an unprivileged test sshd authenticates
    /// the user it runs as).
    #[cfg(feature = "test-util")]
    pub test_ssh_user: Option<String>,
}

impl HostConfig {
    /// The defaults for `data_dir`: the start window of 1 h (§ 5), the
    /// default stream limit and call limits (§ 7.7).
    #[must_use]
    pub fn new(
        data_dir: PathBuf,
        connector_dir: PathBuf,
        hermes_bin: PathBuf,
        wrapper: PathBuf,
        connector_program: PathBuf,
    ) -> Self {
        Self {
            data_dir,
            connector_dir,
            hermes_bin,
            wrapper,
            connector_program,
            supervisor: SupervisorConfig::default(),
            max_stream_bytes: super::DEFAULT_MAX_STREAM_BYTES,
            start_window_s: 3600,
            limits: CallLimits::DEFAULT,
            extra_toolsets: Vec::new(),
            teardown_grace: Duration::from_secs(10),
            master_start_timeout: super::master::DEFAULT_START_TIMEOUT,
            keep_failure_logs: false,
            cancel_stop_wait: Duration::from_secs(40),
            end_wait: Duration::from_secs(120),
            #[cfg(feature = "test-util")]
            test_ssh_user: None,
        }
    }
}

/// The stream transport the attach sockets use: whichever
/// [`super::relay_transport::RelayTunnelTransport`] the daemon has now, so a
/// relay reconnect (a new hello, maybe a new stream URL) reaches attempts
/// already running. With none, a connect fails and the master restarts under
/// its backoff; the 60 s detach rule watches the gap.
#[derive(Debug)]
pub struct LiveTransport {
    tunnels: Arc<Tunnels>,
}

impl LiveTransport {
    /// A transport that follows `tunnels`' current one.
    #[must_use]
    pub fn new(tunnels: Arc<Tunnels>) -> Self {
        Self { tunnels }
    }
}

#[async_trait]
impl TunnelTransport for LiveTransport {
    async fn connect(&self, attempt: &AttemptName, conn: u32) -> io::Result<Box<dyn TunnelStream>> {
        match self.tunnels.transport() {
            Some(t) => TunnelTransport::connect(&*t, attempt, conn).await,
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the relay's stream is not available",
            )),
        }
    }
}

impl LinkSource for LiveTransport {
    fn link_state(
        &self,
        attempt: &AttemptName,
        conn: u32,
    ) -> Option<watch::Receiver<batonly_relay_client::stream::LinkState>> {
        self.tunnels.transport()?.link_state(attempt, conn)
    }
}

/// How an attempt ends, asked of its owner.
#[derive(Debug, Clone)]
struct EndRequest {
    /// End the task `FAILED sandbox_unavailable` if it is still open.
    fail: Option<Failure>,
    /// What the tunnel record does.
    tunnel: TunnelEnd,
}

#[derive(Debug, Clone)]
struct Failure {
    detail: String,
    side_effects: bool,
}

impl EndRequest {
    fn failed(detail: &str, side_effects: bool, tunnel: TunnelEnd) -> Self {
        Self {
            fail: Some(Failure {
                detail: detail.to_owned(),
                side_effects,
            }),
            tunnel,
        }
    }

    /// A failure on B's side before the turn: `tunnel.close` `error` with a
    /// B detail code.
    fn setup(why: &str, code: &str) -> Self {
        Self::failed(
            why,
            false,
            TunnelEnd::Close(CloseReason::Error, Some(code.to_owned())),
        )
    }

    /// The task ended by itself: only the attempt is left to end.
    fn task_ended() -> Self {
        Self {
            fail: None,
            tunnel: TunnelEnd::Close(CloseReason::TaskEnded, None),
        }
    }
}

/// What an attempt holds while it runs. Taken apart at its end.
#[derive(Default)]
struct Parts {
    attempt: Option<AttemptName>,
    proxy: Option<AttemptProxy>,
    home: Option<AttemptHome>,
    gateway: Option<GatewaySupervisor>,
    server: Option<Arc<AttachServer>>,
    master: Option<SupervisorHandle>,
    /// OpenClaw: the slot the attempt runs in, once assigned.
    slot: Option<SlotLease>,
}

/// One attempt, as the host and its owner task share it.
struct Entry {
    task_id: String,
    end: watch::Sender<Option<EndRequest>>,
    /// When the current turn started, for the detach rule.
    turn: watch::Sender<Option<Instant>>,
    /// Whether the turn was submitted (so a loss may have side effects).
    turn_started: AtomicBool,
    parts: Mutex<Parts>,
}

impl Entry {
    fn new(task_id: &str) -> Self {
        Self {
            task_id: task_id.to_owned(),
            end: watch::channel(None).0,
            turn: watch::channel(None).0,
            turn_started: AtomicBool::new(false),
            parts: Mutex::new(Parts::default()),
        }
    }

    fn parts(&self) -> std::sync::MutexGuard<'_, Parts> {
        self.parts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks the owner to end the attempt; the first request stands.
    fn request(&self, req: EndRequest) {
        self.end.send_if_modified(|v| {
            if v.is_none() {
                *v = Some(req);
                true
            } else {
                false
            }
        });
    }

    fn ending(&self) -> bool {
        self.end.borrow().is_some()
    }

    fn attempt(&self) -> Option<AttemptName> {
        self.parts().attempt.clone()
    }
}

/// Runs `f` unless the attempt is asked to end first.
async fn or_end<T>(
    rx: &mut watch::Receiver<Option<EndRequest>>,
    f: impl Future<Output = T>,
) -> Result<T, EndRequest> {
    if let Some(r) = rx.borrow_and_update().clone() {
        return Err(r);
    }
    tokio::select! {
        biased;
        r = rx.wait_for(Option::is_some) => match r {
            Ok(v) => Err((*v).clone().unwrap_or_else(EndRequest::task_ended)),
            // The entry is gone: nothing is left to run.
            Err(_) => Err(EndRequest::task_ended()),
        },
        v = f => Ok(v),
    }
}

/// What the host needs of the runtime whose slots OpenClaw attempts run in:
/// B's OpenClaw gateway adapter ([`OpenClawSlots`]), or a stand-in in the
/// host's tests. Every call is bounded by the runtime (the CLI's timeouts)
/// and none is ever cut off by the host: an assignment or a release dropped
/// halfway would leave a slot neither free nor quarantined.
#[async_trait]
pub trait SlotRuntime: Send + Sync + 'static {
    /// Whether the runtime has a slot pool at all.
    fn has_slots(&self) -> bool;

    /// Why the runtime may not run a Mode 3 attempt now (not the reviewed
    /// release), `None` when it may.
    fn release_problem(&self) -> Option<String>;

    /// Put the attempt in a free slot, with every check of the assignment,
    /// and return its lease and the adapter that sends its turns to that
    /// slot and nowhere else. On an error no slot serves the attempt.
    async fn assign(
        &self,
        req: &SlotRequest<'_>,
    ) -> Result<(SlotLease, Arc<dyn RuntimeAdapter>), AdapterError>;

    /// The checks before every turn of the attempt in `slot`.
    async fn check_before_turn(&self, slot: &str) -> Result<(), AdapterError>;

    /// Give `slot` back: freed, or quarantined. An error means the slot
    /// could not be written idle (it is quarantined with its entry).
    async fn release(&self, slot: &str) -> Result<SlotRelease, AdapterError>;

    /// Look at the quarantined slots again (the sweep).
    async fn recheck(&self);

    /// Remove the attempt workspaces nothing holds any more: the tasks
    /// whose workspace went, and what could not be removed.
    fn sweep_workspaces(&self, live_tasks: &BTreeSet<String>) -> (Vec<String>, Vec<String>);
}

/// B's OpenClaw gateway adapter as the host's [`SlotRuntime`].
struct OpenClawSlots(Arc<OpenClawAdapter>);

#[async_trait]
impl SlotRuntime for OpenClawSlots {
    fn has_slots(&self) -> bool {
        self.0.slots().is_some()
    }

    fn release_problem(&self) -> Option<String> {
        self.0.mode3_release_problem()
    }

    async fn assign(
        &self,
        req: &SlotRequest<'_>,
    ) -> Result<(SlotLease, Arc<dyn RuntimeAdapter>), AdapterError> {
        let lease = self.0.assign_slot(req).await?;
        let turns = SlotTurns::new(Arc::clone(&self.0), &lease);
        Ok((lease, Arc::new(turns)))
    }

    async fn check_before_turn(&self, slot: &str) -> Result<(), AdapterError> {
        self.0.check_slot_before_turn(slot).await
    }

    async fn release(&self, slot: &str) -> Result<SlotRelease, AdapterError> {
        self.0.release_slot(slot).await
    }

    async fn recheck(&self) {
        self.0.recheck_quarantined().await;
    }

    fn sweep_workspaces(&self, live_tasks: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
        self.0.sweep_slot_workspaces(live_tasks)
    }
}

/// B's Mode 3 host. Installed on the orchestrator by the daemon.
pub struct AttemptHost {
    cfg: HostConfig,
    tunnels: Arc<Tunnels>,
    router: Arc<Mode3Router>,
    mode2: Arc<ProxyMode2>,
    clock: Arc<dyn Clock>,
    transport: Arc<LiveTransport>,
    live: Mutex<HashMap<String, Arc<Entry>>>,
    /// OpenClaw: B's gateway, whose slots the attempts run in. `None`:
    /// Hermes, a gateway per attempt.
    openclaw: Option<Arc<dyn SlotRuntime>>,
    me: Weak<Self>,
}

impl std::fmt::Debug for AttemptHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptHost").finish_non_exhaustive()
    }
}

/// What the owner needs to run an attempt.
struct Run {
    orch: Orchestrator,
    entry: Arc<Entry>,
    task: TaskRecord,
}

impl AttemptHost {
    /// A host for `tunnels`' attempts, whose adapters go through `router`
    /// and whose model sessions run on `mode2`'s proxy.
    #[must_use]
    pub fn new(
        cfg: HostConfig,
        tunnels: Arc<Tunnels>,
        router: Arc<Mode3Router>,
        mode2: Arc<ProxyMode2>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Self::build(cfg, tunnels, router, mode2, clock, None)
    }

    /// A host whose attempts run in the Mode 3 slots of `openclaw`'s
    /// gateway (which must have a slot pool, else every attempt fails
    /// closed). `cfg.hermes_bin` and the supervisor settings are not used.
    #[must_use]
    pub fn new_openclaw(
        cfg: HostConfig,
        tunnels: Arc<Tunnels>,
        router: Arc<Mode3Router>,
        mode2: Arc<ProxyMode2>,
        clock: Arc<dyn Clock>,
        openclaw: Arc<OpenClawAdapter>,
    ) -> Arc<Self> {
        Self::with_slots(
            cfg,
            tunnels,
            router,
            mode2,
            clock,
            Arc::new(OpenClawSlots(openclaw)),
        )
    }

    /// [`Self::new_openclaw`] over any [`SlotRuntime`].
    #[must_use]
    pub fn with_slots(
        cfg: HostConfig,
        tunnels: Arc<Tunnels>,
        router: Arc<Mode3Router>,
        mode2: Arc<ProxyMode2>,
        clock: Arc<dyn Clock>,
        slots: Arc<dyn SlotRuntime>,
    ) -> Arc<Self> {
        Self::build(cfg, tunnels, router, mode2, clock, Some(slots))
    }

    fn build(
        cfg: HostConfig,
        tunnels: Arc<Tunnels>,
        router: Arc<Mode3Router>,
        mode2: Arc<ProxyMode2>,
        clock: Arc<dyn Clock>,
        openclaw: Option<Arc<dyn SlotRuntime>>,
    ) -> Arc<Self> {
        let transport = Arc::new(LiveTransport::new(Arc::clone(&tunnels)));
        Arc::new_cyclic(|me| Self {
            cfg,
            tunnels,
            router,
            mode2,
            clock,
            transport,
            live: Mutex::new(HashMap::new()),
            openclaw,
            me: me.clone(),
        })
    }

    /// The runtime this host's attempts run on.
    fn runtime(&self) -> Mode3Runtime {
        if self.openclaw.is_some() {
            Mode3Runtime::OpenClaw
        } else {
            Mode3Runtime::Hermes
        }
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Entry>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn entry(&self, task_id: &str) -> Option<Arc<Entry>> {
        self.live().get(task_id).cloned()
    }

    /// The tasks whose attempts this process runs.
    #[must_use]
    pub fn running_tasks(&self) -> Vec<String> {
        self.live().keys().cloned().collect()
    }

    /// Whether this process runs an attempt for `task_id`.
    #[must_use]
    pub fn runs(&self, task_id: &str) -> bool {
        self.live().contains_key(task_id)
    }

    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Time left until `deadline`, zero once past.
    fn until(&self, deadline: Timestamp) -> Duration {
        let ms = deadline.unix_millis() - self.now().unix_millis();
        Duration::from_millis(u64::try_from(ms).unwrap_or(0))
    }

    /// Step 1: the record and the request. An attempt the task already has
    /// on record is one this process does not run (it began before a
    /// restart): it is never resumed, whatever its state. Its home may be
    /// built and its gateway may still run, so the record is ended, the
    /// task fails (resubmittable) and the sweep removes what is left,
    /// stopping the recorded gateway first.
    fn start_record(&self, task: &TaskRecord) -> Result<(AttemptName, PathBuf), String> {
        if let Some(rec) = self.tunnels.live_for_task(&task.task_id) {
            let _ = self.tunnels.teardown(
                &rec.attempt,
                &TunnelEnd::Close(CloseReason::Error, Some("internal".to_owned())),
                self.now(),
            );
            return Err("B lost the sandbox attempt it had started".to_owned());
        }
        let prev = task
            .resubmit_of
            .as_deref()
            .and_then(|p| self.tunnels.last_tunnel_id(p));
        let begun = self
            .tunnels
            .begin_attempt(
                &BeginAttempt {
                    task_id: &task.task_id,
                    runtime: self.runtime(),
                    start_window_s: self.cfg.start_window_s,
                    prev_tunnel_id: prev,
                },
                self.now(),
            )
            .map_err(|e| {
                batonly_core::elog!(
                    "batonly-connector: task {}: the sandbox attempt could not begin: {e}",
                    task.task_id
                );
                "B could not begin the sandbox attempt".to_owned()
            })?;
        Ok((begun.attempt, begun.key_path))
    }

    /// The owner of one attempt: its steps, its watch, and its end.
    async fn run(self: Arc<Self>, run: Run, attempt: AttemptName, key_path: PathBuf) {
        let Run { orch, entry, task } = run;
        let mut end_rx = entry.end.subscribe();
        // Boxed: the steps' future is large.
        let req =
            match Box::pin(self.lifecycle(&orch, &entry, &task, &attempt, &key_path, &mut end_rx))
                .await
            {
                Err(req) | Ok(req) => req,
            };
        self.finish(&orch, &entry, &task, req).await;
    }

    /// Steps 2 to 5, then the watch. It returns how the attempt ends (an
    /// `Err` is a request or a failure met on the way; both end it).
    async fn lifecycle(
        &self,
        orch: &Orchestrator,
        e: &Arc<Entry>,
        task: &TaskRecord,
        attempt: &AttemptName,
        key_path: &std::path::Path,
        end_rx: &mut watch::Receiver<Option<EndRequest>>,
    ) -> Result<EndRequest, EndRequest> {
        match &self.openclaw {
            None => self.prepare(e, task, attempt, key_path)?,
            Some(oc) => Self::prepare_openclaw(oc.as_ref(), attempt)?,
        }
        let rec = self.wait_for_offer(e, attempt, end_rx).await?;
        if self.openclaw.is_some() {
            // Nothing of an OpenClaw attempt exists before A's offer.
            self.register_openclaw_proxy(e, task, attempt)?;
        }
        let live = self.start_master(e, attempt, key_path, &rec)?;
        self.wait_for_master(e, attempt, end_rx).await?;
        // The record says `running` only once the master is up.
        if self.tunnels.mark_running(&live, self.now()).is_err() {
            return Err(EndRequest::setup(
                "B could not record the running attempt",
                "internal",
            ));
        }
        match &self.openclaw {
            None => self.wait_for_gateway(e, attempt, end_rx, &rec).await?,
            Some(oc) => {
                self.assign_openclaw_slot(oc.as_ref(), e, task, attempt, end_rx)
                    .await?;
            }
        }
        if e.ending() {
            return Err(e
                .end
                .borrow()
                .clone()
                .unwrap_or_else(EndRequest::task_ended));
        }
        // An end request is served while the turn is being submitted too
        // (a submit can wait on the gateway): the submission is dropped
        // and the end goes on. The task's record already says a submission
        // began, so its failure counts side effects as possible.
        match Box::pin(or_end(end_rx, orch.mode3_start_turn(&task.task_id))).await? {
            Mode3Turn::Started => {
                e.turn_started.store(true, Ordering::Release);
            }
            Mode3Turn::Gone => return Ok(EndRequest::task_ended()),
            // The orchestrator failed the task itself, or could not read
            // it: the end fails it again if it is still open, so it never
            // stays `SUBMITTED` for another attempt to pick up.
            Mode3Turn::Failed => {
                return Ok(EndRequest::failed(
                    "B could not start the turn",
                    false,
                    TunnelEnd::Close(CloseReason::Error, Some("internal".to_owned())),
                ));
            }
        }
        Ok(self.watch(orch, e, task, attempt, end_rx).await)
    }

    /// OpenClaw, before the offer: only whether this OpenClaw may run a
    /// Mode 3 attempt at all (a slot pool, the reviewed release). Nothing
    /// is written.
    fn prepare_openclaw(oc: &dyn SlotRuntime, attempt: &AttemptName) -> Result<(), EndRequest> {
        if !oc.has_slots() {
            batonly_core::elog!(
                "batonly-connector: attempt {attempt}: OpenClaw has no Mode 3 slots"
            );
            return Err(EndRequest::setup(
                "B's OpenClaw is not set up for sandbox tasks",
                "internal",
            ));
        }
        if let Some(why) = oc.release_problem() {
            batonly_core::elog!("batonly-connector: attempt {attempt}: {why}");
            return Err(EndRequest::setup(
                "B's OpenClaw is not the release reviewed for sandbox tasks",
                "home_check_failed",
            ));
        }
        Ok(())
    }

    /// OpenClaw, after the offer: the attempt's own proxy profile, whose
    /// token becomes the slot provider's key.
    fn register_openclaw_proxy(
        &self,
        e: &Arc<Entry>,
        task: &TaskRecord,
        attempt: &AttemptName,
    ) -> Result<(), EndRequest> {
        let fail = |why: &str, code: &str| EndRequest::setup(why, code);
        let Some(model) = self.mode2.model().map(str::to_owned) else {
            return Err(fail("B has no model set for sandbox tasks", "internal"));
        };
        // A 400 while idle: OpenClaw holds a 401 or 403 against the
        // provider's key as a cooldown (instances.md § 5.3).
        let proxy = AttemptProxy::register_with(
            self.mode2.proxy(),
            &model,
            attempt,
            batonly_proxy::IdleRefusal::BadRequest,
        )
        .map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: no proxy profile: {e}");
            fail("B could not register the attempt's model token", "internal")
        })?;
        self.mode2
            .attach_attempt(&task.task_id, proxy.profile().clone());
        e.parts().proxy = Some(proxy);
        Ok(())
    }

    /// OpenClaw, once the tunnel runs: put the attempt in a free slot
    /// ([`OpenClawAdapter::assign_slot`], with every check it runs) and
    /// give the task its adapter. A slot that was assigned is in the
    /// attempt's parts from then on, so the end releases it.
    async fn assign_openclaw_slot(
        &self,
        oc: &dyn SlotRuntime,
        e: &Arc<Entry>,
        task: &TaskRecord,
        attempt: &AttemptName,
        end_rx: &mut watch::Receiver<Option<EndRequest>>,
    ) -> Result<(), EndRequest> {
        let token = {
            let p = e.parts();
            p.proxy
                .as_ref()
                .map(|x| x.model().token().expose().to_owned())
        };
        let Some(token) = token else {
            return Err(EndRequest::setup(
                "the attempt has no model token",
                "internal",
            ));
        };
        // Not raced against an end request and never cut off: an
        // assignment dropped halfway would leave a slot written that nobody
        // releases. Every call in it has its own timeout (the CLI's), and
        // the end is served right after it.
        let assigned = oc
            .assign(&SlotRequest {
                agent: &task.agent_id,
                task: &task.task_id,
                attempt,
                model_token: &token,
            })
            .await;
        let (lease, turns) = match assigned {
            Ok(l) => l,
            Err(err) => {
                let text = err.to_string();
                batonly_core::elog!(
                    "batonly-connector: attempt {attempt}: no OpenClaw slot: {}",
                    batonly_core::log::untrusted(&text)
                );
                let refused = text.contains(crate::runtime::LOCKDOWN_PREFIX);
                return Err(if refused {
                    EndRequest::setup(
                        "B's OpenClaw failed a check for the sandbox attempt",
                        "home_check_failed",
                    )
                } else {
                    EndRequest::setup(
                        "B's OpenClaw could not take the sandbox attempt",
                        "gateway_failed",
                    )
                });
            }
        };
        e.parts().slot = Some(lease);
        self.router.register(&task.task_id, turns);
        if let Some(r) = end_rx.borrow_and_update().clone() {
            return Err(r);
        }
        Ok(())
    }

    /// Step 2: the proxy profile, the home, the gateway and the adapter.
    fn prepare(
        &self,
        e: &Arc<Entry>,
        task: &TaskRecord,
        attempt: &AttemptName,
        key_path: &std::path::Path,
    ) -> Result<(), EndRequest> {
        let fail = |why: &str, code: &str| EndRequest::setup(why, code);
        let Some(model) = self.mode2.model().map(str::to_owned) else {
            return Err(fail("B has no model set for sandbox tasks", "internal"));
        };
        let proxy = AttemptProxy::register(self.mode2.proxy(), &model, attempt).map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: no proxy profile: {e}");
            fail("B could not register the attempt's model token", "internal")
        })?;
        self.mode2
            .attach_attempt(&task.task_id, proxy.profile().clone());
        let model = proxy.model().clone();
        e.parts().proxy = Some(proxy);

        let ports = free_loopback_port().and_then(|a| {
            let mut b = free_loopback_port()?;
            for _ in 0..8 {
                if b != a {
                    break;
                }
                b = free_loopback_port()?;
            }
            Ok((a, b))
        });
        let (a2a_port, api_port) = ports.map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: no free port: {e}");
            fail(
                "B has no free port for the attempt's gateway",
                "gateway_failed",
            )
        })?;
        let home = AttemptHome::build(&AttemptSpec {
            data_dir: &self.cfg.data_dir,
            connector_dir: &self.cfg.connector_dir,
            agent: &task.agent_id,
            task: &task.task_id,
            attempt,
            key_path,
            wrapper: &self.cfg.wrapper,
            proxy: &model,
            listen: GatewayListen {
                a2a_port,
                api_server_port: api_port,
                max_turns: HERMES_MAX_TURNS_CAP,
                reply_timeout_s: 21_600,
                drain_timeout_s: 30,
            },
            extra_toolsets: &self.cfg.extra_toolsets,
        })
        .map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: no home: {e}");
            fail(
                "B could not build the attempt's Hermes home",
                "home_check_failed",
            )
        })?;
        let bin = match resolve_bin(&self.cfg.hermes_bin) {
            Ok(b) => b,
            Err(err) => {
                batonly_core::elog!("batonly-connector: attempt {attempt}: no Hermes: {err}");
                // The home is built: the end removes it.
                e.parts().home = Some(home);
                return Err(fail("B has no Hermes to run the attempt", "gateway_failed"));
            }
        };
        let gateway = home.start_gateway(bin, self.cfg.supervisor.clone());
        let adapter = HermesAdapter::new(
            HermesConfig::for_mode3_attempt(
                home.home(),
                a2a_port,
                home.connector_token().to_owned(),
                HERMES_MAX_TURNS_CAP,
            ),
            Arc::clone(&self.clock),
        )
        .map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: no adapter: {e}");
            fail("B could not set up the attempt's runtime", "internal")
        });
        let adapter = match adapter {
            Ok(a) => a,
            Err(r) => {
                let mut p = e.parts();
                p.home = Some(home);
                p.gateway = Some(gateway);
                return Err(r);
            }
        };
        // The gate and the connection check, before anything is sent.
        adapter.set_gate(gateway.gate(), gateway.connection_check());
        adapter.set_peer(
            task.requester.clone(),
            PeerToken {
                name: CONNECTOR_PEER_NAME.to_owned(),
                token: home.connector_token().to_owned(),
            },
        );
        self.router.register(&task.task_id, Arc::new(adapter));
        let mut p = e.parts();
        p.home = Some(home);
        p.gateway = Some(gateway);
        Ok(())
    }

    /// Step 3: A's offer, until the start window's deadline.
    async fn wait_for_offer(
        &self,
        e: &Arc<Entry>,
        attempt: &AttemptName,
        end_rx: &mut watch::Receiver<Option<EndRequest>>,
    ) -> Result<crate::store::TunnelRecord, EndRequest> {
        loop {
            let Some(rec) = self.tunnels.record(attempt) else {
                return Err(EndRequest::setup(
                    "the attempt's record is gone",
                    "internal",
                ));
            };
            match rec.state {
                TunnelState::Offered | TunnelState::Running => return Ok(rec),
                TunnelState::Ended => {
                    return Err(EndRequest::failed(
                        "the attempt ended before A's offer",
                        false,
                        TunnelEnd::Abandoned,
                    ));
                }
                TunnelState::Requested => {}
            }
            if self.now() >= rec.start_deadline {
                return Err(EndRequest::failed(
                    "A's sandbox did not come up within the start window",
                    false,
                    TunnelEnd::Close(CloseReason::StartTimeout, None),
                ));
            }
            if self.task_closed(&e.task_id) {
                return Err(EndRequest::task_ended());
            }
            or_end(
                end_rx,
                tokio::time::sleep(POLL.min(self.until(rec.start_deadline))),
            )
            .await?;
        }
    }

    /// Step 4: the socket directory, the attach socket, the published
    /// entry and the master under its supervisor.
    fn start_master(
        &self,
        e: &Arc<Entry>,
        attempt: &AttemptName,
        key_path: &std::path::Path,
        rec: &crate::store::TunnelRecord,
    ) -> Result<LiveAttempt, EndRequest> {
        let fail = |why: &str, code: &str| EndRequest::setup(why, code);
        let Some(known_hosts) = rec.known_hosts_path.clone() else {
            return Err(fail("the offer left no known_hosts", "internal"));
        };
        let sd = SocketDir::create().map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: no socket directory: {e}");
            fail(
                "B could not make the attempt's socket directory",
                "ssh_failed",
            )
        })?;
        self.tunnels
            .note_socket_dir(attempt, sd.path(), self.now())
            .map_err(|e| {
                // Nobody has noted it: remove it here.
                let _ = sd.remove();
                batonly_core::elog!("batonly-connector: attempt {attempt}: socket directory: {e}");
                fail(
                    "B could not record the attempt's socket directory",
                    "internal",
                )
            })?;
        let (live, dir) = if self.openclaw.is_some() {
            // OpenClaw: no home. The wrapper serves the attempt's calls only
            // while a slot is bound to it (`check_openclaw_slot`), and no
            // `scp` at all (no local root).
            let Ok(dir) = super::record::attempt_dir(&self.cfg.data_dir, &e.task_id) else {
                return Err(fail("the attempt has no directory", "internal"));
            };
            (
                LiveAttempt {
                    attempt: attempt.clone(),
                    runtime: Mode3Runtime::OpenClaw,
                    key_path: key_path.to_owned(),
                    known_hosts_path: known_hosts.clone(),
                    socket_dir: sd.path().to_owned(),
                    limits: self.cfg.limits,
                    local_root: None,
                },
                dir,
            )
        } else {
            let p = e.parts();
            let Some(home) = p.home.as_ref() else {
                return Err(fail("the attempt has no home", "internal"));
            };
            (
                home.live_attempt(key_path, &known_hosts, sd.path(), self.cfg.limits),
                home.dir().to_owned(),
            )
        };
        #[allow(unused_mut)]
        let mut spec = MasterSpec::new(
            attempt.clone(),
            dir.join("ssh_config"),
            key_path.to_owned(),
            known_hosts,
            sd.clone(),
            self.cfg.connector_program.clone(),
            self.cfg.data_dir.clone(),
        );
        spec.start_timeout = self.cfg.master_start_timeout;
        #[cfg(feature = "test-util")]
        if let Some(u) = &self.cfg.test_ssh_user {
            spec = spec.with_test_user(u);
        }
        spec.write_config().map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: ssh config: {e}");
            fail("B could not write the attempt's SSH config", "ssh_failed")
        })?;
        let (server, events) = AttachServer::bind_limited(
            &sd.attach_socket(),
            attempt.clone(),
            Arc::clone(&self.transport) as Arc<dyn TunnelTransport>,
            self.cfg.max_stream_bytes,
        )
        .map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: attach socket: {e}");
            fail("B could not open the attempt's attach socket", "ssh_failed")
        })?;
        let server = Arc::new(server);
        e.parts().server = Some(Arc::clone(&server));
        // `tunnel attach` finds the attempt through the registry: it has to
        // be there before the master starts.
        self.tunnels.publish_for_master(&live).map_err(|e| {
            batonly_core::elog!("batonly-connector: attempt {attempt}: publish: {e}");
            fail("B could not publish the attempt", "internal")
        })?;
        let conn = self
            .tunnels
            .record(attempt)
            .and_then(|r| r.conn)
            .map_or(0, |c| c.saturating_add(1));
        let handle = supervise(
            Arc::new(spec) as Arc<dyn MasterProcess>,
            server,
            events,
            Arc::clone(&self.tunnels) as Arc<dyn ConnHook>,
            RestartPolicy::default(),
            conn,
        );
        e.parts().master = Some(handle);
        Ok(live)
    }

    /// Step 5a: the master is up.
    async fn wait_for_master(
        &self,
        e: &Arc<Entry>,
        attempt: &AttemptName,
        end_rx: &mut watch::Receiver<Option<EndRequest>>,
    ) -> Result<(), EndRequest> {
        let limit = self.cfg.master_start_timeout + MASTER_MARGIN;
        let deadline = Instant::now() + limit;
        loop {
            let (up, finished) = {
                let p = e.parts();
                p.master.as_ref().map_or((false, true), |m| {
                    (m.running_conn().is_some(), m.is_finished())
                })
            };
            if up {
                return Ok(());
            }
            if finished {
                return Err(self.master_ended(e, attempt).await);
            }
            if Instant::now() >= deadline {
                return Err(EndRequest::setup(
                    "the SSH master did not come up",
                    "ssh_failed",
                ));
            }
            if self.task_closed(&e.task_id) {
                return Err(EndRequest::task_ended());
            }
            or_end(end_rx, tokio::time::sleep(POLL)).await?;
        }
    }

    /// Step 5b: the gateway's gate is open and its port is shown to be its
    /// own, before the start window's deadline.
    async fn wait_for_gateway(
        &self,
        e: &Arc<Entry>,
        attempt: &AttemptName,
        end_rx: &mut watch::Receiver<Option<EndRequest>>,
        rec: &crate::store::TunnelRecord,
    ) -> Result<(), EndRequest> {
        // The window may be over already (the offer came late): the gateway
        // still gets the longest of that and one more start's time.
        let deadline = Instant::now() + self.until(rec.start_deadline).max(Duration::from_secs(60));
        loop {
            let ready = {
                let p = e.parts();
                match (p.gateway.as_ref(), p.home.as_ref()) {
                    (Some(g), Some(h)) => {
                        g.status().gate == GateState::Verified && h.check_before_turn().is_ok()
                    }
                    _ => false,
                }
            };
            if ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                batonly_core::elog!(
                    "batonly-connector: attempt {attempt}: the gateway is not ready"
                );
                return Err(EndRequest::setup(
                    "the attempt's Hermes gateway did not become ready",
                    "gateway_failed",
                ));
            }
            if self.task_closed(&e.task_id) {
                return Err(EndRequest::task_ended());
            }
            or_end(end_rx, tokio::time::sleep(POLL)).await?;
        }
    }

    /// Whether the task is no longer open (or gone).
    fn task_closed(&self, task_id: &str) -> bool {
        // A store that can't be read: not closed (the orchestrator is the
        // one that knows).
        self.tunnels
            .task_state_known(task_id)
            .is_some_and(|s| s.is_none_or(batonly_core::a2a::TaskState::is_terminal))
    }

    /// How the master supervisor's end ends the attempt.
    async fn master_ended(&self, e: &Arc<Entry>, attempt: &AttemptName) -> EndRequest {
        let handle = e.parts().master.take();
        let side = e.turn_started.load(Ordering::Acquire);
        let Some(h) = handle else {
            return EndRequest::failed(
                "the SSH master is gone",
                side,
                TunnelEnd::Close(CloseReason::Error, Some("master_lost".to_owned())),
            );
        };
        match h.finished().await {
            Err(SupervisorError::StreamLimit { conn }) => {
                batonly_core::elog!(
                    "batonly-connector: attempt {attempt}: stream limit on connection {conn}"
                );
                EndRequest::failed(
                    "the attempt's stream reached its byte limit",
                    true,
                    TunnelEnd::Close(CloseReason::Error, Some("limit_exceeded".to_owned())),
                )
            }
            Err(err) => {
                batonly_core::elog!(
                    "batonly-connector: attempt {attempt}: the SSH master supervisor ended: {err}"
                );
                EndRequest::failed(
                    "the SSH master to A's sandbox failed",
                    side || matches!(err, SupervisorError::GaveUp { .. }),
                    TunnelEnd::Close(CloseReason::Error, Some("master_lost".to_owned())),
                )
            }
            Ok(()) => EndRequest::failed(
                "the SSH master to A's sandbox ended",
                side,
                TunnelEnd::Close(CloseReason::Error, Some("master_lost".to_owned())),
            ),
        }
    }

    /// The watch over a running attempt: the 60 s detach rule, the master
    /// supervisor, the record and the task.
    async fn watch(
        &self,
        _orch: &Orchestrator,
        e: &Arc<Entry>,
        task: &TaskRecord,
        attempt: &AttemptName,
        end_rx: &mut watch::Receiver<Option<EndRequest>>,
    ) -> EndRequest {
        let detach = watch_detach(
            &*self.transport,
            attempt,
            self.tunnels.conn_watch(attempt),
            e.turn.subscribe(),
        );
        tokio::pin!(detach);
        let mut tick = tokio::time::interval(WATCH_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                r = end_rx.wait_for(Option::is_some) => {
                    return match r {
                        Ok(v) => (*v).clone().unwrap_or_else(EndRequest::task_ended),
                        Err(_) => EndRequest::task_ended(),
                    };
                }
                fired = &mut detach => {
                    batonly_core::elog!(
                        "batonly-connector: attempt {attempt}: the stream was detached for 60 s (connection {:?})",
                        fired.conn
                    );
                    return EndRequest::failed(
                        "A's sandbox was unreachable for 60 s during the turn",
                        DETACH_END.side_effects_possible,
                        TunnelEnd::Close(DETACH_END.close, None),
                    );
                }
                _ = tick.tick() => {}
            }
            match self.tunnels.task_state(&task.task_id) {
                None => return EndRequest::task_ended(),
                Some(st) if st.is_terminal() => return EndRequest::task_ended(),
                Some(st) => {
                    // The turn runs while the task works.
                    let working = st == batonly_core::a2a::TaskState::Working;
                    e.turn.send_if_modified(|v| match (working, v.is_some()) {
                        (true, false) => {
                            *v = Some(Instant::now());
                            true
                        }
                        (false, true) => {
                            *v = None;
                            true
                        }
                        _ => false,
                    });
                }
            }
            let finished = e
                .parts()
                .master
                .as_ref()
                .is_some_and(SupervisorHandle::is_finished);
            if finished {
                return self.master_ended(e, attempt).await;
            }
            match self.tunnels.record(attempt) {
                Some(r) if r.state != TunnelState::Ended => {}
                _ => {
                    return EndRequest::failed(
                        "the attempt's record ended",
                        true,
                        TunnelEnd::Abandoned,
                    );
                }
            }
        }
    }

    /// Whether the attempt ends with its task `FAILED`, from the stored
    /// state alone, read after [`Orchestrator::mode3_fail`] has run: a
    /// request to fail a task that had already ended another way (done,
    /// canceled) failed nothing, and its logs are not kept.
    fn attempt_failed(&self, task_id: &str) -> bool {
        self.tunnels.task_state(task_id) == Some(batonly_core::a2a::TaskState::Failed)
    }

    /// `[mode3] keep_failure_logs`: copy the failed attempt's gateway logs
    /// ([`diagnostics::keep_failure_logs`]) and say where they are. A
    /// failure here never changes how the attempt ends, and the copy has
    /// [`KEEP_LOGS_WAIT`]: past it the teardown goes on (a copy still
    /// running then reads files that are being deleted and writes only
    /// redacted text, under the same caps).
    async fn keep_logs(&self, task_id: &str, home: &AttemptHome) {
        let task_id = batonly_core::log::untrusted(task_id);
        let connector_dir = self.cfg.connector_dir.clone();
        let attempt = home.attempt().clone();
        let root = home.root().to_owned();
        let secrets = home.secret_values();
        let copy = tokio::task::spawn_blocking(move || {
            let secrets: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
            diagnostics::keep_failure_logs(&connector_dir, &attempt, &root, &secrets)
        });
        let attempt = home.attempt();
        let Ok(kept) = tokio::time::timeout(KEEP_LOGS_WAIT, copy).await else {
            batonly_core::elog!(
                "batonly-connector: task {task_id}: attempt {attempt} failed; keeping its gateway logs did not finish in {} s",
                KEEP_LOGS_WAIT.as_secs()
            );
            return;
        };
        match kept {
            Ok(Ok(Some(k))) => batonly_core::elog!(
                "batonly-connector: task {task_id}: attempt {attempt} failed; {} gateway log file(s) kept, redacted, in {} ([mode3] keep_failure_logs){}",
                k.files.len(),
                k.dir.display(),
                k.prune_error.as_ref().map_or_else(String::new, |e| format!(
                    "; older attempts' logs could not be removed: {e}"
                ))
            ),
            Ok(Ok(None)) => batonly_core::elog!(
                "batonly-connector: task {task_id}: attempt {attempt} failed; its gateway wrote no log file to keep"
            ),
            Ok(Err(e)) => batonly_core::elog!(
                "batonly-connector: task {task_id}: attempt {attempt} failed; its gateway logs could not be kept: {e}"
            ),
            Err(_) => batonly_core::elog!(
                "batonly-connector: task {task_id}: attempt {attempt} failed; keeping its gateway logs did not finish"
            ),
        }
    }

    /// Waits until the cancel of `task_id` has recorded its outcome, at
    /// most [`HostConfig::cancel_stop_wait`]. Past that the end goes on,
    /// whatever the cancel could do: on Hermes the teardown stops the
    /// attempt's gateway, on OpenClaw it releases the attempt's slot (the
    /// gateway is B's own and stays up).
    async fn wait_for_cancel(&self, orch: &Orchestrator, task_id: &str) {
        let deadline = Instant::now() + self.cfg.cancel_stop_wait;
        while cancel_stopping(orch, task_id) {
            if Instant::now() >= deadline {
                batonly_core::elog!(
                    "batonly-connector: task {task_id}: its cancel was still stopping the turn after {} s; ending the attempt anyway (Hermes: the teardown stops its gateway; OpenClaw: the slot is released)",
                    self.cfg.cancel_stop_wait.as_secs()
                );
                return;
            }
            tokio::time::sleep(CANCEL_POLL).await;
        }
    }

    /// Ends the task as the attempt's end asks (`req.fail`), or, with no
    /// failure of its own (the turn never started, a record that ended),
    /// fails it if it is still open. A no-op while the connector is ending
    /// the task itself, or once it is terminal.
    async fn fail_if_open(
        &self,
        orch: &Orchestrator,
        e: &Arc<Entry>,
        task_id: &str,
        req: &EndRequest,
    ) {
        if let Some(f) = &req.fail {
            orch.mode3_fail(task_id, &f.detail, f.side_effects).await;
        } else if !self.task_closed(task_id) {
            orch.mode3_fail(
                task_id,
                "B's sandbox attempt ended",
                e.turn_started.load(Ordering::Acquire),
            )
            .await;
        }
    }

    /// Waits until the connector's own end of `task_id` (a kill) has
    /// recorded it, at most [`HostConfig::end_wait`]; past that the
    /// teardown goes on.
    async fn wait_for_end(&self, orch: &Orchestrator, task_id: &str) {
        let deadline = Instant::now() + self.cfg.end_wait;
        while orch.ending(task_id) {
            if Instant::now() >= deadline {
                batonly_core::elog!(
                    "batonly-connector: task {task_id}: its end was still being recorded after {} s; ending the attempt anyway",
                    self.cfg.end_wait.as_secs()
                );
                return;
            }
            tokio::time::sleep(CANCEL_POLL).await;
        }
    }

    /// OpenClaw: give the attempt's slot back (§ 7.6 step 5). Freed or
    /// quarantined, the slot no longer serves the attempt: the wrapper
    /// refuses its calls from the first step on. A release whose idle
    /// write fails leaves the slot quarantined with its entry, and the
    /// sweep's recheck finishes it.
    async fn release_openclaw_slot(&self, task_id: &str, lease: &SlotLease) {
        let Some(oc) = &self.openclaw else {
            return;
        };
        let task_id = batonly_core::log::untrusted(task_id);
        let slot = &lease.slot;
        // Never cut off (a release dropped halfway would leave the slot
        // neither free nor quarantined); its calls have their own timeouts.
        match oc.release(slot).await {
            Ok(SlotRelease::Freed) => {}
            Ok(SlotRelease::Quarantined) => batonly_core::elog!(
                "batonly-connector: task {task_id}: OpenClaw slot {slot} is quarantined until its sessions are gone"
            ),
            Err(err) => batonly_core::elog!(
                "batonly-connector: task {task_id}: OpenClaw slot {slot} was not written idle (it is quarantined; the sweep retries): {}",
                batonly_core::log::untrusted(&err.to_string())
            ),
        }
    }

    /// OpenClaw, before every turn, after the checks every attempt has: the
    /// slot's whole read-back again (§ 7.4). Its error refuses the turn.
    async fn check_openclaw_slot(&self, slot: &str) -> Result<(), String> {
        let Some(oc) = &self.openclaw else {
            return Err("the attempt has no runtime".to_owned());
        };
        oc.check_before_turn(slot).await.map_err(|e| e.to_string())
    }

    /// The end, for every trigger (see the module docs).
    async fn finish(
        &self,
        orch: &Orchestrator,
        e: &Arc<Entry>,
        task: &TaskRecord,
        req: EndRequest,
    ) {
        let task_id = &task.task_id;
        self.fail_if_open(orch, e, task_id, &req).await;
        // The connector is ending the task itself (a key expiry or cap
        // kill, #802), so the failure above was a no-op: that end stops
        // the turn through this attempt's adapter and then records it (the
        // terminal event, the key's release). Checked after the failure,
        // so a kill that claimed meanwhile is seen too. The tunnel is cut
        // now; the rest waits for that end, so `tunnel.close` and the
        // proxy profile's end come after it (§ 7.6). An end that did not
        // record itself (a store failure) leaves the task open: it fails
        // here, so it never stays `SUBMITTED` for a second attempt.
        if orch.ending(task_id) {
            let (server, master) = {
                let mut p = e.parts();
                (p.server.take(), p.master.take())
            };
            stop_tunnel(server, master).await;
            self.wait_for_end(orch, task_id).await;
            self.fail_if_open(orch, e, task_id, &req).await;
        }
        // A cancel of the task that is still stopping the turn does it
        // through this attempt's adapter and gateway: the tunnel is cut
        // now, and the adapter and the gateway stay until that stop has
        // its outcome (the module docs).
        if cancel_stopping(orch, task_id) {
            let (server, master) = {
                let mut p = e.parts();
                (p.server.take(), p.master.take())
            };
            stop_tunnel(server, master).await;
            self.wait_for_cancel(orch, task_id).await;
        }
        // The adapter goes after the turn is stopped through it.
        if let Some(adapter) = self.router.unregister(task_id) {
            adapter.stop().await;
        }
        let mut parts = std::mem::take(&mut *e.parts());
        let attempt = parts.attempt.clone();
        // The entry keeps its attempt's name until it leaves `live`, so a
        // sweep that runs meanwhile still sees the attempt as live.
        e.parts().attempt.clone_from(&attempt);
        stop_tunnel(parts.server.take(), parts.master.take()).await;
        if let Some(home) = parts.home.take() {
            // Before the teardown deletes the home (the turn is stopped;
            // the gateway may still run, its log lines are written whole).
            if self.cfg.keep_failure_logs && self.attempt_failed(task_id) {
                self.keep_logs(task_id, &home).await;
            }
            let grace = self.cfg.teardown_grace;
            let r = tokio::time::timeout(
                grace * 3 + Duration::from_secs(30),
                home.teardown(parts.gateway.as_ref(), Some(self.tunnels.registry()), grace),
            )
            .await;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(err)) => batonly_core::elog!(
                    "batonly-connector: task {task_id}: the attempt's home was not fully removed (the sweep retries): {err}"
                ),
                Err(_) => batonly_core::elog!(
                    "batonly-connector: task {task_id}: removing the attempt's home timed out (the sweep retries)"
                ),
            }
        } else if let Some(g) = parts.gateway.as_ref() {
            g.stop().await;
        }
        // OpenClaw: the slot is given back before the record ends (the
        // record's cleanup deletes the attempt directory, and the slot's
        // entry names the workspace in it until it is written idle).
        if let Some(lease) = parts.slot.take() {
            self.release_openclaw_slot(task_id, &lease).await;
        }
        // The record's own cleanup never removes an attempt directory that
        // still holds a home (`Tunnels::cleanup`): when the home's teardown
        // above did not finish, the directory and its spawn record stay
        // for the sweep, which stops the gateway before it deletes them.
        if let Some(a) = &attempt
            && let Err(err) = self.tunnels.teardown(a, &req.tunnel, self.now())
        {
            batonly_core::elog!(
                "batonly-connector: task {task_id}: the attempt's record was not fully cleaned (the sweep retries): {err}"
            );
        }
        if let Some(proxy) = parts.proxy.take() {
            match tokio::time::timeout(PROXY_END_WAIT, proxy.end()).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => batonly_core::elog!(
                    "batonly-connector: task {task_id}: ending the attempt's model token: {err}"
                ),
                Err(_) => batonly_core::elog!(
                    "batonly-connector: task {task_id}: ending the attempt's model token timed out"
                ),
            }
        }
        self.mode2.detach_attempt(task_id);
        self.live().remove(task_id);
        orch.flush().await;
    }
}

/// Whether a cancel of `task_id` has marked it ended and not yet recorded
/// its outcome ([`Orchestrator::cancel_task`]): its stop of the turn may be
/// running. A task that is gone or can't be read is not waited for.
fn cancel_stopping(orch: &Orchestrator, task_id: &str) -> bool {
    matches!(orch.store().task(task_id), Ok(Some(t)) if t.cancel_pending)
}

/// Cuts an attempt's tunnel: the attach socket takes no more connections
/// and drops the live one, then the master is stopped.
async fn stop_tunnel(server: Option<Arc<AttachServer>>, master: Option<SupervisorHandle>) {
    if let Some(server) = &server {
        server.revoke();
        server.drop_live();
    }
    if let Some(m) = master {
        let _ = tokio::time::timeout(MASTER_STOP_WAIT, m.stop()).await;
    }
    drop(server);
}

#[async_trait]
impl Mode3Host for AttemptHost {
    async fn begin(&self, orch: &Orchestrator, task: &TaskRecord) {
        let Some(me) = self.me.upgrade() else {
            return;
        };
        let entry = {
            let mut live = self.live();
            if live.contains_key(&task.task_id) {
                return;
            }
            let e = Arc::new(Entry::new(&task.task_id));
            live.insert(task.task_id.clone(), Arc::clone(&e));
            e
        };
        match self.start_record(task) {
            Ok((attempt, key_path)) => {
                entry.parts().attempt = Some(attempt.clone());
                let run = Run {
                    orch: orch.clone(),
                    entry,
                    task: task.clone(),
                };
                tokio::spawn(me.run(run, attempt, key_path));
            }
            Err(why) => {
                self.live().remove(&task.task_id);
                orch.mode3_fail(&task.task_id, &why, false).await;
            }
        }
    }

    async fn check_before_turn(&self, task_id: &str) -> Result<(), String> {
        let e = self
            .entry(task_id)
            .ok_or_else(|| "B's sandbox attempt is not running".to_owned())?;
        if e.ending() {
            return Err("the sandbox attempt is ending".to_owned());
        }
        let attempt = e
            .attempt()
            .ok_or_else(|| "the sandbox attempt has no name".to_owned())?;
        match self.tunnels.record(&attempt) {
            Some(r) if r.state == TunnelState::Running => {}
            _ => return Err("the sandbox attempt's record is not running".to_owned()),
        }
        // The relay's last hello offered the stream and no later one took
        // it back (a reconnect in between keeps the transport).
        if self.tunnels.transport().is_none() {
            return Err("the relay's stream is not available".to_owned());
        }
        // The parts are read in a block of their own: the lock is not
        // held over the OpenClaw checks below.
        let slot = {
            let p = e.parts();
            // The master is up now (§ 7.5), not only still supervised.
            if p.master
                .as_ref()
                .is_none_or(|m| m.is_finished() || m.running_conn().is_none())
            {
                return Err("the attempt's SSH master is not running".to_owned());
            }
            if p.proxy.is_none() {
                return Err("the attempt has no model token".to_owned());
            }
            if self.openclaw.is_none() {
                let home = p
                    .home
                    .as_ref()
                    .ok_or_else(|| "the attempt has no home".to_owned())?;
                return home.check_before_turn().map_err(|e| e.to_string());
            }
            p.slot
                .as_ref()
                .map(|l| l.slot.clone())
                .ok_or_else(|| "the attempt has no OpenClaw slot".to_owned())?
        };
        self.check_openclaw_slot(&slot).await
    }

    async fn peer_closed(
        &self,
        orch: &Orchestrator,
        attempt: &str,
        task_id: &str,
        reason: CloseReason,
    ) {
        let (detail, tunnel) = (
            "A closed the sandbox attempt",
            TunnelEnd::ClosedByPeer(reason),
        );
        if let Some(e) = self.entry(task_id) {
            let side = e.turn_started.load(Ordering::Acquire);
            e.request(EndRequest::failed(detail, side, tunnel));
            return;
        }
        // No attempt of this process: the record is the only thing left.
        orch.mode3_fail(task_id, detail, true).await;
        if let Ok(name) = AttemptName::new(attempt)
            && let Err(e) = self.tunnels.teardown(&name, &tunnel, self.now())
        {
            batonly_core::elog!(
                "batonly-connector: attempt {attempt}: the record was not fully cleaned (the sweep retries): {e}"
            );
        }
    }

    async fn sweep(&self, orch: &Orchestrator) {
        let (tasks, attempts): (BTreeSet<String>, BTreeSet<AttemptName>) = {
            let live = self.live();
            (
                live.keys().cloned().collect(),
                live.values().filter_map(|e| e.attempt()).collect(),
            )
        };
        if let Some(oc) = &self.openclaw {
            // OpenClaw: first the slots (a quarantined one is written idle
            // and, once its sessions are gone, freed), then the attempt
            // workspaces no slot names any more; the record sweep below
            // removes what is left of their directories.
            oc.recheck().await;
            let (removed, problems) = oc.sweep_workspaces(&tasks);
            if !removed.is_empty() {
                batonly_core::elog!(
                    "batonly-connector: sweep removed {} stray OpenClaw attempt workspace(s)",
                    removed.len()
                );
            }
            for p in &problems {
                batonly_core::elog!("batonly-connector: sweep: {p}");
            }
        } else {
            // Gateways and directories first: they are stopped through
            // their spawn records, before the record sweep removes the
            // directories.
            let rep = hermes_home::sweep(
                &self.cfg.data_dir,
                &tasks,
                &attempts,
                self.cfg.teardown_grace,
            )
            .await;
            if !rep.attempts.is_empty() || !rep.shims.is_empty() {
                batonly_core::elog!(
                    "batonly-connector: sweep removed {} stray attempt directories and {} shim directories",
                    rep.attempts.len(),
                    rep.shims.len()
                );
            }
            for p in &rep.problems {
                batonly_core::elog!("batonly-connector: sweep: {p}");
            }
        }
        let rec = self.tunnels.sweep(self.now());
        for err in &rec.errors {
            batonly_core::elog!("batonly-connector: sweep: {err}");
        }
        for s in rec.ended {
            // A start window that ran out, or a request that never went
            // out: the task is still open and ends here. A task that
            // ended is nothing more to do.
            if matches!(s.reason, Some(CloseReason::StartTimeout) | None) {
                orch.mode3_fail(
                    &s.task_id,
                    "A's sandbox did not come up within the start window",
                    false,
                )
                .await;
            }
            if let Some(e) = self.entry(&s.task_id) {
                e.request(EndRequest {
                    fail: None,
                    tunnel: TunnelEnd::Abandoned,
                });
            }
        }
    }

    async fn startup(&self, orch: &Orchestrator) {
        self.sweep(orch).await;
    }
}

#[cfg(test)]
mod tests {
    use batonly_core::a2a::TaskState;
    use batonly_core::crypto::MemoryKeyStore;

    use super::*;
    use crate::clock::ManualClock;
    use crate::mode3::record::TunnelDb;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};
    use crate::store::TaskStore;
    use crate::store::TunnelState;

    struct Fx {
        _dir: tempfile::TempDir,
        data: PathBuf,
        orch: Orchestrator,
        clock: ManualClock,
        tunnels: Arc<Tunnels>,
        host: Arc<AttemptHost>,
        router: Arc<Mode3Router>,
        outbox: Arc<crate::outbox::MemoryOutbox>,
    }

    fn t0() -> Timestamp {
        Timestamp::from_unix_seconds(1_800_000_000)
    }

    /// A host over a real orchestrator and record store, with no model set
    /// for sandbox tasks (so an attempt it begins fails in its first step,
    /// before any home or process exists).
    async fn fx() -> Fx {
        fx_full(None, |_| {}).await
    }

    /// [`fx`], with the host's configuration changed by `tune`.
    async fn fx_with(tune: impl FnOnce(&mut HostConfig)) -> Fx {
        fx_full(None, tune).await
    }

    /// [`fx`], with an OpenClaw host over `slots`.
    async fn fx_slots(slots: Arc<dyn SlotRuntime>) -> Fx {
        fx_full(Some(slots), |_| {}).await
    }

    /// [`fx`]: an OpenClaw host over `slots` when given, and the host's
    /// configuration changed by `tune`.
    async fn fx_full(
        slots: Option<Arc<dyn SlotRuntime>>,
        tune: impl FnOnce(&mut HostConfig),
    ) -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let manual = ManualClock::new(t0());
        let clock: Arc<dyn Clock> = Arc::new(manual.clone());
        let base = Arc::new(FakeAdapter::new(openclaw_like(), Arc::clone(&clock)));
        let router = Arc::new(Mode3Router::new(base));
        let outbox = Arc::new(crate::outbox::MemoryOutbox::new());
        let orch = Orchestrator::new(crate::orchestrator::Deps {
            store: TaskStore::open(&dir.path().join("tasks.sqlite")).unwrap(),
            adapter: Arc::clone(&router) as Arc<dyn crate::runtime::RuntimeAdapter>,
            outbox: Arc::clone(&outbox) as Arc<dyn crate::outbox::Outbox>,
            blobs: Arc::new(crate::blob::MemoryBlobStore::new()),
            proxy: Arc::new(crate::orchestrator::NoProxy),
            hook: Arc::new(crate::orchestrator::AskRequester),
            clock: Arc::clone(&clock),
            offers: HashMap::new(),
            config: crate::orchestrator::Config {
                mode3_served: true,
                ..crate::orchestrator::Config::default()
            },
            unverified: Arc::new(|_: &batonly_core::types::DeviceId| false),
        });
        let tunnels = Arc::new(Tunnels::new(
            Arc::new(orch.clone()) as Arc<dyn TunnelDb>,
            Arc::new(MemoryKeyStore::default()),
            data.clone(),
        ));
        let proxy = batonly_proxy::Proxy::bind(batonly_proxy::ProxyConfig::default())
            .await
            .unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mode2 = Arc::new(ProxyMode2::new(
            proxy,
            ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            crate::mode2::Mode2Settings::default(),
            tx,
        ));
        let mut cfg = HostConfig::new(
            data.clone(),
            data.join("connector"),
            "hermes".into(),
            data.join("batonly-ssh"),
            "batonly-connector".into(),
        );
        tune(&mut cfg);
        let host = match slots {
            None => AttemptHost::new(cfg, Arc::clone(&tunnels), Arc::clone(&router), mode2, clock),
            Some(s) => AttemptHost::with_slots(
                cfg,
                Arc::clone(&tunnels),
                Arc::clone(&router),
                mode2,
                clock,
                s,
            ),
        };
        orch.set_mode3_host(Arc::clone(&host) as Arc<dyn Mode3Host>);
        Fx {
            _dir: dir,
            data,
            orch,
            clock: manual,
            tunnels,
            host,
            router,
            outbox,
        }
    }

    /// A stand-in for B's OpenClaw slots: it records what the host asks of
    /// it, in order, and what the attempt's record said at each release.
    #[derive(Default)]
    struct FakeSlots {
        no_slots: AtomicBool,
        release_problem: Mutex<Option<String>>,
        release_fails: AtomicBool,
        check_fails: AtomicBool,
        quarantines: AtomicBool,
        calls: Mutex<Vec<String>>,
        /// The record states of `watch`'s attempt, read at each release.
        watch: Mutex<Option<(Arc<Tunnels>, AttemptName)>>,
        at_release: Mutex<Vec<TunnelState>>,
    }

    impl FakeSlots {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn note(&self, what: String) {
            self.calls.lock().unwrap().push(what);
        }
    }

    #[async_trait]
    impl SlotRuntime for FakeSlots {
        fn has_slots(&self) -> bool {
            !self.no_slots.load(Ordering::Acquire)
        }
        fn release_problem(&self) -> Option<String> {
            self.release_problem.lock().unwrap().clone()
        }
        async fn assign(
            &self,
            req: &SlotRequest<'_>,
        ) -> Result<(SlotLease, Arc<dyn RuntimeAdapter>), AdapterError> {
            self.note(format!("assign:{}", req.attempt));
            Err(AdapterError::Unavailable("no slot in this test".into()))
        }
        async fn check_before_turn(&self, slot: &str) -> Result<(), AdapterError> {
            self.note(format!("check:{slot}"));
            if self.check_fails.load(Ordering::Acquire) {
                return Err(AdapterError::Unavailable(
                    "lockdown: Mode 3 slot rh-slot-0: the gateway runs another entry".into(),
                ));
            }
            Ok(())
        }
        async fn release(&self, slot: &str) -> Result<SlotRelease, AdapterError> {
            self.note(format!("release:{slot}"));
            if let Some((tunnels, attempt)) = self.watch.lock().unwrap().clone()
                && let Some(r) = tunnels.record(&attempt)
            {
                self.at_release.lock().unwrap().push(r.state);
            }
            if self.release_fails.load(Ordering::Acquire) {
                return Err(AdapterError::Unavailable("config patch failed".into()));
            }
            Ok(if self.quarantines.load(Ordering::Acquire) {
                SlotRelease::Quarantined
            } else {
                SlotRelease::Freed
            })
        }
        async fn recheck(&self) {
            self.note("recheck".to_owned());
        }
        fn sweep_workspaces(&self, live: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
            let live: Vec<&str> = live.iter().map(String::as_str).collect();
            self.note(format!("sweep:{}", live.join(",")));
            (Vec::new(), Vec::new())
        }
    }

    fn lease(task: &TaskRecord, attempt: &AttemptName) -> SlotLease {
        SlotLease {
            slot: "rh-slot-0".into(),
            attempt: attempt.clone(),
            task: task.task_id.clone(),
            context_id: "ctx".into(),
            session_key: "agent:rh-slot-0:a2a:default:direct:rh-slot-0:ctx".into(),
            workspace: PathBuf::from("/nowhere"),
        }
    }

    impl Fx {
        /// A Mode 3 task that waits for its attempt.
        fn task(&self) -> TaskRecord {
            let id = crate::ids::new_id();
            let mut rec =
                crate::store::tests::record(&id, &crate::ids::new_id(), TaskState::Submitted);
            rec.mode = batonly_core::types::Mode::AHostsExecution;
            self.orch.store().insert_task(&rec, &[]).unwrap();
            rec
        }

        fn now_task(&self, id: &str) -> TaskRecord {
            self.orch.store().task(id).unwrap().unwrap()
        }

        /// A `requested` record for `task`, as `begin` leaves one.
        fn requested(&self, task: &TaskRecord) -> super::super::record::Begun {
            self.requested_at(task, t0())
        }

        fn requested_at(&self, task: &TaskRecord, now: Timestamp) -> super::super::record::Begun {
            self.tunnels
                .begin_attempt(
                    &BeginAttempt {
                        task_id: &task.task_id,
                        runtime: Mode3Runtime::Hermes,
                        start_window_s: 3600,
                        prev_tunnel_id: None,
                    },
                    now,
                )
                .unwrap()
        }

        /// A live entry for `task`'s attempt, as `begin` makes one.
        fn entry(&self, task: &TaskRecord, attempt: &AttemptName) -> Arc<Entry> {
            let e = Arc::new(Entry::new(&task.task_id));
            e.parts().attempt = Some(attempt.clone());
            self.host
                .live()
                .insert(task.task_id.clone(), Arc::clone(&e));
            e
        }

        fn state(&self, a: &AttemptName) -> TunnelState {
            self.tunnels.record(a).unwrap().state
        }

        async fn until_not_running(&self, task_id: &str) {
            for _ in 0..500 {
                if !self.host.runs(task_id) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the attempt of {task_id} did not end");
        }
    }

    fn failed_sandbox_unavailable(t: &TaskRecord) {
        assert_eq!(t.state, TaskState::Failed, "{:?}", t.meta);
        assert_eq!(t.meta["reason"], "sandbox_unavailable", "{:?}", t.meta);
        assert_eq!(t.meta["resubmittable"], true, "{:?}", t.meta);
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let c = HostConfig::new(
            "/d".into(),
            "/d/connector".into(),
            "hermes".into(),
            "/d/w".into(),
            "/d/c".into(),
        );
        assert_eq!(c.start_window_s, 3600);
        // Past OpenClaw's worst stop (20 s + 20 s settle), under the
        // core's cancel_timeout (45 s).
        assert_eq!(c.cancel_stop_wait, Duration::from_secs(40));
        assert_eq!(c.end_wait, Duration::from_secs(120));
        assert_eq!(c.max_stream_bytes, crate::mode3::DEFAULT_MAX_STREAM_BYTES);
        assert_eq!(c.limits, CallLimits::DEFAULT);
        assert_eq!(c.extra_toolsets, Vec::<String>::new());
    }

    #[test]
    fn the_first_request_to_end_an_attempt_stands() {
        let e = Entry::new("tsk");
        assert!(!e.ending());
        e.request(EndRequest::setup("first", "a"));
        e.request(EndRequest::task_ended());
        assert!(e.ending());
        let held = e.end.borrow().clone().unwrap();
        assert_eq!(held.fail.unwrap().detail, "first");
    }

    #[tokio::test]
    async fn with_no_relay_stream_a_connect_fails_and_has_no_link() {
        let f = fx().await;
        let t = LiveTransport::new(Arc::clone(&f.tunnels));
        let a = AttemptName::new("a1").unwrap();
        let Err(err) = t.connect(&a, 0).await else {
            panic!("connected");
        };
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(t.link_state(&a, 0).is_none());
    }

    #[tokio::test]
    async fn a_turn_is_refused_unless_the_attempt_is_fully_up() {
        let f = fx().await;
        // No attempt of this process.
        assert!(f.host.check_before_turn("tsk_none").await.is_err());
        assert!(!f.host.runs("tsk_none"));

        // An attempt that has no name yet, then one that is ending.
        let e = Arc::new(Entry::new("tsk_a"));
        f.host.live().insert("tsk_a".into(), Arc::clone(&e));
        assert!(f.host.runs("tsk_a"));
        assert_eq!(f.host.running_tasks(), vec!["tsk_a".to_owned()]);
        assert!(f.host.check_before_turn("tsk_a").await.is_err());
        e.request(EndRequest::task_ended());
        let why = f.host.check_before_turn("tsk_a").await.unwrap_err();
        assert!(why.contains("ending"), "{why}");

        // A named attempt whose record is not running (or not there).
        let e = Arc::new(Entry::new("tsk_b"));
        e.parts().attempt = Some(AttemptName::new("b1").unwrap());
        f.host.live().insert("tsk_b".into(), e);
        let why = f.host.check_before_turn("tsk_b").await.unwrap_err();
        assert!(why.contains("not running"), "{why}");
        // A real record that is only `requested` is no better.
        let task_c = f.task();
        let begun = f.requested(&task_c);
        f.entry(&task_c, &begun.attempt);
        assert!(f.host.check_before_turn(&task_c.task_id).await.is_err());
    }

    /// Runs `f` only until the attempt is asked to end; the first request
    /// is the one returned.
    #[tokio::test]
    async fn a_step_gives_way_to_an_end_request() {
        let e = Entry::new("tsk");
        let mut rx = e.end.subscribe();
        // Nothing asked: the step's value.
        assert_eq!(or_end(&mut rx, async { 7 }).await.unwrap(), 7);
        // Asked while the step is pending (a submit that waits).
        let waiting = or_end(&mut rx, std::future::pending::<()>());
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err()
        );
        e.request(EndRequest::setup("first", "a"));
        e.request(EndRequest::task_ended());
        let req = waiting.await.unwrap_err();
        assert_eq!(req.fail.unwrap().detail, "first");
        // Asked before the step: it never runs.
        let ran = AtomicBool::new(false);
        let mut later = e.end.subscribe();
        let r = or_end(&mut later, async { ran.store(true, Ordering::Release) }).await;
        assert!(r.is_err() && !ran.load(Ordering::Acquire));
    }

    /// An attempt that began before a restart is never resumed, whatever
    /// its record says: the record is ended, the task fails resubmittable
    /// and no second request goes out.
    #[tokio::test]
    async fn a_record_from_before_a_restart_is_not_resumed() {
        let f = fx().await;
        let task = f.task();
        let old = f.requested(&task);
        f.host.begin(&f.orch, &task).await;
        assert!(!f.host.runs(&task.task_id));
        assert_eq!(f.state(&old.attempt), TunnelState::Ended);
        assert!(f.tunnels.open_records().is_empty(), "no new attempt");
        let t = f.now_task(&task.task_id);
        failed_sandbox_unavailable(&t);
        assert_eq!(t.meta["side_effects_possible"], false, "{:?}", t.meta);
    }

    /// The old attempt's directory still holds its home: ending the record
    /// leaves the directory (and the spawn record with it) for the sweep.
    #[tokio::test]
    async fn a_record_from_before_a_restart_keeps_its_home_for_the_sweep() {
        let f = fx().await;
        let task = f.task();
        let old = f.requested(&task);
        let dir = old.key_path.parent().unwrap().to_owned();
        let record = dir.join(crate::runtime::hermes::profile::SPAWN_RECORD);
        // Not a spawn record anything can read: only its presence counts.
        std::fs::write(&record, b"").unwrap();
        f.host.begin(&f.orch, &task).await;
        failed_sandbox_unavailable(&f.now_task(&task.task_id));
        assert_eq!(f.state(&old.attempt), TunnelState::Ended);
        assert!(record.exists() && old.key_path.exists(), "left in place");
        assert!(f.tunnels.record(&old.attempt).unwrap().needs_cleanup());
    }

    /// `begin` to the end, for an attempt that fails in its first step: the
    /// task fails, the record ends, its files go and the host forgets it.
    /// Ending it again (the owner's end, then A's close) changes nothing.
    #[tokio::test]
    async fn an_attempt_that_cannot_be_set_up_ends_once() {
        let f = fx().await;
        let task = f.task();
        f.host.begin(&f.orch, &task).await;
        f.until_not_running(&task.task_id).await;
        let t = f.now_task(&task.task_id);
        failed_sandbox_unavailable(&t);
        let recs: Vec<_> = f
            .orch
            .store()
            .tunnels_in_states(&[
                TunnelState::Requested,
                TunnelState::Offered,
                TunnelState::Running,
                TunnelState::Ended,
            ])
            .unwrap()
            .into_iter()
            .filter(|r| r.task_id == task.task_id)
            .collect();
        assert_eq!(recs.len(), 1);
        let rec = &recs[0];
        assert_eq!(rec.state, TunnelState::Ended);
        assert!(!rec.needs_cleanup());
        assert!(!f.data.join("mode3").join(&task.task_id).exists());
        assert!(f.host.check_before_turn(&task.task_id).await.is_err());

        // A second end of the same attempt, and A's close after it.
        let e = f.entry(&task, &rec.attempt);
        f.host
            .finish(&f.orch, &e, &task, EndRequest::setup("again", "internal"))
            .await;
        assert!(!f.host.runs(&task.task_id));
        f.host
            .peer_closed(
                &f.orch,
                rec.attempt.as_str(),
                &task.task_id,
                CloseReason::SandboxLost,
            )
            .await;
        let again = f.now_task(&task.task_id);
        assert_eq!(again.meta, t.meta, "the first end stands");
        assert_eq!(again.state, TaskState::Failed);
        assert_eq!(f.state(&rec.attempt), TunnelState::Ended);
    }

    /// The end, called directly: the task fails with the request's detail,
    /// the record ends, the directory goes, and the entry keeps its
    /// attempt's name until it has left the live set.
    #[tokio::test]
    async fn finish_fails_the_task_and_cleans_the_record() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        e.turn_started.store(true, Ordering::Release);
        let req = EndRequest::failed(
            "the SSH master to A's sandbox failed",
            true,
            TunnelEnd::Close(CloseReason::Error, Some("master_lost".to_owned())),
        );
        f.host.finish(&f.orch, &e, &task, req).await;
        let t = f.now_task(&task.task_id);
        failed_sandbox_unavailable(&t);
        assert_eq!(t.meta["side_effects_possible"], true);
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        assert!(!b.key_path.exists());
        assert!(!f.host.runs(&task.task_id));
        assert_eq!(e.attempt(), Some(b.attempt.clone()), "kept for the sweep");
        // A task that ended by itself is left as it ended.
        let done = f.task();
        let b2 = f.requested(&done);
        f.orch
            .store()
            .update_task(&done.task_id, |t| {
                t.state = TaskState::Completed;
                Some(Vec::new())
            })
            .unwrap();
        let e2 = f.entry(&done, &b2.attempt);
        f.host
            .finish(&f.orch, &e2, &done, EndRequest::task_ended())
            .await;
        assert_eq!(f.now_task(&done.task_id).state, TaskState::Completed);
        assert_eq!(f.state(&b2.attempt), TunnelState::Ended);
    }

    /// #802: A's key for a running Mode 3 task expires with no renewal.
    /// The tick ends the task `FAILED key_expired` (the proxy session and
    /// the turn stopped, the turn through the attempt's adapter); the
    /// attempt's watch then sees the task ended, and the end tears the
    /// attempt down in § 7.6's order: the terminal event, the key's
    /// `credential.release` (after the session ended), then the record
    /// ended and `tunnel.close` `task_ended`, the adapter gone.
    #[tokio::test]
    async fn attempt_teardown_after_a_key_expiry() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let entry = f.entry(&task, &b.attempt);
        entry.turn_started.store(true, Ordering::Release);
        let clock: Arc<dyn Clock> = Arc::new(f.clock.clone());
        let attempt_adapter = Arc::new(FakeAdapter::new(openclaw_like(), clock));
        f.router.register(&task.task_id, attempt_adapter);
        let expires = t0().plus_seconds(1200);
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.state = TaskState::Working;
                t.started_at = Some(t0());
                t.credential = Some(crate::store::CredentialRef {
                    credential_id: "019a7a3e-5c00-7000-8000-0000000000e1".into(),
                    provider: batonly_core::grant::Mode2Provider::OpenRouter,
                    format: batonly_core::grant::Mode2Format::OpenAiChatCompletions,
                    expires_at: expires,
                    keystore_ref: None,
                    requested_for: None,
                    replaced: Vec::new(),
                });
                Some(Vec::new())
            })
            .unwrap();
        let task = f.now_task(&task.task_id);

        // Five minutes before (under the ten-minute renewal margin):
        // renewed, not ended.
        f.clock.set(expires.plus_seconds(-300));
        f.orch.tick().await.unwrap();
        assert_eq!(f.now_task(&task.task_id).state, TaskState::Working);
        assert!(f.outbox.sent().iter().any(|m| matches!(&m.payload,
            crate::outbox::Outbound::CredentialRequest { reason, .. } if reason == "expiring")));

        f.clock.set(expires.plus_seconds(1));
        f.orch.tick().await.unwrap();
        let t = f.now_task(&task.task_id);
        assert_eq!(t.state, TaskState::Failed, "{:?}", t.meta);
        assert_eq!(t.meta["reason"], "key_expired");
        assert_eq!(f.state(&b.attempt), TunnelState::Requested, "not yet");

        let mut rx = entry.end.subscribe();
        let req = tokio::time::timeout(
            Duration::from_secs(10),
            f.host.watch(&f.orch, &entry, &task, &b.attempt, &mut rx),
        )
        .await
        .expect("the watch sees the task ended");
        assert!(req.fail.is_none(), "the task already ended");
        f.host.finish(&f.orch, &entry, &task, req).await;
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        assert!(!f.router.has_attempt(&task.task_id));
        assert!(!f.host.runs(&task.task_id));
        let t = f.now_task(&task.task_id);
        assert_eq!(t.meta["reason"], "key_expired", "left as it ended");

        let kinds: Vec<String> = f
            .outbox
            .sent()
            .into_iter()
            .filter_map(|m| match m.payload {
                crate::outbox::Outbound::Event { event } => match event {
                    batonly_core::a2a::StreamResponse::StatusUpdate(s)
                        if s.status.state.is_terminal() =>
                    {
                        Some(format!("status:{}", s.status.state.as_str()))
                    }
                    _ => None,
                },
                crate::outbox::Outbound::CredentialRelease { .. } => {
                    Some("credential.release".into())
                }
                crate::outbox::Outbound::TunnelClose { close } => {
                    Some(format!("tunnel.close:{}", close.reason.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "status:TASK_STATE_FAILED",
                "credential.release",
                "tunnel.close:task_ended"
            ]
        );
    }

    /// The `tunnel.close`s queued so far.
    fn tunnel_closes(f: &Fx) -> usize {
        f.outbox
            .sent()
            .iter()
            .filter(|m| matches!(m.payload, crate::outbox::Outbound::TunnelClose { .. }))
            .count()
    }

    /// #802 review 2, item 2: the turn never started because a kill (a key
    /// expiry) claimed the task's end. The attempt's end waits until that
    /// end is recorded before it ends the record (`tunnel.close`) and the
    /// proxy profile, so § 7.6's order holds; the kill's reason stands.
    #[tokio::test]
    async fn the_end_waits_for_a_kill_to_record_the_tasks_end() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let entry = f.entry(&task, &b.attempt);
        let claim = f.orch.hold_end_for_test(&task.task_id).unwrap();
        let (host, orch, e2, task2) = (
            Arc::clone(&f.host),
            f.orch.clone(),
            Arc::clone(&entry),
            task.clone(),
        );
        let end = tokio::spawn(async move {
            host.finish(&orch, &e2, &task2, EndRequest::task_ended())
                .await;
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!end.is_finished(), "the end waits for the kill");
        assert_eq!(f.state(&b.attempt), TunnelState::Requested);
        assert_eq!(tunnel_closes(&f), 0);
        // The kill records its end, then lets go of the claim.
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.state = TaskState::Failed;
                t.meta.insert("reason".into(), "key_expired".into());
                Some(Vec::new())
            })
            .unwrap();
        drop(claim);
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .expect("the end goes on once the kill has recorded it")
            .unwrap();
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        assert_eq!(tunnel_closes(&f), 1);
        assert_eq!(f.now_task(&task.task_id).meta["reason"], "key_expired");
    }

    /// #802 review 3, item 1: the end asks to fail the task, but a kill
    /// already holds its end, so the failure is a no-op. The end then waits
    /// for the kill to record its own reason before `tunnel.close`.
    #[tokio::test]
    async fn a_failing_end_waits_for_a_kill_that_holds_the_task() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let entry = f.entry(&task, &b.attempt);
        let claim = f.orch.hold_end_for_test(&task.task_id).unwrap();
        let (host, orch, e2, task2) = (
            Arc::clone(&f.host),
            f.orch.clone(),
            Arc::clone(&entry),
            task.clone(),
        );
        let end = tokio::spawn(async move {
            let req = EndRequest::failed(
                "the SSH master to A's sandbox failed",
                false,
                TunnelEnd::Close(CloseReason::Error, Some("master_lost".to_owned())),
            );
            host.finish(&orch, &e2, &task2, req).await;
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!end.is_finished(), "the end waits for the kill");
        assert_eq!(tunnel_closes(&f), 0);
        assert_eq!(f.now_task(&task.task_id).state, TaskState::Submitted);
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.state = TaskState::Failed;
                t.meta.insert("reason".into(), "key_expired".into());
                Some(Vec::new())
            })
            .unwrap();
        drop(claim);
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tunnel_closes(&f), 1);
        assert_eq!(f.now_task(&task.task_id).meta["reason"], "key_expired");
    }

    /// #802 review 3, item 4: the tunnel is cut before the wait for a
    /// kill, and a kill still holding the task at `end_wait` does not hold
    /// the teardown longer: it goes on, and the kill's reason stands.
    #[tokio::test]
    async fn the_wait_for_a_kill_is_bounded_and_cuts_the_tunnel_first() {
        let f = fx_with(|c| c.end_wait = Duration::from_secs(2)).await;
        let task = f.task();
        let b = f.requested(&task);
        let entry = f.entry(&task, &b.attempt);
        let dir = SocketDir::create().unwrap();
        let (server, _events) = AttachServer::bind(
            &dir.attach_socket(),
            b.attempt.clone(),
            Arc::clone(&f.host.transport) as Arc<dyn TunnelTransport>,
        )
        .unwrap();
        entry.parts().server = Some(Arc::new(server));
        let claim = f.orch.hold_end_for_test(&task.task_id).unwrap();
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.state = TaskState::Failed;
                t.meta.insert("reason".into(), "key_expired".into());
                Some(Vec::new())
            })
            .unwrap();
        let (host, orch, e2, task2) = (
            Arc::clone(&f.host),
            f.orch.clone(),
            Arc::clone(&entry),
            task.clone(),
        );
        let began = Instant::now();
        let end = tokio::spawn(async move {
            host.finish(&orch, &e2, &task2, EndRequest::task_ended())
                .await;
        });
        // Polled with a deadline well inside `end_wait`, not a fixed
        // sleep, so a loaded runner does not see the wait already over.
        let cut_by = Instant::now() + Duration::from_millis(1500);
        while entry.parts().server.is_some() && Instant::now() < cut_by {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(entry.parts().server.is_none(), "the tunnel is cut first");
        assert!(!end.is_finished(), "waiting for the kill");
        assert_eq!(f.state(&b.attempt), TunnelState::Requested);
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .expect("the teardown goes on past end_wait")
            .unwrap();
        assert!(began.elapsed() >= Duration::from_secs(2));
        assert!(f.orch.ending(&task.task_id), "the kill still holds it");
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        assert_eq!(f.now_task(&task.task_id).meta["reason"], "key_expired");
        drop(claim);
    }

    /// #802 review 2, item 3: an end under way that did not record itself
    /// (its store write failed) leaves the task open; the attempt's end
    /// fails it, so a later tick never begins a second attempt for it.
    #[tokio::test]
    async fn an_end_that_was_not_recorded_fails_the_task() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let entry = f.entry(&task, &b.attempt);
        let claim = f.orch.hold_end_for_test(&task.task_id).unwrap();
        let (host, orch, e2, task2) = (
            Arc::clone(&f.host),
            f.orch.clone(),
            Arc::clone(&entry),
            task.clone(),
        );
        let end = tokio::spawn(async move {
            host.finish(&orch, &e2, &task2, EndRequest::task_ended())
                .await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(claim);
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .unwrap()
            .unwrap();
        failed_sandbox_unavailable(&f.now_task(&task.task_id));
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
    }

    /// A task a cancel has marked ended, its stop of the turn still
    /// running (`cancel_pending`), with its attempt's adapter registered.
    fn cancel_in_progress(f: &Fx) -> (TaskRecord, super::super::record::Begun, Arc<Entry>) {
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        let clock: Arc<dyn Clock> = Arc::new(f.clock.clone());
        f.host.router.register(
            &task.task_id,
            Arc::new(FakeAdapter::new(openclaw_like(), clock)),
        );
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.state = TaskState::Canceled;
                t.cancel_pending = true;
                Some(Vec::new())
            })
            .unwrap();
        (task, b, e)
    }

    /// #764: a cancel marks the task ended and then stops its turn through
    /// the attempt's adapter and gateway. The end keeps both until that
    /// stop has recorded its outcome, and only then takes them away.
    #[tokio::test]
    async fn the_end_waits_for_a_cancel_that_is_still_stopping_the_turn() {
        let f = fx().await;
        let (task, b, e) = cancel_in_progress(&f);
        let (host, orch, e2, task2) = (
            Arc::clone(&f.host),
            f.orch.clone(),
            Arc::clone(&e),
            task.clone(),
        );
        let end = tokio::spawn(async move {
            host.finish(&orch, &e2, &task2, EndRequest::task_ended())
                .await;
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!end.is_finished(), "the end waits for the cancel");
        assert!(
            f.host.router.has_attempt(&task.task_id),
            "the stop still has its adapter"
        );
        assert_eq!(f.state(&b.attempt), TunnelState::Requested);
        assert!(b.key_path.exists());
        assert!(f.host.runs(&task.task_id));

        // The cancel records its outcome: the end goes on.
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.cancel_pending = false;
                Some(Vec::new())
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .expect("the end finishes once the cancel has")
            .unwrap();
        assert!(!f.host.router.has_attempt(&task.task_id));
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        assert!(!b.key_path.exists());
        assert!(!f.host.runs(&task.task_id));
        assert_eq!(f.now_task(&task.task_id).state, TaskState::Canceled);
    }

    /// A cancel that never records its outcome holds the end only for
    /// `cancel_stop_wait`; a task with no cancel under way is not waited
    /// for at all.
    #[tokio::test]
    async fn the_wait_for_a_cancel_is_bounded() {
        let f = fx_with(|c| c.cancel_stop_wait = Duration::from_millis(300)).await;
        let (task, b, e) = cancel_in_progress(&f);
        let began = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(10),
            f.host.finish(&f.orch, &e, &task, EndRequest::task_ended()),
        )
        .await
        .expect("the end goes on past the wait");
        assert!(began.elapsed() >= Duration::from_millis(300));
        assert!(!f.host.router.has_attempt(&task.task_id));
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        assert!(f.now_task(&task.task_id).cancel_pending, "left as it was");

        // Ended another way (no cancel): no wait, however long it is set.
        let f = fx_with(|c| c.cancel_stop_wait = Duration::from_secs(3600)).await;
        let done = f.task();
        let b = f.requested(&done);
        f.orch
            .store()
            .update_task(&done.task_id, |t| {
                t.state = TaskState::Completed;
                Some(Vec::new())
            })
            .unwrap();
        let e = f.entry(&done, &b.attempt);
        tokio::time::timeout(
            Duration::from_secs(10),
            f.host.finish(&f.orch, &e, &done, EndRequest::task_ended()),
        )
        .await
        .expect("no wait without a cancel");
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
    }

    /// A's `tunnel.close` for an attempt this process runs is an end
    /// request for its owner (the first one stands); for one it does not
    /// run, the task fails and the record is ended here.
    #[tokio::test]
    async fn the_peers_close_ends_the_attempt_or_the_record() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        f.host
            .peer_closed(
                &f.orch,
                b.attempt.as_str(),
                &task.task_id,
                CloseReason::SandboxLost,
            )
            .await;
        f.host
            .peer_closed(
                &f.orch,
                b.attempt.as_str(),
                &task.task_id,
                CloseReason::Unreachable,
            )
            .await;
        let req = e.end.borrow().clone().unwrap();
        assert!(matches!(
            req.tunnel,
            TunnelEnd::ClosedByPeer(CloseReason::SandboxLost)
        ));
        assert!(!req.fail.unwrap().side_effects, "no turn was submitted");
        // The owner has not run yet: nothing changed so far.
        assert_eq!(f.now_task(&task.task_id).state, TaskState::Submitted);
        assert_eq!(f.state(&b.attempt), TunnelState::Requested);

        // No attempt of this process.
        let other = f.task();
        let ob = f.requested(&other);
        f.host
            .peer_closed(
                &f.orch,
                ob.attempt.as_str(),
                &other.task_id,
                CloseReason::SandboxLost,
            )
            .await;
        failed_sandbox_unavailable(&f.now_task(&other.task_id));
        assert_eq!(f.state(&ob.attempt), TunnelState::Ended);
        assert!(!ob.key_path.exists());
    }

    /// A closes while B still waits for the offer: the wait ends with A's
    /// close, and the end fails the task and ends the record as closed by
    /// the peer (no `tunnel.close` goes back).
    #[tokio::test]
    async fn a_close_during_the_start_ends_the_wait() {
        let f = fx().await;
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        let mut rx = e.end.subscribe();
        let wait = f.host.wait_for_offer(&e, &b.attempt, &mut rx);
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut wait)
                .await
                .is_err(),
            "still waiting for the offer"
        );
        f.host
            .peer_closed(
                &f.orch,
                b.attempt.as_str(),
                &task.task_id,
                CloseReason::Unreachable,
            )
            .await;
        let req = tokio::time::timeout(Duration::from_secs(5), &mut wait)
            .await
            .expect("the wait ends")
            .unwrap_err();
        assert!(matches!(
            req.tunnel,
            TunnelEnd::ClosedByPeer(CloseReason::Unreachable)
        ));
        f.host.finish(&f.orch, &e, &task, req).await;
        failed_sandbox_unavailable(&f.now_task(&task.task_id));
        let rec = f.tunnels.record(&b.attempt).unwrap();
        assert_eq!(rec.state, TunnelState::Ended);
        assert!(!rec.needs_cleanup());
        assert!(!f.host.runs(&task.task_id));
    }

    /// The sweep ends a request whose start window ran out: the task fails
    /// (resubmittable) and the attempt's owner is asked to end. An attempt
    /// inside its window is left alone.
    #[tokio::test]
    async fn the_sweep_ends_an_attempt_past_its_start_window() {
        let f = fx().await;
        let (late, fresh) = (f.task(), f.task());
        let lb = f.requested(&late);
        let le = f.entry(&late, &lb.attempt);
        f.host.sweep(&f.orch).await;
        assert!(!le.ending(), "inside the window");
        assert_eq!(f.state(&lb.attempt), TunnelState::Requested);

        f.clock.advance(3601);
        let fb = f.requested_at(&fresh, f.clock.now());
        let fe = f.entry(&fresh, &fb.attempt);
        f.host.sweep(&f.orch).await;
        let t = f.now_task(&late.task_id);
        failed_sandbox_unavailable(&t);
        assert_eq!(t.meta["side_effects_possible"], false);
        assert_eq!(f.state(&lb.attempt), TunnelState::Ended);
        let req = le.end.borrow().clone().unwrap();
        assert!(req.fail.is_none() && matches!(req.tunnel, TunnelEnd::Abandoned));
        // The other attempt and its files are untouched.
        assert!(!fe.ending());
        assert_eq!(f.state(&fb.attempt), TunnelState::Requested);
        assert!(fb.key_path.exists());
        assert_eq!(f.now_task(&fresh.task_id).state, TaskState::Submitted);
    }

    // ---------- OpenClaw (12e PR 4) ----------

    /// An OpenClaw host fails closed before anything exists: with no slot
    /// pool, or with an OpenClaw that is not the reviewed release (whatever
    /// B's opt-in for Modes 1 and 2 says), the attempt ends at once, the
    /// task fails `sandbox_unavailable`, and no slot is ever asked for.
    #[tokio::test]
    async fn an_openclaw_attempt_needs_slots_and_the_reviewed_release() {
        for unreviewed in [false, true] {
            let slots = Arc::new(FakeSlots::default());
            if unreviewed {
                *slots.release_problem.lock().unwrap() =
                    Some("openclaw_version_unreviewed (version=2026.11.10)".into());
            } else {
                slots.no_slots.store(true, Ordering::Release);
            }
            let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
            assert_eq!(f.host.runtime(), Mode3Runtime::OpenClaw);
            let task = f.task();
            f.host.begin(&f.orch, &task).await;
            f.until_not_running(&task.task_id).await;
            failed_sandbox_unavailable(&f.now_task(&task.task_id));
            assert!(slots.calls().is_empty(), "{:?}", slots.calls());
            assert!(!f.router.has_attempt(&task.task_id));
            let recs = f
                .orch
                .store()
                .tunnels_in_states(&[TunnelState::Ended])
                .unwrap();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].runtime, Mode3Runtime::OpenClaw);
            assert!(!f.data.join("mode3").join(&task.task_id).exists());
            assert!(f.host.check_before_turn(&task.task_id).await.is_err());
        }
    }

    /// Nothing of an OpenClaw attempt exists before A's offer: no slot is
    /// assigned, no adapter registered and no model token minted while the
    /// attempt waits; A's close then ends it without a slot to release.
    #[tokio::test]
    async fn an_openclaw_attempt_takes_no_slot_before_the_offer() {
        let slots = Arc::new(FakeSlots::default());
        let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
        let task = f.task();
        f.host.begin(&f.orch, &task).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(f.host.runs(&task.task_id), "it waits for the offer");
        assert_eq!(f.now_task(&task.task_id).state, TaskState::Submitted);
        let e = f.host.entry(&task.task_id).unwrap();
        let attempt = e.attempt().unwrap();
        assert_eq!(f.state(&attempt), TunnelState::Requested);
        assert!(e.parts().proxy.is_none(), "no model token yet");
        assert!(e.parts().slot.is_none());
        assert!(!f.router.has_attempt(&task.task_id));
        assert!(slots.calls().is_empty(), "{:?}", slots.calls());
        // Not ready for a turn either.
        assert!(f.host.check_before_turn(&task.task_id).await.is_err());
        f.host
            .peer_closed(
                &f.orch,
                attempt.as_str(),
                &task.task_id,
                CloseReason::SandboxLost,
            )
            .await;
        f.until_not_running(&task.task_id).await;
        failed_sandbox_unavailable(&f.now_task(&task.task_id));
        assert_eq!(f.state(&attempt), TunnelState::Ended);
        assert!(slots.calls().is_empty(), "no slot to release");
    }

    /// The end of an OpenClaw attempt that holds a slot: the task's adapter
    /// is unregistered, then the slot is released while the record is not
    /// yet ended (ending it deletes the attempt's directory), exactly once;
    /// then the record ends. A slot that comes back quarantined, or one
    /// that could not be written idle, ends the attempt the same way.
    #[tokio::test]
    async fn the_end_releases_the_openclaw_slot_before_the_record_ends() {
        for (fails, quarantines) in [(false, false), (false, true), (true, false)] {
            let slots = Arc::new(FakeSlots::default());
            slots.release_fails.store(fails, Ordering::Release);
            slots.quarantines.store(quarantines, Ordering::Release);
            let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
            let task = f.task();
            let b = f.requested(&task);
            let e = f.entry(&task, &b.attempt);
            e.parts().slot = Some(lease(&task, &b.attempt));
            *slots.watch.lock().unwrap() = Some((Arc::clone(&f.tunnels), b.attempt.clone()));
            let attempt_adapter = Arc::new(FakeAdapter::new(
                openclaw_like(),
                Arc::new(f.clock.clone()) as Arc<dyn Clock>,
            ));
            f.router.register(&task.task_id, attempt_adapter);
            let req = EndRequest::failed(
                "A's sandbox was unreachable for 60 s during the turn",
                true,
                TunnelEnd::Close(CloseReason::SandboxLost, None),
            );
            f.host.finish(&f.orch, &e, &task, req).await;
            assert_eq!(slots.calls(), ["release:rh-slot-0"], "once");
            assert_eq!(
                *slots.at_release.lock().unwrap(),
                [TunnelState::Requested],
                "released before the record ended"
            );
            assert!(!f.router.has_attempt(&task.task_id));
            failed_sandbox_unavailable(&f.now_task(&task.task_id));
            assert_eq!(f.state(&b.attempt), TunnelState::Ended);
            assert!(!f.host.runs(&task.task_id));
            assert!(
                e.parts().slot.is_none(),
                "the slot is no longer the attempt's"
            );
            // A second end releases nothing again.
            f.host
                .finish(&f.orch, &e, &task, EndRequest::task_ended())
                .await;
            assert_eq!(slots.calls().len(), 1);
        }
    }

    /// An attempt without a slot (it ended before the assignment) releases
    /// none, and a Hermes host never asks for one.
    #[tokio::test]
    async fn an_attempt_without_a_slot_releases_none() {
        let slots = Arc::new(FakeSlots::default());
        let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        f.host
            .finish(&f.orch, &e, &task, EndRequest::setup("no", "internal"))
            .await;
        assert_eq!(slots.calls(), Vec::<String>::new());
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
        let h = fx().await;
        assert_eq!(h.host.runtime(), Mode3Runtime::Hermes);
    }

    /// The OpenClaw sweep: the quarantined slots first (a slot is written
    /// idle before anything it names is removed), then the workspaces no
    /// slot names, sparing the tasks this process runs, then the records.
    #[tokio::test]
    async fn the_openclaw_sweep_rechecks_slots_before_it_removes_workspaces() {
        let slots = Arc::new(FakeSlots::default());
        let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
        let task = f.task();
        let b = f.requested(&task);
        f.entry(&task, &b.attempt);
        f.host.sweep(&f.orch).await;
        assert_eq!(
            slots.calls(),
            ["recheck".to_owned(), format!("sweep:{}", task.task_id)]
        );
        // Startup is the same sweep.
        f.host.startup(&f.orch).await;
        assert_eq!(slots.calls().len(), 4);
        assert_eq!(slots.calls()[2], "recheck");
    }

    /// Before every turn the host asks the slot's own check, for the slot
    /// the attempt holds, and a refusal there refuses the turn. The checks
    /// every attempt has come first: an attempt that is not fully up never
    /// gets as far as the slot.
    #[tokio::test]
    async fn the_turn_check_asks_the_slot_and_takes_its_refusal() {
        let slots = Arc::new(FakeSlots::default());
        let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
        f.host.check_openclaw_slot("rh-slot-0").await.unwrap();
        slots.check_fails.store(true, Ordering::Release);
        let why = f.host.check_openclaw_slot("rh-slot-0").await.unwrap_err();
        assert!(why.contains("another entry"), "{why}");
        assert_eq!(slots.calls(), ["check:rh-slot-0", "check:rh-slot-0"]);
        // An attempt with a slot but no running record or master: refused
        // before the slot is asked.
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        e.parts().slot = Some(lease(&task, &b.attempt));
        assert!(f.host.check_before_turn(&task.task_id).await.is_err());
        assert_eq!(slots.calls().len(), 2, "the slot was not asked");
        // A Hermes host has no slot to ask.
        let h = fx().await;
        assert!(h.host.check_openclaw_slot("rh-slot-0").await.is_err());
    }

    /// The last step of `check_before_turn`: an attempt that is fully up
    /// (running record, relay stream, master, model token, slot) is passed
    /// to the slot's own check, and that check's refusal refuses the turn.
    #[tokio::test]
    async fn a_running_openclaw_attempt_is_checked_against_its_slot() {
        let slots = Arc::new(FakeSlots::default());
        let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
        let task = f.task();
        let b = f.requested(&task);
        let e = f.entry(&task, &b.attempt);
        // The record: requested -> offered -> running.
        let tunnel_id: batonly_core::types::Uuid7 =
            "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap();
        let kh = f.data.join("known_hosts");
        let store = f.orch.store();
        assert!(
            store
                .offer_tunnel(
                    &b.attempt,
                    &crate::store::OfferUpdate {
                        tunnel_id: &tunnel_id,
                        secret_ref: "ref",
                        known_hosts_path: &kh,
                        expires_at: t0(),
                    },
                    t0(),
                )
                .unwrap()
        );
        assert!(store.set_tunnel_running(&b.attempt, t0()).unwrap());
        assert_eq!(f.state(&b.attempt), TunnelState::Running);
        // The relay stream.
        let endpoint = super::super::relay_transport::RelayEndpoint {
            relay_url: "wss://relay.batonly.ai/v1/ws".to_owned(),
            stream_url: "wss://relay.batonly.ai/v1/stream".to_owned(),
            key: ed25519_dalek::SigningKey::from_bytes(&[1; 32]).into(),
            options: batonly_relay_client::client::Options::default(),
            timing: batonly_relay_client::stream::Timing::default(),
        };
        f.tunnels.set_transport(&Arc::new(
            super::super::relay_transport::RelayTunnelTransport::new(endpoint),
        ));
        // Master, model token and slot.
        {
            let mut p = e.parts();
            p.master = Some(SupervisorHandle::running_for_test(0));
            p.proxy = Some(
                AttemptProxy::register_with(
                    f.host.mode2.proxy(),
                    "some/model",
                    &b.attempt,
                    batonly_proxy::IdleRefusal::BadRequest,
                )
                .unwrap(),
            );
            p.slot = Some(lease(&task, &b.attempt));
        }
        f.host.check_before_turn(&task.task_id).await.unwrap();
        assert_eq!(slots.calls(), ["check:rh-slot-0"], "the slot was asked");
        slots.check_fails.store(true, Ordering::Release);
        let why = f.host.check_before_turn(&task.task_id).await.unwrap_err();
        assert!(why.contains("another entry"), "{why}");
        assert_eq!(slots.calls(), ["check:rh-slot-0", "check:rh-slot-0"]);
    }

    /// An OpenClaw attempt holds its slot while its cancel is still
    /// stopping the turn (the slot is not asked for anything), and
    /// releases it once, after the cancel has recorded its outcome.
    #[tokio::test]
    async fn the_openclaw_end_keeps_its_slot_while_the_cancel_stops_the_turn() {
        let slots = Arc::new(FakeSlots::default());
        let f = fx_slots(Arc::clone(&slots) as Arc<dyn SlotRuntime>).await;
        let (task, b, e) = cancel_in_progress(&f);
        e.parts().slot = Some(lease(&task, &b.attempt));
        let (host, orch, e2, task2) = (
            Arc::clone(&f.host),
            f.orch.clone(),
            Arc::clone(&e),
            task.clone(),
        );
        let end = tokio::spawn(async move {
            host.finish(&orch, &e2, &task2, EndRequest::task_ended())
                .await;
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!end.is_finished(), "the end waits for the cancel");
        assert!(
            slots.calls().is_empty(),
            "the slot is untouched during the wait: {:?}",
            slots.calls()
        );
        f.orch
            .store()
            .update_task(&task.task_id, |t| {
                t.cancel_pending = false;
                Some(Vec::new())
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .expect("the end finishes once the cancel has")
            .unwrap();
        assert_eq!(slots.calls(), ["release:rh-slot-0"]);
        assert!(!f.host.router.has_attempt(&task.task_id));
        assert_eq!(f.state(&b.attempt), TunnelState::Ended);
    }
}
