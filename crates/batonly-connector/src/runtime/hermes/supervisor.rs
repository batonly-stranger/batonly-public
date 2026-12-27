//! The shared Hermes agent's gateway process, run and watched by the
//! connector (#73 follow-up; Windows #438).
//!
//! [`GatewaySupervisor`] starts `hermes gateway run` on the connector's
//! [`HermesHome`] ([`HermesHome::gateway_command`]: cleared environment, the
//! home, temporary and application-data directories inside the home), with
//! its output appended to `<home>/gateway.log`: on Unix in a process group
//! of its own, on Windows without a console window and in a console process
//! group of its own. It then watches it:
//!
//! - **Identity (#438):** before anything is sent to the gateway, it must
//!   identify itself on the home's control channel (`identify`: pid, start
//!   time, home, state) as the process the supervisor started
//!   ([`super::identity`]): the first answer after a spawn is bound when the
//!   process that answered is the pid it names (Unix: the socket's peer
//!   credentials) and that pid is in the supervisor's process group (Unix),
//!   or, on Windows, where the launcher starts Python as a child, when the
//!   OS confirms that pid descends from the running launcher, belongs to the
//!   connector's user and started at the reported time, not before the spawn
//!   ([`super::identity::windows_bind_check`]); from then on only that pid
//!   and start time count, and a bound gateway may miss a few answers while
//!   its process lives (a check without a usable answer is asked again at
//!   once, so one lost exchange does not close the gate; the adapter still
//!   sends only on a fresh positive verdict).
//!   [`GatewaySupervisor::gate`] is what the adapter asks
//!   before readiness sends anything ([`GateState`]). A gateway the
//!   connector did not start that serves the home is refused
//!   ([`super::identity::GatewayRefusal`]), and the supervisor does not
//!   start a second one beside it.
//! - **Exit:** when the process it started has exited and nothing of it is
//!   left (Unix: its process group is empty, as Hermes's launcher may leave
//!   the gateway running in a child; Windows: the bound gateway no longer
//!   answers), the gateway is gone and is started again after a backoff
//!   that doubles from [`SupervisorConfig::initial_backoff`] to
//!   [`SupervisorConfig::max_backoff`], and starts over once a process has
//!   stayed up for [`SupervisorConfig::stable_after`].
//! - **Restart in place:** the gateway's `gateway.pid` record (pid and start
//!   time, [`HermesHome::gateway_identity`]) changing while the process is
//!   alive is a restart the supervisor did not cause (Hermes restarting
//!   itself). It is counted and logged; the adapter's own readiness check
//!   sees the new process the same way and probes again. A replacement with
//!   another pid no longer matches the bound identity and is refused.
//! - **Restart on request:** [`GatewaySupervisor::restart`] (a new peer
//!   token in `.env`) stops the gateway and starts it again at once.
//! - **The port to itself (Windows, hermes-NEW-1):** the gate opens, and
//!   every connection is used, only while the OS's TCP tables show the
//!   bound gateway alone on its A2A port ([`super::port::PortWatch`], which
//!   holds the whole rule; this file only passes it the gateway, logs and
//!   records what it reports, and restarts the gateway when it says so).
//! - **Stop:** [`GatewaySupervisor::stop`] asks the bound gateway to drain
//!   its turns and exit on its control channel (`pause-for-update`, the
//!   path Hermes's own service restarts take; the launch environment makes
//!   it drain at once for the `.env`'s drain timeout, as `SIGTERM` does),
//!   on every platform. On Unix a gateway that cannot be asked (never
//!   identified, or not answering) gets `SIGTERM` to its group instead, and
//!   after an accepted drain what is left of the group once its leader
//!   exited gets `SIGTERM` after a short wait. A gateway that waits for
//!   idle is asked again with `force` at its drain timeout, or a few seconds
//!   before the grace ends when that is sooner ([`force_after`]); on Unix
//!   one that cannot be forced gets `SIGTERM` to its group at once. After
//!   [`SupervisorConfig::stop_grace`] (the drain timeout plus slack) what is
//!   left is killed: Unix `SIGKILL` to the group, Windows `taskkill /T /F`
//!   on the launcher's tree (never a pid the control pipe reported). On
//!   Windows a gateway that cannot be asked is killed at once.
//! - **Dropped without a stop:** when the supervising task is dropped while
//!   its gateway runs (the Tokio runtime shut down, as when a test panics or
//!   the connector unwinds), the gateway is stopped at once, so it does not
//!   outlive the connector (#258), from the moment it is spawned: Unix
//!   `SIGTERM` to the group (no grace, no `SIGKILL`: a drop cannot wait),
//!   Windows `taskkill /T /F` on the launcher's tree while the launcher
//!   runs. A gateway that survives is a leftover the next start stops.
//!
//! The crate forbids `unsafe`, so signals go through `/bin/kill` and the
//! Windows tree kill through `taskkill`, both system tools. Nothing is ever
//! sent to a pid read from a file: on Unix only the supervisor's own process
//! group is signalled, including at start, when a gateway an earlier
//! connector process started (and died without stopping) is stopped only if
//! the connector's own spawn record ([`SPAWN_RECORD`]: pid, process group,
//! start time) still matches a running process; on Windows only a gateway
//! that identifies itself on the home's control pipe with the pid and start
//! time the spawn record bound. A process that merely looks like a Hermes
//! gateway (B's own, or a reused pid) is never signalled or killed.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::process::{Child, Command};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::control::{Identified, Pause, identify_gateway, pause_gateway};
use super::identity::{
    ConnCheck, GATE_FRESH, Gate, GateState, GateView, GatewayIdentity, GatewayRefusal,
    ListenerState, Verdict, a2a_listener_state, judge,
};
use super::port::{Bound, Notice, PORT_QUIET, PortTables, PortWatch, Seen};
use super::profile::HermesHome;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

#[cfg(unix)]
pub use unix::{
    boot_id, group_alive, kill_target, kill_target_for, parse_boottime, recorded_group,
    recorded_group_checked, stop_copy_group, stop_recorded_gateway,
};
#[cfg(windows)]
pub use windows::stop_recorded_gateway;

/// Why a Mode 3 attempt's home is not started by a supervisor that has no
/// release check for it, or one with an opt-in.
const MODE3_NEEDS_GATE: &str = "not starting the gateway: a Mode 3 attempt's gateway starts only behind the release check, without an opt-in";

/// How long one control-channel exchange may take.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
/// How often a running gateway's home is swept of records past the
/// retention period (HM-07, [`HermesHome::sweep_records`]).
const RECORD_SWEEP_EVERY: Duration = Duration::from_secs(3600);

/// Least time between two `identify` checks of a running gateway.
const VERIFY_EVERY: Duration = Duration::from_secs(1);
/// How many gateways the supervisor bound before the current one it
/// remembers ([`Inner::earlier`]): one of them still on the port is named
/// as the connector's own.
const EARLIER_KEPT: usize = 16;
/// Consecutive checks without a usable answer (`identify` or `status`) a
/// verified gateway whose process is alive may have before it counts as not
/// verified (a busy gateway can miss one).
const MISSES_TOLERATED: u32 = 3;
/// A check of a verified gateway that got no usable answer (nothing on the
/// control channel, or a `status` without its listener: Hermes reads that
/// from a file it also rewrites) is asked again after this long, within
/// the same check.
const RECHECK_AFTER: Duration = Duration::from_millis(100);
/// How long after a check began it may still be asked again: under one
/// check interval, so a gateway that really went quiet is not asked for
/// long, and the verdict a retry gives is as fresh as any other.
const RECHECK_WITHIN: Duration = Duration::from_millis(600);
/// After a drain was accepted and the process the supervisor started has
/// exited, how long what is left of it (Unix: its process group) gets
/// before it is sent `SIGTERM`, rather than holding the restart for the
/// whole grace.
const AFTER_DRAIN_TERM: Duration = Duration::from_secs(2);

/// A gateway that waits for idle is asked with `force` at least this long
/// before the grace ends (or at half the grace, when that is shorter), so
/// a drain timeout as long as the grace still gets the forced ask before
/// the kill.
const FORCE_BEFORE_GRACE: Duration = Duration::from_secs(5);

/// How long after a plain `pause-for-update` a gateway that waits for idle
/// ([`Pause::WhenIdle`]) reporting `drain` is asked again with `force`: the
/// drain timeout, but no later than [`FORCE_BEFORE_GRACE`] (or half the
/// grace, when that is shorter) before `grace` ends. Without that cap a
/// drain timeout of the grace or more would go straight to the kill, which
/// on Windows misses a gateway whose launcher already exited.
#[must_use]
pub fn force_after(drain: Duration, grace: Duration) -> Duration {
    let margin = FORCE_BEFORE_GRACE.min(grace / 2);
    drain.min(grace.saturating_sub(margin))
}

/// Timings.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// First wait before starting a gateway again.
    pub initial_backoff: Duration,
    /// Longest wait between starts.
    pub max_backoff: Duration,
    /// A process that stayed up this long resets the backoff.
    pub stable_after: Duration,
    /// How often the process and its `gateway.pid` are checked.
    pub poll: Duration,
    /// How long a stop waits for the gateway to drain and exit before it
    /// is killed.
    pub stop_grace: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            stable_after: Duration::from_secs(60),
            poll: Duration::from_secs(1),
            // The connector's `.env` sets a 30 s drain timeout.
            stop_grace: Duration::from_secs(40),
        }
    }
}

/// What the supervisor has seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SupervisorStatus {
    /// Gateway processes started.
    pub spawns: u64,
    /// Restarts noticed through `gateway.pid` that the supervisor did not
    /// cause.
    pub restarts_seen: u64,
    /// The current `gateway.pid` identity, if any.
    pub identity: Option<String>,
    /// Whether a gateway process the supervisor started is alive.
    pub running: bool,
    /// The backoff before the next start, if one is pending.
    pub backoff: Option<Duration>,
    /// The gateway bound to the current spawn: the process that identified
    /// itself on the home's control channel as the one the supervisor
    /// started (#438).
    pub verified: Option<GatewayIdentity>,
    /// What the adapter may do with the gateway now (#438).
    pub gate: GateState,
}

/// The connector's own record of the gateway process it started, in the
/// home (beside it for a Mode 3 attempt, [`HermesHome::spawn_record_path`]),
/// owner-only.
pub use super::profile::SPAWN_RECORD;

/// [`SPAWN_RECORD`]'s content: the process the supervisor spawned (Unix: its
/// pid, process group and start time; Windows: the launcher's pid) and,
/// once it identified itself, the gateway it bound.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct SpawnRecord {
    pid: u32,
    #[serde(default)]
    pgid: u32,
    /// The leader's start time as the platform reads it (Unix).
    #[serde(default)]
    start: String,
    /// The gateway bound to this spawn (#438).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gateway: Option<GatewayIdentity>,
    /// The machine's boot the spawn happened in (Unix: Linux's `boot_id`,
    /// macOS's `kern.boottime`), so a group id is never taken for ours
    /// after a reboot (a copy's leaderless group, `stop_copy_group`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot: Option<String>,
}

fn read_spawn_record(home: &HermesHome) -> Option<SpawnRecord> {
    let text = std::fs::read_to_string(home.spawn_record_path()).ok()?;
    serde_json::from_str(&text).ok()
}

/// The spawn record, telling a missing one (`Ok(None)`) from one that
/// can't be read or parsed (`Err`): only a missing record means "no
/// record".
#[cfg(unix)]
fn read_spawn_record_checked(home: &HermesHome) -> Result<Option<SpawnRecord>, String> {
    let p = home.spawn_record_path();
    match std::fs::read_to_string(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", p.display())),
    }
}

/// Write the spawn record atomically (a temporary file beside it, synced,
/// then renamed; owner-only), so a crash never leaves half a record.
fn write_spawn_record(home: &HermesHome, rec: &SpawnRecord) -> Result<(), String> {
    let p = home.spawn_record_path();
    let text = serde_json::to_string(rec).map_err(|e| e.to_string())?;
    super::profile::write_private(&p, &text).map_err(|e| e.to_string())
}

fn clear_spawn_record(home: &HermesHome) {
    let _ = std::fs::remove_file(home.spawn_record_path());
}

fn log(msg: &str) {
    batonly_core::elog!("batonly-connector: hermes gateway: {msg}");
}

/// `identify` on `home`'s control channel; `None` when nothing answers.
async fn identify(home: &HermesHome) -> Option<Identified> {
    identify_gateway(home.root(), CONTROL_TIMEOUT).await.ok()
}

#[derive(Debug)]
struct Running {
    child: Child,
    /// Unix: the process group (the child leads it). Windows: the
    /// launcher's pid, valid while `child` holds its handle.
    id: u32,
    started: Instant,
    /// The spawn's wall-clock time, Unix seconds (the Windows bind rule).
    spawned_secs: u64,
    exited: bool,
    /// Set once nothing of it is left (or it was killed): a drop then
    /// stops nothing.
    done: bool,
    /// [`GatewaySupervisor::abandon`]: leave it running on drop.
    leave: Arc<AtomicBool>,
    /// The gateway that identified itself as this spawn's (#438).
    bound: Option<GatewayIdentity>,
    /// When `identify` was last asked.
    verified_at: Option<Instant>,
    /// Checks in a row that got no usable answer, of either kind
    /// ([`Unanswered`]); only a check that got one resets it.
    misses: u32,
    /// Whether a check of this gateway was asked again yet (logged once).
    rechecked: bool,
    /// The spawn record, to add the bound gateway to.
    record: Option<SpawnRecord>,
    /// The install directory `hermes --version` named at this start
    /// ([`Inner::install_env_absent`]).
    install_dir: Option<PathBuf>,
    /// When the install was last checked for a `.env` of its own while the
    /// gateway runs ([`Inner::install_env_still_absent`]).
    install_checked: Option<Instant>,
}

impl Drop for Running {
    /// The supervising task was dropped with the gateway still running
    /// (#258): stop it, synchronously and without waiting
    /// ([`sys::drop_stop`]).
    fn drop(&mut self) {
        if self.done || self.leave.load(Ordering::SeqCst) {
            return;
        }
        sys::drop_stop(self.id, self.exited);
    }
}

/// Why the gateway is restarted on request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestartWhy {
    /// [`GatewaySupervisor::restart`]: the `.env` changed (peer tokens).
    Tokens,
    /// hermes-NEW-1: a connection to its port was not accepted by it
    /// ([`Inner::port_notice`]); it starts with a new listener name and
    /// token.
    PortAccepted,
}

impl RestartWhy {
    /// The log line for the restart.
    fn line(self) -> &'static str {
        match self {
            Self::Tokens => "restarting (new peer tokens)",
            Self::PortAccepted => {
                "restarting (a connection to the A2A port was not accepted by the gateway: a new listener name and token)"
            }
        }
    }
}

#[derive(Debug, Default)]
struct State {
    status: SupervisorStatus,
    /// A restart was asked for and not done yet.
    restart: Option<RestartWhy>,
}

/// The checks of the Hermes install run before every gateway start: its
/// release ([`super::version::check`]) and its `.env`
/// ([`check_install_dotenv`]). A supervisor without one (tests) still
/// refuses an install `.env`, with no opt-in; a Mode 3 attempt's home is
/// started only with one, and with neither opt-in.
#[derive(Debug, Clone)]
pub struct VersionGate {
    /// Where the throwaway Hermes home for `hermes --version` goes.
    pub scratch: PathBuf,
    /// `[runtime] allow_unreviewed_runtime_version`.
    pub allow: bool,
    /// `[runtime] allow_hermes_install_env` ([`INSTALL_ENV_OPT_IN`]).
    pub allow_install_env: bool,
}

struct Inner {
    home: HermesHome,
    bin: PathBuf,
    cfg: SupervisorConfig,
    /// The release check before every start ([`VersionGate`]).
    version_gate: Option<VersionGate>,
    /// The commit [`Self::version_gate`] checks against
    /// ([`super::version::REVIEWED_COMMIT`] outside tests).
    reviewed: String,
    state: Mutex<State>,
    wake: Notify,
    stop: watch::Sender<bool>,
    changed: watch::Sender<SupervisorStatus>,
    /// Set by [`GatewaySupervisor::abandon`].
    leave: Arc<AtomicBool>,
    /// The last positive verdict on the bound gateway: when, and which
    /// ([`GatewaySupervisor::gate`] sends only on a fresh one).
    positive: Mutex<Option<(Instant, GatewayIdentity)>>,
    /// hermes-NEW-1: the rule that keeps the gateway's A2A port to the
    /// gateway, over the OS's TCP tables. Always there on Windows
    /// ([`GatewaySupervisor::start_checked`]); `None` elsewhere (the rule
    /// is for Windows only), unless a test supplies tables.
    port_watch: Option<PortWatch>,
    /// The port refusal last logged ([`logs_refusal`]).
    port_refusal_logged: Mutex<Option<GatewayRefusal>>,
    /// The gateways bound so far, oldest first, the current one included
    /// (at most [`EARLIER_KEPT`] and one): [`Inner::earlier`].
    bound_before: Mutex<Vec<GatewayIdentity>>,
}

/// Runs and watches one home's gateway. Clones share it.
#[derive(Clone)]
pub struct GatewaySupervisor {
    inner: Arc<Inner>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl std::fmt::Debug for GatewaySupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewaySupervisor")
            .field("home", &self.inner.home.root())
            .finish_non_exhaustive()
    }
}

impl GatewaySupervisor {
    /// Start supervising `home`'s gateway, run by the `hermes` executable at
    /// `bin` (an absolute path: the gateway's `PATH` is cleared). Call it
    /// inside a Tokio runtime.
    #[must_use]
    pub fn start(home: HermesHome, bin: PathBuf, cfg: SupervisorConfig) -> Self {
        Self::start_checked(home, bin, cfg, None)
    }

    /// [`Self::start`], checking the Hermes at `bin` with `gate` before
    /// every start (an upgrade in place between restarts is caught).
    ///
    /// A Mode 3 attempt's home ([`HermesHome::is_mode3_attempt`]) is never
    /// started without a gate, or with one that has an opt-in set: every
    /// start is then refused (see [`crate::mode3::hermes_home`]).
    #[must_use]
    pub fn start_checked(
        home: HermesHome,
        bin: PathBuf,
        cfg: SupervisorConfig,
        gate: Option<VersionGate>,
    ) -> Self {
        Self::start_against(home, bin, cfg, gate, super::version::REVIEWED_COMMIT)
    }

    /// [`Self::start_checked`] with the port rule (hermes-NEW-1) over
    /// `tables` instead of the platform's own, so tests run the rule on
    /// every platform against tables they control. Only built for tests
    /// (`test-util` feature).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn start_with_tables(
        home: HermesHome,
        bin: PathBuf,
        cfg: SupervisorConfig,
        gate: Option<VersionGate>,
        tables: PortTables,
    ) -> Self {
        Self::start_over(
            home,
            bin,
            cfg,
            gate,
            Some(tables),
            super::version::REVIEWED_COMMIT,
        )
    }

    /// [`Self::start_checked`] against the commit `reviewed` instead of
    /// [`super::version::REVIEWED_COMMIT`]. Only built for tests
    /// (`test-util` feature), which can't check out the reviewed commit:
    /// the check itself is the same.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn start_checked_against(
        home: HermesHome,
        bin: PathBuf,
        cfg: SupervisorConfig,
        gate: Option<VersionGate>,
        reviewed: &str,
    ) -> Self {
        Self::start_against(home, bin, cfg, gate, reviewed)
    }

    /// [`Self::start_checked`] against the commit `reviewed`, over the
    /// platform's own port tables.
    fn start_against(
        home: HermesHome,
        bin: PathBuf,
        cfg: SupervisorConfig,
        gate: Option<VersionGate>,
        reviewed: &str,
    ) -> Self {
        // hermes-NEW-1: on Windows the port rule is always in force, over
        // Windows's own tables. This is the only start outside tests.
        #[cfg(windows)]
        let tables = Some(sys::port_tables());
        #[cfg(not(windows))]
        let tables = None;
        Self::start_over(home, bin, cfg, gate, tables, reviewed)
    }

    fn start_over(
        home: HermesHome,
        bin: PathBuf,
        cfg: SupervisorConfig,
        gate: Option<VersionGate>,
        tables: Option<PortTables>,
        reviewed: &str,
    ) -> Self {
        let inner = Inner::new(home, bin, cfg, gate, tables, reviewed);
        let task = tokio::spawn(supervise(Arc::clone(&inner)));
        Self {
            inner,
            task: Arc::new(Mutex::new(Some(task))),
        }
    }

    /// What it has seen so far.
    #[must_use]
    pub fn status(&self) -> SupervisorStatus {
        self.inner.lock().status.clone()
    }

    /// What the adapter's HTTP client runs on every new connection to the
    /// gateway's port, before it writes a byte (hermes-NEW-1). On Windows:
    /// the process that accepted it (Windows's TCP connection table: the
    /// row of the connection's far end) must be the bound gateway, pid and
    /// start time, else the connection is dropped and nothing is sent
    /// ([`PortWatch::connection`]; a sighting is logged and recorded, and
    /// the gateway restarted, [`Inner::port_notice`]). Elsewhere it passes:
    /// the rule is for Windows only.
    /// The adapter takes it together with [`Self::gate`]
    /// ([`super::HermesAdapter::set_gate`]).
    #[must_use]
    pub fn connection_check(&self) -> ConnCheck {
        let inner = Arc::clone(&self.inner);
        Arc::new(move |ours, server| inner.check_connection(ours, server))
    }

    /// What the adapter asks before it sends anything to the gateway
    /// (#438): the supervisor's current [`GateState`].
    #[must_use]
    pub fn gate(&self) -> Gate {
        let inner = Arc::clone(&self.inner);
        Arc::new(move || {
            let st = inner.lock().status.clone();
            let positive = inner
                .positive
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            // Verified only while the process the supervisor started is
            // alive and bound, on a positive verdict on that gateway younger
            // than `GATE_FRESH` (a miss keeps the status shown, not this).
            match (st.gate, positive) {
                (GateState::Verified, Some((t, id)))
                    if st.running
                        && t.elapsed() < GATE_FRESH
                        && st.verified.as_ref() == Some(&id) =>
                {
                    // Audit M3-09: a Mode 3 attempt's gateway also needs the
                    // port proof of its current start, which the supervisor
                    // drops as soon as it sees the gateway gone.
                    if inner.home.is_mode3_attempt() && inner.home.mode3_port_verified().is_none() {
                        return GateState::Starting.into();
                    }
                    // hermes-NEW-1: on Windows, again before this send, the
                    // gateway alone listens on its port, and has for
                    // [`PORT_QUIET`].
                    let gate = inner.port_now(&id, &inner.home.root().display().to_string());
                    if gate != GateState::Verified {
                        return gate.into();
                    }
                    GateView {
                        state: GateState::Verified,
                        identity: Some(id),
                    }
                }
                (GateState::Verified, _) => GateState::Starting.into(),
                (g, _) => g.into(),
            }
        })
    }

    /// Wait until `f` holds for the status, or `timeout` passes. Returns
    /// the last status and whether `f` held.
    pub async fn wait_for(
        &self,
        timeout: Duration,
        mut f: impl FnMut(&SupervisorStatus) -> bool,
    ) -> (SupervisorStatus, bool) {
        let mut rx = self.inner.changed.subscribe();
        let ok = tokio::time::timeout(timeout, rx.wait_for(|s| f(s)))
            .await
            .is_ok_and(|r| r.is_ok());
        (self.status(), ok)
    }

    /// Stop the gateway and start it again now (it reads `.env` at start).
    pub fn restart(&self) {
        self.inner.lock().restart.get_or_insert(RestartWhy::Tokens);
        self.inner.wake.notify_one();
    }

    /// Stop supervising without stopping the gateway, as if the connector
    /// died (tests of the leftover check).
    #[doc(hidden)]
    pub fn abandon(&self) {
        self.inner.leave.store(true, Ordering::SeqCst);
        if let Some(t) = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            t.abort();
        }
    }

    /// Stop the gateway (drain and exit, then a kill after the grace) and
    /// stop supervising. Idempotent.
    pub async fn stop(&self) {
        self.inner.stop.send_replace(true);
        self.inner.wake.notify_one();
        let task = self
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(t) = task {
            let _ = t.await;
        }
    }
}

impl Inner {
    fn new(
        home: HermesHome,
        bin: PathBuf,
        cfg: SupervisorConfig,
        gate: Option<VersionGate>,
        tables: Option<PortTables>,
        reviewed: &str,
    ) -> Arc<Self> {
        let (stop, _) = watch::channel(false);
        let (changed, _) = watch::channel(SupervisorStatus::default());
        Arc::new(Self {
            home,
            bin,
            cfg,
            version_gate: gate,
            reviewed: reviewed.to_owned(),
            state: Mutex::new(State::default()),
            wake: Notify::new(),
            stop,
            changed,
            leave: Arc::new(AtomicBool::new(false)),
            positive: Mutex::new(None),
            port_watch: tables.map(PortWatch::new),
            port_refusal_logged: Mutex::new(None),
            bound_before: Mutex::new(Vec::new()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn update(&self, f: impl FnOnce(&mut SupervisorStatus)) {
        let s = {
            let mut st = self.lock();
            f(&mut st.status);
            st.status.clone()
        };
        self.changed.send_replace(s);
    }

    /// Set the gate, logging a refusal when it first appears
    /// ([`logs_refusal`]).
    fn set_gate(&self, gate: GateState, verified: Option<GatewayIdentity>) {
        let before = self.lock().status.gate.clone();
        let news = logs_refusal(
            &mut self
                .port_refusal_logged
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            &before,
            &gate,
        );
        if let (true, GateState::Refused(r)) = (news, &gate) {
            log(&r.to_string());
        }
        if before != gate || self.lock().status.verified != verified {
            self.update(|s| {
                s.gate = gate;
                s.verified = verified;
            });
        }
    }

    fn stopped(&self) -> bool {
        *self.stop.borrow()
    }

    /// The release check before a start ([`VersionGate`]): the Hermes
    /// about to run is the reviewed one, or (the shared home only) B opted
    /// in; and (HM-03) no `.env` of the install reaches the gateway unless
    /// B opted in (it could appear between two starts). Returns where
    /// Hermes is installed, when a gate established it.
    async fn check_release(&self) -> Result<Option<PathBuf>, String> {
        let install_dir = if let Some(g) = &self.version_gate {
            let serving = if self.home.is_mode3_attempt() {
                super::version::Serving::Mode3
            } else {
                super::version::Serving::Shared { allow: g.allow }
            };
            let (bin, scratch) = (self.bin.clone(), g.scratch.clone());
            let reviewed = self.reviewed.clone();
            let (_, dir) = tokio::task::spawn_blocking(move || {
                super::version::check_installed_against(&bin, &scratch, serving, &reviewed)
            })
            .await
            .map_err(|e| format!("not starting the gateway: {e}"))?
            .map_err(|e| format!("not starting the gateway: {e}"))?;
            Some(dir)
        } else {
            None
        };
        self.install_env_absent(install_dir.as_deref())
            .map_err(|e| format!("not starting the gateway: {e}"))?;
        Ok(install_dir)
    }

    async fn spawn(&self) -> Result<Running, String> {
        // A Mode 3 attempt's home is served by the reviewed Hermes only,
        // with no opt-in of either kind: what the connector checks on it
        // are facts about that release. Without that gate nothing starts,
        // and the release check comes first, before the home is touched.
        let mode3 = self.home.is_mode3_attempt();
        let checked_first = if mode3 {
            let gated = matches!(
                &self.version_gate,
                Some(g) if !g.allow && !g.allow_install_env
            );
            if !gated {
                return Err(MODE3_NEEDS_GATE.to_owned());
            }
            Some(self.check_release().await?)
        } else {
            None
        };
        // For the shared home: remove Hermes's key copies before every
        // gateway start, crash restarts included (#170).
        // For a Mode 3 attempt's home (#590): refuse the start if any
        // key-copy entry is present, naming them, without removing
        // anything. `backups` is exempt (the prespawn check verifies its
        // contents byte-for-byte against the connector's config).
        if mode3 {
            self.home
                .refuse_if_key_copies()
                .map_err(|e| format!("not starting the gateway: {e}"))?;
        } else {
            self.home.remove_key_copies().map_err(|e| {
                format!("not starting the gateway: could not remove Hermes's key copies: {e}")
            })?;
        }
        // HM-07: and a shared home holds only what the connector lists:
        // nothing Hermes would load at start (hooks, jobs, plugins) carries
        // over a restart, and old records are swept. An idle session store
        // is removed only before the connector's first gateway, never at a
        // restart while it runs.
        let connector_start = self.lock().status.spawns == 0;
        self.home.clear_for_start(connector_start).map_err(|e| {
            format!(
                "not starting the gateway: could not clear the home to the connector's list: {e}"
            )
        })?;
        // The Hermes about to run is the reviewed one (or B opted in), and
        // where it is installed.
        let install_dir = match checked_first {
            Some(dir) => dir,
            None => self.check_release().await?,
        };
        self.home
            .prepare_launch_dirs()
            .map_err(|e| format!("not starting the gateway: {e}"))?;
        // A fresh listener name and connector token for this start (#438):
        // the adapter sends nothing to the port until its Agent Card carries
        // the name, and a token seen before is useless from now on. Both are
        // read by the gateway at this start: no further restart.
        if !mode3 {
            self.home
                .rotate_start_secrets()
                .map_err(|e| format!("not starting the gateway: {e}"))?;
        }
        // A Mode 3 attempt's home: the whole home is checked again before
        // every start (Hermes loads `.env`, `PATH` included), as the last
        // step before the process is started, so nothing slower runs
        // between the check and the start.
        self.home
            .prespawn_check()
            .map_err(|e| format!("not starting the gateway: {e}"))?;
        // The shared skills' `SOUL.md` is still the connector's (#427).
        self.home
            .check_soul_record()
            .map_err(|e| format!("not starting the gateway: {e}"))?;
        let log_path = self.home.root().join("gateway.log");
        let open_log = || -> std::io::Result<std::fs::File> {
            batonly_relay_client::device_dir::private_file(&log_path)
                .map_err(std::io::Error::other)?;
            std::fs::OpenOptions::new().append(true).open(&log_path)
        };
        let out = open_log().map_err(|e| format!("{}: {e}", log_path.display()))?;
        let err = out.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = Command::from(self.home.gateway_command(&self.bin));
        cmd.stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .kill_on_drop(false);
        sys::configure(&mut cmd);
        // Linux refuses to exec a file another process still has open for
        // writing (ETXTBSY), as during an install or update of `hermes`
        // (or a fork that inherited the writer's descriptor): retry briefly.
        let mut tries = 0;
        let child = loop {
            match cmd.spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                r => {
                    break r.map_err(|e| format!("could not start {}: {e}", self.bin.display()))?;
                }
            }
        };
        // A process ran on the home from here on, even one that exits at
        // once ([`super::profile::Mode3Launch::started`]).
        self.home.mark_spawned();
        let id = child.id().ok_or("the gateway exited at once")?;
        // Under the drop guard at once: a task dropped while the record is
        // written below still stops the gateway (#258).
        let mut running = Running {
            child,
            id,
            started: Instant::now(),
            spawned_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            exited: false,
            done: false,
            leave: Arc::clone(&self.leave),
            bound: None,
            verified_at: None,
            misses: 0,
            rechecked: false,
            record: None,
            install_dir,
            install_checked: None,
        };
        // What a later connector process needs to tell this gateway is ours.
        if let Some(rec) = sys::spawn_record(id).await {
            // No start without its record: dropping `running` stops the
            // gateway it started.
            write_spawn_record(&self.home, &rec)
                .map_err(|e| format!("could not record the gateway process: {e}"))?;
            running.record = Some(rec);
        }
        Ok(running)
    }

    /// HM-03: the Hermes install has no `.env` of its own, or B opted in
    /// ([`check_install_dotenv`] from `install_dir`). A supervisor without
    /// a [`VersionGate`] (tests) knows no install directory: it refuses a
    /// `.env` found near the executable, with no opt-in, and does not fail
    /// closed. A Mode 3 attempt's home has no opt-in either way, and fails
    /// closed when the install can't be found.
    fn install_env_absent(&self, install_dir: Option<&Path>) -> Result<(), String> {
        // A Mode 3 attempt has no opt-in for it, and its refusal offers
        // none.
        if self.home.is_mode3_attempt() {
            let found = install_dotenv_paths(&self.bin, install_dir)
                .map_err(|e| {
                    format!("{e}; a Mode 3 attempt's gateway does not start without that check")
                })?
                .into_iter()
                .find(|p| std::fs::symlink_metadata(p).is_ok());
            return match found {
                Some(p) => Err(format!(
                    "{} exists: Hermes loads it into the gateway, outside the lockdown. Move or rename it: Mode 3 has no opt-in for it",
                    p.display()
                )),
                None => Ok(()),
            };
        }
        match &self.version_gate {
            Some(g) => check_install_dotenv(&self.bin, install_dir, g.allow_install_env),
            None => match install_dotenv(&self.bin) {
                Some(p) => Err(format!(
                    "{} exists: Hermes loads it into the gateway, outside the lockdown",
                    p.display()
                )),
                None => Ok(()),
            },
        }
    }

    /// HM-03: while the gateway runs, at most once per [`VERIFY_EVERY`],
    /// the install still has no `.env` of its own (Hermes reloads that file
    /// before every turn, so one that appears reaches the next turn). Not
    /// checked when B opted in.
    fn install_env_still_absent(&self, r: &mut Running) -> Result<(), String> {
        if self
            .version_gate
            .as_ref()
            .is_some_and(|g| g.allow_install_env)
            || r.install_checked
                .is_some_and(|t| t.elapsed() < VERIFY_EVERY)
        {
            return Ok(());
        }
        r.install_checked = Some(Instant::now());
        self.install_env_absent(r.install_dir.as_deref())
    }

    /// Whether anything of `r` is still alive: the process it started, or
    /// what that left running ([`sys::rest_alive`]).
    async fn alive(&self, r: &mut Running) -> bool {
        let alive = self.alive_now(r).await;
        if !alive {
            // Audit M3-09: the port proof was for this process; nothing is
            // sent on it until the next start has its own.
            self.home.clear_mode3_port_verified();
        }
        alive
    }

    async fn alive_now(&self, r: &mut Running) -> bool {
        if !r.exited {
            match r.child.try_wait() {
                Ok(None) => return true,
                Ok(Some(_)) | Err(_) => r.exited = true,
            }
        }
        sys::rest_alive(r.id, &self.home, r.bound.as_ref()).await
    }

    /// Ask the home's gateway who it is and judge the answer against `r`
    /// (#438): bind the first answer from the process the supervisor
    /// started, then accept only that one.
    ///
    /// A check that gets no usable answer from a gateway that was verified
    /// ([`Unanswered`]) is asked again within the same check
    /// ([`RECHECK_AFTER`], [`RECHECK_WITHIN`]): one lost exchange on a busy
    /// gateway must not stop the adapter sending to it. Every round is the
    /// whole check, and [`GatewaySupervisor::gate`] still sends only on a
    /// positive verdict younger than [`GATE_FRESH`]; a check that stays
    /// unanswered counts one miss, as before, and only a check that got a
    /// usable answer clears the misses. A stop or restart request cuts the
    /// wait before a retry short, and the check then stays unanswered.
    async fn verify(&self, r: &mut Running) {
        if r.verified_at.is_some_and(|t| t.elapsed() < VERIFY_EVERY) {
            return;
        }
        let began = Instant::now();
        r.verified_at = Some(began);
        let was_verified = r.bound.is_some() && self.lock().status.gate == GateState::Verified;
        let gate = loop {
            match self.check(r).await {
                Ok(gate) => {
                    r.misses = 0;
                    break gate;
                }
                Err(miss) => {
                    if was_verified && began.elapsed() + RECHECK_AFTER < RECHECK_WITHIN {
                        if !r.rechecked {
                            r.rechecked = true;
                            log(&format!(
                                "a check got no usable answer ({miss}); asking again (logged once per start)"
                            ));
                        }
                        if self.recheck_pause(RECHECK_AFTER).await {
                            continue;
                        }
                    }
                    break missed(r, miss, was_verified);
                }
            }
        };
        self.set_gate(gate, r.bound.clone());
    }

    /// One round of [`Self::verify`]: `identify`, the verdict on the
    /// answer, and for the supervisor's own ready gateway its listener.
    async fn check(&self, r: &mut Running) -> Result<GateState, Unanswered> {
        let Some(found) = identify(&self.home).await else {
            return Err(Unanswered::Identify);
        };
        let (a, home) = (&found.answer, found.home.as_str());
        let may_bind =
            r.bound.is_none() && sys::may_bind(r.id, r.exited, r.spawned_secs, &a.identity).await;
        let verdict = judge(a, home, cfg!(windows), r.bound.as_ref(), may_bind);
        if verdict == Verdict::Bind {
            log(&format!("serving the home: {}", a.identity));
            r.bound = Some(a.identity.clone());
            self.remember(&a.identity);
            if let Some(rec) = r.record.as_mut() {
                rec.gateway.clone_from(&r.bound);
                if let Err(e) = write_spawn_record(&self.home, rec) {
                    log(&format!("could not record the bound gateway: {e}"));
                }
            }
        }
        match GatewayRefusal::from_verdict(&verdict, a, home) {
            Some(refusal) => Ok(GateState::Refused(refusal)),
            None if a.ready() => {
                let pgid = r.record.as_ref().map(|rec| rec.pgid).filter(|g| *g != 0);
                self.listener_gate(&found, pgid).await
            }
            None => Ok(GateState::Starting),
        }
    }

    /// The verified gateway's A2A listener (#438): `Verified` once its
    /// runtime status (asked on the channel it identified on) says the
    /// `a2a` platform is connected, refused when it failed (its port taken,
    /// say), `Starting` before either. No `status` answer, or one without
    /// any listener state ([`ListenerState::Unreported`]), is
    /// [`Unanswered::Status`].
    ///
    /// For a Mode 3 attempt's home it is `Verified` only once the A2A port
    /// was shown to be this start's own ([`mode3_port_gate`], audit M3-09),
    /// after every start, crash restarts included.
    async fn listener_gate(
        &self,
        found: &Identified,
        pgid: Option<u32>,
    ) -> Result<GateState, Unanswered> {
        let Ok(status) = found.status(CONTROL_TIMEOUT).await else {
            return Err(Unanswered::Status("no answer"));
        };
        let id = &found.answer.identity;
        if a2a_listener_state(&status, id) == ListenerState::Unreported {
            return Err(Unanswered::Status("an answer without the listener's state"));
        }
        let mut gate = listener_gate_of(&status, id, &found.home);
        if gate == GateState::Verified {
            gate = self.port_gate(id, &found.home);
        }
        if gate == GateState::Verified && self.home.is_mode3_attempt() {
            gate = mode3_port_gate(&self.home, pgid, MODE3_PORT_WAIT).await;
        }
        if gate == GateState::Verified {
            let before = self
                .positive
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .replace((Instant::now(), id.clone()));
            // The gate was closed for part of that time: say so, or a task
            // told "warming up" meanwhile has no trace of why.
            if let Some((t, was)) = before
                && was == *id
                && t.elapsed() >= GATE_FRESH
            {
                log(&format!(
                    "confirmed again {} ms after the last time; nothing was sent to the gateway once that was {} ms old",
                    t.elapsed().as_millis(),
                    GATE_FRESH.as_millis()
                ));
            }
        }
        Ok(gate)
    }

    /// hermes-NEW-1: on Windows, `Verified` only while the gateway `id`
    /// (pid and start time) alone listens on the home's A2A port and has
    /// for [`PORT_QUIET`] ([`PortWatch::listeners`]); refused when another
    /// process, or a second socket of the gateway's own, listens there too,
    /// or was seen there within that time; `Starting` while nobody listens
    /// or the listener table cannot be read, and refused with
    /// `hermes_port_unreadable` once it has stayed unreadable for
    /// [`super::port::LISTENERS_UNREADABLE_AFTER`]. Elsewhere
    /// `Verified`: the rule is for Windows only.
    fn port_gate(&self, id: &GatewayIdentity, home: &str) -> GateState {
        let Some(watch) = &self.port_watch else {
            return GateState::Verified;
        };
        let Ok(port) = self.home.gateway_facts().map(|f| f.port) else {
            return GateState::Starting;
        };
        watch.set_port(port);
        self.port_now(id, home)
    }

    /// [`Self::port_gate`] on the port of the last verdict, now.
    fn port_now(&self, id: &GatewayIdentity, home: &str) -> GateState {
        let Some(watch) = &self.port_watch else {
            return GateState::Verified;
        };
        let earlier = self.earlier(id);
        let (gate, notice) = watch.listeners(&Bound {
            id,
            earlier: &earlier,
            home,
        });
        if let Some(n) = notice {
            self.port_notice(&n);
        }
        gate
    }

    /// [`GatewaySupervisor::connection_check`]: the gateway bound to this
    /// spawn (the process the supervisor started, as it identified itself,
    /// not an earlier one's verdict) must own the far end.
    fn check_connection(
        &self,
        ours: std::net::SocketAddr,
        server: std::net::SocketAddr,
    ) -> Result<(), String> {
        let Some(watch) = &self.port_watch else {
            return Ok(());
        };
        let bound = self.lock().status.verified.clone();
        let earlier = bound
            .as_ref()
            .map(|id| self.earlier(id))
            .unwrap_or_default();
        let home = self.home.root().display().to_string();
        let gateway = bound.as_ref().map(|id| Bound {
            id,
            earlier: &earlier,
            home: &home,
        });
        let (verdict, notice) = watch.connection(gateway.as_ref(), ours, server);
        if let Some(n) = notice {
            self.port_notice(&n);
        }
        verdict
    }

    /// The gateways the supervisor bound before `id` (they may not have
    /// stopped: on Windows one that outlived its launcher can only be
    /// asked to).
    fn earlier(&self, id: &GatewayIdentity) -> Vec<GatewayIdentity> {
        self.bound_before
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|g| *g != id)
            .cloned()
            .collect()
    }

    /// Remember `id` as a gateway the connector started ([`Self::earlier`]).
    fn remember(&self, id: &GatewayIdentity) {
        let mut all = self
            .bound_before
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        all.retain(|g| g != id);
        all.push(id.clone());
        if all.len() > EARLIER_KEPT + 1 {
            all.remove(0);
        }
    }

    /// hermes-NEW-1: what [`PortWatch`] reported ([`Notice`]): a NOTICE
    /// line, the record for `doctor` ([`super::identity::PortSighting`]),
    /// and, when it says so (another process accepted a connection; never
    /// for one that only listens, nor for a connection that could not be
    /// shown to have reached the gateway), a restart of the gateway, so it
    /// serves a new listener name and token.
    fn port_notice(&self, n: &Notice) {
        log(&port_notice_line(n));
        let record = super::identity::PortSighting {
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            port: n.port,
            pids: n.pids.clone(),
            earlier: n.earlier.clone(),
            accepted: n.seen == Seen::Accepted,
        };
        if let Err(e) = record.write(self.home.root()) {
            log(&format!("could not record it for doctor: {e}"));
        }
        if n.restart {
            self.lock().restart = Some(RestartWhy::PortAccepted);
            self.wake.notify_one();
        }
    }

    /// Drain and exit, then kill what is left after the grace.
    ///
    /// A newer Hermes answers a plain `pause-for-update` by waiting for its
    /// running turns to end, however long, interrupting nothing
    /// ([`Pause::WhenIdle`]). Such a gateway is asked again with `force`
    /// once its drain timeout has passed, or earlier when that would leave
    /// it under [`FORCE_BEFORE_GRACE`] of the grace ([`force_after`]), so it
    /// stops as an older one does: turns get the drain timeout, then are
    /// interrupted. A forced ask that fails or is refused falls back at once
    /// to `SIGTERM` to the group on Unix (Hermes takes it as stop now);
    /// Windows has no such signal and waits for the grace.
    async fn terminate(&self, r: &mut Running) {
        // Audit M3-09: a gateway being stopped is no longer proved.
        self.home.clear_mode3_port_verified();
        let pause = match &r.bound {
            Some(id) => match pause_gateway(self.home.root(), id, CONTROL_TIMEOUT, false).await {
                Ok(p) => p,
                Err(e) => {
                    log(&format!("could not ask it to drain ({e})"));
                    Pause::Refused
                }
            },
            None => Pause::Refused,
        };
        let drained = pause.stopping();
        self.set_gate(GateState::Starting, r.bound.clone());
        let graceful = drained || sys::signal_stop(r.id).await;
        if graceful {
            let started = Instant::now();
            let deadline = started + self.cfg.stop_grace;
            let mut force_at = match pause {
                Pause::WhenIdle { drain } => {
                    Some(started + force_after(drain, self.cfg.stop_grace))
                }
                Pause::Refused | Pause::Draining => None,
            };
            // A drained gateway whose process exited may leave children
            // behind (Unix: in its group): they get `SIGTERM` soon after.
            let mut termed = !drained;
            let mut leader_gone: Option<Instant> = None;
            while Instant::now() < deadline {
                if !self.alive(r).await {
                    r.done = true;
                    return;
                }
                if let (Some(t), Some(id)) = (force_at, &r.bound)
                    && Instant::now() >= t
                {
                    force_at = None;
                    let failed =
                        match pause_gateway(self.home.root(), id, CONTROL_TIMEOUT, true).await {
                            Ok(p) if p.stopping() => {
                                log("its turns outlived the drain timeout; asked it to stop them");
                                false
                            }
                            Ok(_) => {
                                log("it refused to stop its turns");
                                true
                            }
                            Err(e) => {
                                log(&format!("could not ask it to stop its turns ({e})"));
                                true
                            }
                        };
                    // Unix: `SIGTERM` to the group stops it now; Windows
                    // sends nothing and the kill waits for the grace.
                    if failed && sys::signal_stop(r.id).await {
                        log("sent it SIGTERM instead");
                        termed = true;
                    }
                }
                if !termed && r.exited {
                    let since = *leader_gone.get_or_insert_with(Instant::now);
                    if since.elapsed() >= AFTER_DRAIN_TERM {
                        termed = true;
                        let _ = sys::signal_stop(r.id).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100).min(self.cfg.poll)).await;
            }
            log("did not stop in time; killing it");
        }
        sys::force_stop(r.id, r.exited, &self.home, r.bound.as_ref()).await;
        r.done = true;
        let _ = r.child.wait().await;
    }

    /// [`stop_recorded_gateway`] on this home.
    async fn stop_leftover(&self) {
        let _ = stop_recorded_gateway(&self.home, self.cfg.stop_grace).await;
    }

    /// Sleep `d` before a check is asked again ([`Self::verify`]): `true`
    /// when it slept the whole time, `false` when a stop or a restart
    /// request cut it short. A restart request's wake-up is passed on, so
    /// the supervision loop's next [`Self::pause`] still sees it.
    async fn recheck_pause(&self, d: Duration) -> bool {
        let interrupted = || self.stopped() || self.lock().restart.is_some();
        let mut stop = self.stop.subscribe();
        let until = tokio::time::Instant::now() + d;
        loop {
            if interrupted() {
                return false;
            }
            tokio::select! {
                () = tokio::time::sleep_until(until) => return !interrupted(),
                () = self.wake.notified() => {
                    if interrupted() {
                        self.wake.notify_one();
                        return false;
                    }
                    // A wake-up for a request already handled: sleep on.
                }
                _ = stop.wait_for(|s| *s) => return false,
            }
        }
    }

    /// Sleep `d`, cut short by a stop or a restart request.
    async fn pause(&self, d: Duration) {
        let mut stop = self.stop.subscribe();
        tokio::select! {
            () = tokio::time::sleep(d) => {}
            () = self.wake.notified() => {}
            _ = stop.wait_for(|s| *s) => {}
        }
    }
}

/// The gate after a check that stayed unanswered: a gateway that was
/// verified keeps that status for [`MISSES_TOLERATED`] such checks in a
/// row (called while the supervisor's process is alive); anything else is
/// `Starting`. The first of a row is logged: the adapter sends nothing
/// until a check answers again.
fn missed(r: &mut Running, miss: Unanswered, was_verified: bool) -> GateState {
    r.misses = r.misses.saturating_add(1);
    let n = r.misses;
    if !was_verified {
        return GateState::Starting;
    }
    if n == 1 {
        log(&format!(
            "the gateway did not confirm itself ({miss}); nothing is sent to it until it does"
        ));
    }
    if n < MISSES_TOLERATED {
        GateState::Verified
    } else {
        GateState::Starting
    }
}

/// Whether the refusal the gate turns to (`gate`, from `before`) is logged:
/// a refusal is logged when it first appears. A refusal about the port
/// (hermes-NEW-1: shared, or its table unreadable) that was logged already
/// (`logged`) is not logged again when the status comes back to it through
/// `Starting` or `Down`, as it does when a check goes unanswered; only a
/// verified gate in between makes the same refusal news again.
fn logs_refusal(logged: &mut Option<GatewayRefusal>, before: &GateState, gate: &GateState) -> bool {
    match gate {
        GateState::Verified => {
            *logged = None;
            false
        }
        GateState::Refused(r) if before != gate => {
            let port = matches!(
                r,
                GatewayRefusal::PortShared { .. } | GatewayRefusal::PortUnreadable { .. }
            );
            if port && logged.as_ref() == Some(r) {
                return false;
            }
            if port {
                *logged = Some(r.clone());
            }
            true
        }
        _ => false,
    }
}

/// A check that got no usable answer ([`Inner::verify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unanswered {
    /// Nothing answered `identify` in time.
    Identify,
    /// `status` was not answered, or said nothing about the listener.
    Status(&'static str),
}

impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identify => f.write_str("identify: no answer"),
            Self::Status(why) => write!(f, "status: {why}"),
        }
    }
}

/// The gate a `status` answer gives the gateway `id` of `home`
/// ([`a2a_listener_state`]).
#[must_use]
pub fn listener_gate_of(status: &serde_json::Value, id: &GatewayIdentity, home: &str) -> GateState {
    match a2a_listener_state(status, id) {
        ListenerState::Connected => GateState::Verified,
        ListenerState::Starting | ListenerState::Unreported => GateState::Starting,
        ListenerState::Down { state, error } => GateState::Refused(GatewayRefusal::ListenerDown {
            home: home.to_owned(),
            state,
            error,
        }),
    }
}

#[allow(clippy::too_many_lines)] // one supervision loop
async fn supervise(inner: Arc<Inner>) {
    // The gateway an earlier connector process bound: if it does not stop
    // below and still holds the port, it is named as the connector's own.
    if let Some(left) = read_spawn_record(&inner.home).and_then(|r| r.gateway) {
        inner.remember(&left);
    }
    inner.stop_leftover().await;
    let mut backoff = inner.cfg.initial_backoff;
    // HM-07: when Hermes's records were last swept of files past the
    // retention period, while the gateway runs.
    let mut swept = Instant::now();
    let mut current: Option<Running> = None;
    let mut last_identity: Option<String> = None;
    // The record an earlier process left, until the new one rewrites it.
    let mut stale: Option<String> = None;
    loop {
        if inner.stopped() {
            break;
        }
        let Some(r) = current.as_mut() else {
            // A gateway the connector did not start serves the home (B's
            // own, or one an earlier connector's spawn record does not
            // name): refused, and no second one is started beside it (#438).
            if let Some(found) = identify(&inner.home).await {
                let (a, home) = (&found.answer, found.home.as_str());
                let verdict = judge(a, home, cfg!(windows), None, false);
                if let Some(refusal) = GatewayRefusal::from_verdict(&verdict, a, home) {
                    inner.set_gate(GateState::Refused(refusal), None);
                    inner.pause(inner.cfg.poll.max(VERIFY_EVERY)).await;
                    continue;
                }
            }
            // A fresh start reads the current `.env`.
            inner.lock().restart = None;
            stale = inner.home.gateway_identity();
            match inner.spawn().await {
                Ok(r) => {
                    current = Some(r);
                    last_identity = None;
                    inner.update(|s| {
                        s.spawns += 1;
                        s.running = true;
                        s.backoff = None;
                        s.verified = None;
                        s.gate = GateState::Starting;
                    });
                }
                Err(e) => {
                    log(&e);
                    inner.update(|s| {
                        s.backoff = Some(backoff);
                        s.gate = GateState::Down;
                    });
                    inner.pause(backoff).await;
                    backoff = (backoff * 2).min(inner.cfg.max_backoff);
                }
            }
            continue;
        };
        let restart = inner.lock().restart.take();
        if let Some(why) = restart {
            log(why.line());
            inner.terminate(r).await;
            current = None;
            inner.update(|s| {
                s.running = false;
                s.verified = None;
                s.gate = GateState::Down;
            });
            continue;
        }
        if !inner.alive(r).await {
            r.done = true;
            let lived = r.started.elapsed();
            current = None;
            if lived >= inner.cfg.stable_after {
                backoff = inner.cfg.initial_backoff;
            }
            log(&format!(
                "exited after {} s; starting it again in {} ms",
                lived.as_secs(),
                backoff.as_millis()
            ));
            inner.update(|s| {
                s.running = false;
                s.backoff = Some(backoff);
                s.verified = None;
                s.gate = GateState::Down;
            });
            inner.pause(backoff).await;
            backoff = (backoff * 2).min(inner.cfg.max_backoff);
            continue;
        }
        inner.verify(r).await;
        if swept.elapsed() >= RECORD_SWEEP_EVERY {
            swept = Instant::now();
            if let Err(e) = inner.home.sweep_records(std::time::SystemTime::now(), true) {
                log(&format!(
                    "could not remove every record past the retention period ({e}); tried again in an hour"
                ));
            }
        }
        // HM-03: an install `.env` that appeared while it runs closes the
        // gate at once and stops the gateway; no start follows while the
        // file is there.
        if let Err(e) = inner.install_env_still_absent(r) {
            inner.set_gate(GateState::Down, None);
            log(&format!(
                "NOTICE: {e}; Hermes reloads it before every turn, so the gateway is stopped and nothing is sent to it until the file is gone"
            ));
            inner.terminate(r).await;
            current = None;
            inner.update(|s| {
                s.running = false;
                s.verified = None;
                s.gate = GateState::Down;
            });
            continue;
        }
        let id = inner.home.gateway_identity();
        if id.is_some() && id != last_identity && id != stale {
            let restarted = last_identity.is_some();
            if restarted {
                log("restarted by itself (gateway.pid changed)");
            }
            last_identity.clone_from(&id);
            inner.update(|s| {
                s.identity.clone_from(&id);
                if restarted {
                    s.restarts_seen += 1;
                }
            });
        }
        inner.pause(inner.cfg.poll).await;
    }
    if let Some(mut r) = current {
        inner.terminate(&mut r).await;
    }
    clear_spawn_record(&inner.home);
    inner.update(|s| {
        s.running = false;
        s.backoff = None;
        s.verified = None;
        s.gate = GateState::Down;
    });
}

/// The `[runtime]` setting that lets the shared agent's gateway start while
/// the Hermes install has a `.env` ([`check_install_dotenv`]).
pub const INSTALL_ENV_OPT_IN: &str = "allow_hermes_install_env";

/// HM-03: refuse to start a gateway while the Hermes install at `bin` has a
/// `.env` of its own ([`install_dotenv_paths`]: from `install_dir`, what
/// `hermes --version` names, and near `bin`), or when neither names where
/// the install is, unless `allow` (B's [`INSTALL_ENV_OPT_IN`]): then `Ok`,
/// with a warning. Hermes loads that file into the gateway for
/// every variable the launch environment and the home's `.env` leave unset,
/// outside the lockdown, and clears some variables itself before it does,
/// so pinning them in the launch environment cannot cover them all.
///
/// # Errors
///
/// The refusal, naming the file and the opt-in.
pub fn check_install_dotenv(
    bin: &Path,
    install_dir: Option<&Path>,
    allow: bool,
) -> Result<(), String> {
    let found = match install_dotenv_paths(bin, install_dir) {
        Ok(paths) => paths
            .into_iter()
            .find(|p| std::fs::symlink_metadata(p).is_ok()),
        Err(e) if allow => {
            batonly_core::elog!(
                "batonly-connector: WARNING: {e}; starting anyway because {INSTALL_ENV_OPT_IN} = true"
            );
            return Ok(());
        }
        Err(e) => {
            return Err(format!(
                "{e}. Set {INSTALL_ENV_OPT_IN} = true under [runtime] in connector.toml to start anyway"
            ));
        }
    };
    let Some(p) = found else {
        return Ok(());
    };
    if allow {
        batonly_core::elog!(
            "batonly-connector: WARNING: {} exists and {INSTALL_ENV_OPT_IN} = true: Hermes loads it into the shared agent's gateway, outside the lockdown (a variable there can change where model calls go or how the gateway answers). Remove the file and the setting as soon as you can",
            p.display()
        );
        return Ok(());
    }
    Err(format!(
        "{} exists: Hermes loads it into the shared agent's gateway, outside the lockdown (a variable there can change where model calls go or how the gateway answers). Move or rename it, or set {INSTALL_ENV_OPT_IN} = true under [runtime] in connector.toml to start anyway",
        p.display()
    ))
}

/// Every `.env` the gateway of the Hermes at `bin` would load from its
/// install (HM-03). Hermes loads `Path(gateway/run.py).resolve().parents[1]
/// / ".env"`: so the `.env` in `install_dir` (the install directory
/// `hermes --version` names, which is where its `hermes_cli` is), the one
/// beside the directory `install_dir/gateway/run.py` resolves to (a
/// `gateway` that is a link points elsewhere), and the same for every
/// install found near `bin` ([`install_roots`]).
///
/// # Errors
///
/// Neither `install_dir` nor the search near `bin` names an install: the
/// check cannot be made, and the caller fails closed.
pub fn install_dotenv_paths(
    bin: &Path,
    install_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut roots: Vec<PathBuf> = install_dir.map(Path::to_path_buf).into_iter().collect();
    roots.extend(install_roots(bin));
    if roots.is_empty() {
        return Err(format!(
            "cannot tell where the Hermes at {} is installed (`hermes --version` named no install directory and there is no gateway/run.py near it), so its own .env cannot be checked",
            bin.display()
        ));
    }
    let mut out = Vec::new();
    for r in roots {
        let mut add = |p: PathBuf| {
            if !out.contains(&p) {
                out.push(p);
            }
        };
        add(r.join(".env"));
        // Where Hermes itself starts from: its `gateway/run.py`, resolved.
        if let Ok(run) = std::fs::canonicalize(r.join("gateway").join("run.py"))
            && let Some(source) = run.parent().and_then(Path::parent)
        {
            add(source.join(".env"));
        }
    }
    Ok(out)
}

/// The Hermes source trees near `bin` (a directory holding
/// `gateway/run.py`): best effort, as [`install_dotenv`] searches.
#[must_use]
pub fn install_roots(bin: &Path) -> Vec<PathBuf> {
    let Ok(real) = std::fs::canonicalize(bin) else {
        return Vec::new();
    };
    let mut roots = Vec::new();
    for a in real.ancestors().skip(1).take(4) {
        roots.push(a.to_path_buf());
        roots.push(a.join("src"));
        if let Ok(libs) = std::fs::read_dir(a.join("lib")) {
            roots.extend(libs.flatten().map(|l| l.path().join("site-packages")));
        }
        if cfg!(windows) {
            roots.push(a.join("Lib").join("site-packages"));
        }
    }
    roots
        .into_iter()
        .filter(|r| r.join("gateway").join("run.py").is_file())
        .collect()
}

/// The `.env` of the Hermes install `bin` runs, if one exists. Hermes's
/// gateway also loads the `.env` next to its own source (`gateway/run.py`:
/// `Path(__file__).parents[1] / ".env"`), outside the home and the
/// lockdown, so the connector refuses to start while it exists
/// ([`check_install_dotenv`]). Best effort: the source tree
/// near the binary (a checkout beside its venv, as the contract install
/// has) or the venv's site-packages (`lib/python3.x/site-packages`, or
/// `Lib\site-packages` on Windows).
#[must_use]
pub fn install_dotenv(bin: &Path) -> Option<PathBuf> {
    install_roots(bin)
        .into_iter()
        .map(|r| r.join(".env"))
        .find(|e| std::fs::symlink_metadata(e).is_ok())
}

/// The Hermes program the connector runs (#1342): `hermes_bin`, else
/// `hermes` on `PATH` ([`resolve_bin`]), resolved once to its real path
/// (Unix; on Windows as found, the gateway start's own form), so the
/// release and trust check, every gateway start and the Mode 3 host use
/// one file.
///
/// # Errors
///
/// No such program.
pub fn hermes_program(hermes_bin: Option<&Path>) -> Result<PathBuf, String> {
    let p = resolve_bin(hermes_bin.unwrap_or_else(|| Path::new("hermes")))?;
    Ok(if cfg!(windows) {
        p
    } else {
        std::fs::canonicalize(&p).unwrap_or(p)
    })
}

/// `name` as an absolute path: itself if it has a directory part, else the
/// first match on this process's `PATH` (the gateway's own `PATH` is
/// cleared, so it must be absolute). On Windows a name without an
/// extension also matches `name.exe`, `name.cmd` and `name.bat`, as the
/// shell finds `hermes`.
///
/// # Errors
///
/// Not found.
pub fn resolve_bin(name: &Path) -> Result<PathBuf, String> {
    let candidates = |p: PathBuf| -> Vec<PathBuf> { crate::runtime::program_files(&p) };
    if name.components().count() > 1 || name.is_absolute() {
        let p = std::path::absolute(name).map_err(|e| e.to_string())?;
        return candidates(p.clone())
            .into_iter()
            .find(|c| c.is_file())
            .ok_or_else(|| format!("{} does not exist", p.display()));
    }
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .flat_map(|d| candidates(d.join(name)))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{} is not on PATH; set hermes_bin", name.display()))
}

/// How long one owner check waits for the gateway to accept its probe.
const MODE3_PORT_WAIT: Duration = Duration::from_millis(500);

/// Audit M3-09: a Mode 3 attempt's gateway is `Verified` only once its A2A
/// port was shown to be its own for this start: a connection to it was
/// accepted by the start's process group `pgid` (from its spawn record,
/// [`crate::mode3::port_owner::check_port_owner`]). The check runs once per
/// start ([`HermesHome::mode3_port_verified`], cleared by every spawn);
/// `Starting` while the port can't be shown yet (nothing listens, no spawn
/// record, a table that can't be read), refused when another process
/// accepted the probe. Off Unix (no Mode 3 on B) never `Verified`.
#[cfg_attr(not(unix), allow(clippy::unused_async))]
async fn mode3_port_gate(home: &HermesHome, pgid: Option<u32>, wait: Duration) -> GateState {
    let (Some(port), Some(pgid)) = (home.mode3_a2a_port(), pgid) else {
        return GateState::Starting;
    };
    if home.mode3_port_verified() == Some(pgid) {
        return GateState::Verified;
    }
    #[cfg(unix)]
    {
        use crate::mode3::port_owner::{PortOwnerError, check_port_owner};
        let checked = tokio::task::spawn_blocking(move || check_port_owner(port, pgid, wait)).await;
        match checked {
            Ok(Ok(())) => {
                home.set_mode3_port_verified(pgid);
                log(&format!(
                    "the A2A port {port} is the attempt gateway's own (process group {pgid})"
                ));
                GateState::Verified
            }
            Ok(Err(e @ PortOwnerError::NotTheGateway { .. })) => {
                log(&format!("NOTICE: {e}; nothing is sent to it"));
                GateState::Refused(GatewayRefusal::PortShared {
                    home: home.root().display().to_string(),
                    port,
                    pids: Vec::new(),
                    earlier: Vec::new(),
                })
            }
            Ok(Err(PortOwnerError::NotListening { .. })) => GateState::Starting,
            // Fails closed, coded: a table that can't be read (a hung
            // `lsof` included) is a refusal, not a wait.
            Ok(Err(e @ PortOwnerError::Unreadable { .. })) => {
                GateState::Refused(GatewayRefusal::PortUnreadable {
                    home: home.root().display().to_string(),
                    port,
                    error: e.to_string(),
                })
            }
            Err(e) => GateState::Refused(GatewayRefusal::PortUnreadable {
                home: home.root().display().to_string(),
                port,
                error: e.to_string(),
            }),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (port, wait);
        GateState::Starting
    }
}

/// The NOTICE line for a sighting ([`Inner::port_notice`]).
fn port_notice_line(n: &Notice) -> String {
    let who = super::identity::port_sharers(&n.pids, &n.earlier);
    let quiet = PORT_QUIET.as_secs();
    let port = n.port;
    match n.seen {
        Seen::Listening if super::identity::is_second_socket(&n.pids) => format!(
            "NOTICE: more than one socket listens on the A2A port {port} under the gateway's pid; nothing is sent to the port until that has been so for {quiet} s. If it comes back, report it"
        ),
        Seen::Listening => format!(
            "NOTICE: {who} listens on the A2A port {port} beside the gateway; nothing is sent to the port until it has been free of other processes for {quiet} s. Find and stop that process"
        ),
        Seen::Accepted => format!(
            "NOTICE: {who} accepted a connection to the A2A port {port} (nothing was written on it); nothing is sent to the port until it has been free of other processes for {quiet} s, and the gateway is restarted with a new listener name and token. Find and stop that process"
        ),
        Seen::Unshown => format!(
            "NOTICE: a connection to the A2A port {port} could not be shown to have reached the gateway (nothing was written on it); nothing is sent to the port for {quiet} s"
        ),
    }
}

#[cfg(test)]
mod port_cost;

#[cfg(test)]
mod tests {
    use super::*;

    /// #573: the NOTICE for a second listener row says so, never "another
    /// process"; one for a real connection row with pid 0 says accepted.
    #[test]
    fn the_notice_line_tells_a_second_socket_from_an_accepting_process() {
        use super::super::identity::SECOND_SOCKET;
        let notice = |seen, pids: Vec<u32>| Notice {
            seen,
            port: 19900,
            pids,
            earlier: Vec::new(),
            restart: seen == Seen::Accepted,
        };
        let line = port_notice_line(&notice(Seen::Listening, vec![SECOND_SOCKET]));
        assert!(
            line.contains("more than one socket listens") && !line.contains("another process"),
            "{line}"
        );
        let line = port_notice_line(&notice(Seen::Accepted, vec![0]));
        assert!(
            line.contains("another process (pid 0) accepted a connection")
                && line.contains("restarted"),
            "{line}"
        );
        let line = port_notice_line(&notice(Seen::Listening, vec![9]));
        assert!(line.contains("another process (pid 9) listens"), "{line}");
    }

    /// A refusal is logged when it first appears; one about the port is
    /// not logged again when the status only passed through `Starting` or
    /// `Down` on its way back to it.
    #[test]
    fn a_port_refusal_is_logged_once_per_change() {
        let shared = |pids: Vec<u32>| {
            GateState::Refused(GatewayRefusal::PortShared {
                home: "/h".into(),
                port: 19900,
                pids,
                earlier: Vec::new(),
            })
        };
        let not_ours = GateState::Refused(GatewayRefusal::NotOurs {
            home: "/h".into(),
            pid: 7,
        });
        let mut logged = None;
        assert!(logs_refusal(
            &mut logged,
            &GateState::Verified,
            &shared(vec![9])
        ));
        // The same state again is no change.
        assert!(!logs_refusal(
            &mut logged,
            &shared(vec![9]),
            &shared(vec![9])
        ));
        // Through Starting, or Down, and back: not logged again.
        assert!(!logs_refusal(
            &mut logged,
            &shared(vec![9]),
            &GateState::Starting
        ));
        assert!(!logs_refusal(
            &mut logged,
            &GateState::Starting,
            &shared(vec![9])
        ));
        assert!(!logs_refusal(
            &mut logged,
            &GateState::Down,
            &shared(vec![9])
        ));
        // Other processes on the port are a change.
        assert!(logs_refusal(
            &mut logged,
            &GateState::Starting,
            &shared(vec![9, 12])
        ));
        // After a verified gate the same refusal is news again.
        assert!(!logs_refusal(
            &mut logged,
            &shared(vec![9, 12]),
            &GateState::Verified
        ));
        assert!(logs_refusal(
            &mut logged,
            &GateState::Verified,
            &shared(vec![9, 12])
        ));
        // The unreadable table counts the same way.
        let unreadable = GateState::Refused(GatewayRefusal::PortUnreadable {
            home: "/h".into(),
            port: 19900,
            error: "x".into(),
        });
        let mut logged = None;
        assert!(logs_refusal(&mut logged, &GateState::Verified, &unreadable));
        assert!(!logs_refusal(
            &mut logged,
            &GateState::Starting,
            &unreadable
        ));
        // Other refusals keep to "when it first appears".
        let mut logged = None;
        assert!(logs_refusal(&mut logged, &GateState::Down, &not_ours));
        assert!(!logs_refusal(&mut logged, &not_ours, &not_ours));
        assert!(logs_refusal(&mut logged, &GateState::Starting, &not_ours));
    }

    /// A restart is logged for what caused it: one for the port does not
    /// say the peer tokens changed.
    #[test]
    fn a_restart_is_logged_for_its_cause() {
        assert_eq!(RestartWhy::Tokens.line(), "restarting (new peer tokens)");
        let port = RestartWhy::PortAccepted.line();
        assert!(port.starts_with("restarting (") && port.contains("A2A port"));
        assert!(!port.contains("peer tokens"), "{port}");
    }

    /// Audit M3-09: a Mode 3 attempt's gateway is verified only once a
    /// connection to its A2A port was accepted by the start's own process
    /// group, and every new start needs the proof again.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_mode3_gateway_is_verified_only_once_its_port_is_its_own() {
        use std::os::unix::process::CommandExt as _;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in l.incoming() {
                held.push(c);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let home = HermesHome::mode3_attempt(
            dir.path().join("hermes"),
            "helper",
            crate::runtime::hermes::profile::Mode3Launch {
                shim_dir: dir.path().join("shims"),
                vars: vec![("A2A_PORT".to_owned(), port.to_string())],
                precheck: Arc::new(|_| Ok(())),
                started: Arc::default(),
                port_verified: Arc::default(),
            },
        );
        let wait = Duration::from_millis(300);
        let own = u32::try_from(rustix::process::getpgrp().as_raw_nonzero().get()).unwrap();
        // No spawn record yet: not verified.
        assert_eq!(
            mode3_port_gate(&home, None, wait).await,
            GateState::Starting
        );
        // A start whose group does not hold the port: refused.
        let mut other = std::process::Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let gate = mode3_port_gate(&home, Some(other.id()), wait).await;
        assert!(
            matches!(&gate, GateState::Refused(GatewayRefusal::PortShared { port: p, .. }) if *p == port),
            "{gate:?}"
        );
        let _ = other.kill();
        let _ = other.wait();
        assert_eq!(home.mode3_port_verified(), None);
        // The start's own group holds it: verified, and recorded.
        assert_eq!(
            mode3_port_gate(&home, Some(own), wait).await,
            GateState::Verified
        );
        assert_eq!(home.mode3_port_verified(), Some(own));
        // A new start needs the proof again.
        home.mark_spawned();
        assert_eq!(home.mode3_port_verified(), None);
        // A proof held for another start's group is not this start's: the
        // check runs again for it (and it does not hold the port).
        home.set_mode3_port_verified(own);
        let mut next = std::process::Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let gate = mode3_port_gate(&home, Some(next.id()), wait).await;
        assert_ne!(gate, GateState::Verified);
        let _ = next.kill();
        let _ = next.wait();
        // A gone gateway's proof is dropped.
        home.clear_mode3_port_verified();
        assert_eq!(home.mode3_port_verified(), None);
    }

    /// A drain timeout well inside the grace is waited for in full.
    #[test]
    fn a_short_drain_timeout_is_waited_for() {
        let s = Duration::from_secs;
        assert_eq!(force_after(s(30), s(40)), s(30));
        assert_eq!(force_after(Duration::ZERO, s(40)), Duration::ZERO);
    }

    /// A drain timeout of the grace or more is cut to a few seconds before
    /// the grace ends, so the forced ask comes before the kill.
    #[test]
    fn a_drain_timeout_as_long_as_the_grace_is_forced_before_it_ends() {
        let s = Duration::from_secs;
        assert_eq!(force_after(s(36), s(40)), s(35));
        assert_eq!(force_after(s(40), s(40)), s(35));
        assert_eq!(force_after(s(3600), s(40)), s(35));
        // A short grace keeps half of it for the forced ask.
        assert_eq!(force_after(s(60), s(5)), Duration::from_millis(2500));
        assert_eq!(force_after(s(60), Duration::ZERO), Duration::ZERO);
    }

    /// Starting a gateway on a Mode 3 attempt's home: only behind the
    /// release check without the opt-in, the release checked before the
    /// home is touched, the home checked last, and the home counted as
    /// started only once a process was started on it.
    #[cfg(unix)]
    mod mode3_start {
        use super::super::*;
        use crate::runtime::hermes::profile::Mode3Launch;
        use crate::runtime::hermes::version::REVIEWED_COMMIT;
        use std::sync::atomic::AtomicUsize;

        /// The release check an attempt's gateway gets: neither opt-in.
        const STRICT: Option<(bool, bool)> = Some((false, false));

        /// What a precheck found when it ran.
        #[derive(Default)]
        struct Seen {
            runs: AtomicUsize,
            /// A key copy (`backups/`) was still in the home.
            key_copies: AtomicBool,
            /// The gateway's log was already there.
            log: AtomicBool,
            fail: AtomicBool,
        }

        struct Fx {
            _dir: tempfile::TempDir,
            base: PathBuf,
            root: PathBuf,
            home: HermesHome,
            seen: Arc<Seen>,
            started: Arc<AtomicBool>,
            /// The commit of the stub's install directory.
            head: String,
        }

        fn git(dir: &Path, args: &[&str]) -> String {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        }

        impl Fx {
            fn new() -> Self {
                let dir = tempfile::tempdir().unwrap();
                let base = std::fs::canonicalize(dir.path()).unwrap();
                let root = base.join("attempt").join("hermes");
                std::fs::create_dir_all(&root).unwrap();
                let src = base.join("src");
                std::fs::create_dir_all(&src).unwrap();
                git(&src, &["init", "-q"]);
                std::fs::write(src.join("a.py"), "x = 1\n").unwrap();
                git(&src, &["add", "a.py"]);
                git(&src, &["commit", "-q", "-m", "one"]);
                let head = git(&src, &["rev-parse", "HEAD"]);
                let seen = Arc::new(Seen::default());
                let started = Arc::new(AtomicBool::new(false));
                let s = Arc::clone(&seen);
                let home = HermesHome::mode3_attempt(
                    root.clone(),
                    "helper",
                    Mode3Launch {
                        shim_dir: base.join("shims"),
                        vars: Vec::new(),
                        precheck: Arc::new(move |root: &Path| {
                            s.runs.fetch_add(1, Ordering::SeqCst);
                            s.key_copies
                                .store(root.join("backups").exists(), Ordering::SeqCst);
                            s.log
                                .store(root.join("gateway.log").exists(), Ordering::SeqCst);
                            if s.fail.load(Ordering::SeqCst) {
                                Err("the home changed".to_owned())
                            } else {
                                Ok(())
                            }
                        }),
                        started: Arc::clone(&started),
                        port_verified: Arc::default(),
                    },
                );
                Self {
                    _dir: dir,
                    base,
                    root,
                    home,
                    seen,
                    started,
                    head,
                }
            }

            /// A `hermes` that names the checkout as its install directory
            /// and runs `after_version` once it has said so; started as a
            /// gateway it waits to be stopped.
            fn stub(&self, after_version: &str) -> PathBuf {
                let bin = self.base.join("hermes");
                crate::runtime::hermes::write_test_executable(
                    &bin,
                    &format!(
                        "#!/bin/sh\nif [ \"$1\" = --version ]; then\n  echo 'Hermes Agent (stub)'\n  echo 'Install directory: {}'\n  {after_version}\n  exit 0\nfi\nexec /bin/sleep 30\n",
                        self.base.join("src").display()
                    ),
                );
                bin
            }

            /// A supervisor's state with the release check `gate` gives
            /// (`allow`, `allow_install_env`), or none.
            fn inner(&self, bin: &Path, gate: Option<(bool, bool)>, reviewed: &str) -> Arc<Inner> {
                Inner::new(
                    self.home.clone(),
                    bin.to_owned(),
                    SupervisorConfig::default(),
                    gate.map(|(allow, allow_install_env)| VersionGate {
                        scratch: self.base.join("attempt"),
                        allow,
                        allow_install_env,
                    }),
                    None,
                    reviewed,
                )
            }

            /// Nothing was checked, removed, written or started.
            fn assert_untouched(&self) {
                assert_eq!(self.seen.runs.load(Ordering::SeqCst), 0, "no precheck");
                assert!(!self.root.join("gateway.log").exists(), "no log opened");
                assert!(!self.home.spawn_record_path().exists(), "nothing started");
                assert!(!self.started.load(Ordering::SeqCst));
            }
        }

        #[tokio::test]
        async fn only_behind_the_release_check_without_the_opt_in() {
            let fx = Fx::new();
            let bin = fx.stub(":");
            // No release check, or one with either opt-in: refused
            // outright, even for the reviewed commit.
            for gate in [None, Some((true, false)), Some((false, true))] {
                let e = fx.inner(&bin, gate, &fx.head).spawn().await.unwrap_err();
                assert_eq!(e, MODE3_NEEDS_GATE, "{gate:?}");
                fx.assert_untouched();
            }
        }

        #[tokio::test]
        async fn the_release_is_checked_first_and_the_home_last() {
            let fx = Fx::new();
            let bin = fx.stub(":");
            // Another commit than the reviewed one: refused before the
            // home is checked or touched, and no opt-in is offered.
            let e = fx
                .inner(&bin, STRICT, REVIEWED_COMMIT)
                .spawn()
                .await
                .unwrap_err();
            assert!(e.contains("hermes_version_unreviewed (commit="), "{e}");
            assert!(e.contains("has no opt-in"), "{e}");
            assert!(!e.contains("allow_unreviewed_runtime_version"), "{e}");
            fx.assert_untouched();
            // The reviewed commit, and a home that fails its check: the
            // check ran after the start's own clean-up and before the log
            // was opened, and nothing was started.
            fx.seen.fail.store(true, Ordering::SeqCst);
            let e = fx.inner(&bin, STRICT, &fx.head).spawn().await.unwrap_err();
            assert_eq!(e, "not starting the gateway: the home changed");
            assert_eq!(fx.seen.runs.load(Ordering::SeqCst), 1);
            assert!(!fx.seen.key_copies.load(Ordering::SeqCst));
            assert!(!fx.seen.log.load(Ordering::SeqCst));
            assert!(!fx.root.join("gateway.log").exists());
            assert!(!fx.home.spawn_record_path().exists());
            assert!(!fx.started.load(Ordering::SeqCst));
        }

        /// An install with a `.env` of its own never serves an attempt,
        /// and the refusal offers no opt-in.
        #[tokio::test]
        async fn an_install_with_its_own_dotenv_is_refused_without_an_opt_in() {
            let fx = Fx::new();
            let bin = fx.stub(":");
            // Ignored by the checkout, as Hermes's own is: the release
            // check still finds the reviewed commit without local changes.
            let src = fx.base.join("src");
            std::fs::write(src.join(".gitignore"), ".env\n").unwrap();
            git(&src, &["add", ".gitignore"]);
            git(&src, &["commit", "-q", "-m", "two"]);
            let head = git(&src, &["rev-parse", "HEAD"]);
            std::fs::write(src.join(".env"), "X=1\n").unwrap();
            let e = fx.inner(&bin, STRICT, &head).spawn().await.unwrap_err();
            assert!(e.contains("src/.env exists"), "{e}");
            assert!(e.contains("Mode 3 has no opt-in"), "{e}");
            assert!(!e.contains(INSTALL_ENV_OPT_IN), "{e}");
            assert!(!e.contains("connector.toml"), "{e}");
            fx.assert_untouched();
        }

        #[tokio::test]
        async fn started_only_once_a_process_was_started() {
            let fx = Fx::new();
            // The release and the home pass, the start itself fails (the
            // executable is no longer one): not started.
            let bin = fx.stub("/bin/chmod 600 \"$0\"");
            let e = fx.inner(&bin, STRICT, &fx.head).spawn().await.unwrap_err();
            assert!(e.starts_with("could not start "), "{e}");
            assert_eq!(fx.seen.runs.load(Ordering::SeqCst), 1);
            assert!(!fx.seen.log.load(Ordering::SeqCst));
            assert!(!fx.started.load(Ordering::SeqCst));
            // A start that succeeds: started, with the check before it.
            let bin = fx.stub(":");
            let running = fx.inner(&bin, STRICT, &fx.head).spawn().await.unwrap();
            assert_eq!(fx.seen.runs.load(Ordering::SeqCst), 2);
            assert!(fx.started.load(Ordering::SeqCst));
            // Dropped: the process group is stopped.
            drop(running);
        }

        /// A Mode 3 attempt's home with a key-copy entry (#590): the
        /// start is refused naming the entry, without removing it.
        /// `backups` is exempt (the prespawn check verifies it), but
        /// `state-snapshots` and credential copies are still refused.
        #[tokio::test]
        async fn key_copies_refuse_the_start_without_removing() {
            let fx = Fx::new();
            let bin = fx.stub(":");
            // `backups` alone does not refuse (it is exempt for Mode 3).
            std::fs::create_dir_all(fx.root.join("backups")).unwrap();
            // Plant a non-exempt key-copy entry.
            std::fs::create_dir_all(fx.root.join("state-snapshots")).unwrap();
            let e = fx.inner(&bin, STRICT, &fx.head).spawn().await.unwrap_err();
            assert!(
                e.contains("key-copy entries") && e.contains("state-snapshots"),
                "{e}"
            );
            // `backups` is not in the message.
            assert!(!e.contains("backups"), "backups should be exempt: {e}");
            // The entry is still there: nothing was removed.
            assert!(fx.root.join("state-snapshots").is_dir(), "not removed");
            // The precheck never ran (refused before it).
            assert_eq!(fx.seen.runs.load(Ordering::SeqCst), 0);
            assert!(!fx.started.load(Ordering::SeqCst));
        }

        /// `backups` is exempt from the key-copy refusal for Mode 3
        /// (#590): the prespawn check already verifies every file there
        /// byte-for-byte. A home with only `backups` passes the
        /// key-copy check; `state-snapshots` does not.
        #[tokio::test]
        async fn backups_exempt_from_key_copy_refusal() {
            let fx = Fx::new();
            let _bin = fx.stub(":");
            // `backups` alone: the key-copy check passes (the precheck
            // or later steps decide).
            std::fs::create_dir_all(fx.root.join("backups/config")).unwrap();
            // The refusal function itself does not refuse `backups`.
            fx.home.refuse_if_key_copies().unwrap();
            // Add a non-exempt entry: now it refuses.
            std::fs::create_dir_all(fx.root.join("state-snapshots")).unwrap();
            let e = fx.home.refuse_if_key_copies().unwrap_err();
            assert!(
                e.contains("state-snapshots"),
                "state-snapshots should be refused: {e}"
            );
            assert!(!e.contains("backups"), "backups should be exempt: {e}");
            // Clean up for the fixture's drop.
            std::fs::remove_dir_all(fx.root.join("backups")).unwrap();
            std::fs::remove_dir_all(fx.root.join("state-snapshots")).unwrap();
        }
    }
}
