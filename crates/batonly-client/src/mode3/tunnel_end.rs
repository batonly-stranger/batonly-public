//! A's end of a Mode 3 tool tunnel ([mode3.md § 3.1, § 4.1, § 4.4, § 8],
//! #22).
//!
//! B's connector reaches the sandbox through the relay's stream: one SSH
//! connection per stream connection, numbered `conn` (0, 1, 2, …). A's end,
//! for one tunnel (one attempt):
//!
//! - **Waits on `conn` and `conn + 1`** (§ 3.1): one
//!   [`StreamConn`] each, opened and re-opened until the peer attaches.
//! - **Serves an attached connection** from the sandbox's own host-side SSH
//!   server (§ 4.1, amended). First it checks that the sandbox is running
//!   ([`SshServer::check`], bounded by [`TunnelLimits::check_timeout`]): a
//!   real connection through `msb ssh serve` boots a stopped sandbox, and a
//!   sandbox past its deadline must stay dead. It refuses the connection
//!   otherwise (RST). Then it starts one server process
//!   ([`SshServer::spawn`]) and copies bytes both ways. B's FIN closes the
//!   server's stdin; the server's exit closes the stream with FIN, or RST
//!   when it failed. A dead stream kills the server. Persisting and checking
//!   run beside the tunnel end's other work, so neither holds up
//!   [`TunnelEnd::freeze`], [`TunnelEnd::close`] or the deadline.
//! - **The boot race.** The sandbox could stop between the check and B's
//!   handshake, which would boot it again. The check returns the sandbox's
//!   boot identity (for Microsandbox, `updated_at` from `msb inspect`, which
//!   changes on every stop and start); [`TunnelLimits::recheck_after`]
//!   after the server started, A checks again. A different boot, or a
//!   sandbox no longer running, stops the connection **and the sandbox**
//!   ([`SshServer::stop_sandbox`]; not a paused one, which A paused
//!   itself). A check that can't read the state is retried with backoff
//!   ([`TunnelLimits::recheck_retries`]) and never stops a session by
//!   itself. A backend without a boot identity relies on the deadline margin
//!   and on stopping the sandbox.
//! - **The deadline** ([`TunnelConfig::deadline`], § 4.4) is wall-clock
//!   time, because the backend's own limit (`--max-duration`) counts time
//!   the machine slept, while Tokio's clock doesn't. The tunnel end wakes at
//!   least every [`TunnelLimits::deadline_poll`] and re-reads the clock, so
//!   a wake from sleep past the deadline is caught at once. At or past it:
//!   no connection is served, the waiters end (no more relay
//!   authentications), the served connection is stopped and the sandbox
//!   stopped. Pass the deadline with [`TunnelLimits::deadline_for`].
//! - **Retires `conn` when `conn + 1` attaches** (§ 3.1). It first persists
//!   the new `conn` ([`TunnelConfig::persist`], tried twice, on a blocking
//!   thread): **an end advances `conn` only after persisting it**, so if
//!   that fails, the new connection is refused (RST) and `conn` stays. Then
//!   it kills `conn`'s server process (Microsandbox ends the guest sessions
//!   it started), resets its stream, and waits on `conn + 2`. The caller
//!   passes the persisted `conn` back after a restart.
//! - **Limits churn.** Every retire costs a relay authentication (§ 3.4
//!   counts them against A's limits), a server start and a state check, so
//!   a hostile B could otherwise churn connections until the relay locks A
//!   out. Retires are rate-limited ([`TunnelLimits::retire_burst`] at once,
//!   then one per [`TunnelLimits::retire_interval`]): past the rate, the
//!   waiter for the next `conn` opens later. After
//!   [`TunnelLimits::max_retires`] retires within
//!   [`TunnelLimits::retire_window`], no further connection is waited on
//!   ([`TunnelStatus::ChurnLimit`]); the caller fails the attempt.
//! - **After A's app restarted** ([`TunnelConfig::restarted`]): its state
//!   of `conn` is gone, so it sends RST on `conn` (§ 3.3: the restarting end
//!   resets the connection on its next attach) and waits on `conn + 1`,
//!   which B's connector opens next.
//! - **Freezes for copy-out** ([`TunnelEnd::freeze`], § 8 step 1): refuses
//!   every later attach (RST), kills every server process and resets
//!   their streams, and returns once none is left. The caller then stops
//!   the guest's processes and copies `out/`
//!   ([`batonly_sandbox::SandboxProvider::stop_guest_processes`] and the
//!   listing and reads after it). [`TunnelEnd::close`] does the same and
//!   also ends the waiters, for teardown.
//!
//! **Status and events.** Where the tunnel stands for good
//! ([`TunnelStatus`]: the deadline, the churn limit, a failed persist,
//! frozen, closed) is a watch the caller can't miss
//! ([`TunnelEnd::status`]). The events ([`TunnelEvents`]) are a log for the
//! app: a queue of [`TunnelEvents::CAPACITY`]; a reader that falls further
//! behind loses the oldest and is told how many with
//! [`TunnelEvent::Missed`], and the tunnel end never waits for its reader.
//!
//! **No server process outlives the tunnel end:** every one is killed and
//! reaped when its connection ends, is retired, stopped, frozen or closed,
//! and dropping the [`TunnelEnd`] aborts its tasks, whose server processes
//! are killed on drop. On Unix the server leads its own process group, and
//! the whole group is killed, so a wrapper that doesn't `exec` or a helper
//! holding its output goes too. Windows has no process-group equivalent
//! here: only the server process itself is killed (a Job Object is the
//! future fix).
//!
//! [mode3.md § 3.1, § 4.1, § 4.4, § 8]: ../../../../docs/protocol/mode3.md

mod serve;
mod server;

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, Uuid7};
use batonly_relay_client::client::Options;
use batonly_relay_client::stream::frame::TunnelId;
use batonly_relay_client::stream::{LinkState, StreamConfig, StreamConn, Timing};
use ed25519_dalek::SigningKey;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub use serve::ServeEnd;
pub use server::{Boot, MsbSshServer, Refusal, ServerControl, ServerProcess, SshServer};

/// Persists the tunnel's current `conn` with its record (mode3.md § 3.1).
/// Runs on a blocking thread.
pub type PersistConn = Arc<dyn Fn(u32) -> io::Result<()> + Send + Sync>;

/// Called before each new stream connection is served (mode3.md § 2.2,
/// § 14.2): `false` while this device no longer holds the own-device pair.
/// The connection is refused (RST) and the tunnel's status becomes
/// [`TunnelStatus::Withdrawn`]. Runs on the tunnel end's task: it must be
/// quick.
pub type AllowAttach = Arc<dyn Fn() -> bool + Send + Sync>;

/// The gates of one tunnel end: [`TunnelConfig::allow_attach`] before each
/// new connection, [`TunnelConfig::keep_serving`] asked again from time
/// to time for the connection being served, and
/// [`TunnelConfig::keep_serving_late`] for a look that has no answer yet.
#[derive(Clone)]
pub struct Gates {
    pub allow_attach: AllowAttach,
    pub keep_serving: AllowAttach,
    pub keep_serving_late: AllowAttach,
}

impl std::fmt::Debug for Gates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gates")
    }
}

/// The wall clock ([`SystemTime::now`] outside tests).
pub type WallClock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The tunnel end's limits and timers. [`TunnelLimits::default`] is
/// production's; tests shorten them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelLimits {
    /// Retires allowed in a burst before the rate applies.
    pub retire_burst: u32,
    /// Past the burst, one retire per this long: the waiter for the next
    /// `conn` opens no sooner.
    pub retire_interval: Duration,
    /// Retires within [`TunnelLimits::retire_window`], at most; then no
    /// further connection is waited on.
    pub max_retires: u32,
    /// The sliding window [`TunnelLimits::max_retires`] counts in.
    pub retire_window: Duration,
    /// [`SshServer::check`] taking longer counts as "state unknown".
    pub check_timeout: Duration,
    /// The state is checked again this long after a server started.
    pub recheck_after: Duration,
    /// A recheck that can't read the state is tried again this many times,
    /// after `recheck_after`, then twice that, and so on; then rechecking
    /// stops and the session continues.
    pub recheck_retries: u32,
    /// How long an ending connection waits for the server's exit after its
    /// output closed (and the reverse), and for B's FIN after A's.
    pub grace: Duration,
    /// The longest sleep between looks at the wall clock for the deadline.
    pub deadline_poll: Duration,
    /// How often the attach gate is asked again while a connection is
    /// served: a pair withdrawn meanwhile stops it within this long.
    pub gate_poll: Duration,
    /// [`SshServer::stop_sandbox`] taking longer is given up (reported).
    pub stop_timeout: Duration,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            retire_burst: 3,
            retire_interval: Duration::from_secs(10),
            max_retires: 64,
            retire_window: Duration::from_hours(1),
            check_timeout: Duration::from_secs(5),
            recheck_after: Duration::from_secs(2),
            recheck_retries: 3,
            grace: Duration::from_secs(10),
            deadline_poll: Duration::from_secs(30),
            gate_poll: Duration::from_secs(5),
            stop_timeout: Duration::from_mins(1),
        }
    }
}

impl TunnelLimits {
    /// The tunnel's deadline for a sandbox the backend stops at
    /// `expires_at` (creation + its `--max-duration`): early enough that a
    /// connection checked just before it, and its recheck, finish before the
    /// backend's stop, plus 10 s of slack.
    #[must_use]
    pub fn deadline_for(&self, expires_at: SystemTime) -> SystemTime {
        let margin = self.check_timeout + self.recheck_after + Duration::from_secs(10);
        expires_at.checked_sub(margin).unwrap_or(expires_at)
    }
}

/// Everything one tunnel end needs.
#[derive(Clone)]
pub struct TunnelConfig {
    /// The paired relay's URL (`wss://…/v1/ws`).
    pub relay_url: String,
    /// `stream_url` from that relay's `hello`.
    pub stream_url: String,
    /// A's device key.
    pub key: SigningKey,
    /// B's device ID.
    pub peer: DeviceId,
    /// The attempt's `tunnel_id` (from A's offer).
    pub tunnel_id: Uuid7,
    /// The attempt's `stream_secret`.
    pub stream_secret: StreamSecret,
    /// The tunnel's current `conn`, as persisted (0 for a new tunnel).
    pub conn: u32,
    /// A's app restarted since it last served this tunnel: `conn`'s state
    /// is lost, so it is reset rather than waited on (mode3.md § 3.3).
    pub restarted: bool,
    /// Called with the new `conn` when `conn + 1` attaches, before anything
    /// changes. Tried twice; if both fail, the connection is refused and
    /// `conn` stays ([`TunnelStatus::PersistFailed`]).
    pub persist: PersistConn,
    /// The sandbox's host-side deadline (mode3.md § 4.4) in wall-clock time,
    /// from [`TunnelLimits::deadline_for`]. At or past it, nothing is
    /// served. `None`: no deadline (tests).
    pub deadline: Option<SystemTime>,
    /// The wall clock the deadline is read against.
    pub wall_clock: WallClock,
    /// The own-device check made before each new connection is served
    /// ([`AllowAttach`]); [`TunnelConfig::always_attach`] where there is
    /// none (tests).
    pub allow_attach: AllowAttach,
    /// Asked again every [`TunnelLimits::gate_poll`] while a connection is
    /// served: `false` ends it as a withdrawal ([`TunnelConfig::always_attach`]
    /// where there is none). Unlike `allow_attach` it should say `false` only
    /// when the pair is surely gone, not when its standing can't be read.
    /// It may read the disk: it runs on a blocking thread, never on the
    /// tunnel end's task (N5).
    pub keep_serving: AllowAttach,
    /// Asked in place of `keep_serving` when the look before it has not
    /// answered within a [`TunnelLimits::gate_poll`] (a store that hangs):
    /// it counts as a standing that can't be read, and `false` ends the
    /// connection as a withdrawal ([`TunnelConfig::always_attach`] where
    /// there is none). Runs on the tunnel end's task: it must not block.
    pub keep_serving_late: AllowAttach,
    /// Connection options (TLS roots).
    pub options: Options,
    /// Stream timing ([`Timing::default`] outside tests).
    pub timing: Timing,
    /// Limits and timers ([`TunnelLimits::default`] outside tests).
    pub limits: TunnelLimits,
}

impl std::fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("relay_url", &self.relay_url)
            .field("stream_url", &self.stream_url)
            .field("peer", &self.peer)
            .field("tunnel_id", &self.tunnel_id)
            .field("conn", &self.conn)
            .field("restarted", &self.restarted)
            .field("deadline", &self.deadline)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl TunnelConfig {
    /// An [`AllowAttach`] that always allows (tests).
    #[must_use]
    pub fn always_attach() -> AllowAttach {
        Arc::new(|| true)
    }

    /// The real wall clock, for [`TunnelConfig::wall_clock`].
    #[must_use]
    pub fn system_clock() -> WallClock {
        Arc::new(SystemTime::now)
    }

    fn stream(&self, conn: u32) -> StreamConfig {
        StreamConfig {
            relay_url: self.relay_url.clone(),
            stream_url: self.stream_url.clone(),
            key: self.key.clone(),
            peer: self.peer.clone(),
            secret: self.stream_secret.clone(),
            tunnel_id: TunnelId::from(&self.tunnel_id),
            conn,
            options: self.options.clone(),
            timing: self.timing.clone(),
        }
    }

    fn past_deadline(&self) -> bool {
        self.deadline.is_some_and(|d| (self.wall_clock)() >= d)
    }
}

/// Where the tunnel end stands. Anything but `Open` is final: the caller
/// acts on it (fails the attempt, or goes on with copy-out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelStatus {
    /// Serving and waiting as usual.
    Open,
    /// The deadline passed: nothing is served or waited on any more.
    DeadlinePassed,
    /// Too many retires within the window: no further connection is
    /// waited on (the one being served, if any, continues).
    ChurnLimit {
        /// Retires within the window.
        retires: u32,
    },
    /// Persisting `conn` failed twice: that connection was refused and no
    /// later one is waited on (the current one, if served, continues).
    PersistFailed {
        /// The connection.
        conn: u32,
        /// Why.
        error: String,
    },
    /// [`TunnelConfig::allow_attach`] said no: this device no longer holds
    /// the own-device pair. Final: the caller withdraws (tears down).
    Withdrawn,
    /// [`TunnelEnd::freeze`] was called.
    Frozen,
    /// [`TunnelEnd::close`] was called.
    Closed,
}

/// What the tunnel end did, for A's app (logs, the task view).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEvent {
    /// Connection `conn` attached and its server started.
    Serving {
        /// The connection.
        conn: u32,
    },
    /// `conn` was replaced by `conn + 1`: its server (if any) was killed and
    /// its stream reset.
    Retired {
        /// The retired connection.
        conn: u32,
    },
    /// Connection `conn` attached and was refused (RST).
    Refused {
        /// The connection.
        conn: u32,
        /// Why.
        why: Refusal,
    },
    /// A served connection was stopped by A (its server killed, its stream
    /// reset): the deadline arrived, or the recheck found the sandbox
    /// stopped or booted again.
    Stopped {
        /// The connection.
        conn: u32,
        /// Why.
        why: Refusal,
    },
    /// A recheck of a served connection couldn't read the sandbox's state.
    /// The session continues; `retrying` says whether A checks again.
    CheckUnavailable {
        /// The connection.
        conn: u32,
        /// Why.
        error: String,
        /// Another recheck follows.
        retrying: bool,
    },
    /// A stopped the sandbox (after the deadline, or a failed recheck).
    SandboxStopped {
        /// `None` if it worked; otherwise why not.
        error: Option<String>,
    },
    /// A served connection ended by itself.
    Ended {
        /// The connection.
        conn: u32,
        /// How.
        end: ServeEnd,
    },
    /// B reset `conn` before it opened (B restarted): A stops waiting on it.
    PeerReset {
        /// The connection.
        conn: u32,
    },
    /// Waiting on `conn` failed for good (a `stream_url` the end refuses).
    WaitFailed {
        /// The connection.
        conn: u32,
        /// Why.
        error: String,
    },
    /// The tunnel's status changed (as [`TunnelEnd::status`] shows).
    Status(TunnelStatus),
    /// The reader fell more than [`TunnelEvents::CAPACITY`] events behind:
    /// this many of the oldest were dropped.
    Missed {
        /// How many.
        count: u64,
    },
}

/// The tunnel end's events, oldest first.
#[derive(Debug)]
pub struct TunnelEvents(broadcast::Receiver<TunnelEvent>);

impl TunnelEvents {
    /// Events kept for a reader that falls behind; past it, the oldest are
    /// dropped.
    pub const CAPACITY: usize = 256;

    /// The next event; `None` once the tunnel end is gone and every event
    /// was read.
    pub async fn recv(&mut self) -> Option<TunnelEvent> {
        match self.0.recv().await {
            Ok(e) => Some(e),
            Err(broadcast::error::RecvError::Lagged(count)) => Some(TunnelEvent::Missed { count }),
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

/// The tunnel's link, for A's UI and the keep-awake rule (mode3.md § 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelLink {
    /// No connection is being served.
    Idle,
    /// Connection `conn` is being served; `link` is its relay link.
    Serving {
        /// The connection.
        conn: u32,
        /// Its link state.
        link: LinkState,
    },
}

/// A spawned task that is aborted when dropped.
struct Task<T>(JoinHandle<T>);

impl<T> std::fmt::Debug for Task<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Task")
    }
}

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> Future for Task<T> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(Result::ok)
    }
}

enum Cmd {
    Freeze(oneshot::Sender<()>),
    Close(oneshot::Sender<()>),
}

enum Msg {
    Attached(u32, StreamConn),
    PeerReset(u32),
    WaitFailed(u32, String),
    SandboxStopped(Option<String>),
    /// What [`TunnelConfig::keep_serving`] said, from its blocking thread.
    Gate(bool),
}

/// A's end of one tunnel. Dropping it ends everything (as
/// [`TunnelEnd::close`], without waiting).
#[derive(Debug)]
pub struct TunnelEnd {
    cmds: mpsc::Sender<Cmd>,
    link: watch::Receiver<TunnelLink>,
    status: watch::Receiver<TunnelStatus>,
    _task: Task<()>,
}

impl TunnelEnd {
    /// Starts the tunnel end: waits on `cfg.conn` and `cfg.conn + 1` and
    /// serves what attaches from `server`. Must be called within a Tokio
    /// runtime.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a `stream_url` the end refuses (mode3.md § 3.1)
    /// or `conn + 1` overflowing.
    pub fn start(
        cfg: TunnelConfig,
        server: Arc<dyn SshServer>,
    ) -> io::Result<(Self, TunnelEvents)> {
        batonly_relay_client::stream::url::check_stream_url(&cfg.stream_url, &cfg.relay_url)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if cfg.conn.checked_add(2).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "conn is out of range",
            ));
        }
        let (cmds, cmd_rx) = mpsc::channel(4);
        let (events, event_rx) = broadcast::channel(TunnelEvents::CAPACITY);
        let (link_tx, link) = watch::channel(TunnelLink::Idle);
        let (status_tx, status) = watch::channel(TunnelStatus::Open);
        let (msg_tx, msg_rx) = mpsc::unbounded_channel();
        let mut sup = Supervisor {
            current: cfg.conn,
            cfg: Arc::new(cfg),
            server,
            events,
            link: link_tx,
            status: status_tx,
            msg_tx,
            waiters: BTreeMap::new(),
            pending: None,
            active: None,
            frozen: false,
            withdrawn: false,
            next_gate: Instant::now(),
            gate_out: false,
            frozen_flag: Arc::new(AtomicBool::new(false)),
            past_deadline: false,
            retires: VecDeque::new(),
            retire_tat: Instant::now(),
        };
        // Past the deadline already: nothing to wait for (the run loop
        // handles it at once).
        if !sup.cfg.past_deadline() {
            let first = sup.current;
            if sup.cfg.restarted {
                sup.spawn_reset(first);
            } else {
                sup.spawn_waiter(first, Duration::ZERO);
            }
            sup.spawn_waiter(first + 1, Duration::ZERO);
        }
        let task = Task(tokio::spawn(sup.run(cmd_rx, msg_rx)));
        Ok((
            Self {
                cmds,
                link,
                status,
                _task: task,
            },
            TunnelEvents(event_rx),
        ))
    }

    /// The link of the connection being served.
    #[must_use]
    pub fn link_state(&self) -> watch::Receiver<TunnelLink> {
        self.link.clone()
    }

    /// Where the tunnel stands; anything but [`TunnelStatus::Open`] is
    /// final.
    #[must_use]
    pub fn status(&self) -> watch::Receiver<TunnelStatus> {
        self.status.clone()
    }

    /// Copy-out, step 1 (mode3.md § 8): from now on every attach is refused
    /// (RST); every server process is killed and its stream reset, and a
    /// connection still being persisted or checked is refused. Returns once
    /// no server process is left. Final: a frozen tunnel end serves nothing
    /// again.
    pub async fn freeze(&self) {
        let (tx, rx) = oneshot::channel();
        if self.cmds.send(Cmd::Freeze(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Teardown: as [`TunnelEnd::freeze`], and the waiters end too. Returns
    /// once nothing of the tunnel end runs (a sandbox stop already under
    /// way finishes on its own).
    pub async fn close(self) {
        let (tx, rx) = oneshot::channel();
        if self.cmds.send(Cmd::Close(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// What a pending connection's background step found.
enum Step {
    Persisted(io::Result<()>),
    Checked(Result<Boot, Refusal>),
}

/// An attached connection being persisted (`conn + 1`) or checked.
struct Pending {
    conn: u32,
    stream: StreamConn,
    task: Task<Step>,
}

struct Active {
    conn: u32,
    stop: Option<oneshot::Sender<()>>,
    task: Task<ServeEnd>,
    /// `None` once the stream is gone.
    link: Option<watch::Receiver<LinkState>>,
    /// The boot the first check saw.
    boot: Boot,
    /// The next recheck, until one has passed or rechecking gave up.
    recheck: Option<Task<Result<Boot, Refusal>>>,
    /// Rechecks that couldn't read the state so far.
    unknown: u32,
}

enum ActiveEvent {
    Link(bool),
    Ended(Option<ServeEnd>),
    Recheck(Result<Boot, Refusal>),
}

#[allow(clippy::struct_excessive_bools)] // independent facts of one tunnel end
struct Supervisor {
    cfg: Arc<TunnelConfig>,
    server: Arc<dyn SshServer>,
    events: broadcast::Sender<TunnelEvent>,
    link: watch::Sender<TunnelLink>,
    status: watch::Sender<TunnelStatus>,
    msg_tx: mpsc::UnboundedSender<Msg>,
    /// The connection A considers current (persisted).
    current: u32,
    /// Waiting (or resetting) streams by `conn`.
    waiters: BTreeMap<u32, Task<()>>,
    pending: Option<Pending>,
    active: Option<Active>,
    frozen: bool,
    /// [`TunnelConfig::allow_attach`] said no once: nothing is served again.
    withdrawn: bool,
    /// When the gate is asked again for the connection being served.
    next_gate: Instant,
    /// A look of [`TunnelConfig::keep_serving`] is out on its blocking
    /// thread and has not answered.
    gate_out: bool,
    /// Set with `frozen`, and read by detached sandbox stops, so a stop
    /// queued before a freeze never lands during A's copy-out.
    frozen_flag: Arc<AtomicBool>,
    past_deadline: bool,
    /// When the retires within the window happened.
    retires: VecDeque<Instant>,
    /// The retire rate's theoretical arrival time (GCRA).
    retire_tat: Instant,
}

/// How long to wait before opening the next waiter after a retire at `now`
/// (GCRA over `tat`: `retire_burst` at once, then one per
/// `retire_interval`).
fn retire_delay(tat: &mut Instant, l: &TunnelLimits, now: Instant) -> Duration {
    *tat = (*tat).max(now) + l.retire_interval;
    let allowance = l.retire_interval * l.retire_burst;
    tat.checked_sub(allowance)
        .unwrap_or(now)
        .saturating_duration_since(now)
}

/// Records a retire at `now`; whether the window's limit is now reached.
fn retire_limit_reached(log: &mut VecDeque<Instant>, l: &TunnelLimits, now: Instant) -> bool {
    while log
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= l.retire_window)
    {
        log.pop_front();
    }
    log.push_back(now);
    log.len() >= usize::try_from(l.max_retires).unwrap_or(usize::MAX)
}

/// Runs `server.check()` after `after`, within `timeout`.
fn spawn_check(
    server: &Arc<dyn SshServer>,
    timeout: Duration,
    after: Duration,
) -> Task<Result<Boot, Refusal>> {
    let server = Arc::clone(server);
    Task(tokio::spawn(async move {
        tokio::time::sleep(after).await;
        match tokio::time::timeout(timeout, server.check()).await {
            Ok(r) => r,
            Err(_) => Err(Refusal::StateUnknown(
                "the sandbox state check timed out".into(),
            )),
        }
    }))
}

/// Waits until the wall clock reaches `deadline`, looking at least every
/// `poll` (Tokio's timers don't count time the machine slept).
async fn wall_clock_reaches(clock: WallClock, deadline: SystemTime, poll: Duration) {
    loop {
        match deadline.duration_since(clock()) {
            Ok(left) if !left.is_zero() => tokio::time::sleep(left.min(poll)).await,
            _ => return,
        }
    }
}

impl Supervisor {
    fn event(&self, e: TunnelEvent) {
        // No receiver left is fine: nobody is listening.
        let _ = self.events.send(e);
    }

    /// Moves the status on from `Open` (or from `Frozen` to `Closed`); a
    /// final status never changes otherwise.
    fn set_status(&self, s: TunnelStatus) {
        let changed = self.status.send_if_modified(|cur| {
            let ok = matches!(cur, TunnelStatus::Open)
                || (matches!(cur, TunnelStatus::Frozen) && s == TunnelStatus::Closed);
            if ok {
                *cur = s.clone();
            }
            ok
        });
        if changed {
            self.event(TunnelEvent::Status(s));
        }
    }

    /// Opens `conn` after `delay` and re-opens it until the peer attaches.
    fn spawn_waiter(&mut self, conn: u32, delay: Duration) {
        let cfg = self.cfg.stream(conn);
        let tx = self.msg_tx.clone();
        let (min, max) = (cfg.timing.reconnect_min, cfg.timing.reconnect_max);
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let mut wait = min;
            loop {
                match StreamConn::connect(cfg.clone()).await {
                    Ok(s) => {
                        let _ = tx.send(Msg::Attached(conn, s));
                        return;
                    }
                    Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                        let _ = tx.send(Msg::WaitFailed(conn, e.to_string()));
                        return;
                    }
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        let _ = tx.send(Msg::PeerReset(conn));
                        return;
                    }
                    // Given up without an attach (no peer yet), or the relay
                    // refused: open it again.
                    Err(_) => {
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(max);
                    }
                }
            }
        });
        self.waiters.insert(conn, Task(task));
    }

    /// After a restart: sends RST on `conn` at its next attach.
    fn spawn_reset(&mut self, conn: u32) {
        let cfg = self.cfg.stream(conn);
        let task = tokio::spawn(async move {
            let _ = StreamConn::reset(cfg).await;
        });
        self.waiters.insert(conn, Task(task));
    }

    /// Stops the sandbox through the backend. Detached on purpose: it
    /// finishes even if the tunnel end goes away meanwhile.
    fn stop_sandbox(&self) {
        // Once A has frozen the tunnel (copy-out) or closed it, the sandbox's
        // lifecycle belongs to A's freeze/close flow, not to this tunnel end.
        if self.frozen {
            return;
        }
        let frozen = Arc::clone(&self.frozen_flag);
        let server = Arc::clone(&self.server);
        let tx = self.msg_tx.clone();
        let timeout = self.cfg.limits.stop_timeout;
        tokio::spawn(async move {
            if frozen.load(Ordering::SeqCst) {
                return;
            }
            let error = match tokio::time::timeout(timeout, server.stop_sandbox()).await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some("stopping the sandbox timed out".into()),
            };
            let _ = tx.send(Msg::SandboxStopped(error));
        });
    }

    // One select loop over every source of work; split up it would only
    // pass the same borrows around.
    #[allow(clippy::too_many_lines)]
    async fn run(mut self, mut cmds: mpsc::Receiver<Cmd>, mut msgs: mpsc::UnboundedReceiver<Msg>) {
        loop {
            let deadline = self
                .cfg
                .deadline
                .filter(|_| !self.past_deadline && !self.frozen);
            let clock = Arc::clone(&self.cfg.wall_clock);
            let poll = self.cfg.limits.deadline_poll;
            let at_deadline = async {
                match deadline {
                    Some(d) => wall_clock_reaches(clock, d, poll).await,
                    None => std::future::pending().await,
                }
            };
            let gate_on = self.active.is_some() && !self.withdrawn && !self.frozen;
            let stepped = async {
                match self.pending.as_mut() {
                    Some(p) => (&mut p.task).await,
                    None => std::future::pending().await,
                }
            };
            let active = async {
                match self.active.as_mut() {
                    Some(a) => {
                        let link = async {
                            match a.link.as_mut() {
                                Some(l) => l.changed().await.is_ok(),
                                None => std::future::pending().await,
                            }
                        };
                        let recheck = async {
                            match a.recheck.as_mut() {
                                Some(r) => r.await,
                                None => std::future::pending().await,
                            }
                        };
                        tokio::select! {
                            ok = link => ActiveEvent::Link(ok),
                            end = &mut a.task => ActiveEvent::Ended(end),
                            r = recheck => ActiveEvent::Recheck(r.unwrap_or_else(|| {
                                Err(Refusal::StateUnknown("the state check failed".into()))
                            })),
                        }
                    }
                    None => std::future::pending().await,
                }
            };
            // While a connection is served the gate is asked again from time
            // to time, so a pair withdrawn meanwhile stops it, whatever the
            // orchestrator is doing.
            let gate_due = self.next_gate;
            let gate_tick = async {
                if gate_on {
                    tokio::time::sleep_until(gate_due).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                cmd = cmds.recv() => match cmd {
                    Some(Cmd::Freeze(ack)) => {
                        self.frozen = true;
                        self.frozen_flag.store(true, Ordering::SeqCst);
                        self.set_status(TunnelStatus::Frozen);
                        self.refuse_pending(Refusal::Frozen);
                        self.stop_active().await;
                        let _ = ack.send(());
                    }
                    Some(Cmd::Close(ack)) => {
                        self.frozen = true;
                        self.frozen_flag.store(true, Ordering::SeqCst);
                        self.waiters.clear();
                        self.refuse_pending(Refusal::Frozen);
                        self.stop_active().await;
                        self.set_status(TunnelStatus::Closed);
                        let _ = ack.send(());
                        return;
                    }
                    // The handle was dropped: everything goes with this task.
                    None => return,
                },
                Some(msg) = msgs.recv() => match msg {
                    Msg::Attached(conn, stream) => self.attached(conn, stream).await,
                    Msg::PeerReset(conn) => {
                        self.waiters.remove(&conn);
                        self.event(TunnelEvent::PeerReset { conn });
                    }
                    Msg::WaitFailed(conn, error) => {
                        self.waiters.remove(&conn);
                        self.event(TunnelEvent::WaitFailed { conn, error });
                    }
                    Msg::SandboxStopped(error) => {
                        self.event(TunnelEvent::SandboxStopped { error });
                    }
                    Msg::Gate(keep) => {
                        self.gate_out = false;
                        if !keep && self.active.is_some() && !self.withdrawn && !self.frozen {
                            self.withdraw().await;
                        }
                    }
                },
                step = stepped => self.step(step).await,
                ev = active => self.active_event(ev).await,
                () = at_deadline => self.deadline_reached().await,
                () = gate_tick => {
                    self.next_gate = Instant::now() + self.cfg.limits.gate_poll;
                    if self.gate_out {
                        // The look before this one has no answer yet: not
                        // asked twice at once, and counted by the gate as
                        // a standing that can't be read (N5).
                        if !(self.cfg.keep_serving_late)() {
                            self.withdraw().await;
                        }
                    } else {
                        // The gate reads the store and the pair's files:
                        // on a blocking thread, its answer comes back as a
                        // message. A look that is lost (the thread ended
                        // without one) stays out and counts as late.
                        self.gate_out = true;
                        let (gate, tx) = (Arc::clone(&self.cfg.keep_serving), self.msg_tx.clone());
                        tokio::task::spawn_blocking(move || {
                            let _ = tx.send(Msg::Gate(gate()));
                        });
                    }
                }
            }
        }
    }

    async fn deadline_reached(&mut self) {
        if self.frozen {
            return;
        }
        self.past_deadline = true;
        self.set_status(TunnelStatus::DeadlinePassed);
        // No more relay authentications for this tunnel.
        self.waiters.clear();
        self.refuse_pending(Refusal::Deadline);
        if let Some(conn) = self.stop_active().await {
            self.event(TunnelEvent::Stopped {
                conn,
                why: Refusal::Deadline,
            });
        }
        self.stop_sandbox();
    }

    /// A pending connection's persist or check finished.
    async fn step(&mut self, step: Option<Step>) {
        let Some(p) = self.pending.take() else {
            return;
        };
        // The pair is asked about again before the connection is served or
        // moved to (the attach check was made before the persist and the
        // state check, which take time).
        if !self.frozen && !self.withdrawn && !(self.cfg.allow_attach)() {
            self.pending = Some(p);
            self.withdraw().await;
            return;
        }
        if self.withdrawn {
            drop(p.stream);
            self.event(TunnelEvent::Refused {
                conn: p.conn,
                why: Refusal::Withdrawn,
            });
            return;
        }
        match step {
            Some(Step::Persisted(Ok(()))) => self.advance(p.conn, p.stream).await,
            Some(Step::Persisted(Err(e))) => {
                drop(p.stream);
                self.set_status(TunnelStatus::PersistFailed {
                    conn: p.conn,
                    error: e.to_string(),
                });
            }
            Some(Step::Checked(r)) => {
                // The deadline may have passed while it ran.
                let r = if self.cfg.past_deadline() {
                    Err(Refusal::Deadline)
                } else {
                    r
                };
                match r {
                    Ok(boot) => self.serve(p.conn, p.stream, boot),
                    Err(why) => {
                        drop(p.stream);
                        self.event(TunnelEvent::Refused { conn: p.conn, why });
                    }
                }
            }
            None => {
                drop(p.stream);
                self.event(TunnelEvent::Refused {
                    conn: p.conn,
                    why: Refusal::StateUnknown("the background step failed".into()),
                });
            }
        }
    }

    async fn active_event(&mut self, ev: ActiveEvent) {
        match ev {
            ActiveEvent::Link(true) => {
                if let Some(a) = self.active.as_mut()
                    && let Some(l) = a.link.as_mut()
                {
                    let link = *l.borrow_and_update();
                    let conn = a.conn;
                    self.link.send_replace(TunnelLink::Serving { conn, link });
                }
            }
            // The stream is gone; its end arrives through the task.
            ActiveEvent::Link(false) => {
                if let Some(a) = self.active.as_mut() {
                    a.link = None;
                }
            }
            ActiveEvent::Ended(end) => {
                let conn = self.active.take().map_or(self.current, |a| a.conn);
                self.link.send_replace(TunnelLink::Idle);
                let end =
                    end.unwrap_or_else(|| ServeEnd::ServerFailed("the serving task failed".into()));
                self.event(TunnelEvent::Ended { conn, end });
            }
            ActiveEvent::Recheck(r) => self.rechecked(r).await,
        }
    }

    async fn rechecked(&mut self, r: Result<Boot, Refusal>) {
        let Some(a) = self.active.as_mut() else {
            return;
        };
        let why = match r {
            Ok(boot) => match (&a.boot, &boot) {
                (Some(first), Some(now)) if first != now => Refusal::Rebooted,
                _ => {
                    a.recheck = None;
                    return;
                }
            },
            Err(Refusal::StateUnknown(error)) => {
                // One failed status call must not end a healthy session.
                a.unknown += 1;
                let retrying = a.unknown <= self.cfg.limits.recheck_retries;
                let conn = a.conn;
                a.recheck = retrying.then(|| {
                    let l = &self.cfg.limits;
                    let after = l.recheck_after * 2u32.saturating_pow(a.unknown);
                    spawn_check(&self.server, l.check_timeout, after)
                });
                self.event(TunnelEvent::CheckUnavailable {
                    conn,
                    error,
                    retrying,
                });
                return;
            }
            Err(why) => why,
        };
        // A paused sandbox was paused by A itself: leave it.
        let stop_sandbox = !matches!(
            why,
            Refusal::NotRunning(Some(batonly_sandbox::SandboxState::Paused))
        );
        if let Some(conn) = self.stop_active().await {
            self.event(TunnelEvent::Stopped { conn, why });
        }
        if stop_sandbox {
            self.stop_sandbox();
        }
    }

    /// Refuses the connection being persisted or checked, if any.
    fn refuse_pending(&mut self, why: Refusal) {
        if let Some(p) = self.pending.take() {
            drop(p.stream);
            self.event(TunnelEvent::Refused { conn: p.conn, why });
        }
    }

    /// Kills the served connection's server, resets its stream, and waits
    /// until both are gone.
    async fn stop_active(&mut self) -> Option<u32> {
        let mut a = self.active.take()?;
        if let Some(stop) = a.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut a.task).await;
        self.link.send_replace(TunnelLink::Idle);
        Some(a.conn)
    }

    fn start_check(&mut self, conn: u32, stream: StreamConn) {
        let check = spawn_check(&self.server, self.cfg.limits.check_timeout, Duration::ZERO);
        self.pending =
            Some(Pending {
                conn,
                stream,
                task: Task(tokio::spawn(async move {
                    Step::Checked(check.await.unwrap_or_else(|| {
                        Err(Refusal::StateUnknown("the state check failed".into()))
                    }))
                })),
            });
    }

    /// This device no longer holds the own-device pair: final. Nothing is
    /// waited on, the connection being checked or persisted is refused, and
    /// the one being served is stopped (as [`Self::deadline_reached`] does
    /// for the deadline, without touching the sandbox: A's orchestrator
    /// tears it down).
    async fn withdraw(&mut self) {
        if self.withdrawn {
            return;
        }
        self.withdrawn = true;
        self.set_status(TunnelStatus::Withdrawn);
        self.waiters.clear();
        self.refuse_pending(Refusal::Withdrawn);
        if let Some(conn) = self.stop_active().await {
            self.event(TunnelEvent::Stopped {
                conn,
                why: Refusal::Withdrawn,
            });
        }
    }

    async fn attached(&mut self, conn: u32, stream: StreamConn) {
        self.waiters.remove(&conn);
        if !self.frozen && !self.withdrawn && !(self.cfg.allow_attach)() {
            self.withdraw().await;
        }
        let refused = if self.frozen {
            Some(Refusal::Frozen)
        } else if self.withdrawn {
            Some(Refusal::Withdrawn)
        } else if self.past_deadline || self.cfg.past_deadline() {
            Some(Refusal::Deadline)
        } else {
            None
        };
        if let Some(why) = refused {
            drop(stream);
            self.event(TunnelEvent::Refused { conn, why });
            return;
        }
        if conn < self.current || self.pending.as_ref().is_some_and(|p| p.conn > conn) {
            // A waiter that was retired as it attached.
            return;
        }
        // A newer connection supersedes one still being persisted or
        // checked: B has moved on.
        self.pending = None;
        if conn > self.current {
            // `conn + 1` attached: persist it first (§ 3.1), on a blocking
            // thread, twice at most.
            let persist = Arc::clone(&self.cfg.persist);
            let task = tokio::task::spawn_blocking(move || {
                Step::Persisted(persist(conn).or_else(|_| persist(conn)))
            });
            self.pending = Some(Pending {
                conn,
                stream,
                task: Task(task),
            });
            return;
        }
        // Checked beside the other work: freeze, close and the deadline
        // don't wait for it.
        self.start_check(conn, stream);
    }

    /// `conn` (= current + 1) is persisted: retire the current one, move
    /// on, and check the new one.
    async fn advance(&mut self, conn: u32, stream: StreamConn) {
        let old = self.current;
        self.stop_active().await;
        self.waiters.retain(|c, _| *c > old);
        self.event(TunnelEvent::Retired { conn: old });
        self.current = conn;
        let now = Instant::now();
        if retire_limit_reached(&mut self.retires, &self.cfg.limits, now) {
            let retires = u32::try_from(self.retires.len()).unwrap_or(u32::MAX);
            self.waiters.clear();
            self.set_status(TunnelStatus::ChurnLimit { retires });
        } else {
            let delay = retire_delay(&mut self.retire_tat, &self.cfg.limits, now);
            match conn.checked_add(1) {
                Some(next) => self.spawn_waiter(next, delay),
                None => self.event(TunnelEvent::WaitFailed {
                    conn,
                    error: "conn is out of range".into(),
                }),
            }
        }
        self.start_check(conn, stream);
    }

    /// Starts the server for a checked connection.
    fn serve(&mut self, conn: u32, stream: StreamConn, boot: Boot) {
        self.next_gate = Instant::now() + self.cfg.limits.gate_poll;
        let process = match self.server.spawn() {
            Ok(p) => p,
            Err(e) => {
                drop(stream);
                self.event(TunnelEvent::Refused {
                    conn,
                    why: Refusal::Spawn(e.to_string()),
                });
                return;
            }
        };
        let link = stream.link_state();
        let (stop, stop_rx) = oneshot::channel();
        let task = Task(tokio::spawn(serve::serve(
            stream,
            process,
            stop_rx,
            self.cfg.limits.grace,
        )));
        let l = &self.cfg.limits;
        let recheck = spawn_check(&self.server, l.check_timeout, l.recheck_after);
        self.link.send_replace(TunnelLink::Serving {
            conn,
            link: *link.borrow(),
        });
        self.active = Some(Active {
            conn,
            stop: Some(stop),
            task,
            link: Some(link),
            boot,
            recheck: Some(recheck),
            unknown: 0,
        });
        self.event(TunnelEvent::Serving { conn });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_reader_that_falls_behind_loses_the_oldest_events_and_is_told() {
        let (tx, rx) = broadcast::channel(TunnelEvents::CAPACITY);
        let mut events = TunnelEvents(rx);
        let n = u32::try_from(TunnelEvents::CAPACITY).unwrap() + 10;
        for conn in 0..n {
            tx.send(TunnelEvent::Serving { conn }).unwrap();
        }
        drop(tx);
        assert_eq!(events.recv().await, Some(TunnelEvent::Missed { count: 10 }));
        assert_eq!(events.recv().await, Some(TunnelEvent::Serving { conn: 10 }));
        let mut last = 10;
        while let Some(e) = events.recv().await {
            let TunnelEvent::Serving { conn } = e else {
                panic!("{e:?}")
            };
            last = conn;
        }
        assert_eq!(last, n - 1, "the newest are kept");
    }

    #[test]
    fn the_retire_rate_allows_a_burst_then_one_per_interval() {
        let l = TunnelLimits {
            retire_burst: 3,
            retire_interval: Duration::from_secs(10),
            ..TunnelLimits::default()
        };
        let t0 = Instant::now();
        let mut tat = t0;
        let at_once: Vec<u64> = (0..5)
            .map(|_| retire_delay(&mut tat, &l, t0).as_secs())
            .collect();
        assert_eq!(at_once, [0, 0, 0, 10, 20]);
        // After a quiet spell the burst is available again.
        let later = t0 + Duration::from_secs(1000);
        let again: Vec<u64> = (0..4)
            .map(|_| retire_delay(&mut tat, &l, later).as_secs())
            .collect();
        assert_eq!(again, [0, 0, 0, 10]);
    }

    #[test]
    fn the_retire_limit_counts_within_a_sliding_window() {
        let l = TunnelLimits {
            max_retires: 3,
            retire_window: Duration::from_secs(100),
            ..TunnelLimits::default()
        };
        let t0 = Instant::now();
        let mut log = VecDeque::new();
        let s = Duration::from_secs;
        assert!(!retire_limit_reached(&mut log, &l, t0));
        assert!(!retire_limit_reached(&mut log, &l, t0 + s(50)));
        // The first has left the window by now.
        assert!(!retire_limit_reached(&mut log, &l, t0 + s(120)));
        assert!(retire_limit_reached(&mut log, &l, t0 + s(130)));
    }

    #[test]
    fn the_deadline_leaves_room_for_a_check_and_its_recheck() {
        let l = TunnelLimits::default();
        let expires = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let d = l.deadline_for(expires);
        assert!(expires.duration_since(d).unwrap() >= l.check_timeout + l.recheck_after);
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_follows_the_wall_clock_across_a_sleep() {
        use std::sync::atomic::{AtomicU64, Ordering};
        // A wall clock that jumps (the machine slept); Tokio's doesn't.
        let jump = Arc::new(AtomicU64::new(0));
        let j = Arc::clone(&jump);
        let base = SystemTime::now();
        let clock: WallClock =
            Arc::new(move || base + Duration::from_secs(j.load(Ordering::SeqCst)));
        let deadline = base + Duration::from_hours(1);
        let poll = Duration::from_secs(30);
        let mut waiting = Box::pin(wall_clock_reaches(clock, deadline, poll));
        // Ten Tokio minutes: still before the deadline.
        assert!(
            tokio::time::timeout(Duration::from_mins(10), &mut waiting)
                .await
                .is_err()
        );
        // The machine sleeps two hours: caught within one poll.
        jump.store(7200, Ordering::SeqCst);
        tokio::time::timeout(poll + Duration::from_secs(1), &mut waiting)
            .await
            .expect("woke past the deadline");
    }
}
