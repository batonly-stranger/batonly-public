//! A's Mode 3 orchestrator (mode3.md § 2.2, § 4.4, § 5, § 8; spec § 2
//! steps 5 to 7): from B's `tunnel.request` to the sandbox's end.
//!
//! One actor owns every attempt. It reads B's inbox ([`record::requests`],
//! [`record::closes`]) and the attempt records from the store, decides each
//! attempt's next step, and runs the slow steps (pull, create, copy-in,
//! copy-out, pause, destroy) as jobs whose results come back to it, so it
//! always answers within a tick. Every state is written to the record
//! before the outward act it stands for. It seals nothing itself:
//! `tunnel.offer` and `tunnel.close` go through [`Mail`] (the `Requester`
//! stays the only sealer), and the app is told what changed through
//! [`Mode3Event`]s.
//!
//! Per attempt (states in [`AttemptState`]):
//!
//! 1. **Requested**: B asked. When a sandbox slot is free (`max_sandboxes`)
//!    and the relay's stream endpoint is known, the attempt takes the kept
//!    sandbox of the task it resubmits (same block, still kept), or a new
//!    one.
//! 2. **Preparing** (a job): resume and clean a kept sandbox (every guest
//!    process stopped), or pull by digest, create (hard end = creation +
//!    `wall_clock_s` + `keep_s` + 10 min, + 24 h with the inspection keep),
//!    copy A's inputs into `in/`; then B's key into the authorised keys,
//!    and the sandbox's host key.
//! 3. **Offered**: a new `stream_secret` in the key store, A's tunnel end
//!    waiting on `conn` and `conn + 1`, the offer queued ([`Mail::offer`]).
//!    No attach within the offer's TTL ends the attempt (`no_attach`).
//! 4. **Serving**: keep-awake held while the task is `WORKING`
//!    ([`AttemptAwake`]); the attempt ends when the task ends, 60 s after
//!    B's `tunnel.close` if the terminal event doesn't come first, when
//!    the tunnel end's status goes final, when the sandbox is lost, or
//!    when this device no longer holds the own-device pair (withdrawal).
//! 5. **Ending** (jobs): freeze the tunnel end, stop the guest processes,
//!    copy `out/` ([`super::outputs`]) and save it into the task's
//!    results folder; then keep the sandbox paused for a resubmission
//!    (the task ended `FAILED` and resubmittable, `keep_s > 0`), keep it
//!    24 h for inspection, or destroy it. The key leaves the authorised
//!    keys and the secret the key store. A sends `tunnel.close` only for an
//!    end of its own (`sandbox_lost`, `error` with a code, withdrawal).
//!
//! **A final state is written only after the teardown, or with
//! `teardown_done` false until it is done** ([`AttemptRecord`]): a restart
//! finds the unfinished one and [`Recovery::FinishTeardown`] finishes it.
//!
//! **After a restart** the actor picks each attempt up where its record
//! says ([`AttemptState::on_restart`]): the own-device pair first (a pair
//! no longer held is a withdrawal), then a tunnel end restarted with
//! `restarted: true`, a preparation redone, copy-out redone, a teardown
//! finished; and sandboxes no live record names are destroyed (at start
//! and every [`HostTimers::sweep`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use batonly_core::mode3::detail::ADetail;
use batonly_core::mode3::{ACloseReason, CloseReason, Ed25519PublicKey, TunnelOffer};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use batonly_relay_client::client::Options;
use batonly_relay_client::stream::Timing;
use batonly_sandbox::ssh::AuthorizedKey;
use batonly_sandbox::{
    ExecRequest, PullLimit, SandboxError, SandboxName, SandboxProvider, SandboxSpec, SandboxState,
};
use ed25519_dalek::SigningKey;
use serde_json::Map;
use tokio::sync::{mpsc, oneshot};

use super::approval::Mode3Settings;
use super::awake::{self, AttemptAwake, Change};
use super::outputs::{self, CopyLimits, OutputsView};
use super::record::{self, AttemptRecord, AttemptState, Recovery, SentBlock};
use super::secrets::StreamSecrets;
use super::tunnel_end::{
    Gates, SshServer, TunnelConfig, TunnelEnd, TunnelLimits, TunnelLink, TunnelStatus,
};
use crate::model::{TaskState, TaskView};
use crate::power::KeepAwake;
use crate::store::Store;

/// A's copies of a task's input files, one folder per task under the data
/// directory: `<data>/mode3/inputs/<local_id>/<name>`.
pub const INPUTS_DIR: &str = "mode3/inputs";
/// The guest folder inputs go to.
pub const GUEST_IN: &str = "/home/batonly/work/in";
/// The most bytes of one input file.
pub const MAX_INPUT_BYTES: u64 = 64 << 20;
/// How long a request may wait for the binding of its task (Q3).
pub const UNBOUND_WAIT: Duration = Duration::from_mins(10);

/// Where the own-device pair with a peer stands, from one read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairStanding {
    /// This device holds it as own-device.
    Held,
    /// It doesn't (withdrawn, unverified, unpaired).
    NotHeld,
    /// The standing could not be read: nothing is decided from it.
    Unknown,
}

/// What the orchestrator needs of A's `Requester`: the only sealer, and the
/// own-device checks. The requester belongs to the app's worker thread, so
/// every call is a request that thread serves between deliveries
/// ([`super::mail`]); none of them waits for it forever. A call that gets
/// no answer in time says so ("unknown", `None`, `Err`), and the orchestrator
/// skips the step it was for: nothing is decided, failed or destroyed on a
/// missing answer.
#[async_trait]
pub trait Mail: Send + Sync {
    /// Queues `tunnel.offer` to `peer` (sealed to it).
    ///
    /// # Errors
    ///
    /// Why not (text for the log only); the offer is made again on B's next
    /// request.
    async fn offer(&self, peer: &DeviceId, offer: &TunnelOffer) -> Result<(), String>;

    /// Queues `tunnel.close` to `peer`.
    ///
    /// # Errors
    ///
    /// Why not (text for the log only); the close is tried again.
    async fn close(
        &self,
        peer: &DeviceId,
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        why: ACloseReason,
    ) -> Result<(), String>;

    /// Where the own-device pair with `peer` stands, from one read
    /// ([`PairStanding::Unknown`] also when no answer came).
    async fn pair_standing(&self, peer: &DeviceId) -> PairStanding;

    /// The user canceled the local task `local_id` and the cancel is still
    /// owed to B: no sandbox is made for it. `None`: no answer, or the mark
    /// could not be read; the step waits.
    async fn cancel_owed(&self, local_id: &str) -> Option<bool>;

    /// Whether a sandbox may be made for a task to `agent` of `peer` now:
    /// the own-device pair is held on both devices and A's approval still
    /// holds for `image`. `None`: no answer; the step waits.
    async fn allowed(&self, peer: &DeviceId, agent: &str, image: &str) -> Option<bool>;

    /// Takes back the offers of `task_id` the relay hasn't confirmed: a
    /// withdrawal must not leave one to be pushed. Returns how many.
    async fn drop_unpushed_offers(&self, peer: &DeviceId, task_id: &str) -> usize;

    /// Removes the bookkeeping rows of offers and refusals nothing waits
    /// on any more.
    async fn tidy_rows(&self);

    /// The gate a tunnel end asks before each new connection. `None`: no
    /// answer; the tunnel end is started on a later step.
    async fn attach_gate(&self, peer: &DeviceId, latch: Arc<AtomicBool>) -> Option<Gates>;

    /// The local task of B's task `task_id`, if A holds the task and it is
    /// a Mode 3 task of that peer (a request waiting for its binding, Q3).
    ///
    /// # Errors
    ///
    /// The store could not be read, or no answer came (text for the log):
    /// the request waits.
    async fn bind(&self, peer: &DeviceId, task_id: &str) -> Result<Option<String>, String>;
}

/// The SSH side of a sandbox backend: the authorised keys, the host key and
/// the host-side server (mode3.md § 4.1).
#[async_trait]
pub trait SandboxSsh: Send + Sync {
    /// Rewrites the authorised keys to exactly `keys`.
    ///
    /// # Errors
    ///
    /// Why not.
    fn set_authorized_keys(&self, keys: &[AuthorizedKey]) -> Result<(), SandboxError>;

    /// The sandbox's host key (made if needed; after the keys are set).
    ///
    /// # Errors
    ///
    /// Why not.
    async fn host_key(&self, name: &SandboxName) -> Result<Ed25519PublicKey, SandboxError>;

    /// The server that serves `name`'s connections.
    fn server(&self, name: &SandboxName) -> Arc<dyn SshServer>;
}

/// Microsandbox's SSH side.
pub struct MsbSsh(pub Arc<batonly_sandbox::msb::MsbProvider>);

#[async_trait]
impl SandboxSsh for MsbSsh {
    fn set_authorized_keys(&self, keys: &[AuthorizedKey]) -> Result<(), SandboxError> {
        // Several A instances may share one home: each keeps its own keys,
        // merged under a lock (`write_authorized_keys_for`).
        match self.0.instance() {
            Some(i) => batonly_sandbox::ssh::write_authorized_keys_for(self.0.home(), i, keys),
            None => batonly_sandbox::ssh::write_authorized_keys(self.0.home(), keys),
        }
    }

    async fn host_key(&self, name: &SandboxName) -> Result<Ed25519PublicKey, SandboxError> {
        batonly_sandbox::ssh::ensure_host_key(self.0.checked_msb_path(), self.0.home(), name).await
    }

    fn server(&self, name: &SandboxName) -> Arc<dyn SshServer> {
        Arc::new(super::tunnel_end::MsbSshServer::for_provider(
            Arc::clone(&self.0),
            name.clone(),
        ))
    }
}

/// The relay the tunnel ends use (one relay per device in MVP).
#[derive(Clone, Debug)]
pub struct RelayInfo {
    /// The paired relay's URL.
    pub relay_url: String,
    /// Its `hello`'s `stream_url`.
    pub stream_url: String,
    /// Connection options (TLS roots).
    pub options: Options,
}

/// The orchestrator's timers; [`HostTimers::default`] is production's.
#[derive(Clone, Debug)]
pub struct HostTimers {
    /// A step while any attempt is live.
    pub tick: Duration,
    /// A step otherwise.
    pub idle_tick: Duration,
    /// No attach within this long after the offer ends the attempt.
    pub offer_ttl: Duration,
    /// After B's `tunnel.close`, how long to wait for the terminal event.
    pub close_wait: Duration,
    /// How often a live sandbox's state is checked.
    pub state_check: Duration,
    /// How often the orphan sweep runs.
    pub sweep: Duration,
    /// The inspection keep.
    pub inspection_keep: Duration,
    /// Copy-out limits.
    pub copy: CopyLimits,
    /// Waits on one backend call in the actor itself (a state check).
    pub call_timeout: Duration,
    /// A teardown that didn't finish is tried again no sooner than this.
    pub retry_after: Duration,
    /// How long a request may wait before its sandbox is started: the
    /// life of B's `tunnel.request` (B's start window less its margin),
    /// counted from when B sent it (the envelope's time, or A's arrival
    /// time if that is earlier or the row has none). An attempt still
    /// `requested` then ends: `no_sandbox_slot` when every slot is taken,
    /// `deadline` when the relay's stream endpoint is still unknown. So
    /// A's reason is queued before B's own start window ends the task
    /// (B's clock decides its window; a B whose clock is behind A's by
    /// more than the margin can still end it first, with `start_timeout`).
    pub slot_wait: Duration,
}

impl Default for HostTimers {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(1),
            idle_tick: Duration::from_secs(10),
            offer_ttl: Duration::from_secs(batonly_core::mode3::OFFER_TTL_S),
            close_wait: Duration::from_secs(60),
            state_check: Duration::from_secs(30),
            sweep: Duration::from_mins(10),
            inspection_keep: Duration::from_hours(24),
            copy: CopyLimits::default(),
            call_timeout: Duration::from_secs(30),
            retry_after: Duration::from_secs(10),
            slot_wait: Duration::from_secs(batonly_core::mode3::tunnel_request_ttl(
                batonly_core::mode3::DEFAULT_START_WINDOW_S,
            )),
        }
    }
}

/// Everything the orchestrator needs.
/// Reads where a pair stands straight from what is stored, without the
/// worker (the way the attach gate does): the orchestrator's own look at the
/// pair, so a busy worker can't make it blind.
pub type PairReader = Arc<dyn Fn(&DeviceId) -> PairStanding + Send + Sync>;

pub struct HostConfig {
    pub provider: Arc<dyn SandboxProvider>,
    pub ssh: Arc<dyn SandboxSsh>,
    pub keep_awake: KeepAwake,
    pub secrets: StreamSecrets,
    pub store: Arc<Store>,
    pub mail: Arc<dyn Mail>,
    /// How the pair is read; `None`: through `mail`.
    pub pair_reader: Option<PairReader>,
    /// A's device key (the tunnel ends authenticate with it).
    pub key: SigningKey,
    /// A's data directory (inputs and outputs live under `mode3/`).
    pub data_root: PathBuf,
    /// Where tasks' results folders are ([`crate::results`]): outputs are
    /// saved there. `None`: they stay in `<data>/mode3/outputs/`.
    pub results_base: Option<PathBuf>,
    /// Stream timing ([`Timing::default`] outside tests).
    pub timing: Timing,
    /// Tunnel end limits ([`TunnelLimits::default`] outside tests).
    pub tunnel_limits: TunnelLimits,
    pub timers: HostTimers,
}

/// What the orchestrator tells the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode3Event {
    /// A task's attempt changed: show it again.
    TaskChanged(String),
    /// Envelopes were queued: push the outbox.
    Flush,
    /// A Mode 3 notification (ui-contract.md § 2.6.7; today the worker
    /// only logs these, the task view is what the app reads):
    /// `mode3_starting`,
    /// `mode3_waiting_for_slot`, `mode3_interrupted`, `mode3_awake_lost`, `mode3_keys_unwritable`
    /// (app-wide: empty `local_id`; raised once while the keys file stays
    /// unwritable).
    Notice {
        kind: &'static str,
        local_id: String,
    },
    /// Resubmit this interrupted task once ("resubmit Mode 3 tasks on
    /// wake").
    AutoResubmit(String),
}

/// Why a command on a task's sandbox was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SandboxCommandError {
    #[error("no_sandbox")]
    NoSandbox,
    #[error("sandbox_in_use")]
    SandboxInUse,
    #[error("worker_stopped")]
    Stopped,
}

enum Msg {
    Poke,
    Relay(Option<RelayInfo>),
    Withdraw(DeviceId),
    Destroy(String, oneshot::Sender<Result<(), SandboxCommandError>>),
    Job(String, u64, JobDone),
}

enum JobDone {
    Prepared(Result<Prepared, PrepFail>),
    Copied(Result<OutputsView, String>),
    /// How it ended, and whether the sandbox is surely gone or paused.
    Finished(Finish, bool),
    TornDown(bool),
}

struct Prepared {
    host_key: Ed25519PublicKey,
    created_at: Option<String>,
    deadline: SystemTime,
}

struct PrepFail {
    code: ADetail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finish {
    Kept,
    KeptForInspection,
    Destroyed,
}

/// The orchestrator. Dropping it stops it: tunnel ends reset their
/// connections, kept and running sandboxes stay (A's restart is
/// survivable, mode3.md § 10).
pub struct Mode3Host {
    tx: mpsc::UnboundedSender<Msg>,
    task: tokio::task::JoinHandle<()>,
    awake_held: Arc<AtomicUsize>,
}

impl Drop for Mode3Host {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl std::fmt::Debug for Mode3Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mode3Host")
    }
}

/// What a test sees of a [`Mode3Host`] that has no actor behind it.
#[cfg(test)]
pub(crate) struct Probe {
    rx: mpsc::UnboundedReceiver<Msg>,
    told: Vec<Option<String>>,
    pokes: usize,
}

#[cfg(test)]
impl Probe {
    /// The relay the host was last told of (`None`: not told, or told none).
    pub(crate) fn relay(&mut self) -> Option<String> {
        self.pump();
        self.told.last().cloned().flatten()
    }

    /// How many times it was told about the relay.
    pub(crate) fn told(&mut self) -> usize {
        self.pump();
        self.told.len()
    }

    /// How often it was poked.
    pub(crate) fn pokes(&mut self) -> usize {
        self.pump();
        self.pokes
    }

    fn pump(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Relay(r) => self.told.push(r.map(|i| i.relay_url)),
                Msg::Poke => self.pokes += 1,
                _ => {}
            }
        }
    }
}

#[cfg(test)]
impl Mode3Host {
    /// A host whose messages go to the probe.
    pub(crate) fn probe() -> (Self, Probe) {
        let (tx, rx) = mpsc::unbounded_channel();
        let host = Self {
            tx,
            task: tokio::spawn(async {}),
            awake_held: Arc::default(),
        };
        (
            host,
            Probe {
                rx,
                told: Vec::new(),
                pokes: 0,
            },
        )
    }
}

impl Mode3Host {
    /// Starts the orchestrator on the current Tokio runtime. `events` gets
    /// what the app must act on.
    #[must_use]
    pub fn start(cfg: HostConfig, events: mpsc::UnboundedSender<Mode3Event>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let awake_held = Arc::new(AtomicUsize::new(0));
        let actor = Actor {
            cfg: Arc::new(cfg),
            events,
            tx: tx.clone(),
            relay: None,
            live: HashMap::new(),
            keys: Arc::new(Mutex::new(BTreeMap::new())),
            awake_lost_told: false,
            last_sweep: None,
            started: false,
            next_job: 0,
            awake_held: Arc::clone(&awake_held),
            keys_dirty: Arc::new(AtomicBool::new(false)),
            keys_retry: None,
            owed_tries: HashMap::new(),
            refuse_tries: HashMap::new(),
            keys_failures: 0,
        };
        let task = tokio::spawn(actor.run(rx));
        Self {
            tx,
            task,
            awake_held,
        }
    }

    /// Something changed (a delivery, a task): look again now.
    pub fn poke(&self) {
        let _ = self.tx.send(Msg::Poke);
    }

    /// The relay and its stream endpoint, once connected (`None`: unknown).
    pub fn set_relay(&self, info: Option<RelayInfo>) {
        let _ = self.tx.send(Msg::Relay(info));
    }

    /// This device no longer holds the pair with `peer` as own-device:
    /// every attempt of the peer ends (tunnel ends closed, outputs copied,
    /// sandboxes destroyed, kept ones too), and B is told. The actor also
    /// finds this by itself at every step ([`Mail::pair_standing`]); call it
    /// when the mark is withdrawn to not wait for the next step.
    pub fn withdraw(&self, peer: &DeviceId) {
        let _ = self.tx.send(Msg::Withdraw(peer.clone()));
    }

    /// How many attempts hold the keep-awake assertion now.
    #[must_use]
    pub fn awake_held(&self) -> usize {
        self.awake_held.load(Ordering::SeqCst)
    }

    /// Destroys the kept sandbox of task `local_id` (`destroy_sandbox`).
    ///
    /// # Errors
    ///
    /// [`SandboxCommandError`].
    pub async fn destroy_sandbox(&self, local_id: &str) -> Result<(), SandboxCommandError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Msg::Destroy(local_id.to_owned(), tx))
            .map_err(|_| SandboxCommandError::Stopped)?;
        rx.await.map_err(|_| SandboxCommandError::Stopped)?
    }
}

/// One attempt's in-memory part.
struct Live {
    /// The running job and its token (a result for another token is a
    /// stale job's, and ignored).
    job: Option<(u64, tokio::task::JoinHandle<()>)>,
    tunnel: Option<Arc<TunnelEnd>>,
    /// The keep-awake hold; taken out while a blocking call uses it.
    awake: Option<AttemptAwake>,
    /// False once this device stops holding the pair: the attach gate.
    latch: Arc<AtomicBool>,
    /// The peer of the attempt (so a withdrawal that can't read the records
    /// still finds its connections).
    peer: Option<String>,
    last_state_check: Option<tokio::time::Instant>,
    last_awake_check: Option<tokio::time::Instant>,
    last_teardown: Option<tokio::time::Instant>,
    /// The wait before the next teardown try after a failure (doubling).
    retry_wait: Option<Duration>,
    /// This attempt's teardown ran and succeeded; only the keys file keeps
    /// it from being marked done (R4).
    torn: bool,
}

impl Default for Live {
    fn default() -> Self {
        Self {
            job: None,
            tunnel: None,
            awake: None,
            latch: Arc::new(AtomicBool::new(true)),
            peer: None,
            last_state_check: None,
            last_awake_check: None,
            last_teardown: None,
            retry_wait: None,
            torn: false,
        }
    }
}

impl Live {
    /// A job runs, or ended and its result is still on its way: the job is
    /// cleared only when the actor takes its result, so a step between the
    /// two never starts the same work again.
    fn busy(&self) -> bool {
        self.job.is_some()
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if let Some((_, j)) = &self.job {
            j.abort();
        }
    }
}

type Keys = Arc<Mutex<BTreeMap<String, Ed25519PublicKey>>>;

struct Actor {
    cfg: Arc<HostConfig>,
    events: mpsc::UnboundedSender<Mode3Event>,
    tx: mpsc::UnboundedSender<Msg>,
    relay: Option<RelayInfo>,
    live: HashMap<String, Live>,
    /// The authorised keys of live attempts, by tunnel ID.
    keys: Keys,
    awake_lost_told: bool,
    last_sweep: Option<tokio::time::Instant>,
    started: bool,
    /// The last job token handed out.
    next_job: u64,
    awake_held: Arc<AtomicUsize>,
    /// The authorised-keys file may still name a key that was taken out
    /// (its write failed): no attempt is torn down for good until it is
    /// right again.
    keys_dirty: Arc<AtomicBool>,
    keys_retry: Option<tokio::time::Instant>,
    /// Tries made at a close or an offer a step owes (when, how many).
    owed_tries: HashMap<String, (tokio::time::Instant, u32)>,
    /// The same for the refusal close of a request row, by row key.
    refuse_tries: HashMap<String, (tokio::time::Instant, u32)>,
    /// Failed retries of the keys file in a row.
    keys_failures: u32,
}

/// A task that can be resubmitted keeps its send row and inputs for as long
/// as the app lets it; past this (about the longest a grant lasts) they go.
const LONG_CLOCK_MS: u64 = 120 * 24 * 3600 * 1000;

/// The milliseconds since `at` (RFC 3339), if it reads.
fn ms_since(at: &str) -> Option<u64> {
    let t = time_of(at)?;
    Some(ms_of(SystemTime::now()).saturating_sub(ms_of(t)))
}

fn now_ms() -> u64 {
    crate::clock::now_ms()
}

fn rfc(ms: u64) -> String {
    crate::clock::rfc3339(ms)
}

fn ms_of(t: SystemTime) -> u64 {
    u64::try_from(
        t.duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn time_of(rfc3339: &str) -> Option<SystemTime> {
    let t: Timestamp = rfc3339.parse().ok()?;
    let ms = u64::try_from(t.unix_millis()).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_millis(ms))
}

fn past(rfc3339: Option<&str>) -> bool {
    rfc3339
        .and_then(time_of)
        .is_some_and(|t| SystemTime::now() >= t)
}

/// The sandbox name of a new attempt: `bt-` and its tunnel ID's hex.
fn sandbox_name(tunnel_id: &str) -> String {
    format!("bt-{}", tunnel_id.replace('-', "").to_lowercase())
}

/// What `start_tunnel` says when the requester gave no answer for the gate.
/// The longest a withdrawal waits for one tunnel end to freeze.
const FREEZE_WAIT: Duration = Duration::from_secs(5);

/// How many times a step asks again for a close or an offer it owes.
const MAX_OWED_TRIES: u32 = 30;

/// How long after its end an attempt still owes B a close.
const OWED_AGE: Duration = Duration::from_mins(10);

/// Whether a retry is due: tries left, and `wait` since the last one.
fn may_try(tries: u32, since_last: Duration, wait: Duration) -> bool {
    tries < MAX_OWED_TRIES && (tries == 0 || since_last >= wait)
}

/// Whether A owes B a close for `rec`: it ended for a reason of A's own
/// (not B's, not the task's own end) and none was queued.
/// Not once the end is older than [`OWED_AGE`]: B has long given up, and a
/// pair that was unpaired meanwhile can't be sent to (P2).
fn owes_close(rec: &AttemptRecord, now: SystemTime) -> bool {
    let recent = rec
        .ended_at
        .as_deref()
        .and_then(time_of)
        .is_none_or(|t| now < t + OWED_AGE);
    recent
        && matches!(
            rec.state,
            AttemptState::Ending
                | AttemptState::Kept
                | AttemptState::KeptForInspection
                | AttemptState::Destroyed
                | AttemptState::Failed
        )
        && !rec.close_sent
        && rec.closed_by_b_at.is_none()
        && matches!(
            rec.end_cause.as_deref(),
            Some("sandbox_lost" | "error" | "task_ended")
        )
}

/// The reason A's close carries, from the cause and the code stored.
fn close_reason(rec: &AttemptRecord) -> ACloseReason {
    match rec.end_cause.as_deref() {
        Some("sandbox_lost") => ACloseReason::SandboxLost,
        Some("error") => ACloseReason::Error(
            rec.error_code
                .as_deref()
                .and_then(ADetail::parse)
                .unwrap_or(ADetail::BackendError),
        ),
        _ => ACloseReason::TaskEnded,
    }
}

/// B attached to the attempt of `tunnel_id`: an offered attempt is served
/// from now, with the time of its first attach. Its local task when this
/// changed the record (an attempt already served, or ending, is left).
fn note_attach(store: &Store, tunnel_id: &str) -> crate::store::StoreResult<Option<String>> {
    let mut noted = false;
    let rec = record::update(store, tunnel_id, |r| {
        if r.state != AttemptState::Offered {
            return false;
        }
        r.advance(AttemptState::Serving, now_ms());
        r.attached_at = Some(rfc(now_ms()));
        r.updated_ms = now_ms();
        noted = true;
        true
    })?;
    Ok(rec.filter(|_| noted).map(|r| r.local_id))
}

/// The stricter of two readings of a pair: not held beats not readable
/// beats held, except that a reading that didn't arrive (`Unknown` from the
/// worker) leaves a held one standing.
pub(crate) fn stricter(disk: PairStanding, mail: PairStanding) -> PairStanding {
    use PairStanding::{Held, NotHeld, Unknown};
    match (disk, mail) {
        (NotHeld, _) | (_, NotHeld) => NotHeld,
        (Held, Held | Unknown) => Held,
        _ => Unknown,
    }
}

const NO_ANSWER: &str = "no answer from the requester";

/// A task that has reached a terminal state.
fn ended(v: Option<&TaskView>) -> bool {
    v.is_none_or(|v| v.state.is_some_and(TaskState::is_terminal))
}

/// The code a failed backend call is reported as. Never the backend's
/// text: that stays in A's log.
fn code_of(e: &SandboxError, otherwise: ADetail) -> ADetail {
    match e {
        SandboxError::Policy(m) if m.contains("over its limit") => ADetail::ImageTooLarge,
        SandboxError::Io(io) if io.raw_os_error() == Some(28) => ADetail::DiskFull,
        _ => otherwise,
    }
}

/// How an attempt ended, for its `end_cause` and A's own `tunnel.close`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndCause {
    /// The task ended (B knows).
    TaskEnded,
    /// B's `tunnel.close` said so.
    B(CloseReason),
    /// The sandbox crashed or was destroyed behind A's back.
    Lost,
    /// A's own failure, with a code.
    Failed(ADetail),
    /// This device no longer holds the pair.
    Withdrawn,
}

impl Actor {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>) {
        loop {
            if !self.started {
                self.started = self.startup().await;
            }
            self.step().await;
            let wait = if self.live.values().any(|l| l.tunnel.is_some() || l.busy()) {
                self.cfg.timers.tick
            } else {
                self.cfg.timers.idle_tick
            };
            let msg = tokio::select! {
                m = rx.recv() => match m {
                    Some(m) => Some(m),
                    None => return,
                },
                () = tokio::time::sleep(wait) => None,
            };
            if let Some(m) = msg {
                self.handle(m).await;
                // Take whatever else is waiting before the next step.
                while let Ok(m) = rx.try_recv() {
                    self.handle(m).await;
                }
            }
        }
    }

    async fn handle(&mut self, m: Msg) {
        match m {
            Msg::Poke => {}
            Msg::Relay(r) => self.relay = r,
            Msg::Job(tunnel_id, token, done) => self.job_done(&tunnel_id, token, done).await,
            Msg::Withdraw(peer) => self.withdraw(peer.as_str()).await,
            Msg::Destroy(local_id, reply) => {
                let _ = reply.send(self.destroy_kept(&local_id));
            }
        }
    }

    fn emit(&self, e: Mode3Event) {
        let _ = self.events.send(e);
    }

    fn store(&self) -> &Store {
        &self.cfg.store
    }

    fn update(
        &self,
        tunnel_id: &str,
        f: impl FnOnce(&mut AttemptRecord) -> bool,
    ) -> Option<AttemptRecord> {
        match record::update(self.store(), tunnel_id, |r| {
            let changed = f(r);
            if changed {
                r.updated_ms = now_ms();
            }
            changed
        }) {
            Ok(r) => r,
            Err(e) => {
                batonly_core::elog!("batonly: mode3: attempt {tunnel_id}: {e}");
                None
            }
        }
    }

    fn settings(&self) -> Mode3Settings {
        Mode3Settings::load(self.store()).unwrap_or_default()
    }

    // ---------- start and sweep ----------

    /// The records, or `None` (logged) when the store can't be read: then
    /// nothing is decided from them this step.
    fn records(&self) -> Option<record::Records> {
        match record::all(self.store()) {
            Ok(r) => Some(r),
            Err(e) => {
                batonly_core::elog!("batonly: mode3: reading the attempt records: {e}");
                None
            }
        }
    }

    /// Returns whether it could read the records (else it is tried again).
    async fn startup(&mut self) -> bool {
        let Some(recs) = self.records() else {
            return false;
        };
        // Interrupted `create`s may have left a temporary copy of a secret.
        if let Err(e) = self.cfg.secrets.sweep_temp() {
            batonly_core::elog!("batonly: mode3: sweeping temporary secret files: {e}");
        }
        // The pair is asked first (no lock held while waiting): a key of a
        // pair no longer held is not authorised again (the attempt ends in
        // the first step).
        let mut live_keys = Vec::new();
        for r in recs.list.iter().filter(|r| r.state.is_live()) {
            if self.standing(&r.peer).await == PairStanding::Held {
                live_keys.push((r.tunnel_id.clone(), r.client_key));
            }
        }
        {
            let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            keys.clear();
            keys.extend(live_keys);
        }
        self.write_keys();
        self.sweep(&recs).await;
        true
    }

    /// Destroys every sandbox of A's that no attempt still needs. A record
    /// that can't be read keeps its sandbox; one whose sandbox can't even
    /// be told keeps every sandbox (no sweep).
    async fn sweep(&mut self, recs: &record::Records) {
        self.last_sweep = Some(tokio::time::Instant::now());
        self.sweep_inputs();
        self.sweep_rows(recs);
        self.cfg.mail.tidy_rows().await;
        if let Err(e) = self.cfg.secrets.sweep_temp() {
            batonly_core::elog!("batonly: mode3: sweeping temporary secret files: {e}");
        }
        self.sweep_secrets();
        if recs.unreadable.iter().any(|u| u.sandbox.is_none()) {
            batonly_core::elog!(
                "batonly: mode3: an unreadable attempt record names no sandbox: no sweep"
            );
            return;
        }
        // A sandbox is needed while an attempt that isn't over names it,
        // and while a final one's teardown is unfinished (it destroys it).
        let needed: HashSet<&str> = recs
            .list
            .iter()
            .filter(|r| {
                (!r.state.is_final() && r.state != AttemptState::Requested) || r.holds_slot()
            })
            .map(|r| r.sandbox.as_str())
            .chain(recs.unreadable.iter().filter_map(|u| u.sandbox.as_deref()))
            .collect();
        let own =
            match tokio::time::timeout(self.cfg.timers.call_timeout, self.cfg.provider.list_own())
                .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    batonly_core::elog!("batonly: mode3: listing sandboxes for the sweep: {e}");
                    return;
                }
                Err(_) => return,
            };
        for name in own {
            if !needed.contains(name.as_str()) {
                let p = Arc::clone(&self.cfg.provider);
                tokio::spawn(async move {
                    if let Err(e) = p.destroy(&name).await {
                        batonly_core::elog!("batonly: mode3: removing orphan sandbox {name}: {e}");
                    }
                });
            }
        }
    }

    /// Removes the stream secrets A made that no attempt record names any
    /// more (a record that went while its secret could not be removed).
    ///
    /// It goes by A's own notes ([`record::SECRET_MADE`], written before a
    /// secret is made), never by the names in the key store: B's side of
    /// this data directory keeps its attempts' secrets there under the
    /// same prefix, and they are not A's to remove. So it works the same
    /// whether the key store is files or the OS key store.
    ///
    /// The notes are read before the records: a secret is made only for an
    /// attempt whose record is already written, and a record is pruned
    /// only once its secret is gone, so a note with no record read after
    /// it belongs to no attempt. Nothing is removed when the records, or
    /// one of them, can't be read. The note of a secret that is gone goes
    /// too.
    fn sweep_secrets(&self) {
        let notes = match self.store().meta_prefixed(record::SECRET_MADE) {
            Ok(n) if n.is_empty() => return,
            Ok(n) => n,
            Err(e) => {
                batonly_core::elog!("batonly: mode3: reading the notes of stream secrets: {e}");
                return;
            }
        };
        let Some(recs) = self.records() else {
            return;
        };
        if !recs.unreadable.is_empty() {
            return;
        }
        for (key, _) in notes {
            let tunnel = &key[record::SECRET_MADE.len()..];
            let named = recs
                .list
                .iter()
                .find(|r| r.tunnel_id == tunnel || r.secret_ref == record::secret_ref(tunnel));
            let gone = match named {
                // Its attempt removed it (the record says so).
                Some(r) => r.secret_gone,
                None => match self.cfg.secrets.delete(tunnel) {
                    Ok(()) => {
                        batonly_core::elog!(
                            "batonly: mode3: removed the stream secret of {tunnel}: no attempt names it"
                        );
                        true
                    }
                    Err(e) => {
                        batonly_core::elog!(
                            "batonly: mode3: the stream secret of {tunnel}, which no attempt names, is still stored: {e}"
                        );
                        false
                    }
                },
            };
            if gone {
                let _ = self.store().delete_meta(&key);
            }
        }
    }

    /// Deletes A's input copies (`<data>/mode3/inputs/<local_id>/`) no task
    /// can still use: one is needed while its task hasn't ended, has a
    /// live attempt or kept sandbox, or ended `FAILED` and resubmittable,
    /// not resubmitted yet, within the longest keep (24 h). A folder no
    /// task names is removed once it is old (a send that died).
    fn sweep_inputs(&self) {
        let root = self.cfg.data_root.join(INPUTS_DIR);
        let Ok(dirs) = std::fs::read_dir(&root) else {
            return;
        };
        let (Ok(tasks), Some(recs)) = (self.store().tasks(), self.records()) else {
            return;
        };
        for d in dirs.flatten() {
            let path = d.path();
            let id = d.file_name().to_string_lossy().into_owned();
            let attempt = recs
                .list
                .iter()
                .any(|r| r.local_id == id && (!r.state.is_final() || r.holds_slot()))
                || recs
                    .unreadable
                    .iter()
                    .any(|u| u.local_id.as_deref().is_none_or(|l| l == id));
            let needed = attempt
                || match tasks.iter().find(|t| t.local_id == id) {
                    Some(v) => {
                        !v.state.is_some_and(TaskState::is_terminal)
                            // As long as `resubmit_check` allows a resubmission
                            // (P3): no clock of its own.
                            || (v.resubmittable == Some(true)
                                && ms_since(&v.updated_at).is_none_or(|ms| ms < LONG_CLOCK_MS))
                            || (v.delivery != crate::model::DeliveryState::Acked
                                && ms_since(&v.updated_at).is_none_or(|ms| ms < LONG_CLOCK_MS))
                    }
                    // No task yet: a send in progress, or one that died.
                    None => std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age < Duration::from_mins(10)),
                };
            if !needed {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }

    /// What no task can use any more: the secret of an attempt that is kept
    /// or over (a delete that failed once is tried again; the record says
    /// when it worked), the send rows of tasks that can still run again are
    /// kept (bounded by the long clock), and old attempt records of ended
    /// tasks go after 90 days, the outputs folder first.
    fn sweep_rows(&self, recs: &record::Records) {
        const KEEP_RECORDS_MS: u64 = 90 * 24 * 3600 * 1000;
        for r in &recs.list {
            let done = r.state.is_final() && r.teardown_done
                || matches!(
                    r.state,
                    AttemptState::Kept | AttemptState::KeptForInspection
                );
            // The secret goes whatever a read of it says (idempotent: a
            // missing one is fine); a record is pruned only after that
            // answered Ok (P1). Once it did, the record says so and the
            // store isn't asked again (P6).
            let mut secret_gone = !done || r.secret_gone;
            if !secret_gone {
                secret_gone = self.cfg.secrets.delete(&r.tunnel_id).is_ok();
                if secret_gone {
                    self.update(&r.tunnel_id, |x| {
                        x.secret_gone = true;
                        true
                    });
                } else {
                    batonly_core::elog!(
                        "batonly: mode3: attempt {}: its secret is still stored",
                        r.tunnel_id
                    );
                }
            }
            // Old and finished: measured from its end; a missing or
            // unreadable time keeps it (P2).
            let old = r.ended_at.as_deref().and_then(time_of).is_some_and(|t| {
                ms_of(SystemTime::now()).saturating_sub(ms_of(t)) > KEEP_RECORDS_MS
            });
            // The task must be ended or gone; a task that can't be read
            // keeps the record (P2).
            let task_over = match self.store().task(&r.local_id) {
                Ok(Some(v)) => v.state.is_some_and(TaskState::is_terminal),
                Ok(None) => true,
                Err(_) => false,
            };
            if r.state.is_final() && r.teardown_done && secret_gone && old && task_over {
                // What the record's folder held goes first (P8); the record
                // only when the folder is gone (F4), so a failure is retried.
                let folder_gone = outputs::outputs_dir(
                    &self.cfg.data_root.join("mode3").join("outputs"),
                    &r.tunnel_id,
                )
                .is_none_or(|d| match std::fs::remove_dir_all(&d) {
                    Ok(()) => true,
                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                });
                if folder_gone {
                    let _ =
                        self.store()
                            .delete_meta(&format!("{}{}", record::ATTEMPT, r.tunnel_id));
                }
            }
        }
        // The send rows are read before the tasks: a send that lands
        // between the two reads has its task in the second, so a row is
        // never taken for an orphan by a race (P3).
        let Ok(sends) = self.store().meta_prefixed(record::SENT) else {
            return;
        };
        let Ok(tasks) = self.store().tasks() else {
            return;
        };
        for (key, raw) in sends {
            let id = key.strip_prefix(record::SENT).unwrap_or_default();
            let attempt = recs
                .list
                .iter()
                .any(|r| r.local_id == id && (!r.state.is_final() || r.holds_slot()))
                || recs
                    .unreadable
                    .iter()
                    .any(|u| u.local_id.as_deref().is_none_or(|l| l == id));
            // A task that can be sent again (resubmittable, not resubmitted
            // yet) keeps its row for as long as `resubmit_check` allows it:
            // no clock of its own; one not confirmed delivered keeps it too.
            let needed = attempt
                || tasks.iter().find(|t| t.local_id == id).is_some_and(|v| {
                    !v.state.is_some_and(TaskState::is_terminal)
                        || (v.resubmittable == Some(true)
                            && ms_since(&v.updated_at).is_none_or(|ms| ms < LONG_CLOCK_MS))
                        || (v.delivery != crate::model::DeliveryState::Acked
                            && ms_since(&v.updated_at).is_none_or(|ms| ms < LONG_CLOCK_MS))
                });
            if !needed {
                let _ = self.store().delete_meta_if(&key, &raw);
            }
        }
    }

    /// Where the pair with `peer` stands (a peer that doesn't parse is
    /// unknown: nothing is torn down on it).
    async fn standing(&self, peer: &str) -> PairStanding {
        match peer.parse::<DeviceId>() {
            Ok(p) => {
                let Some(read) = &self.cfg.pair_reader else {
                    return self.cfg.mail.pair_standing(&p).await;
                };
                let disk = read(&p);
                // Not held on disk is enough: no wait on the worker (F1).
                if disk == PairStanding::NotHeld {
                    return disk;
                }
                // The worker knows what the disk doesn't (a flag whose
                // file write failed, a key not loaded): the stricter of
                // the two when it answers; no answer leaves the disk's (N3).
                stricter(disk, self.cfg.mail.pair_standing(&p).await)
            }
            Err(_) => PairStanding::Unknown,
        }
    }

    /// Writes the authorised keys again after a write failed, no oftener
    /// than `retry_after`.
    fn retry_keys(&mut self) {
        if !self.keys_dirty.load(Ordering::SeqCst)
            || self
                .keys_retry
                .is_some_and(|t| t.elapsed() < self.cfg.timers.retry_after)
        {
            return;
        }
        self.keys_retry = Some(tokio::time::Instant::now());
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        match write_keys_locked(self.cfg.ssh.as_ref(), &keys) {
            Ok(()) => {
                self.keys_dirty.store(false, Ordering::SeqCst);
                self.keys_failures = 0;
            }
            Err(e) => {
                batonly_core::elog!("batonly: mode3: writing the authorised keys again: {e}");
                self.keys_failures += 1;
                // One notice when it stays wrong: B can't attach to a
                // sandbox whose key isn't in the file (N2).
                if self.keys_failures == 3 {
                    let _ = self.events.send(Mode3Event::Notice {
                        kind: "mode3_keys_unwritable",
                        local_id: String::new(),
                    });
                }
            }
        }
    }

    fn write_keys(&self) {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = write_keys_locked(self.cfg.ssh.as_ref(), &keys) {
            batonly_core::elog!("batonly: mode3: writing the authorised keys: {e}");
            // Every failed write is retried, not only a removal's (F2).
            self.keys_dirty.store(true, Ordering::SeqCst);
        }
    }

    // ---------- one step ----------

    async fn step(&mut self) {
        let mut changed: HashSet<String> = HashSet::new();
        self.take_closes(&mut changed);
        self.take_requests(&mut changed).await;
        // A store that can't be read decides nothing: no sweep, no step.
        let Some(all) = self.records() else {
            return;
        };
        // The own-device pair, at every step and for every attempt that
        // has work left: not held is a withdrawal (mode3.md § 14.2).
        self.retry_keys();
        self.withdraw_unheld(&all.list).await;
        let Some(all) = self.records() else {
            return;
        };
        if self
            .last_sweep
            .is_none_or(|t| t.elapsed() >= self.cfg.timers.sweep)
        {
            self.sweep(&all).await;
        }
        // An unreadable record holds no slot, whether or not a sandbox name is
        // recorded in it.
        // A kept sandbox holds disk and memory: one slot each (H11).
        let mut running = all.list.iter().filter(|r| r.counts_as_sandbox()).count();
        for rec in all.list {
            // Read again: an earlier attempt's step may have changed it
            // (a kept sandbox handed over).
            let Ok(Some(rec)) = record::get(self.store(), &rec.peer, &rec.tunnel_id) else {
                continue;
            };
            self.drive(rec, &mut running, &mut changed).await;
        }
        // Forget in-memory parts of attempts that are over.
        let Some(all) = self.records() else {
            return;
        };
        let finals: HashSet<String> = all
            .list
            .iter()
            .filter(|r| r.state.is_final() && r.teardown_done)
            .map(|r| r.tunnel_id.clone())
            .collect();
        self.live.retain(|t, l| !finals.contains(t) || l.busy());
        self.update_awake_count();
        for l in &changed {
            self.emit(Mode3Event::TaskChanged(l.clone()));
        }
    }

    fn update_awake_count(&self) {
        let n = self
            .live
            .values()
            .filter(|l| l.awake.as_ref().is_some_and(AttemptAwake::held))
            .count();
        self.awake_held.store(n, Ordering::SeqCst);
    }

    /// B's `tunnel.close`s: noted on the attempt they name.
    fn take_closes(&mut self, changed: &mut HashSet<String>) {
        let Ok(rows) = record::closes(self.store()) else {
            return;
        };
        for record::Inbox { key, raw, row: c } in rows {
            let Ok(recs) = record::for_task(self.store(), &c.peer, &c.task_id) else {
                // Tried again on a later step.
                continue;
            };
            // B gave up on a task before A bound its request (F13): the
            // waiting request goes with it.
            if recs.is_empty() {
                let rk = record::inbox_key(record::INBOX_REQUEST, &c.peer, &c.task_id);
                let _ = self.store().delete_meta(&rk);
            }
            let target = recs.iter().rev().find(|r| match &c.tunnel_id {
                // Also an attempt already over: its `end_cause` is the
                // close's reason (ui-contract.md § 2.6.2).
                Some(t) => &r.tunnel_id == t,
                // Before an offer (B's start window).
                None => matches!(r.state, AttemptState::Requested | AttemptState::Preparing),
            });
            if let Some(r) = target {
                let at = rfc(c.at_ms);
                let reason = c.reason.as_str().to_owned();
                let pre_offer =
                    matches!(r.state, AttemptState::Requested | AttemptState::Preparing);
                let tunnel_id = r.tunnel_id.clone();
                changed.insert(r.local_id.clone());
                self.update(&tunnel_id, |r| {
                    // B's reason, unless A closed first with its own.
                    if !r.close_sent {
                        r.end_cause = Some(reason);
                    }
                    r.closed_by_b_at = Some(at);
                    // B gave up waiting: nothing of this attempt is wanted.
                    if r.state == AttemptState::Requested {
                        // Nothing was made, and B knows.
                        r.advance(AttemptState::Failed, now_ms());
                        r.teardown_done = true;
                        r.close_sent = true;
                        r.ended_at = Some(rfc(now_ms()));
                    } else if pre_offer {
                        r.advance(AttemptState::Ending, now_ms());
                        r.ended_at = Some(rfc(now_ms()));
                    }
                    true
                });
                if pre_offer
                    && let Some(l) = self.live.get_mut(&tunnel_id)
                    && let Some((_, j)) = l.job.take()
                {
                    j.abort();
                }
            }
            // Only if unchanged: a newer row (a repeated request) waits.
            let _ = self.store().delete_meta_if(&key, &raw);
        }
    }

    /// The refusal close of a request row (one request, one sandbox). The
    /// row stays when the close can't be queued: asked again at a later
    /// step with a pause between, up to [`MAX_OWED_TRIES`] times, then the
    /// row goes (N1, P3). Whether the row may go now.
    async fn refuse_request(
        &mut self,
        key: &str,
        raw: &str,
        peer: &DeviceId,
        task_id: &str,
    ) -> bool {
        if let Some((last, n)) = self.refuse_tries.get(key)
            && !may_try(*n, last.elapsed(), self.cfg.timers.retry_after)
        {
            return false;
        }
        match self
            .cfg
            .mail
            .close(peer, task_id, None, ACloseReason::TaskEnded)
            .await
        {
            Ok(()) => {
                self.refuse_tries.remove(key);
                true
            }
            Err(e) => {
                batonly_core::elog!("batonly: mode3: refusing a request: {e}");
                let n = self.refuse_tries.get(key).map_or(0, |(_, n)| *n);
                if n + 1 >= MAX_OWED_TRIES {
                    self.refuse_tries.remove(key);
                    let _ = self.store().delete_meta_if(key, raw);
                } else {
                    self.refuse_tries
                        .insert(key.to_owned(), (tokio::time::Instant::now(), n + 1));
                }
                false
            }
        }
    }

    /// B's `tunnel.request`s: a new attempt, the same offer again, or a
    /// refusal (mode3.md § 2.2: one sandbox per request).
    async fn take_requests(&mut self, changed: &mut HashSet<String>) {
        let Ok(rows) = record::requests(self.store()) else {
            return;
        };
        // A row that went another way (its pair no longer held, tidied,
        // taken by a new attempt) leaves no count of refusal tries (F4).
        self.refuse_tries
            .retain(|key, _| rows.iter().any(|r| &r.key == key));
        for record::Inbox {
            key,
            raw,
            row: mut q,
        } in rows
        {
            let Ok(peer) = q.peer.parse::<DeviceId>() else {
                let _ = self.store().delete_meta_if(&key, &raw);
                continue;
            };
            // The own-device pair, again, at the orchestrator: the row may
            // have waited, and the mark may have been withdrawn since.
            match self.cfg.mail.pair_standing(&peer).await {
                PairStanding::Held => {}
                // Not readable: the row waits (nothing is decided on it).
                PairStanding::Unknown => continue,
                PairStanding::NotHeld => {
                    batonly_core::elog!(
                        "batonly: mode3: dropped a request of {peer}: not an own-device pair"
                    );
                    self.refuse_tries.remove(&key);
                    let _ = self.store().delete_meta_if(&key, &raw);
                    continue;
                }
            }
            // A request that overtook its task's first event: bound now,
            // or kept waiting (Q3), then dropped.
            if q.local_id.is_empty() {
                let Ok(bound) = self.cfg.mail.bind(&peer, &q.task_id).await else {
                    // A read error keeps the row, whatever its age.
                    continue;
                };
                if let Some(l) = bound {
                    q.local_id = l;
                } else {
                    if now_ms().saturating_sub(q.at_ms)
                        > u64::try_from(UNBOUND_WAIT.as_millis()).unwrap_or(u64::MAX)
                    {
                        let _ = self.store().delete_meta_if(&key, &raw);
                    }
                    continue;
                }
            }
            // A store that can't tell what this task has must not make a
            // second sandbox: tried again on a later step.
            let Ok(recs) = record::for_task(self.store(), &q.peer, &q.task_id) else {
                continue;
            };
            let view = match self.store().task(&q.local_id) {
                Ok(v) => v,
                // Unreadable is not "gone": tried again on a later step (H3).
                Err(e) => {
                    batonly_core::elog!("batonly: mode3: reading a task for a request: {e}");
                    continue;
                }
            };
            let Some(owed) = self.cfg.mail.cancel_owed(&q.local_id).await else {
                continue;
            };
            let is_ended = ended(view.as_ref()) || owed;
            if let Some(live) = recs.iter().find(|r| r.state.is_live()) {
                // A repeat: the same offer again (same secret).
                if live.client_key == q.client_key {
                    self.send_offer(live).await;
                }
            } else if recs
                .iter()
                .any(|r| matches!(r.state, AttemptState::Requested | AttemptState::Preparing))
            {
                // Already being made.
            } else if is_ended || !recs.is_empty() {
                // For an ended task, or one that had its attempt: one
                // request, one sandbox. B is told.
                if !self.refuse_request(&key, &raw, &peer, &q.task_id).await {
                    continue;
                }
                self.emit(Mode3Event::Flush);
            } else {
                let Ok(tunnel) = batonly_core::envelope::new_envelope_id(Timestamp::now()) else {
                    continue;
                };
                let t = tunnel.as_str().to_owned();
                let rec = new_record(&t, &q);
                if record::put(self.store(), &rec).is_err() {
                    continue;
                }
                changed.insert(q.local_id.clone());
                self.emit(Mode3Event::Notice {
                    kind: "mode3_starting",
                    local_id: q.local_id.clone(),
                });
            }
            // Only if unchanged: a newer row (a repeated request) waits.
            let _ = self.store().delete_meta_if(&key, &raw);
        }
    }

    /// Re-seals the offer of a live attempt (a repeated request): the same
    /// tunnel, secret, host key and end.
    async fn send_offer(&self, r: &AttemptRecord) {
        if self.queue_offer(r).await {
            self.update(&r.tunnel_id, |x| {
                let was = x.offer_queued;
                x.offer_queued = true;
                !was
            });
        }
    }

    /// Queues the offer of `r`; whether it is in the outbox now.
    async fn queue_offer(&self, r: &AttemptRecord) -> bool {
        let (Some(host_key), Some(deadline), Ok(peer), Ok(tunnel_id)) = (
            r.host_key,
            r.deadline
                .as_deref()
                .and_then(|d| d.parse::<Timestamp>().ok()),
            r.peer.parse::<DeviceId>(),
            r.tunnel_id.parse::<Uuid7>(),
        ) else {
            return false;
        };
        let Ok(Some(secret)) = self.cfg.secrets.get(&r.tunnel_id) else {
            batonly_core::elog!(
                "batonly: mode3: attempt {}: its secret is gone",
                r.tunnel_id
            );
            return false;
        };
        let offer = TunnelOffer {
            task_id: r.task_id.clone(),
            tunnel_id,
            prev_tunnel_id: r.prev_tunnel_id.as_deref().and_then(|p| p.parse().ok()),
            stream_secret: secret,
            host_key,
            expires_at: deadline,
        };
        match self.cfg.mail.offer(&peer, &offer).await {
            Ok(()) => {
                self.emit(Mode3Event::Flush);
                true
            }
            Err(e) => {
                batonly_core::elog!(
                    "batonly: mode3: attempt {}: queuing the offer: {e}",
                    r.tunnel_id
                );
                false
            }
        }
    }

    // ---------- withdrawal ----------

    /// Every attempt of a peer whose pair is no longer held ends.
    async fn withdraw_unheld(&mut self, recs: &[AttemptRecord]) {
        let mut checked: HashMap<&str, PairStanding> = HashMap::new();
        let mut readd = false;
        let mut gone: Vec<String> = Vec::new();
        for r in recs {
            if r.state.is_final() && r.teardown_done {
                continue;
            }
            let standing = if let Some(s) = checked.get(r.peer.as_str()) {
                *s
            } else {
                let s = self.standing(&r.peer).await;
                checked.insert(r.peer.as_str(), s);
                s
            };
            let held = standing == PairStanding::Held;
            if standing == PairStanding::NotHeld {
                gone.push(r.peer.clone());
            }
            // A key a read lost track of comes back once the pair reads
            // held again (the file is written again by the next write).
            if held && r.state.is_live() {
                let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
                if keys.insert(r.tunnel_id.clone(), r.client_key).is_none() {
                    readd = true;
                }
            }
            if let Some(l) = self.live.get(&r.tunnel_id) {
                // Cleared only when the pair surely isn't held: an unreadable
                // standing leaves a healthy served connection alone.
                l.latch
                    .store(standing != PairStanding::NotHeld, Ordering::SeqCst);
            }
        }
        if readd {
            self.write_keys();
        }
        gone.sort();
        gone.dedup();
        for p in gone {
            self.withdraw(&p).await;
        }
    }

    /// Ends every attempt of `peer`: live ones go through their end, kept
    /// ones are destroyed, and nothing of the peer's is kept.
    async fn withdraw(&mut self, peer: &str) {
        let recs: Vec<AttemptRecord> = self
            .records()
            .map(|r| r.list.into_iter().filter(|r| r.peer == peer).collect())
            .unwrap_or_default();
        // Every connection of the peer stops first, before any step that
        // waits on the requester (F1, R4); a freeze that doesn't answer is
        // given up. The live attempts are found without the records too:
        // a store that can't be read still can't keep a connection up (N2).
        let mut ids: Vec<String> = recs.iter().map(|r| r.tunnel_id.clone()).collect();
        ids.extend(
            self.live
                .iter()
                .filter(|(_, l)| l.peer.as_deref() == Some(peer))
                .map(|(t, _)| t.clone()),
        );
        ids.sort();
        ids.dedup();
        for id in &ids {
            if let Some(l) = self.live.get(id) {
                l.latch.store(false, Ordering::SeqCst);
            }
        }
        for id in &ids {
            if let Some(t) = self.live.get(id).and_then(|l| l.tunnel.clone())
                && tokio::time::timeout(FREEZE_WAIT, t.freeze()).await.is_err()
            {
                batonly_core::elog!(
                    "batonly: mode3: attempt {id}: freezing its tunnel end timed out"
                );
            }
        }
        for r in recs {
            // An offer not pushed yet must not go out after this (F9)..
            if !r.state.is_final()
                && let Ok(p) = r.peer.parse::<DeviceId>()
            {
                self.cfg.mail.drop_unpushed_offers(&p, &r.task_id).await;
            }
            match r.state {
                AttemptState::Requested => {
                    // Nothing made: it goes, and B is told.
                    if let Some(l) = self.live.get_mut(&r.tunnel_id)
                        && let Some((_, j)) = l.job.take()
                    {
                        j.abort();
                    }
                    self.fail_attempt(&r, ADetail::BackendError, Some(EndCause::Withdrawn))
                        .await;
                }
                AttemptState::Preparing | AttemptState::Offered | AttemptState::Serving => {
                    self.end(&r.tunnel_id, EndCause::Withdrawn).await;
                }
                AttemptState::Kept | AttemptState::KeptForInspection => {
                    if !self.live.get(&r.tunnel_id).is_some_and(Live::busy) {
                        self.start_finish(&r, Finish::Destroyed);
                    }
                }
                // Already ending, say for the task's own end: B is still
                // told this ended for A's own reason, unless it was told or
                // B closed first (F3).
                AttemptState::Ending => {
                    // Marked as `end` marks a withdrawal (nothing set
                    // before is changed); B is told the reason it ends for.
                    // Written only when it sets something (no bump of the
                    // record's time otherwise, F-1).
                    let rec = self
                        .update(&r.tunnel_id, |x| {
                            if x.end_cause.is_some() {
                                return false;
                            }
                            x.end_cause = Some("task_ended".to_owned());
                            true
                        })
                        .unwrap_or(r);
                    if !rec.close_sent
                        && rec.closed_by_b_at.is_none()
                        && let Ok(tid) = rec.tunnel_id.parse::<Uuid7>()
                    {
                        self.send_close(&rec, Some(&tid), close_reason(&rec)).await;
                    }
                }
                AttemptState::Destroyed | AttemptState::Failed => {}
            }
        }
    }

    /// A close or an offer an earlier step could not queue (the worker did
    /// not answer in time) is tried again, no oftener than `retry_after` and
    /// at most [`MAX_OWED_TRIES`] times (N1).
    async fn retry_owed(&mut self, rec: &AttemptRecord) {
        let close = owes_close(rec, SystemTime::now());
        let offer = rec.state == AttemptState::Offered && !rec.offer_queued;
        // One count for the close and one for the offer (P7).
        let ck = format!("c:{}", rec.tunnel_id);
        let ok = format!("o:{}", rec.tunnel_id);
        if !close {
            self.owed_tries.remove(&ck);
        }
        if !offer {
            self.owed_tries.remove(&ok);
        }
        let wait = self.cfg.timers.retry_after;
        let due = |tries: &mut HashMap<String, (tokio::time::Instant, u32)>, k: &str| {
            let (last, n) = tries
                .get(k)
                .copied()
                .unwrap_or((tokio::time::Instant::now(), 0));
            let go = may_try(n, last.elapsed(), wait);
            if go {
                tries.insert(k.to_owned(), (tokio::time::Instant::now(), n + 1));
            }
            go
        };
        if close && due(&mut self.owed_tries, &ck) {
            let why = close_reason(rec);
            if rec.state == AttemptState::Failed {
                // It never had an offer: no tunnel in its close.
                self.send_close(rec, None, why).await;
            } else if let Ok(tid) = rec.tunnel_id.parse::<Uuid7>() {
                self.send_close(rec, Some(&tid), why).await;
            }
        }
        if offer && due(&mut self.owed_tries, &ok) {
            self.send_offer(rec).await;
        }
    }

    // ---------- driving one attempt ----------

    /// The next step of one attempt.
    async fn drive(
        &mut self,
        rec: AttemptRecord,
        running: &mut usize,
        changed: &mut HashSet<String>,
    ) {
        self.retry_owed(&rec).await;
        let busy = self.live.get(&rec.tunnel_id).is_some_and(Live::busy);
        // A store that can't be read decides nothing: the task is not
        // taken for ended or gone (H3).
        // Only the steps that decide from the task read it (F3): a teardown
        // and the end of a kept sandbox's keep don't wait on it.
        let recovery = rec.recovery();
        let needs_task = !matches!(recovery, Recovery::FinishTeardown | Recovery::Leave);
        let view = if needs_task {
            let Ok(v) = self.store().task(&rec.local_id) else {
                return;
            };
            v
        } else {
            None
        };
        match recovery {
            Recovery::FinishTeardown => {
                // Not in a tight loop while a destroy keeps failing (H1).
                // A teardown that already succeeded isn't run again while the
                // keys file is wrong: it is marked done once the file is
                // right (R4).
                if self.live.get(&rec.tunnel_id).is_some_and(|l| l.torn) {
                    if !self.keys_dirty.load(Ordering::SeqCst) {
                        let _ = record::update(self.store(), &rec.tunnel_id, |r| {
                            r.teardown_done = true;
                            r.secret_gone = true;
                            true
                        });
                    }
                    return;
                }
                let base = self.cfg.timers.retry_after;
                let due = self.live.get(&rec.tunnel_id).is_none_or(|l| {
                    l.last_teardown
                        .is_none_or(|t| t.elapsed() >= l.retry_wait.unwrap_or(base))
                });
                // The destroy is idempotent and backed off: a keys file that
                // can't be written doesn't stop it (N1).
                if !busy && due {
                    self.live
                        .entry(rec.tunnel_id.clone())
                        .or_default()
                        .last_teardown = Some(tokio::time::Instant::now());
                    self.start_teardown(&rec).await;
                }
            }
            Recovery::Requeue => {
                let max = usize::try_from(self.settings().max_sandboxes).unwrap_or(2);
                // A resubmission that takes a kept sandbox needs no new slot.
                // The kept record is found once here and handed on, so a fresh
                // sandbox is never made on the strength of a slot the reuse
                // was counted for (F5).
                let kept = view.as_ref().and_then(|v| {
                    record::sent(self.store(), &v.local_id)
                        .ok()
                        .flatten()
                        .and_then(|s| self.kept_for(v, &s))
                });
                let free = kept.is_some() || *running < max;
                if busy {
                    // A job of this attempt runs: its result decides.
                } else if !free {
                    // Every slot is taken: the wait is shown with who holds
                    // them, and it ends. Nothing kept is destroyed for it.
                    self.wait_for_slot(&rec, view.as_ref(), changed).await;
                } else {
                    // A slot is free: the attempt no longer waits for one.
                    let rec = if rec.slot_wait.is_some() {
                        changed.insert(rec.local_id.clone());
                        self.update(&rec.tunnel_id, |r| r.slot_wait.take().is_some())
                            .unwrap_or(rec)
                    } else {
                        rec
                    };
                    if self.relay.is_some() {
                        if kept.is_none() {
                            *running += 1;
                        }
                        changed.insert(rec.local_id.clone());
                        self.start_prepare(rec, view.as_ref(), false, kept).await;
                    } else if past(Some(&self.request_ends(&rec))) {
                        // The relay's stream endpoint never became known
                        // within the request's life: the same end as for a
                        // slot that never came.
                        changed.insert(rec.local_id.clone());
                        self.fail_attempt(&rec, ADetail::Deadline, None).await;
                    }
                }
            }
            Recovery::RedoPrepare => {
                if !busy {
                    changed.insert(rec.local_id.clone());
                    self.start_prepare(rec, view.as_ref(), true, None).await;
                }
            }
            Recovery::ResumeTunnel => {
                self.drive_live(rec, view.as_ref(), changed).await;
            }
            Recovery::RedoCopyOut => {
                if !busy {
                    changed.insert(rec.local_id.clone());
                    self.start_ending(&rec, view.as_ref()).await;
                }
            }
            Recovery::Leave => {
                if matches!(
                    rec.state,
                    AttemptState::Kept | AttemptState::KeptForInspection
                ) && !busy
                    && past(rec.keep_until.as_deref())
                {
                    changed.insert(rec.local_id.clone());
                    self.start_finish(&rec, Finish::Destroyed);
                }
            }
        }
    }

    /// [`request_ends`] with this host's [`HostTimers::slot_wait`].
    fn request_ends(&self, rec: &AttemptRecord) -> String {
        request_ends(rec, self.cfg.timers.slot_wait)
    }

    /// A requested attempt that has no slot (#761): its record says until
    /// when it waits and which sandboxes hold the slots (the task's view
    /// shows `waiting_for_slot` from it), the app is told once per
    /// attempt, and when the request's life is over
    /// ([`Self::request_ends`]) the attempt ends with `no_sandbox_slot`.
    /// A task that ended, was canceled or is gone stops waiting at once,
    /// as a withdrawal. A kept sandbox is never destroyed to make room.
    async fn wait_for_slot(
        &mut self,
        rec: &AttemptRecord,
        view: Option<&TaskView>,
        changed: &mut HashSet<String>,
    ) {
        // The task first, as `start_prepare` looks at it: no answer about
        // an owed cancel decides nothing.
        let Some(owed) = self.cfg.mail.cancel_owed(&rec.local_id).await else {
            return;
        };
        if ended(view) || owed {
            changed.insert(rec.local_id.clone());
            let own = view.is_some().then_some(EndCause::Withdrawn);
            self.fail_attempt(rec, ADetail::BackendError, own).await;
            return;
        }
        let until = rec
            .slot_wait
            .as_ref()
            .map_or_else(|| self.request_ends(rec), |w| w.until.clone());
        if past(Some(&until)) {
            changed.insert(rec.local_id.clone());
            self.fail_attempt(rec, ADetail::NoSandboxSlot, None).await;
            return;
        }
        let Some(all) = self.records() else {
            return;
        };
        let holders = slot_holders(&all.list, &rec.tunnel_id);
        let wait = record::SlotWait { until, holders };
        if rec.slot_wait.as_ref() == Some(&wait) && rec.slot_wait_told {
            return;
        }
        let first = !rec.slot_wait_told;
        let wrote = self.update(&rec.tunnel_id, |r| {
            r.slot_wait = Some(wait);
            r.slot_wait_told = true;
            true
        });
        if wrote.is_some() {
            changed.insert(rec.local_id.clone());
            if first {
                self.emit(Mode3Event::Notice {
                    kind: "mode3_waiting_for_slot",
                    local_id: rec.local_id.clone(),
                });
            }
        }
    }

    // ---------- prepare ----------

    #[allow(clippy::too_many_lines)] // one linear preparation
    async fn start_prepare(
        &mut self,
        rec: AttemptRecord,
        view: Option<&TaskView>,
        again: bool,
        kept: Option<AttemptRecord>,
    ) {
        let Some(view) = view.cloned() else {
            // The task is gone: nothing to make.
            self.fail_attempt(&rec, ADetail::BackendError, None).await;
            return;
        };
        let Ok(Some(sent)) = record::sent(self.store(), &view.local_id) else {
            // A holds no record of what the task asked for.
            self.fail_attempt(&rec, ADetail::BackendError, None).await;
            return;
        };
        // A task that ended or was canceled while the request waited gets no
        // sandbox.
        let Some(owed) = self.cfg.mail.cancel_owed(&view.local_id).await else {
            return;
        };
        if ended(Some(&view)) || owed {
            self.fail_attempt(&rec, ADetail::BackendError, Some(EndCause::Withdrawn))
                .await;
            return;
        }
        // The pair unreadable: nothing is failed on it, the step waits.
        if self.standing(&rec.peer).await == PairStanding::Unknown {
            return;
        }
        // Every sandbox A makes or resumes: the grant still allows Mode 3,
        // A's approval still holds for the image, and the pair is held (a
        // B that resubmitted by itself, a card changed since the send).
        match self.still_allowed(&rec, &view).await {
            // No answer: the step waits.
            None => return,
            Some(false) => {
                self.fail_attempt(&rec, ADetail::InputRefused, None).await;
                return;
            }
            Some(true) => {}
        }
        let mut rec = rec;
        if !again {
            // The kept sandbox of the attempt this one resubmits, if its
            // block is the same and it is still kept (mode3.md § 4.4).
            if let Some(kept) = kept {
                // One transaction for both records (H2): a failed write
                // makes nothing, and the attempt is tried again.
                match record::handover(
                    self.store(),
                    &rec.peer,
                    &kept.tunnel_id,
                    &rec.tunnel_id,
                    now_ms(),
                ) {
                    Ok(Some(r)) => {
                        rec = r;
                        self.emit(Mode3Event::TaskChanged(kept.local_id));
                    }
                    // Not there any more: this step ends, so the attempt is
                    // looked at again with its slot, never made fresh
                    // without one (P4).
                    Ok(None) => {
                        batonly_core::elog!(
                            "batonly: mode3: attempt {}: its kept sandbox is not there to take; looked at again",
                            rec.tunnel_id
                        );
                        return;
                    }
                    Err(e) => {
                        batonly_core::elog!("batonly: mode3: handing a kept sandbox over: {e}");
                        return;
                    }
                }
            }
            if !rec.reused {
                // A failed write of the new state stops here: nothing is
                // pulled or created for a record that doesn't say so (H2).
                let Some(r) = self.update(&rec.tunnel_id, |r| {
                    r.advance(AttemptState::Preparing, now_ms());
                    r.bytes_total = Some(sent.size_mib << 20);
                    true
                }) else {
                    return;
                };
                rec = r;
            }
        }
        let deadline = rec
            .deadline
            .as_deref()
            .and_then(time_of)
            .unwrap_or_else(|| {
                let wall = view.effective_caps().wall_clock_s.unwrap_or(24 * 3600);
                let inspect = if sent.keep_for_inspection {
                    self.cfg.timers.inspection_keep
                } else {
                    Duration::ZERO
                };
                // At most what the backend takes as a lifetime (H9).
                // The span is cut before it is added to now (H9).
                let span = (Duration::from_secs(
                    wall.saturating_add(sent.request.keep_s).saturating_add(600),
                ) + inspect)
                    .min(SandboxSpec::MAX_LIFETIME.saturating_sub(Duration::from_mins(1)));
                SystemTime::now() + span
            });
        let plan = Plan {
            tunnel_id: rec.tunnel_id.clone(),
            name: rec.sandbox.clone(),
            reuse: rec.reused,
            again,
            request: sent.request.clone(),
            size_mib: sent.size_mib,
            inputs: input_files(&self.cfg.data_root, &view.local_id),
            deadline,
            client_key: rec.client_key,
        };
        let cfg = Arc::clone(&self.cfg);
        let keys = Arc::clone(&self.keys);
        let dirty = Arc::clone(&self.keys_dirty);
        self.spawn_job(&rec.tunnel_id, async move {
            JobDone::Prepared(prepare(&cfg, &keys, &dirty, plan).await)
        });
    }

    /// Whether the pair is held and A's approval still holds for the
    /// card's image (the checks of a send, again, before a sandbox).
    async fn still_allowed(&self, rec: &AttemptRecord, view: &TaskView) -> Option<bool> {
        let Ok(peer) = rec.peer.parse::<DeviceId>() else {
            return Some(false);
        };
        // The image A holds approval for is the one the task will run (H7).
        let Ok(Some(sent)) = record::sent(self.store(), &view.local_id) else {
            return Some(false);
        };
        self.cfg
            .mail
            .allowed(&peer, &view.agent_name, sent.request.image.as_str())
            .await
    }

    /// Runs `work` as the attempt's job; its result comes back with a
    /// token, so only this job's result clears it.
    fn spawn_job(
        &mut self,
        tunnel_id: &str,
        work: impl std::future::Future<Output = JobDone> + Send + 'static,
    ) {
        self.next_job += 1;
        let token = self.next_job;
        let tx = self.tx.clone();
        let t = tunnel_id.to_owned();
        let job = tokio::spawn(async move {
            let done = work.await;
            let _ = tx.send(Msg::Job(t, token, done));
        });
        if let Some((_, old)) = self
            .live
            .entry(tunnel_id.to_owned())
            .or_default()
            .job
            .replace((token, job))
        {
            old.abort();
        }
    }

    /// The kept attempt `view` may reuse: its predecessor's latest attempt,
    /// kept, not past `keep_until`, with the same block.
    fn kept_for(&self, view: &TaskView, sent: &SentBlock) -> Option<AttemptRecord> {
        let prev_local = view.resubmit_of.as_deref()?;
        let prev = record::sent(self.store(), prev_local).ok().flatten()?;
        if prev.request != sent.request {
            return None;
        }
        // The same peer and agent: a kept sandbox is never handed to
        // another device's task (H8).
        let before = self.store().task(prev_local).ok().flatten()?;
        if before.agent_key != view.agent_key {
            return None;
        }
        record::for_local(self.store(), prev_local)
            .ok()?
            .into_iter()
            .rev()
            .find(|r| {
                view.agent_key.starts_with(&format!("{}/", r.peer))
                    && r.state == AttemptState::Kept
                    && !r.handed_over
                    && !past(r.keep_until.as_deref())
                    && !self.live.get(&r.tunnel_id).is_some_and(Live::busy)
            })
    }

    async fn prepared(&mut self, tunnel_id: &str, r: Result<Prepared, PrepFail>) {
        let Some(rec) = self.get(tunnel_id) else {
            return;
        };
        if rec.state != AttemptState::Preparing {
            // Ended meanwhile (B gave up): the ending cleans up.
            return;
        }
        let p = match r {
            Ok(p) => p,
            Err(f) => {
                self.fail_attempt(&rec, f.code, None).await;
                return;
            }
        };
        // Made once: a restart between the secret and the record finds it.
        let secret = match self.cfg.secrets.get(tunnel_id) {
            Ok(Some(s)) => Ok(s),
            Ok(None) => {
                // Noted first, so the sweep can find a secret whose record
                // went before it (`sweep_secrets`). A note that can't be
                // written makes no secret: the attempt fails as it does
                // when the secret can't be stored.
                match self
                    .store()
                    .set_meta(&format!("{}{tunnel_id}", record::SECRET_MADE), "1")
                {
                    Ok(()) => self.cfg.secrets.create(tunnel_id),
                    Err(e) => Err(batonly_core::crypto::KeyStoreError::Io(format!(
                        "noting the stream secret: {e}"
                    ))),
                }
            }
            Err(e) => Err(e),
        };
        if let Err(e) = secret {
            batonly_core::elog!("batonly: mode3: attempt {tunnel_id}: storing its secret: {e}");
            self.fail_attempt(&rec, ADetail::PersistFailed, None).await;
            return;
        }
        let deadline = Timestamp::from_unix_seconds(
            i64::try_from(ms_of(p.deadline) / 1000).unwrap_or(i64::MAX),
        );
        let Some(rec) = self.update(tunnel_id, |r| {
            r.host_key = Some(p.host_key);
            r.created_at = r.created_at.take().or(p.created_at);
            r.deadline = Some(deadline.to_string());
            r.offered_at = Some(rfc(now_ms()));
            r.advance(AttemptState::Offered, now_ms());
            r.bytes_done = r.bytes_total;
            r.run_from(now_ms());
            true
        }) else {
            return;
        };
        match self.start_tunnel(&rec, false).await {
            Ok(()) => {}
            // No answer for the gate: the offer goes out, and the tunnel end
            // is started by a later step (it waits for B to attach anyway).
            Err(e) if e == NO_ANSWER => {}
            Err(e) => {
                batonly_core::elog!(
                    "batonly: mode3: attempt {tunnel_id}: starting its tunnel end: {e}"
                );
                self.end(tunnel_id, EndCause::Failed(ADetail::BackendError))
                    .await;
                return;
            }
        }
        self.send_offer(&rec).await;
        self.emit(Mode3Event::TaskChanged(rec.local_id));
    }

    fn get(&self, tunnel_id: &str) -> Option<AttemptRecord> {
        let rec = record::all(self.store()).ok()?;
        rec.list.into_iter().find(|r| r.tunnel_id == tunnel_id)
    }

    /// The attempt can't go on (its sandbox couldn't be made, or may not
    /// be): `failed`, written first with its teardown not done, then torn
    /// down (the sandbox destroyed if one exists, the key and secret
    /// removed) and B told at once (`tunnel.close error <code>`, before any
    /// offer; or `task_ended` for a withdrawal).
    async fn fail_attempt(&mut self, rec: &AttemptRecord, code: ADetail, own: Option<EndCause>) {
        let tunnel_id = rec.tunnel_id.as_str();
        let withdrawn = own == Some(EndCause::Withdrawn);
        let Some(rec) = self.update(tunnel_id, |r| {
            r.advance(AttemptState::Failed, now_ms());
            r.slot_wait = None;
            r.error_code = Some(code.as_str().into());
            r.ended_at = Some(rfc(now_ms()));
            if r.end_cause.is_none() {
                r.end_cause = Some(if withdrawn { "task_ended" } else { "error" }.into());
            }
            r.stop_running(now_ms());
            true
        }) else {
            return;
        };
        self.send_close(
            &rec,
            None,
            if withdrawn {
                ACloseReason::TaskEnded
            } else {
                ACloseReason::Error(code)
            },
        )
        .await;
        self.emit(Mode3Event::TaskChanged(rec.local_id.clone()));
        self.start_teardown(&rec).await;
    }

    /// Queues A's `tunnel.close` once for the attempt.
    async fn send_close(&self, rec: &AttemptRecord, tunnel: Option<&Uuid7>, why: ACloseReason) {
        let Ok(peer) = rec.peer.parse::<DeviceId>() else {
            return;
        };
        let fresh = record::get(self.store(), &rec.peer, &rec.tunnel_id)
            .ok()
            .flatten()
            .unwrap_or_else(|| rec.clone());
        if fresh.close_sent {
            return;
        }
        match self.cfg.mail.close(&peer, &rec.task_id, tunnel, why).await {
            Ok(()) => {
                self.update(&rec.tunnel_id, |r| {
                    r.close_sent = true;
                    true
                });
                self.emit(Mode3Event::Flush);
            }
            Err(e) => batonly_core::elog!(
                "batonly: mode3: attempt {}: queuing its close: {e}",
                rec.tunnel_id
            ),
        }
    }

    /// The teardown of a final state: the sandbox destroyed (a missing one
    /// is fine), the key out of the authorised keys, the secret deleted,
    /// then `teardown_done`. Every step is idempotent.
    async fn start_teardown(&mut self, rec: &AttemptRecord) {
        let t = rec.tunnel_id.clone();
        self.remove_key(&t);
        if let Some(l) = self.live.get_mut(&t) {
            l.awake = None;
            l.tunnel = None;
        }
        // A close A never sent (a restart between the state and the close).
        if !rec.close_sent && rec.state == AttemptState::Failed {
            self.send_close(rec, None, close_reason(rec)).await;
        }
        let cfg = Arc::clone(&self.cfg);
        let name = rec.sandbox.clone();
        let handed_over = rec.handed_over;
        let secret_of = rec.tunnel_id.clone();
        self.spawn_job(&t, async move {
            let mut ok = true;
            if !handed_over
                && let Ok(n) = SandboxName::parse(&name)
                && let Err(e) = cfg.provider.destroy(&n).await
            {
                batonly_core::elog!("batonly: mode3: destroying {n}: {e}");
                ok = false;
            }
            if let Err(e) = cfg.secrets.delete(&secret_of) {
                batonly_core::elog!(
                    "batonly: mode3: attempt {secret_of}: deleting its secret: {e}"
                );
                ok = false;
            }
            JobDone::TornDown(ok)
        });
    }

    async fn start_tunnel(&mut self, rec: &AttemptRecord, restarted: bool) -> Result<(), String> {
        let relay = self.relay.clone().ok_or("no relay yet")?;
        let secret = self
            .cfg
            .secrets
            .get(&rec.tunnel_id)
            .map_err(|e| e.to_string())?
            .ok_or("the attempt's secret is gone")?;
        let peer: DeviceId = rec.peer.parse().map_err(|_| "bad peer".to_owned())?;
        let tunnel_id: Uuid7 = rec
            .tunnel_id
            .parse()
            .map_err(|_| "bad tunnel id".to_owned())?;
        let name = SandboxName::parse(&rec.sandbox).map_err(|e| e.to_string())?;
        let store = Arc::clone(&self.cfg.store);
        let t = rec.tunnel_id.clone();
        let deadline = rec
            .deadline
            .as_deref()
            .and_then(time_of)
            .map(|d| self.cfg.tunnel_limits.deadline_for(d));
        let latch = {
            let live = self.live.entry(rec.tunnel_id.clone()).or_default();
            live.latch.store(true, Ordering::SeqCst);
            live.peer = Some(rec.peer.clone());
            Arc::clone(&live.latch)
        };
        let Some(gates) = self.cfg.mail.attach_gate(&peer, latch).await else {
            return Err(NO_ANSWER.to_owned());
        };
        let live = self.live.entry(rec.tunnel_id.clone()).or_default();
        let cfg = TunnelConfig {
            relay_url: relay.relay_url,
            stream_url: relay.stream_url,
            key: self.cfg.key.clone(),
            peer,
            tunnel_id,
            stream_secret: secret,
            conn: rec.conn,
            restarted,
            persist: Arc::new(move |conn| {
                record::update(&store, &t, |r| {
                    r.conn = conn;
                    true
                })
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string()))
            }),
            deadline,
            wall_clock: TunnelConfig::system_clock(),
            allow_attach: gates.allow_attach,
            keep_serving: gates.keep_serving,
            keep_serving_late: gates.keep_serving_late,
            options: relay.options,
            timing: self.cfg.timing.clone(),
            limits: self.cfg.tunnel_limits.clone(),
        };
        let (end, mut events) =
            TunnelEnd::start(cfg, self.cfg.ssh.server(&name)).map_err(|e| e.to_string())?;
        let t = rec.tunnel_id.clone();
        batonly_core::elog!(
            "batonly: mode3: tunnel {t}: its end started (conn {}, restarted: {restarted})",
            rec.conn
        );
        // The attach is written down when it happens (R6), not when a step
        // happens to look while the connection is still up: a connection
        // shorter than a tick was served all the same, and a restart must
        // know of it.
        let (store, told, poke) = (
            Arc::clone(&self.cfg.store),
            self.events.clone(),
            self.tx.clone(),
        );
        tokio::spawn(async move {
            while let Some(e) = events.recv().await {
                batonly_core::elog!("batonly: mode3: tunnel {t}: {e:?}");
                if matches!(e, super::tunnel_end::TunnelEvent::Serving { .. }) {
                    match note_attach(&store, &t) {
                        Ok(Some(local_id)) => {
                            let _ = told.send(Mode3Event::TaskChanged(local_id));
                        }
                        Ok(None) => {}
                        Err(e) => {
                            batonly_core::elog!(
                                "batonly: mode3: attempt {t}: noting its attach: {e}"
                            );
                        }
                    }
                    let _ = poke.send(Msg::Poke);
                }
            }
        });
        live.tunnel = Some(Arc::new(end));
        Ok(())
    }

    // ---------- live ----------

    #[allow(clippy::too_many_lines)] // one pass over a live attempt's facts
    async fn drive_live(
        &mut self,
        rec: AttemptRecord,
        view: Option<&TaskView>,
        changed: &mut HashSet<String>,
    ) {
        let t = rec.tunnel_id.clone();
        if self.live.get(&t).is_none_or(|l| l.tunnel.is_none()) {
            if self.relay.is_none() {
                // The relay is unknown (not connected yet): the task's end
                // and B's close still end the attempt (H4).
                let b_closed = rec
                    .closed_by_b_at
                    .as_deref()
                    .and_then(time_of)
                    .is_some_and(|at| SystemTime::now() >= at + self.cfg.timers.close_wait);
                let past_deadline = rec.deadline.as_deref().is_some_and(|d| past(Some(d)));
                let unattached = rec.state == AttemptState::Offered
                    && rec
                        .offered_at
                        .as_deref()
                        .and_then(time_of)
                        .is_some_and(|at| SystemTime::now() >= at + self.cfg.timers.offer_ttl);
                if ended(view) {
                    self.end(&t, EndCause::TaskEnded).await;
                    changed.insert(rec.local_id);
                } else if past_deadline {
                    self.end(&t, EndCause::Failed(ADetail::Deadline)).await;
                    changed.insert(rec.local_id);
                } else if unattached {
                    self.end(&t, EndCause::Failed(ADetail::NoAttach)).await;
                    changed.insert(rec.local_id);
                } else if b_closed {
                    self.end(&t, EndCause::B(CloseReason::Error)).await;
                    changed.insert(rec.local_id);
                }
                return;
            }
            // A's app restarted: its state of `conn` is gone (§ 3.3). The
            // pair was checked first, at the start of this step.
            // Restarted only when the record shows an earlier attach: a
            // first start that waited for the requester's answer is a first
            // start, and must not reset a connection B hasn't made (F2).
            let restarted = rec.attached_at.is_some() || rec.conn > 0;
            if let Err(e) = self.start_tunnel(&rec, restarted).await {
                if e == NO_ANSWER {
                    return;
                }
                batonly_core::elog!("batonly: mode3: attempt {t}: restarting its tunnel end: {e}");
                self.end(&t, EndCause::Failed(ADetail::BackendError)).await;
                changed.insert(rec.local_id);
                return;
            }
        }
        let Some(tunnel) = self.live.get(&t).and_then(|l| l.tunnel.clone()) else {
            return;
        };
        let link = *tunnel.link_state().borrow();
        let attached = matches!(link, TunnelLink::Serving { .. });
        if rec.state == AttemptState::Offered && attached {
            self.update(&t, |r| {
                r.advance(AttemptState::Serving, now_ms());
                r.attached_at = Some(rfc(now_ms()));
                true
            });
            changed.insert(rec.local_id.clone());
        }
        // Keep-awake while a turn runs (§ 5).
        let working = view.is_some_and(|v| v.state == Some(TaskState::Working));
        self.keep_awake(&rec, working, changed).await;
        // The tunnel end's status.
        let status = tunnel.status().borrow().clone();
        let cause = match status {
            TunnelStatus::Open | TunnelStatus::Frozen | TunnelStatus::Closed => None,
            TunnelStatus::DeadlinePassed => Some(EndCause::Failed(ADetail::Deadline)),
            TunnelStatus::ChurnLimit { .. } => Some(EndCause::Failed(ADetail::ChurnLimit)),
            TunnelStatus::PersistFailed { .. } => Some(EndCause::Failed(ADetail::PersistFailed)),
            // The end says the gate said no once. A withdrawn end stays
            // withdrawn (it is never restarted: a restart would reset the
            // connection B holds); the pair is asked again, and only a pair
            // that reads not held ends the attempt for it. Held or
            // unreadable: no cause here, so the checks below still run: the
            // task's end, B's close, the offer's life, the sandbox lost
            // and the deadline end it (a withdrawn end serves no one again).
            TunnelStatus::Withdrawn if self.standing(&rec.peer).await != PairStanding::NotHeld => {
                None
            }
            TunnelStatus::Withdrawn => Some(EndCause::Withdrawn),
        };
        if let Some(c) = cause {
            self.end(&t, c).await;
            changed.insert(rec.local_id);
            return;
        }
        let is_ended = ended(view);
        let b_closed_long_ago = rec
            .closed_by_b_at
            .as_deref()
            .and_then(time_of)
            .is_some_and(|at| SystemTime::now() >= at + self.cfg.timers.close_wait);
        let unattached = rec.state == AttemptState::Offered
            && !attached
            && rec
                .offered_at
                .as_deref()
                .and_then(time_of)
                .is_some_and(|at| SystemTime::now() >= at + self.cfg.timers.offer_ttl);
        let cause = if is_ended {
            Some(EndCause::TaskEnded)
        } else if past(rec.deadline.as_deref()) {
            // The sandbox's hard end (the tunnel end's own deadline status
            // can't show once it is withdrawn).
            Some(EndCause::Failed(ADetail::Deadline))
        } else if b_closed_long_ago {
            // B's reason; one A doesn't act on as B's is an error.
            let r = match rec.end_cause.as_deref() {
                Some("start_timeout") => CloseReason::StartTimeout,
                Some("unreachable") => CloseReason::Unreachable,
                Some("task_ended") => CloseReason::TaskEnded,
                _ => CloseReason::Error,
            };
            Some(EndCause::B(r))
        } else if unattached {
            Some(EndCause::Failed(ADetail::NoAttach))
        } else if self.sandbox_lost(&rec).await {
            self.update(&t, |r| {
                r.sandbox_lost = true;
                true
            });
            Some(EndCause::Lost)
        } else {
            None
        };
        if let Some(c) = cause {
            self.end(&t, c).await;
            changed.insert(rec.local_id);
        }
    }

    /// Takes or drops the attempt's hold on the keep-awake assertion to
    /// match the task (`WORKING` and the attempt live). The assertion may
    /// block for a moment on some systems, so it is taken off the actor.
    async fn keep_awake(
        &mut self,
        rec: &AttemptRecord,
        working: bool,
        changed: &mut HashSet<String>,
    ) {
        let wanted = awake::wanted(working, rec.state);
        let ka = self.cfg.keep_awake.clone();
        let Some(live) = self.live.get_mut(&rec.tunnel_id) else {
            return;
        };
        let aw = live.awake.get_or_insert_with(|| AttemptAwake::new(ka));
        // Looked at again from time to time, so an assertion that died on
        // its own is noticed.
        let due = live
            .last_awake_check
            .is_none_or(|t| t.elapsed() >= self.cfg.timers.state_check);
        if wanted == aw.held() && !(wanted && (aw.lost() || due)) {
            return;
        }
        live.last_awake_check = Some(tokio::time::Instant::now());
        let Some(mut aw) = live.awake.take() else {
            return;
        };
        let joined = tokio::task::spawn_blocking(move || {
            let c = aw.set(wanted);
            (aw, c)
        })
        .await;
        let Ok((aw, change)) = joined else {
            return;
        };
        if let Some(live) = self.live.get_mut(&rec.tunnel_id) {
            live.awake = Some(aw);
        }
        if let Change::Lost(e) = change {
            batonly_core::elog!("batonly: mode3: keep-awake: {e}");
            if !self.awake_lost_told {
                self.awake_lost_told = true;
                self.emit(Mode3Event::Notice {
                    kind: "mode3_awake_lost",
                    local_id: rec.local_id.clone(),
                });
            }
        } else if matches!(change, Change::Held) {
            self.awake_lost_told = false;
        }
        changed.insert(rec.local_id.clone());
    }

    /// Whether a live attempt's sandbox crashed or was destroyed behind
    /// A's back (checked every [`HostTimers::state_check`]).
    async fn sandbox_lost(&mut self, rec: &AttemptRecord) -> bool {
        let Some(live) = self.live.get_mut(&rec.tunnel_id) else {
            return false;
        };
        if live
            .last_state_check
            .is_some_and(|t| t.elapsed() < self.cfg.timers.state_check)
        {
            return false;
        }
        live.last_state_check = Some(tokio::time::Instant::now());
        let Ok(name) = SandboxName::parse(&rec.sandbox) else {
            return true;
        };
        matches!(
            tokio::time::timeout(self.cfg.timers.call_timeout, self.cfg.provider.state(&name))
                .await,
            Ok(Ok(None | Some(SandboxState::Stopped)))
        )
    }

    /// Ends an attempt (any cause): `Ending`, with its `end_cause`, the
    /// keep-awake released, and, for an end of A's own, A's `tunnel.close`.
    async fn end(&mut self, tunnel_id: &str, cause: EndCause) {
        // An attempt ended while preparing: the job stops first, so it
        // can't put the key back after the end removed it (H6).
        if self
            .get(tunnel_id)
            .is_some_and(|r| r.state == AttemptState::Preparing)
            && let Some(l) = self.live.get_mut(tunnel_id)
            && let Some((_, j)) = l.job.take()
        {
            j.abort();
        }
        let mut moved = false;
        let Some(rec) = self.update(tunnel_id, |r| {
            moved = r.advance(AttemptState::Ending, now_ms());
            if !moved {
                return false;
            }
            // `end_cause` is a `tunnel.close` reason: B's (when its close
            // comes) or A's own; the task's end alone sets none.
            let own = match cause {
                EndCause::TaskEnded => None,
                EndCause::B(c) => Some(c.as_str()),
                EndCause::Lost => Some("sandbox_lost"),
                EndCause::Failed(_) => Some("error"),
                EndCause::Withdrawn => Some("task_ended"),
            };
            if let Some(c) = own {
                r.end_cause.get_or_insert_with(|| c.to_owned());
            }
            if let EndCause::Failed(d) = cause {
                r.error_code.get_or_insert_with(|| d.as_str().into());
            }
            r.ended_at = Some(rfc(now_ms()));
            true
        }) else {
            return;
        };
        if !moved {
            return;
        }
        // The hold is released on every end path, whatever comes next.
        if let Some(l) = self.live.get_mut(tunnel_id) {
            l.awake = None;
        }
        self.update_awake_count();
        // An end of A's own: tell B (§ 2.2). B's own ends, and the task's
        // end, B knows.
        let why = match cause {
            EndCause::Lost => Some(ACloseReason::SandboxLost),
            EndCause::Failed(d) => Some(ACloseReason::Error(d)),
            EndCause::Withdrawn => Some(ACloseReason::TaskEnded),
            EndCause::TaskEnded | EndCause::B(_) => None,
        };
        if let (Some(why), Ok(tid)) = (why, rec.tunnel_id.parse::<Uuid7>())
            && rec.closed_by_b_at.is_none()
        {
            self.send_close(&rec, Some(&tid), why).await;
        }
    }

    // ---------- ending ----------

    async fn start_ending(&mut self, rec: &AttemptRecord, view: Option<&TaskView>) {
        let t = rec.tunnel_id.clone();
        if let Some(l) = self.live.get_mut(&t) {
            l.awake = None;
        }
        if rec.copied || (rec.created_at.is_none() && !rec.reused) {
            // Nothing to copy (copied before a restart, or never made).
            let finish = self.finish_for(rec, view).await;
            self.start_finish(rec, finish);
            return;
        }
        let tunnel = self.live.get_mut(&t).and_then(|l| l.tunnel.take());
        let cfg = Arc::clone(&self.cfg);
        let partial = view.is_none_or(|v| v.state != Some(TaskState::Completed));
        let task = view.cloned();
        let lost = rec.sandbox_lost;
        let name = rec.sandbox.clone();
        let tunnel_id = rec.tunnel_id.clone();
        self.spawn_job(&t, async move {
            // § 8: refuse attaches and end every server process first.
            if let Some(tunnel) = &tunnel {
                tunnel.freeze().await;
            }
            let r = if lost {
                Err("sandbox lost".to_owned())
            } else {
                match copy(&cfg, &name, &tunnel_id, partial).await {
                    // Into the task's results folder, through the results
                    // save (the downloaded mark); the staging copy goes.
                    Ok(o) => Ok(save_outputs(&cfg, task, &tunnel_id, o).await),
                    Err(e) => Err(e),
                }
            };
            if let Some(tunnel) = tunnel
                && let Ok(tunnel) = Arc::try_unwrap(tunnel)
            {
                tunnel.close().await;
            }
            JobDone::Copied(r)
        });
    }

    async fn copied(&mut self, tunnel_id: &str, r: &Result<OutputsView, String>) {
        if let Err(e) = r {
            batonly_core::elog!("batonly: mode3: attempt {tunnel_id}: copy-out: {e}");
        }
        let Some(rec) = self.update(tunnel_id, |rec| {
            rec.copied = true;
            if let Ok(o) = r {
                rec.outputs = Some(o.clone());
            }
            true
        }) else {
            return;
        };
        // A task that can't be read is not taken for gone (H3): the step is
        // left to the next pass (the attempt is `Ending` and copied).
        let Ok(view) = self.store().task(&rec.local_id) else {
            return;
        };
        let finish = self.finish_for(&rec, view.as_ref()).await;
        self.start_finish(&rec, finish);
    }

    /// Keep or destroy (mode3.md § 4.4): kept for a resubmission when the
    /// task ended `FAILED` and resubmittable (A unreachable, B restarted)
    /// and `keep_s` > 0; kept 24 h when A asked to inspect a failure; else
    /// destroyed. A lost sandbox is never kept, nor one of a pair this
    /// device no longer holds.
    async fn finish_for(&self, rec: &AttemptRecord, view: Option<&TaskView>) -> Finish {
        let Some(v) = view else {
            return Finish::Destroyed;
        };
        // Unreadable is not a withdrawal: what was to be kept is kept.
        let held = self.standing(&rec.peer).await != PairStanding::NotHeld;
        let sent = record::sent(self.store(), &rec.local_id).ok().flatten();
        let failed = v.state == Some(TaskState::Failed);
        // Spec § 4.4: only an attempt that ended `FAILED` and resubmittable
        // is kept for a resubmission (B's `unreachable` alone says nothing:
        // the task may still have completed).
        let resubmittable = failed && v.resubmittable == Some(true);
        if rec.sandbox_lost || (rec.created_at.is_none() && !rec.reused) || !held {
            Finish::Destroyed
        } else if resubmittable && sent.as_ref().is_some_and(|s| s.request.keep_s > 0) {
            Finish::Kept
        } else if failed && sent.as_ref().is_some_and(|s| s.keep_for_inspection) {
            Finish::KeptForInspection
        } else {
            Finish::Destroyed
        }
    }

    fn start_finish(&mut self, rec: &AttemptRecord, finish: Finish) {
        let t = rec.tunnel_id.clone();
        self.remove_key(&t);
        if let Some(l) = self.live.get_mut(&t) {
            l.awake = None;
            l.tunnel = None;
        }
        let cfg = Arc::clone(&self.cfg);
        let name = rec.sandbox.clone();
        let made = rec.created_at.is_some() || rec.reused;
        self.spawn_job(&t, async move {
            let mut gone = true;
            let done = match SandboxName::parse(&name) {
                Ok(n) if made || finish == Finish::Destroyed => {
                    let paused = match finish {
                        Finish::Kept | Finish::KeptForInspection => cfg.provider.pause(&n).await,
                        Finish::Destroyed => Err(SandboxError::Invalid("destroy")),
                    };
                    match paused {
                        Ok(()) => finish,
                        Err(e) => {
                            if finish != Finish::Destroyed {
                                batonly_core::elog!(
                                    "batonly: mode3: pausing {n}: {e}; destroying it"
                                );
                            }
                            if let Err(e) = cfg.provider.destroy(&n).await {
                                batonly_core::elog!("batonly: mode3: destroying {n}: {e}");
                                // Not destroyed: the record says so (H1).
                                gone = false;
                            }
                            Finish::Destroyed
                        }
                    }
                }
                _ => Finish::Destroyed,
            };
            JobDone::Finished(done, gone)
        });
    }

    fn finished(&mut self, tunnel_id: &str, f: Finish, destroyed: bool) {
        let Some(cur) = self.get(tunnel_id) else {
            return;
        };
        // Whatever the sandbox's end, the secret goes with the attempt's
        // end; a failure to delete it keeps the record unfinished.
        let secret_gone = match self.cfg.secrets.delete(tunnel_id) {
            Ok(()) => true,
            Err(e) => {
                batonly_core::elog!(
                    "batonly: mode3: attempt {tunnel_id}: deleting its secret: {e}"
                );
                false
            }
        };
        let ks = record::sent(self.store(), &cur.local_id)
            .ok()
            .flatten()
            .map_or(0, |s| s.request.keep_s);
        let inspection = self.cfg.timers.inspection_keep;
        let Some(rec) = self.update(tunnel_id, |r| {
            r.secret_gone = secret_gone;
            r.stop_running(now_ms());
            match f {
                Finish::Kept => {
                    r.advance(AttemptState::Kept, now_ms());
                    r.keep_until = Some(rfc(now_ms() + ks * 1000));
                    r.teardown_done = true;
                }
                Finish::KeptForInspection => {
                    r.advance(AttemptState::KeptForInspection, now_ms());
                    r.keep_until = Some(rfc(
                        now_ms() + u64::try_from(inspection.as_millis()).unwrap_or(u64::MAX)
                    ));
                    r.teardown_done = true;
                }
                Finish::Destroyed => {
                    // The sandbox is gone (the job destroyed it): final,
                    // and the teardown is done unless the secret stays.
                    r.advance(AttemptState::Destroyed, now_ms());
                    r.keep_until = None;
                    r.teardown_done =
                        secret_gone && destroyed && !self.keys_dirty.load(Ordering::SeqCst);
                }
            }
            true
        }) else {
            return;
        };
        if !destroyed || !secret_gone {
            // Unfinished: the retry waits its backoff from now (H1).
            self.live
                .entry(tunnel_id.to_owned())
                .or_default()
                .last_teardown = Some(tokio::time::Instant::now());
        }
        let view = self.store().task(&rec.local_id).ok().flatten();
        if f == Finish::Kept
            && view.as_ref().is_some_and(|v| {
                v.reason.as_deref() == Some("sandbox_unavailable")
                    || rec.end_cause.as_deref() == Some("unreachable")
            })
        {
            self.emit(Mode3Event::Notice {
                kind: "mode3_interrupted",
                local_id: rec.local_id.clone(),
            });
            // A setting that can't be read now is not "off": the worker
            // is asked, and reads it again at each try. Only a setting
            // read as on is written to the record, which is what a later
            // start goes by (F3): an unreadable one is not taken for on
            // beyond this run.
            let on = Mode3Settings::load(self.store())
                .map(|s| s.resubmit_on_wake)
                .ok();
            if on.unwrap_or(true) && !rec.auto_resubmitted {
                if on == Some(true) {
                    self.update(tunnel_id, |r| {
                        r.auto_owed = true;
                        true
                    });
                }
                self.emit(Mode3Event::AutoResubmit(rec.local_id.clone()));
            }
        }
        // Inputs no attempt of the chain can still use go.
        self.sweep_inputs();
        self.emit(Mode3Event::TaskChanged(rec.local_id));
    }

    fn torn_down(&mut self, tunnel_id: &str, ok: bool) {
        let base = self.cfg.timers.retry_after;
        if let Some(l) = self.live.get_mut(tunnel_id) {
            // A failure doubles the wait before the next try (to 16 times
            // the first); a success starts it over.
            l.torn = ok;
            l.retry_wait = if ok {
                None
            } else {
                Some((l.retry_wait.unwrap_or(base) * 2).min(base * 16))
            };
            if !ok {
                l.last_teardown = Some(tokio::time::Instant::now());
            }
        }
        if ok {
            let dirty = self.keys_dirty.load(Ordering::SeqCst);
            // The job deleted the secret: the record says so at once.
            // Written without a new `updated_ms`: the sweep's own change
            // is not an event of the attempt (F8).
            let _ = record::update(self.store(), tunnel_id, |r| {
                let done = !dirty;
                if r.teardown_done == done && r.secret_gone {
                    return false;
                }
                r.secret_gone = true;
                r.teardown_done = r.teardown_done || done;
                true
            });
        }
    }

    async fn job_done(&mut self, tunnel_id: &str, token: u64, done: JobDone) {
        match self.live.get_mut(tunnel_id) {
            Some(l) if l.job.as_ref().is_some_and(|(t, _)| *t == token) => l.job = None,
            // A stale job's result (aborted and replaced): ignored.
            _ => return,
        }
        match done {
            JobDone::Prepared(r) => self.prepared(tunnel_id, r).await,
            JobDone::Copied(r) => self.copied(tunnel_id, &r).await,
            JobDone::Finished(f, ok) => self.finished(tunnel_id, f, ok),
            JobDone::TornDown(ok) => self.torn_down(tunnel_id, ok),
        }
    }

    fn remove_key(&self, tunnel_id: &str) {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if keys.remove(tunnel_id).is_some()
            && let Err(e) = write_keys_locked(self.cfg.ssh.as_ref(), &keys)
        {
            // The file still names the key (and every other attempt's key
            // stays in it: a failed write changes nothing): tried again
            // with a backoff, and the teardown isn't done until it works.
            batonly_core::elog!("batonly: mode3: removing an authorised key: {e}");
            self.keys_dirty.store(true, Ordering::SeqCst);
        }
    }

    // ---------- commands ----------

    fn latest(&self, local_id: &str) -> Option<AttemptRecord> {
        record::for_local(self.store(), local_id).ok()?.pop()
    }

    fn destroy_kept(&mut self, local_id: &str) -> Result<(), SandboxCommandError> {
        let rec = self
            .latest(local_id)
            .ok_or(SandboxCommandError::NoSandbox)?;
        match rec.state {
            AttemptState::Kept | AttemptState::KeptForInspection
                if !self.live.get(&rec.tunnel_id).is_some_and(Live::busy) =>
            {
                self.start_finish(&rec, Finish::Destroyed);
                Ok(())
            }
            s if s.is_final() => Err(SandboxCommandError::NoSandbox),
            _ => Err(SandboxCommandError::SandboxInUse),
        }
    }
}

/// When the request of `rec` stops waiting for its sandbox to be started,
/// RFC 3339: `life` ([`HostTimers::slot_wait`]) after B sent it. B's send
/// time counts only when it is not later than A's own arrival time: B's
/// clock can shorten the wait, never lengthen it. A record with no send
/// time counts from the arrival.
fn request_ends(rec: &AttemptRecord, life: Duration) -> String {
    let limit = u64::try_from(life.as_millis()).unwrap_or(u64::MAX);
    let arrived = time_of(&rec.requested_at).map_or_else(now_ms, ms_of);
    let from = rec.request_sent_ms.map_or(arrived, |s| s.min(arrived));
    rfc(from.saturating_add(limit))
}

/// The sandboxes that hold A's slots while the attempt `waiting` waits for
/// one, by their task's local ID: every attempt that counts as a sandbox
/// ([`AttemptRecord::counts_as_sandbox`]), `kept`, `kept_for_inspection`
/// or `in_use`. An attempt that failed before anything was made for it
/// (it gave up waiting, say) holds its slot only until its teardown is
/// noted and is no sandbox to name; one that failed once its preparation
/// had begun may still have a sandbox to destroy, and is listed.
fn slot_holders(all: &[AttemptRecord], waiting: &str) -> Vec<record::SlotHolder> {
    let nothing_made = |r: &AttemptRecord| {
        r.state == AttemptState::Failed
            && r.created_at.is_none()
            && r.bytes_total.is_none()
            && !r.reused
    };
    let mut holders: Vec<record::SlotHolder> = all
        .iter()
        .filter(|r| r.tunnel_id != waiting && r.counts_as_sandbox() && !nothing_made(r))
        .map(|r| {
            let state = match r.state {
                AttemptState::Kept => record::SlotHolder::KEPT,
                AttemptState::KeptForInspection => record::SlotHolder::KEPT_FOR_INSPECTION,
                _ => record::SlotHolder::IN_USE,
            };
            record::SlotHolder {
                local_id: r.local_id.clone(),
                state: state.to_owned(),
                keep_until: (state != record::SlotHolder::IN_USE)
                    .then(|| r.keep_until.clone())
                    .flatten(),
            }
        })
        .collect();
    holders.sort_by(|a, b| a.local_id.cmp(&b.local_id));
    holders
}

/// A new attempt's record for B's request.
fn new_record(tunnel_id: &str, q: &record::InboundRequest) -> AttemptRecord {
    AttemptRecord {
        tunnel_id: tunnel_id.to_owned(),
        prev_tunnel_id: None,
        local_id: q.local_id.clone(),
        task_id: q.task_id.clone(),
        peer: q.peer.clone(),
        sandbox: sandbox_name(tunnel_id),
        reused: false,
        state: AttemptState::Requested,
        conn: 0,
        client_key: q.client_key,
        host_key: None,
        secret_ref: record::secret_ref(tunnel_id),
        requested_at: rfc(q.at_ms),
        created_at: None,
        offered_at: None,
        attached_at: None,
        ended_at: None,
        keep_until: None,
        deadline: None,
        end_cause: None,
        closed_by_b_at: None,
        close_sent: false,
        offer_queued: false,
        error_code: None,
        error_params: Map::new(),
        bytes_done: None,
        bytes_total: None,
        sandbox_ms: 0,
        running_since_ms: None,
        outputs: None,
        sandbox_lost: false,
        handed_over: false,
        updated_ms: now_ms(),
        copied: false,
        teardown_done: false,
        wake_dismissed: false,
        auto_resubmitted: false,
        auto_owed: false,
        secret_gone: false,
        slot_wait: None,
        slot_wait_told: false,
        request_sent_ms: q.sent_ms,
    }
}

fn write_keys_locked(
    ssh: &dyn SandboxSsh,
    keys: &BTreeMap<String, Ed25519PublicKey>,
) -> Result<(), SandboxError> {
    let list: Vec<AuthorizedKey> = keys
        .iter()
        .map(|(t, k)| AuthorizedKey {
            key: *k,
            label: t
                .replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "")
                .to_lowercase(),
        })
        .collect();
    ssh.set_authorized_keys(&list)
}

/// What one preparation does.
struct Plan {
    tunnel_id: String,
    name: String,
    reuse: bool,
    again: bool,
    request: batonly_core::mode3::Mode3Request,
    size_mib: u64,
    inputs: Vec<(String, PathBuf)>,
    deadline: SystemTime,
    client_key: Ed25519PublicKey,
}

/// A's copies of the task's input files: the regular files directly in its
/// folder (no folders, no links), sorted.
fn input_files(data_root: &Path, local_id: &str) -> Vec<(String, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(data_root.join(INPUTS_DIR).join(local_id)) else {
        return Vec::new();
    };
    let mut v: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
        .collect();
    v.sort();
    v
}

/// § 4.4: the sandbox for one attempt, its key in, its host key out.
#[allow(clippy::too_many_lines)] // one linear preparation
async fn prepare(
    cfg: &HostConfig,
    keys: &Keys,
    dirty: &AtomicBool,
    plan: Plan,
) -> Result<Prepared, PrepFail> {
    let p = &cfg.provider;
    let log = |what: &str, e: &SandboxError| {
        batonly_core::elog!("batonly: mode3: attempt {}: {what}: {e}", plan.tunnel_id);
    };
    let Ok(name) = SandboxName::parse(&plan.name) else {
        return Err(PrepFail {
            code: ADetail::BackendError,
        });
    };
    let mut created_at = None;
    if plan.reuse {
        // The kept sandbox: resumed, every process of the old attempt
        // stopped (its key left with it, § 4.4). If that fails, the sandbox
        // (no attempt owns it any more) goes at once.
        let reused = async {
            match p.state(&name).await? {
                Some(SandboxState::Paused) => p.resume(&name).await?,
                Some(SandboxState::Running) => {}
                _ => return Err(SandboxError::Invalid("the kept sandbox is gone or stopped")),
            }
            p.stop_guest_processes(&name).await
        }
        .await;
        if let Err(e) = reused {
            log("reusing the kept sandbox", &e);
            let _ = p.destroy(&name).await;
            return Err(PrepFail {
                code: ADetail::BackendError,
            });
        }
    } else {
        if plan.again {
            // A preparation cut short: start clean.
            let _ = p.destroy(&name).await;
        }
        let limit =
            PullLimit::new(plan.size_mib, plan.request.resources.disk_mib).map_err(|e| {
                log("the pull limit", &e);
                PrepFail {
                    code: ADetail::ImageTooLarge,
                }
            })?;
        if let Err(e) = p.pull(&plan.request.image, limit).await {
            log("pull", &e);
            return Err(PrepFail {
                code: code_of(&e, ADetail::PullFailed),
            });
        }
        let lifetime = plan
            .deadline
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::from_secs(60))
            .min(SandboxSpec::MAX_LIFETIME);
        let spec = SandboxSpec {
            name: name.clone(),
            image: plan.request.image.clone(),
            resources: batonly_sandbox::Resources {
                vcpus: u8::try_from(plan.request.resources.vcpus.clamp(1, 8)).unwrap_or(1),
                memory_mib: u32::try_from(plan.request.resources.memory_mib.clamp(256, 16_384))
                    .unwrap_or(2048),
            },
            egress: plan.request.egress.clone(),
            max_lifetime: lifetime,
            // The approved disk (msb's `--root-disk`, whole GiB).
            disk_mib: Some(plan.request.resources.disk_mib),
        };
        if let Err(e) = p.create(&spec).await {
            log("create", &e);
            return Err(PrepFail {
                code: code_of(&e, ADetail::BackendError),
            });
        }
        created_at = Some(rfc(now_ms()));
        if let Err(code) = copy_in(p.as_ref(), &name, &plan.inputs).await {
            let _ = p.destroy(&name).await;
            return Err(PrepFail { code });
        }
    }
    let keyed: Result<(), bool> = {
        let mut k = keys.lock().unwrap_or_else(PoisonError::into_inner);
        // The attempt may have ended while this job ran (B gave up, a
        // withdrawal): its key is not put back after the end took it out
        // (H6). Looked at under the keys lock, which the end's removal
        // takes too. `Err(true)`: the sandbox goes too.
        let still = record::all(&cfg.store).is_ok_and(|a| {
            a.list
                .iter()
                .any(|r| r.tunnel_id == plan.tunnel_id && r.state == AttemptState::Preparing)
        });
        if still {
            k.insert(plan.tunnel_id.clone(), plan.client_key);
            match write_keys_locked(cfg.ssh.as_ref(), &k) {
                Ok(()) => Ok(()),
                Err(e) => {
                    log("writing the authorised keys", &e);
                    k.remove(&plan.tunnel_id);
                    // The real writer drops the instance's whole part on a
                    // failed write: every key of A's is gone from the file
                    // until it is written again (N2).
                    dirty.store(true, Ordering::SeqCst);
                    Err(true)
                }
            }
        } else {
            Err(false)
        }
    };
    if let Err(destroy) = keyed {
        if destroy {
            let _ = p.destroy(&name).await;
        }
        return Err(PrepFail {
            code: ADetail::BackendError,
        });
    }
    let host_key = match cfg.ssh.host_key(&name).await {
        Ok(k) => k,
        Err(e) => {
            log("host key", &e);
            {
                let mut k = keys.lock().unwrap_or_else(PoisonError::into_inner);
                k.remove(&plan.tunnel_id);
                if write_keys_locked(cfg.ssh.as_ref(), &k).is_err() {
                    // This attempt's key may still be listed: the retry
                    // writes the file again (R1).
                    dirty.store(true, Ordering::SeqCst);
                }
            }
            // Made or resumed for this attempt alone: it goes.
            let _ = p.destroy(&name).await;
            return Err(PrepFail {
                code: ADetail::BackendError,
            });
        }
    };
    Ok(Prepared {
        host_key,
        created_at,
        deadline: plan.deadline,
    })
}

/// A's input files into `in/` (owned by the guest user).
async fn copy_in(
    p: &dyn SandboxProvider,
    name: &SandboxName,
    inputs: &[(String, PathBuf)],
) -> Result<(), ADetail> {
    if inputs.is_empty() {
        return Ok(());
    }
    for (n, path) in inputs {
        let bytes = crate::localfs::read_regular(path, MAX_INPUT_BYTES)
            .map_err(|_| ADetail::InputRefused)?;
        if bytes.len() as u64 > MAX_INPUT_BYTES {
            return Err(ADetail::InputRefused);
        }
        let guest = format!("{GUEST_IN}/{n}");
        p.write_file(name, &guest, &bytes).await.map_err(|e| {
            if matches!(&e, SandboxError::Io(io) if io.raw_os_error() == Some(28)) {
                ADetail::DiskFull
            } else {
                ADetail::InputRefused
            }
        })?;
    }
    let chown = ExecRequest {
        argv: vec![
            "chown".into(),
            "-R".into(),
            format!(
                "{}:{}",
                batonly_sandbox::msb::GUEST_USER,
                batonly_sandbox::msb::GUEST_USER
            ),
            GUEST_IN.into(),
        ],
        user: Some("root".into()),
        timeout: Duration::from_secs(60),
    };
    match p.exec(name, &chown).await {
        Ok(o) if o.code == Some(0) => Ok(()),
        _ => Err(ADetail::InputRefused),
    }
}

/// § 8 after the freeze: every guest process stopped, then `out/` copied
/// into A's staging folder for the attempt.
async fn copy(
    cfg: &HostConfig,
    name: &str,
    tunnel_id: &str,
    partial: bool,
) -> Result<OutputsView, String> {
    let r = copy_inner(cfg, name, tunnel_id, partial).await;
    if r.is_err()
        && let Some(d) =
            outputs::outputs_dir(&cfg.data_root.join("mode3").join("outputs"), tunnel_id)
    {
        // What a copy that failed left is not outputs (H10).
        let _ = std::fs::remove_dir_all(d);
    }
    r
}

async fn copy_inner(
    cfg: &HostConfig,
    name: &str,
    tunnel_id: &str,
    partial: bool,
) -> Result<OutputsView, String> {
    let name = SandboxName::parse(name).map_err(|e| e.to_string())?;
    match cfg.provider.state(&name).await {
        Ok(Some(SandboxState::Running)) => {}
        Ok(Some(SandboxState::Paused)) => {
            cfg.provider
                .resume(&name)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(s) => return Err(format!("the sandbox isn't running ({s:?})")),
        Err(e) => return Err(e.to_string()),
    }
    cfg.provider
        .stop_guest_processes(&name)
        .await
        .map_err(|e| e.to_string())?;
    outputs::copy_out(
        cfg.provider.as_ref(),
        &name,
        &cfg.data_root.join("mode3").join("outputs"),
        tunnel_id,
        cfg.timers.copy,
        partial,
    )
    .await
    .map_err(|e| e.to_string())
}

/// The copied outputs into the task's results folder (when A's app has
/// one), then the staging copy removed.
async fn save_outputs(
    cfg: &HostConfig,
    task: Option<TaskView>,
    tunnel_id: &str,
    copied: OutputsView,
) -> OutputsView {
    let (Some(base), Some(task)) = (cfg.results_base.clone(), task) else {
        return copied;
    };
    let Some(staging) =
        outputs::outputs_dir(&cfg.data_root.join("mode3").join("outputs"), tunnel_id)
    else {
        return copied;
    };
    let files = copied.files.clone();
    let staging2 = staging.clone();
    let saved = tokio::task::spawn_blocking(move || {
        let r = crate::results::save_outputs(&task, &base, &staging2, &files, now_ms());
        if r.is_ok() {
            let _ = std::fs::remove_dir_all(&staging2);
        }
        r
    })
    .await;
    match saved {
        Ok(Ok((dir, files))) => OutputsView {
            files,
            dir: Some(dir.to_string_lossy().into_owned()),
            ..copied
        },
        Ok(Err(e)) => {
            batonly_core::elog!("batonly: mode3: saving outputs into the results folder: {e}");
            copied
        }
        Err(_) => copied,
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;

    fn rec(tunnel: &str, local: &str, state: &str) -> AttemptRecord {
        serde_json::from_value(serde_json::json!({
            "tunnel_id": tunnel, "local_id": local, "task_id": "t1", "peer": "p",
            "sandbox": "bt-0123456789", "state": state,
            "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
            "secret_ref": "m3ss-x", "requested_at": "2026-11-19T00:10:00Z",
            "keep_until": "2026-11-19T02:00:00Z"
        }))
        .unwrap()
    }

    /// The wait counts from when B sent the request; B's clock can only
    /// shorten it.
    #[test]
    fn the_requests_life_counts_from_bs_send_time_never_later_than_its_arrival() {
        let life = Duration::from_mins(55);
        let arrived = ms_of(time_of("2026-11-19T00:10:00Z").unwrap());
        let mut r = rec("w", "l0", "requested");
        // No send time (a row of an older build): from the arrival.
        assert_eq!(request_ends(&r, life), "2026-11-19T01:05:00Z");
        // Sent 8 minutes before it arrived: from the send time.
        r.request_sent_ms = Some(arrived - 8 * 60_000);
        assert_eq!(request_ends(&r, life), "2026-11-19T00:57:00Z");
        // A send time after the arrival (B's clock is ahead): the arrival.
        r.request_sent_ms = Some(arrived + 30 * 60_000);
        assert_eq!(request_ends(&r, life), "2026-11-19T01:05:00Z");
    }

    /// Who is named as holding a slot, and how.
    #[test]
    fn holders_are_named_by_state_and_a_waiter_that_gave_up_is_not_one() {
        let waiter = rec("w", "l0", "requested");
        let kept = rec("k", "l3", "kept");
        let look = rec("i", "l2", "kept_for_inspection");
        let serving = rec("s", "l1", "serving");
        // Gave up waiting: failed, teardown not noted yet, nothing made.
        let gave_up = rec("g", "l4", "failed");
        assert!(gave_up.counts_as_sandbox());
        // Failed once its preparation had begun: a destroy may be owed.
        let mut mid_prepare = rec("m", "l5", "failed");
        mid_prepare.bytes_total = Some(1 << 20);
        // Over and torn down: no slot.
        let mut done = rec("d", "l6", "failed");
        done.teardown_done = true;
        let all = [waiter, kept, look, serving, gave_up, mid_prepare, done];
        let got: Vec<(String, String, Option<String>)> = slot_holders(&all, "w")
            .into_iter()
            .map(|h| (h.local_id, h.state, h.keep_until))
            .collect();
        let until = Some("2026-11-19T02:00:00Z".to_owned());
        assert_eq!(
            got,
            [
                ("l1".to_owned(), "in_use".to_owned(), None),
                (
                    "l2".to_owned(),
                    "kept_for_inspection".to_owned(),
                    until.clone()
                ),
                ("l3".to_owned(), "kept".to_owned(), until),
                ("l5".to_owned(), "in_use".to_owned(), None),
            ]
        );
    }
}

#[cfg(test)]
mod owed_tests {
    use super::*;

    fn rec(state: &str, cause: Option<&str>) -> AttemptRecord {
        serde_json::from_value(serde_json::json!({
            "tunnel_id": "019a-1", "local_id": "l1", "task_id": "t1", "peer": "p",
            "sandbox": "bt-0123456789", "state": state, "end_cause": cause,
            "client_key": "U1TDw55SP0x13ArCbIsZAvRHsG878VBGHDp-nHErxX4",
            "secret_ref": "m3ss-x", "requested_at": "2026-11-19T00:00:00Z",
            "ended_at": "2026-11-19T00:10:00Z"
        }))
        .unwrap()
    }

    fn soon_after(r: &AttemptRecord, secs: u64) -> SystemTime {
        time_of(r.ended_at.as_deref().unwrap()).unwrap() + Duration::from_secs(secs)
    }

    #[test]
    fn a_close_is_owed_only_for_an_end_of_as_own_and_not_for_ever() {
        let r = rec("ending", Some("error"));
        assert!(owes_close(&r, soon_after(&r, 1)));
        // B closed first: nothing owed (also for a cause that alone would owe).
        let mut b = r.clone();
        b.closed_by_b_at = Some("2026-11-19T00:09:00Z".into());
        assert!(!owes_close(&b, soon_after(&b, 1)));
        // Sent already; B's own causes; the task's own end.
        let mut sent = r.clone();
        sent.close_sent = true;
        assert!(!owes_close(&sent, soon_after(&sent, 1)));
        for cause in [Some("unreachable"), Some("start_timeout"), None] {
            let o = rec("ending", cause);
            assert!(!owes_close(&o, soon_after(&o, 1)), "{cause:?}");
        }
        // A failed attempt owes it too (P4).
        let f = rec("failed", Some("task_ended"));
        assert!(owes_close(&f, soon_after(&f, 1)));
        // Not once the end is old (P2).
        assert!(!owes_close(&r, soon_after(&r, OWED_AGE.as_secs() + 1)));
        assert!(owes_close(&r, soon_after(&r, OWED_AGE.as_secs() - 1)));
        // States that run or are not ended owe nothing.
        for st in ["serving", "offered", "requested", "preparing"] {
            let o = rec(st, Some("error"));
            assert!(!owes_close(&o, soon_after(&o, 1)), "{st}");
        }
    }

    #[test]
    fn the_close_carries_the_cause_and_the_code_stored() {
        let mut r = rec("ending", Some("error"));
        r.error_code = Some("deadline".into());
        assert_eq!(close_reason(&r), ACloseReason::Error(ADetail::Deadline));
        r.error_code = None;
        assert_eq!(close_reason(&r), ACloseReason::Error(ADetail::BackendError));
        assert_eq!(
            close_reason(&rec("ending", Some("sandbox_lost"))),
            ACloseReason::SandboxLost
        );
        assert_eq!(
            close_reason(&rec("ending", Some("task_ended"))),
            ACloseReason::TaskEnded
        );
    }

    #[test]
    fn a_retry_waits_and_stops_at_the_bound() {
        let wait = Duration::from_millis(200);
        assert!(may_try(0, Duration::ZERO, wait), "the first goes at once");
        assert!(!may_try(1, Duration::from_millis(100), wait), "too soon");
        assert!(may_try(1, wait, wait));
        assert!(may_try(MAX_OWED_TRIES - 1, wait, wait));
        assert!(!may_try(MAX_OWED_TRIES, Duration::from_secs(3600), wait));
    }
}
