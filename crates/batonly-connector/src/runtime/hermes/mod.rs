//! The Hermes Agent [`RuntimeAdapter`] (#73), over Hermes's A2A v1.0
//! JSON-RPC listener on loopback (spike #2, Hermes `b5f15a6`).
//!
//! The adapter only drives a gateway running on a connector-owned home
//! ([`profile::HermesHome`]): [`HermesConfig::from_home`] takes the port and
//! the connector's token from that home's `.env`, and
//! [`HermesAdapter::readiness`] proves that the gateway on the port is that
//! home's (it must refuse a random token and accept the connector's).
//!
//! How each Hermes gap is handled:
//!
//! - **`SendMessage` always blocks** until the reply. [`HermesAdapter::submit`]
//!   uses `SendStreamingMessage`, whose first frame carries the task ID,
//!   and returns on it. The adapter keeps reading that stream in the
//!   background for the whole task: Hermes fails a task whose submitting
//!   stream disconnects (`FAILED "[client disconnected]"`, checked live),
//!   while the turn runs on. [`HermesAdapter::subscribe`] serves updates
//!   from the held stream, or reattaches with `SubscribeToTask` when there
//!   is none (after a connector restart). If the request was sent but no
//!   first frame came back, `submit` returns
//!   [`AdapterError::SubmitOutcomeUnknown`]: Hermes may be running it.
//! - **No progress events:** only `SUBMITTED`, `WORKING`, the final
//!   artifact and the final state. Nothing to add.
//! - **`CancelTask` does not stop the turn:** it marks the task `CANCELED`
//!   and drops the reply. The adapter then stops the turn itself through
//!   the gateway's session authority ([`control`], #204): the task's
//!   admission (its `request_id` is the A2A task ID) is cancelled with
//!   `prompt.cancel`, which interrupts that admission's turn and nothing
//!   else, and [`HermesAdapter::cancel`] reports `runtime_stopped: true`
//!   only once the admission is `terminal` ([`CancelSupport::Stops`]).
//!   The API server's `/v1/runs/{id}/stop` is not used: it stops only the
//!   API server's own runs (`_handle_stop_run`), and running the turns as
//!   `/v1/runs` instead would bypass the A2A plugin's per-peer identity,
//!   untrusted-input framing, outbound redaction and audit log. See
//!   `docs/mvp-decisions.md` (row on Hermes cancel, S3).
//! - **Readiness:** `/health` answers about 10 s before turns work, and a
//!   task sent then completes empty. [`HermesAdapter::readiness`] reports
//!   [`Readiness::WarmingUp`] until a probe turn (the connector's own
//!   token, a fresh context) has come back with a non-empty reply that is
//!   not Hermes's failed-turn or paused-conversation notice (below), once per
//!   gateway process (in Mode 2 the probe text carries the connector's
//!   probe secret, and the proxy answers it itself at no cost:
//!   [`HermesConfig::probe_text`]). A new process is told by its `gateway.pid` record
//!   (pid and start time) in the home, or, without one, by `/metrics`
//!   uptime going down; a clock step or host sleep that only moves the wall
//!   clock forward is not a restart, and neither is uptime going down
//!   while the supervisor's gate verifies the same gateway (pid and start
//!   time) as before: a wall-clock step back. `Ready { since }` is the process start
//!   for the core's own empty-`COMPLETED` check. An empty `COMPLETED` on a
//!   real task also sends the adapter back to probing. Each call also
//!   re-reads the home's `config.yaml` and checks it with
//!   [`crate::lockdown::SharedAgentTools::check`] against the live toolset
//!   list from the Agent Card; a refusal is [`Readiness::Unavailable`].
//!   `submit` runs the same check first, so a follow-up from A cannot reach
//!   a gateway that stopped passing it.
//! - **Shutdown:** a stopping gateway lets turns run for
//!   `HERMES_RESTART_DRAIN_TIMEOUT` (Hermes's default 0 waits forever; the
//!   connector's `.env` sets 30 s), then interrupts them. Spike #2 saw the
//!   task reported `CANCELED` nobody asked for; the live test sees
//!   `COMPLETED` with an empty reply; the plugin can also fail pending
//!   tasks `"[agent shutting down]"`. All three reach the core as
//!   [`RuntimeState::Canceled`], which it ends as `interrupted` (an empty
//!   `COMPLETED` only once the gateway is past its 60 s warm-up; before
//!   that it stays the warm-up race, `runtime_not_ready`). A2A tasks are
//!   lost on restart (`-32001`), but their **admissions** are durable
//!   (#214): a queued one runs in the next gateway process, a turn the
//!   drain timeout interrupted leaves its session `resume_pending` (the
//!   session's next turn is told about the interrupted work, and the
//!   connector cannot rule a next turn there out), and a turn lost in a crash is
//!   fenced `unknown`, pausing the conversation. So the `CANCELED` path
//!   ([`HermesAdapter::after_unrequested_cancel`]) and a lost task
//!   ([`HermesAdapter::follow_task`]) look the admission up
//!   (`Inner::lost_turn`): a queued or running one is stopped as cancel
//!   stops it (its reply would reach nobody), and the turn counts as not
//!   running only when its admission is settled and its context is not
//!   `resume_pending`, was dropped while still queued, or is fenced; with
//!   no admission, only when the gateway process recorded at submission
//!   has been replaced and the context is not `resume_pending`. Anything
//!   else is [`SessionRecovery::Unknown`] (`runtime_may_continue: true`).
//! - **Failed turns look completed:** when a turn fails (the model provider
//!   is not configured, or keeps failing after Hermes's retries), Hermes
//!   sends its apology as the reply and the A2A plugin reports the task
//!   `COMPLETED` with it. Nothing structured tells it apart, so the adapter
//!   recognises the fixed failed-turn notice Hermes puts last
//!   ([`wire::is_failed_turn_text`]) and reports
//!   [`RuntimeFailure::Error`] (`runtime_error`), and a probe that gets it
//!   does not count as ready (`last_probe_error` says why). Seen live in
//!   the Phase 1 exit gate (#39); the contract test pins the text.
//! - **A lost turn pauses its conversation:** a gateway that dies mid-turn
//!   (SIGKILL, a crash) fences that turn `unknown` on its next start and
//!   pauses the conversation (the A2A context): every later message is
//!   queued behind it, the first one answered `COMPLETED` with Hermes's
//!   "This conversation is paused: ..." notice and the rest with nothing,
//!   until the owner sends `/discard` or `/reset`, which a peer cannot (the
//!   A2A plugin neutralises slash commands). The adapter recognises the
//!   notice ([`wire::is_paused_text`]) and reports
//!   [`RuntimeFailure::Interrupted`], which the core ends as `interrupted`;
//!   a probe that gets it does not count as ready. The gateway's other
//!   notices about a message are mapped too ([`wire::GatewayNotice`]): a
//!   restarting or busy gateway's "saved and will be answered" (interrupted,
//!   `runtime_may_continue: true`: it runs later, unattended), a full
//!   queue (`runtime_rate_limited`), a dropped message (`runtime_error`)
//!   and a refused one (rejected). The adapter says
//!   [`RuntimeAdapter::lost_turn_blocks_context`], so after any
//!   interruption the core gives A's context a fresh runtime context: a
//!   resubmission and A's later tasks there start a new Hermes
//!   conversation, without the earlier turns. Seen live in the Phase 1 exit
//!   gate (#39 S7); the contract test pins the notice.
//! - **Anti-loop cap:** Hermes refuses the 6th message in one context
//!   (`A2A_MAX_PINGPONG_TURNS`, default 5, at most 20). The connector's
//!   gateway raises it to 20 ([`profile::GatewayEnv`]), and the adapter
//!   rotates to a fresh Hermes context when a context reaches
//!   [`HermesConfig::max_turns_per_context`], or once on an anti-loop
//!   refusal (whose count it could not know, e.g. after a connector
//!   restart). A follow-up continues the Hermes context its runtime task
//!   used. A rotated context starts without the earlier conversation.
//! - **Files:** Hermes only describes file parts to the model, never
//!   delivers them, and the shared agent has no tool that could fetch a
//!   link (no `web`), so a URL would only look delivered. UTF-8 text files
//!   go as text instead ([`super::files`]): inline in A's message when they
//!   fit, else in file turns of up to [`HermesConfig::file_text_per_message`]
//!   each, in the same Hermes context just before A's message (rotating to
//!   a fresh context first when the turn cap would not leave room for all
//!   of them). Anything else fails the task before Hermes sees it.
//! - **`@` in requester text:** Hermes gives `@` followed by a name a
//!   meaning of its own in inbound text. The adapter sends everything of
//!   A's (text, data parts, file names, media types and file text) with an
//!   invisible guard after such an `@`
//!   ([`crate::passthrough::neutralise_references`]), so it reaches Hermes
//!   as plain text, and takes the guard out of what comes back
//!   ([`crate::passthrough::restore_references`]).
//! - **Long blank runs in requester text** (audit HM-09): the adapter sends A's
//!   text, data parts and file text with each run of whitespace cut to
//!   [`crate::passthrough::HERMES_LINE_BREAKS_KEPT`] line breaks
//!   ([`crate::passthrough::bound_blank_runs`]).
//! - **Per-peer tokens:** each requester has its own token (Hermes names
//!   the peer to the model and in its audit log, and rate-limits per
//!   token). The connector's own token is used for probes and task queries.
//!   Push is never used: with tokens set Hermes refuses loopback callbacks.

pub mod control;
pub mod identity;
#[cfg(any(unix, windows))]
pub mod instances;

/// Tests: write an executable stub at `path` so that no writable
/// descriptor to the file it becomes can be open when it is run (`Text
/// file busy`, ETXTBSY: another test thread that forks while a writer is
/// open holds the descriptor until its child execs). The text goes to a
/// temporary file beside it, made executable, synced and closed; after a
/// short wait for any child forked meanwhile to exec, it is renamed into
/// place.
#[cfg(all(test, unix))]
pub(crate) fn write_test_executable(path: &std::path::Path, text: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("stub");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp).unwrap();
        f.write_all(text.as_bytes()).unwrap();
        f.set_permissions(std::fs::Permissions::from_mode(0o755))
            .unwrap();
        f.sync_all().unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::rename(&tmp, path).unwrap();
}
/// Tests: where a fake Hermes launcher goes so that the trust check
/// (#1342) finds its Python environment, as for a real install:
/// `<root>/hermes-env/bin/hermes` (`Scripts\hermes.cmd` on Windows) beside a
/// `pyvenv.cfg`. The folders are made; the launcher is not written.
#[cfg(test)]
pub(crate) fn test_launcher_path(root: &std::path::Path) -> std::path::PathBuf {
    let env = root.join("hermes-env");
    let (bin, name) = if cfg!(windows) {
        ("Scripts", "hermes.cmd")
    } else {
        ("bin", "hermes")
    };
    std::fs::create_dir_all(env.join(bin)).unwrap();
    std::fs::write(env.join("pyvenv.cfg"), "version_info = 3.12\n").unwrap();
    env.join(bin).join(name)
}

pub mod managed;
pub mod port;
pub mod profile;
#[cfg(any(unix, windows))]
pub mod supervisor;
pub mod version;
pub(crate) mod wire;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::a2a::Part;
use batonly_core::types::{DeviceId, Timestamp};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use self::control::{AdmissionStatus, GatewayControl, HermesControl};
use self::identity::{Gate, GateState, GatewayRefusal};
use self::profile::{HERMES_MAX_TURNS_CAP, HermesHome, PeerToken};
use self::wire::{RpcError, SseStream, TaskView, Wire};
use super::files;
use super::{
    AdapterCapabilities, AdapterError, CancelOutcome, CancelSupport, Readiness, RuntimeAdapter,
    RuntimeFailure, RuntimeHandle, RuntimeInfo, RuntimeProtocol, RuntimeState, RuntimeSubmission,
    RuntimeUpdate, SessionRecovery, TaskPresence,
};
use crate::clock::Clock;
use crate::ids::new_id;
use crate::passthrough;

/// The most inline text a message carries ([`HermesConfig`] default).
pub const DEFAULT_MAX_INLINE_TEXT_BYTES: usize = 160 * 1024;
/// File text per message ([`HermesConfig`] default).
pub const DEFAULT_FILE_TEXT_PER_MESSAGE: usize = 128 * 1024;
/// Inline file bytes ([`HermesConfig`] default).
pub const DEFAULT_INLINE_FILE_BYTES: usize = 16 * 1024;
/// How often a status is polled ([`HermesConfig`] default).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// What the Hermes adapter supports, from the two settings that vary:
/// one copy of the list for the shared adapter and for the copies' facts.
fn capabilities_with(max_inline_text_bytes: usize, poll_interval: Duration) -> AdapterCapabilities {
    AdapterCapabilities {
        protocol: RuntimeProtocol::A2aV1_0,
        streaming: true,
        // Hermes can push, but not to a loopback connector once
        // per-peer tokens are set; the adapter never uses it.
        push: false,
        // The stop needs the gateway's control channel (the Unix
        // socket or the Windows named pipe).
        cancel: if CONTROL_CHANNEL {
            CancelSupport::Stops
        } else {
            CancelSupport::StateOnly
        },
        file_parts: false,
        task_continuation: false,
        max_inline_text_bytes,
        keeps_tasks_across_restart: false,
        // Queued admissions run in the next gateway process, and a
        // drain-interrupted session's next turn is told about it (#214).
        may_resume_after_restart: true,
        poll_interval,
    }
}

/// Whether a copy's gateway adapter takes file turns on B's key in Mode 1
/// (`[files] mode1_file_turns`). It does not: a copy's adapter is built with
/// this value, and [`copy_facts`] advertises limits by it, so the front
/// never accepts a file the copy would refuse (B5H-01). A config that sets
/// `mode1_file_turns` with copies and no `[mode2]` is refused; with `[mode2]`
/// the copy is A-paid and takes file turns on the requester's key.
pub const COPY_MODE1_FILE_TURNS: bool = false;

/// What the copies' adapters and the shared front say of the runtime
/// (12c 6a2 B5h): the same facts the shared adapter gives, without a shared
/// gateway to ask. `mode2` is the connector's ([`HermesConfig::mode2`]: A
/// pays); file turns in Mode 1 are [`COPY_MODE1_FILE_TURNS`].
#[cfg(any(unix, windows))]
#[must_use]
pub fn copy_facts(
    version: &str,
    mode2: bool,
    since: Timestamp,
) -> instances::copy_adapter::CopyFacts {
    instances::copy_adapter::CopyFacts {
        info: RuntimeInfo {
            kind: "hermes".into(),
            version: version.to_owned(),
        },
        capabilities: capabilities_with(DEFAULT_MAX_INLINE_TEXT_BYTES, DEFAULT_POLL_INTERVAL),
        file_limits: Some(files::limits(
            mode2 || COPY_MODE1_FILE_TURNS,
            DEFAULT_FILE_TEXT_PER_MESSAGE,
            DEFAULT_INLINE_FILE_BYTES,
        )),
        since,
    }
}

/// How to reach and drive one shared Hermes agent. Built from its
/// [`HermesHome`] only, so the URL, the token and the checked profile all
/// belong to the same home. `Debug` leaves the token out.
#[derive(Clone)]
pub struct HermesConfig {
    home: HermesHome,
    base_url: String,
    /// The A2A port (`base_url`'s).
    port: u16,
    connector_token: String,
    /// Each requester's token.
    pub peers: HashMap<DeviceId, PeerToken>,
    /// Hermes version, for checkpoints.
    pub version: String,
    /// The adapter rotates contexts at this many messages; at most the
    /// gateway's `A2A_MAX_PINGPONG_TURNS` from the home's `.env`.
    pub max_turns_per_context: u32,
    /// The probe turn's text.
    pub probe_text: String,
    /// How long one probe may take (the first turn after a start took 20
    /// to 40 s in spike #2).
    pub probe_timeout: Duration,
    /// Least time between probes.
    pub probe_retry: Duration,
    /// The model endpoint is the Mode 2 proxy (for the probe hint).
    pub mode2: bool,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Timeout for one plain request (not a stream).
    pub request_timeout: Duration,
    /// A stream with no bytes for this long is dropped (Hermes sends a
    /// keepalive every 5 s).
    pub stream_idle_timeout: Duration,
    /// How often the core polls when no stream is open.
    pub poll_interval: Duration,
    /// Most inline text the core may send in one message. Hermes refuses
    /// request bodies over 1 MiB; JSON escaping can grow text up to six
    /// times.
    pub max_inline_text_bytes: usize,
    /// Most file text in one message to Hermes (A's message or a file
    /// turn), bytes; within Hermes's 1 MiB request body, and small enough
    /// that one message fits a 128k-token model.
    pub file_text_per_message: usize,
    /// Most bytes of a file, and of all files together, when files go
    /// inline only (Mode 1 without [`Self::mode1_file_turns`]).
    pub inline_file_bytes: usize,
    /// Send files too large for A's message in file turns also in Mode 1
    /// tasks, on B's key (`[files] mode1_file_turns`; off by default). Mode 2
    /// tasks always may.
    pub mode1_file_turns: bool,
    /// Most bytes the adapter reads from one response: a JSON answer, or
    /// everything one task's stream sends. Over it the task fails
    /// `runtime_response_too_large`.
    pub max_response_bytes: usize,
    /// How the adapter stops a turn ([`control`]): the gateway's session
    /// authority on the home ([`GatewayControl`]) unless a test swaps it.
    pub control: Arc<dyn HermesControl>,
    /// How long [`HermesAdapter::cancel`] waits for a turn to be seen
    /// stopped before it reports `runtime_may_continue: true`.
    pub stop_wait: Duration,
    /// How often it looks while it waits.
    pub stop_poll: Duration,
    /// This is a Mode 3 attempt's own gateway ([`Self::for_mode3_attempt`]):
    /// the supervisor's gate (with the port-owner proof of M3-09)
    /// stands in for the card's listener proof, and the attempt's home
    /// checks stand in for the lockdown and the probe turn, which a home
    /// with no `.env` listener name and a proxy profile that is off until
    /// the turn cannot take.
    pub attempt: bool,
}

impl std::fmt::Debug for HermesConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesConfig")
            .field("home", &self.home.root())
            .field("base_url", &self.base_url)
            .field("peers", &self.peers)
            .field("version", &self.version)
            .field("max_turns_per_context", &self.max_turns_per_context)
            .finish_non_exhaustive()
    }
}

impl HermesConfig {
    /// The config for `home`'s gateway: `http://127.0.0.1:<A2A_PORT>/`, the
    /// connector token and the turn cap from its `.env`, and defaults for
    /// the rest.
    ///
    /// # Errors
    ///
    /// [`AdapterError::Protocol`] if the home's `.env` lacks the port or
    /// the connector's token.
    pub fn from_home(home: &HermesHome) -> Result<Self, AdapterError> {
        let facts = home
            .gateway_facts()
            .map_err(|e| AdapterError::Protocol(e.to_string()))?;
        Ok(Self {
            home: home.clone(),
            base_url: format!("http://127.0.0.1:{}/", facts.port),
            port: facts.port,
            connector_token: facts.connector_token,
            peers: HashMap::new(),
            version: "unknown".into(),
            max_turns_per_context: facts.max_turns,
            probe_text: "Batonly connector readiness check. Reply with the single word: ready"
                .into(),
            probe_timeout: Duration::from_secs(120),
            probe_retry: Duration::from_secs(5),
            mode2: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            stream_idle_timeout: Duration::from_secs(30),
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_inline_text_bytes: DEFAULT_MAX_INLINE_TEXT_BYTES,
            file_text_per_message: DEFAULT_FILE_TEXT_PER_MESSAGE,
            inline_file_bytes: DEFAULT_INLINE_FILE_BYTES,
            mode1_file_turns: false,
            max_response_bytes: wire::MAX_RESPONSE_BYTES,
            control: Arc::new(GatewayControl::new(home.root())),
            stop_wait: Duration::from_secs(20),
            stop_poll: Duration::from_millis(500),
            attempt: false,
        })
    }

    /// The config for a Mode 3 attempt's own gateway: the connector built
    /// the home and chose the port and the token, so nothing is read from a
    /// `.env` (an attempt's holds no value). Requests go to the connector
    /// token only; `peers` maps the task's requester to it. The adapter
    /// sends only behind the supervisor's gate ([`HermesAdapter::set_gate`]).
    #[must_use]
    pub fn for_mode3_attempt(
        home: &HermesHome,
        port: u16,
        connector_token: String,
        max_turns: u32,
    ) -> Self {
        Self {
            home: home.clone(),
            base_url: format!("http://127.0.0.1:{port}/"),
            port,
            connector_token,
            peers: HashMap::new(),
            version: "unknown".into(),
            max_turns_per_context: max_turns,
            probe_text: String::new(),
            probe_timeout: Duration::from_secs(120),
            probe_retry: Duration::from_secs(5),
            mode2: true,
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            stream_idle_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_secs(2),
            max_inline_text_bytes: DEFAULT_MAX_INLINE_TEXT_BYTES,
            file_text_per_message: DEFAULT_FILE_TEXT_PER_MESSAGE,
            inline_file_bytes: DEFAULT_INLINE_FILE_BYTES,
            mode1_file_turns: false,
            max_response_bytes: wire::MAX_RESPONSE_BYTES,
            control: Arc::new(GatewayControl::new(home.root())),
            stop_wait: Duration::from_secs(20),
            stop_poll: Duration::from_millis(500),
            attempt: true,
        }
    }

    /// The gateway's URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The home.
    #[must_use]
    pub fn home(&self) -> &HermesHome {
        &self.home
    }
}

/// Whether this platform has a client for the gateway's control channel
/// ([`control`]): the Unix socket or the Windows named pipe (#438).
const CONTROL_CHANNEL: bool = cfg!(any(unix, windows));

/// Finished tasks whose last state the adapter keeps for late readers.
const KEEP_FINISHED: usize = 256;
/// Hermes forgets a context's turn count after an hour idle
/// (`TurnTracker._TTL`).
const CONTEXT_IDLE: Duration = Duration::from_secs(3600);
/// How long after a gateway start an empty `COMPLETED` counts as the
/// warm-up race rather than an interruption; the core's own window
/// (`runtime_not_ready_window_s`) is the same 60 s.
const WARM_UP_MS: i64 = 60_000;
/// `/metrics` uptime going down by more than this is a new process.
const UPTIME_SLACK_MS: i64 = 2_000;
/// Prefix of the session keys the adapter puts in its handles:
/// `hermes:<context>:<gateway identity>`.
const SESSION_PREFIX: &str = "hermes:";
/// The session key's identity part when no `gateway.pid` was readable.
const UNKNOWN_IDENTITY: &str = "unknown";
/// Room in Hermes's 1 MiB request body for one message's text as JSON;
/// the rest is the JSON-RPC envelope.
const MESSAGE_JSON_BUDGET: usize = wire::MAX_REQUEST_BYTES - 48 * 1024;
/// How long one file turn may take before the task fails.
const FILE_TURN_TIMEOUT: Duration = Duration::from_secs(600);

/// A failed probe's reason, with a hint when the Mode 2 proxy refused it
/// as an ordinary profile-token call (`task_ended`): Hermes did not pass
/// the probe secret through to the model request.
fn probe_error_hint(e: String) -> String {
    if e.contains("task_ended") {
        format!(
            "{e} (the Mode 2 proxy did not see the probe secret: probe secret not passed through by Hermes, unless the proxy logged \"idle profile-token body over limit\")"
        )
    } else {
        e
    }
}

/// A task whose submitting stream the adapter is still reading, or which
/// has ended. A task whose stream broke off is forgotten.
#[derive(Debug)]
struct Tracked {
    tx: watch::Sender<RuntimeUpdate>,
    view: TaskView,
}

#[derive(Debug)]
struct Ctx {
    current: String,
    turns: u32,
    last_used: tokio::time::Instant,
}

/// One gateway process, as far as the adapter can tell.
#[derive(Debug, Clone)]
struct Boot {
    /// Counts processes seen, so late probe results for an old one are
    /// ignored.
    generation: u64,
    /// Its start, unix ms (first `/metrics` reading).
    since_ms: i64,
    /// `<pid>-<start time>` from `gateway.pid`, if readable.
    identity: Option<String>,
    /// The gateway the supervisor's gate verified when this process was
    /// first seen (pid and start time), with a gate that names one.
    verified: Option<identity::GatewayIdentity>,
    /// The last `/metrics` uptime, ms.
    last_uptime_ms: i64,
    /// It refused a random token and accepted the connector's.
    token_proven: bool,
    /// A probe turn worked on it.
    ready: bool,
}

#[derive(Debug, Default)]
struct State {
    peers: HashMap<DeviceId, PeerToken>,
    tasks: HashMap<String, Tracked>,
    finished: VecDeque<String>,
    contexts: HashMap<String, Ctx>,
    boot: Option<Boot>,
    generations: u64,
    probe_running: bool,
    last_probe: Option<tokio::time::Instant>,
    last_probe_error: Option<String>,
    /// Hermes tasks whose turn a lost-task check could not stop (the
    /// gateway draining or down); a background retry owns each (#214).
    pending_stops: std::collections::HashSet<String>,
    /// The connector's own token, as the home's `.env` held it when the
    /// listener was last proven (#438).
    connector_token: Redacted,
    /// The listener name the card on the port last showed, and the boot
    /// generation it was shown in ([`Inner::port_proven`]).
    proven: Option<Proven>,
}

/// What the card on the port was last proven for ([`Inner::port_proven`]):
/// the listener name, and the gateway the gate verified (or, with no gate,
/// the adapter's boot generation).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Proven {
    name: String,
    gateway: Option<identity::GatewayIdentity>,
    generation: u64,
}

/// A token that `Debug` does not print.
#[derive(Clone, Default)]
struct Redacted(String);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl State {
    /// Keep a finished task's last state for late readers, up to
    /// [`KEEP_FINISHED`] of them.
    fn finish(&mut self, task_id: &str) {
        self.finished.push_back(task_id.to_owned());
        while self.finished.len() > KEEP_FINISHED {
            if let Some(old) = self.finished.pop_front() {
                self.tasks.remove(&old);
            }
        }
    }

    fn since_ms(&self) -> Option<i64> {
        self.boot.as_ref().map(|b| b.since_ms)
    }
}

struct Inner {
    cfg: HermesConfig,
    wire: Wire,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    /// The supervisor's verdict on the gateway serving the home (#438):
    /// asked before readiness sends anything. `None`: no supervisor (B runs
    /// the gateway, or a test).
    gate: Mutex<Option<Gate>>,
    /// Why the last readiness check would not use the process on the port
    /// (#438), for the app.
    refusal: Mutex<Option<identity::Coded>>,
    /// Set by [`RuntimeAdapter::stop`]: background work (the stop retries)
    /// ends. Dropping `Inner` ends it too.
    closed: watch::Sender<bool>,
}

/// The Hermes adapter. Clones share state.
#[derive(Clone)]
pub struct HermesAdapter {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for HermesAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesAdapter")
            .field("base_url", &self.inner.cfg.base_url)
            .finish_non_exhaustive()
    }
}

impl HermesAdapter {
    /// An adapter for `cfg`.
    ///
    /// # Errors
    ///
    /// [`AdapterError::Protocol`] if the turn cap is outside 1 to 20.
    pub fn new(cfg: HermesConfig, clock: Arc<dyn Clock>) -> Result<Self, AdapterError> {
        if cfg.max_turns_per_context == 0 || cfg.max_turns_per_context > HERMES_MAX_TURNS_CAP {
            return Err(AdapterError::Protocol(
                "max_turns_per_context must be 1 to 20".into(),
            ));
        }
        let wire = Wire::new(
            &cfg.base_url,
            cfg.connect_timeout,
            cfg.request_timeout,
            cfg.stream_idle_timeout,
            cfg.max_response_bytes,
        )?;
        let state = State {
            peers: cfg.peers.clone(),
            connector_token: Redacted(cfg.connector_token.clone()),
            ..State::default()
        };
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                wire,
                clock,
                state: Mutex::new(state),
                gate: Mutex::new(None),
                refusal: Mutex::new(None),
                closed: watch::Sender::new(false),
            }),
        })
    }

    /// [`control::drain_admissions`] on this adapter's home, through its
    /// control (so a cancel goes only to the gateway the gate verified).
    ///
    /// # Errors
    ///
    /// `stale_admission` at [`control::STALE_ADMISSION_BOUND`].
    pub async fn drain_admissions(&self) -> Result<usize, String> {
        control::drain_admissions(
            self.inner.cfg.control.as_ref(),
            control::STALE_ADMISSION_BOUND,
            Duration::from_millis(200),
        )
        .await
    }

    /// Ask `gate` before readiness sends anything to the gateway (#438):
    /// the supervisor's check that the gateway serving the home is the one
    /// it started ([`supervisor::GatewaySupervisor::gate`]). And run `check`
    /// on every new connection to the gateway's port before anything is
    /// written on it ([`supervisor::GatewaySupervisor::connection_check`],
    /// hermes-NEW-1). The two are set together and there is no other way
    /// to set either: an adapter that asks a gate always checks its
    /// connections too, and the check is in place before the gate can
    /// open.
    pub fn set_gate(&self, gate: Gate, check: identity::ConnCheck) {
        self.inner.wire.set_check(check);
        // The control channel's stop goes only to the verified gateway too.
        self.inner.cfg.control.set_gate(Arc::clone(&gate));
        *self
            .inner
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(gate);
    }

    /// Why the last readiness check would not use the process on the A2A
    /// port (`{code, params}`), if it would not.
    #[must_use]
    pub fn refusal(&self) -> Option<identity::Coded> {
        self.inner
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Add or replace a requester's token. The gateway must know it too
    /// (its `.env`, read at start).
    pub fn set_peer(&self, peer: DeviceId, token: PeerToken) {
        self.inner.lock().peers.insert(peer, token);
    }

    /// The Hermes context a runtime context currently maps to, if any
    /// message was sent in it.
    #[must_use]
    pub fn hermes_context(&self, runtime_context_id: &str) -> Option<String> {
        self.inner
            .lock()
            .contexts
            .get(runtime_context_id)
            .map(|c| c.current.clone())
    }

    /// The readiness probe's text (in Mode 2 it carries the connector's
    /// probe secret, which the proxy answers itself).
    #[must_use]
    pub fn probe_text(&self) -> &str {
        &self.inner.cfg.probe_text
    }

    /// A weak handle on the adapter's shared state, for tests that check
    /// nothing in the background keeps it alive.
    #[doc(hidden)]
    #[must_use]
    pub fn downgrade_for_test(&self) -> std::sync::Weak<impl Sized + use<>> {
        Arc::downgrade(&self.inner)
    }

    /// Why the last readiness probe failed, if it did; or that the
    /// gateway has not identified itself yet (#438).
    #[must_use]
    pub fn last_probe_error(&self) -> Option<String> {
        if self.inner.gate_state() == Some(GateState::Starting) {
            return Some(identity::NOT_IDENTIFIED.to_owned());
        }
        self.inner.lock().last_probe_error.clone()
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The connector's own token as the home's `.env` holds it now: the
    /// supervisor writes a new one before every gateway start, read again
    /// whenever the listener is proven ([`Self::port_proven`]).
    fn token(&self) -> String {
        self.lock().connector_token.0.clone()
    }

    /// Whether the process on the A2A port may be sent anything (#438):
    /// the supervisor's gate allows it, and the Agent Card on the port shows
    /// the listener name the home's `.env` holds now (checked once per name
    /// and gateway process, [`Self::prove_card`]). Every JSON-RPC call
    /// goes through it.
    async fn port_proven(&self) -> Result<(), AdapterError> {
        if self.cfg.attempt {
            // An attempt's gateway has no listener name in its home: what
            // proves the port is the supervisor's gate, which for an
            // attempt also holds the owner check of M3-09. No gate,
            // nothing is sent.
            if self.gate_view().is_none() {
                return Err(AdapterError::Unavailable(
                    "the attempt's gateway has no supervisor gate".into(),
                ));
            }
            return self.proof_key().map(|_| ());
        }
        let key = self.proof_key()?;
        if key.is_some() && self.lock().proven.as_ref() == key.as_ref() {
            return Ok(());
        }
        let card = self.wire.get_json(".well-known/agent-card.json").await?;
        self.prove_card(&card).map_err(AdapterError::Unavailable)
    }

    /// The card shows the home's current listener name, while the gate
    /// allows sending: remember it (for this name and gateway) and read the
    /// connector's current token; else record the refusal.
    fn prove_card(&self, card: &Value) -> Result<(), String> {
        let key = self.proof_key().map_err(|e| e.to_string())?;
        let shown = card["name"].as_str();
        let refuse = |r: GatewayRefusal| {
            let text = format!("{}: {r}", identity::NOT_VERIFIED);
            *self
                .refusal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r.coded());
            self.lock().proven = None;
            text
        };
        let unproven = || GatewayRefusal::ListenerUnproven {
            home: self.cfg.home.root().display().to_string(),
            port: self.cfg.port,
        };
        let Some(key) = key.filter(|k| shown == Some(k.name.as_str())) else {
            return Err(refuse(unproven()));
        };
        // The token first: a failure keeps the refusal's code.
        let token = match self.cfg.home.gateway_facts() {
            Ok(f) => f.connector_token,
            Err(e) => return Err(format!("{}: {e}", refuse(unproven()))),
        };
        *self
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let mut s = self.lock();
        s.connector_token = Redacted(token);
        s.proven = Some(key);
        Ok(())
    }

    /// One JSON-RPC call with `token`, to a proven port only.
    async fn checked_rpc(
        &self,
        token: &str,
        method: &str,
        params: &Value,
    ) -> Result<Value, RpcError> {
        self.port_proven().await.map_err(RpcError::Adapter)?;
        self.wire.rpc(token, method, params).await
    }

    /// One streamed JSON-RPC call with `token`, to a proven port only.
    async fn checked_stream(
        &self,
        token: &str,
        method: &str,
        params: &Value,
    ) -> Result<SseStream, RpcError> {
        self.port_proven().await.map_err(RpcError::Adapter)?;
        self.wire.stream(token, method, params).await
    }

    /// [`Self::checked_rpc`] with the connector's own token.
    async fn connector_rpc(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        self.port_proven().await.map_err(RpcError::Adapter)?;
        self.wire.rpc(&self.token(), method, params).await
    }

    /// [`Self::checked_stream`] with the connector's own token.
    async fn connector_stream(&self, method: &str, params: &Value) -> Result<SseStream, RpcError> {
        self.port_proven().await.map_err(RpcError::Adapter)?;
        self.wire.stream(&self.token(), method, params).await
    }

    /// The supervisor's gate now, if there is one.
    fn gate_state(&self) -> Option<GateState> {
        self.gate_view().map(|v| v.state)
    }

    /// The supervisor's (or watch's) gate now, with the gateway it verified.
    fn gate_view(&self) -> Option<identity::GateView> {
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        gate.map(|g| g())
    }

    /// The key a proof of the card holds for now: the home's listener name
    /// and the gate's verified gateway (or the boot generation without a
    /// gate). `None` when the gate does not allow sending.
    fn proof_key(&self) -> Result<Option<Proven>, AdapterError> {
        let view = self.gate_view();
        let gateway = match view {
            None => None,
            Some(v) => match v.state {
                GateState::Verified => v.identity,
                other => {
                    self.lock().proven = None;
                    return Err(AdapterError::Unavailable(match other {
                        GateState::Down => "the Hermes gateway is not running".into(),
                        GateState::Refused(r) => format!("{}: {r}", identity::NOT_VERIFIED),
                        _ => "the Hermes gateway is starting or restarting".into(),
                    }));
                }
            },
        };
        let generation = if gateway.is_some() {
            0
        } else {
            self.lock().generations
        };
        Ok(self.cfg.home.listener_name().map(|name| Proven {
            name,
            gateway,
            generation,
        }))
    }

    /// `GetTask`, as the core sees it.
    async fn get_task(&self, task_id: &str) -> Result<RuntimeUpdate, AdapterError> {
        let task = self
            .connector_rpc("GetTask", &json!({"id": task_id}))
            .await
            .map_err(RpcError::into_adapter)?;
        Ok(self.shown(&TaskView::from_task(&task)?))
    }

    /// What the core sees of `view` now ([`shown`]).
    fn shown(&self, view: &TaskView) -> RuntimeUpdate {
        let since = self.lock().since_ms();
        shown(view, since, self.clock.now().unix_millis())
    }

    /// Take over the Hermes context `prev` a follow-up's runtime task used,
    /// when the adapter has no record of `base` (it restarted).
    fn seed_context(&self, base: &str, prev: &str) {
        let ours = prev == base
            || prev
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with("-r"));
        if !ours {
            return;
        }
        let mut s = self.lock();
        s.contexts.entry(base.to_owned()).or_insert_with(|| Ctx {
            current: prev.to_owned(),
            turns: 0,
            last_used: tokio::time::Instant::now(),
        });
    }

    /// The Hermes context for the next `needed` messages in `base`,
    /// rotating when the cap would be passed.
    fn context_for(&self, base: &str, needed: u32) -> String {
        let now = tokio::time::Instant::now();
        let cap = self.cfg.max_turns_per_context;
        let mut s = self.lock();
        s.contexts
            .retain(|_, c| now.duration_since(c.last_used) < CONTEXT_IDLE);
        let c = s.contexts.entry(base.to_owned()).or_insert_with(|| Ctx {
            current: base.to_owned(),
            turns: 0,
            last_used: now,
        });
        if c.turns + needed > cap {
            c.current = rotated(base);
            c.turns = 0;
        }
        c.current.clone()
    }

    fn rotate(&self, base: &str) {
        let mut s = self.lock();
        if let Some(c) = s.contexts.get_mut(base) {
            c.current = rotated(base);
            c.turns = 0;
        }
    }

    fn count_turn(&self, base: &str, used: &str) {
        let mut s = self.lock();
        if let Some(c) = s.contexts.get_mut(base)
            && c.current == used
        {
            c.turns += 1;
            c.last_used = tokio::time::Instant::now();
        }
    }

    /// Record a frame of a held stream.
    fn apply_frame(&self, task_id: &str, frame: &Value) {
        let now = self.clock.now().unix_millis();
        let mut s = self.lock();
        let since = s.since_ms();
        let Some(t) = s.tasks.get_mut(task_id) else {
            return;
        };
        if t.view.apply_frame(frame).is_err() {
            return;
        }
        let empty = t.view.is_empty_completed();
        let fin = t.view.is_final();
        if fin {
            log_failed_turn(&t.view);
        }
        t.tx.send_replace(shown(&t.view, since, now));
        if fin {
            s.finish(task_id);
        }
        if empty && let Some(b) = s.boot.as_mut() {
            // Spike #2 §5: an empty COMPLETED means the gateway was not
            // ready after all. Probe again before the next task.
            b.ready = false;
        }
    }

    /// The held stream sent more than the adapter will hold: the task fails
    /// `runtime_response_too_large`.
    fn too_large(&self, task_id: &str) {
        let mut s = self.lock();
        if let Some(t) = s.tasks.get_mut(task_id)
            && !t.view.is_final()
        {
            t.view.state = RuntimeState::Failed(RuntimeFailure::ResponseTooLarge);
            t.tx.send_replace(RuntimeUpdate::state(RuntimeState::Failed(
                RuntimeFailure::ResponseTooLarge,
            )));
            s.finish(task_id);
        }
    }

    /// The held stream ended. If the task is not final, forget it: dropping
    /// its watch ends every subscriber, and the core falls back to
    /// [`RuntimeAdapter::status`], which asks Hermes (`GetTask`).
    fn stream_ended(&self, task_id: &str) {
        let mut s = self.lock();
        if s.tasks.get(task_id).is_some_and(|t| !t.view.is_final()) {
            s.tasks.remove(task_id);
        }
    }

    async fn read_held(self: Arc<Self>, mut sse: SseStream, task_id: String) {
        loop {
            match sse.next_frame().await {
                Ok(Some(frame)) => {
                    self.apply_frame(&task_id, &frame);
                    let fin = self
                        .lock()
                        .tasks
                        .get(&task_id)
                        .is_none_or(|t| t.view.is_final());
                    if fin {
                        return;
                    }
                }
                Err(AdapterError::ResponseTooLarge) => {
                    self.too_large(&task_id);
                    return;
                }
                Ok(None) | Err(_) => break,
            }
        }
        self.stream_ended(&task_id);
    }

    /// What one message to Hermes may hold.
    fn message_budget(&self) -> files::Budget {
        files::Budget {
            text: self.cfg.file_text_per_message,
            json: MESSAGE_JSON_BUDGET,
        }
    }

    /// Parts for A's message (A's parts, then the files as text or a note
    /// naming them), and the file turns to send before it. Every message
    /// of A's to a Hermes gateway (the shared home's, and any future Mode 3
    /// attempt's) must be built here: it adds the `@` guard and bounds
    /// the blank runs.
    fn parts(&self, sub: &RuntimeSubmission) -> Result<(Vec<Value>, Vec<String>), AdapterError> {
        let mut parts = Vec::with_capacity(sub.message.parts.len() + sub.files.len());
        let mut used = files::Budget { text: 0, json: 0 };
        for p in &sub.message.parts {
            // `@` and a name reach Hermes as plain text, and no run of
            // blank lines is long (module docs).
            let data = p
                .data
                .as_ref()
                .map(passthrough::hermes_data)
                .transpose()
                .map_err(|e| AdapterError::Protocol(e.to_string()))?;
            let p = Part {
                text: p
                    .text
                    .as_deref()
                    .map(|t| passthrough::hermes_text(t).into_owned()),
                data,
                ..p.clone()
            };
            let mut v =
                serde_json::to_value(&p).map_err(|e| AdapterError::Protocol(e.to_string()))?;
            if let Some(o) = v.as_object_mut() {
                o.remove("metadata");
            }
            let len = v.to_string().len();
            used = files::Budget {
                text: used.text + len,
                json: used.json + len,
            };
            parts.push(v);
        }
        let budget = self.message_budget();
        let total: usize = sub.files.iter().map(|f| f.bytes.len()).sum();
        let file_turns =
            sub.mode == batonly_core::types::Mode::APaysTokens || self.cfg.mode1_file_turns;
        if !file_turns && total > self.cfg.inline_file_bytes {
            // What the card says for Mode 1 without file turns.
            return Err(AdapterError::FileRefused(format!(
                "the files ({total} bytes) are over the {} bytes B takes inline, and B takes larger files only in Mode 2 tasks unless B turns on file turns for Mode 1",
                self.cfg.inline_file_bytes
            )));
        }
        // `true`: names, media types and file text get the same guard.
        let delivery = files::plan(&sub.files, budget.less(used), budget, file_turns, true)?;
        parts.extend(delivery.inline.into_iter().map(|t| json!({"text": t})));
        Ok((parts, delivery.turns))
    }

    /// Send the file turns in Hermes context `ctx`, one at a time, each to
    /// its end, checking before each that the task is still live
    /// ([`AdapterError::Stopped`]). `Ok(false)`: Hermes refused one as over
    /// its turn cap (it ran no turn).
    async fn send_file_turns(
        &self,
        token: &str,
        sub: &RuntimeSubmission,
        turns: &[String],
        base: &str,
        ctx: &str,
    ) -> Result<bool, AdapterError> {
        for (k, text) in turns.iter().enumerate() {
            if !sub.still_live.is_live() {
                return Err(AdapterError::Stopped);
            }
            let params = json!({"message": {
                "messageId": format!("{}-files-{}", sub.message.message_id, k + 1),
                "role": "ROLE_USER",
                "contextId": ctx,
                "parts": [{"text": text}],
            }});
            let part = k + 1;
            // Hermes has the message once the request went out: anything
            // short of its end leaves the file turn's fate unknown, and a
            // resend would add the file again.
            let unknown =
                |e: String| AdapterError::SubmitOutcomeUnknown(format!("file part {part}: {e}"));
            // The file turn's Hermes task, once its first frame names it, so
            // the watch below can stop it.
            let current: Mutex<Option<String>> = Mutex::new(None);
            let turn = async {
                let mut sse = match self
                    .checked_stream(token, "SendStreamingMessage", &params)
                    .await
                {
                    Ok(sse) => sse,
                    Err(RpcError::AfterSend(e)) => return Err(unknown(e.to_string())),
                    // Not taken: Unavailable, RateLimited, RequestTooLarge
                    // and the rest pass through as they are.
                    Err(e) => return Err(e.into_adapter()),
                };
                let mut view: Option<TaskView> = None;
                while let Some(frame) =
                    sse.next_frame().await.map_err(|e| unknown(e.to_string()))?
                {
                    if view.is_none() {
                        let (id, c) =
                            wire::frame_ids(&frame).map_err(|e| unknown(e.to_string()))?;
                        *current
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(id.clone());
                        view = Some(TaskView::empty(id, c));
                    }
                    if let Some(v) = view.as_mut() {
                        v.apply_frame(&frame).map_err(|e| unknown(e.to_string()))?;
                        if v.is_final() {
                            break;
                        }
                    }
                }
                view.ok_or_else(|| unknown("stream ended before any frame".into()))
            };
            // A cancel or cap while a file turn runs: stop that turn
            // instead of waiting for it. The select only notices; the stop
            // itself runs to its end outside it.
            let view = tokio::select! {
                v = tokio::time::timeout(FILE_TURN_TIMEOUT, turn) => v,
                id = self.file_turn_dead(sub, &current) => {
                    return Err(self.stop_file_turn(sub, &id, ctx, part).await);
                }
            }
            .map_err(|_| {
                unknown(format!(
                    "took longer than {} s",
                    FILE_TURN_TIMEOUT.as_secs()
                ))
            })??;
            self.count_turn(base, ctx);
            if view.is_anti_loop() {
                return Ok(false);
            }
            let ended = |why: String| AdapterError::Protocol(format!("file part {part}: {why}"));
            if let Some(n) = view.notice() {
                return Err(ended(format!(
                    "Hermes answered with a gateway notice ({n:?})"
                )));
            }
            if view.is_failed_turn() {
                return Err(ended("the model call failed".into()));
            }
            if !matches!(
                view.state,
                RuntimeState::Completed | RuntimeState::InputRequired
            ) {
                return Err(ended(format!("ended {:?}", view.state)));
            }
        }
        if !sub.still_live.is_live() {
            return Err(AdapterError::Stopped);
        }
        Ok(true)
    }

    /// Returns the Hermes task ID of the running file turn (in `current`,
    /// once its first frame named it) once `sub` stopped being live; never
    /// while it is live.
    async fn file_turn_dead(
        &self,
        sub: &RuntimeSubmission,
        current: &Mutex<Option<String>>,
    ) -> String {
        loop {
            tokio::time::sleep(self.cfg.stop_poll).await;
            if sub.still_live.is_live() {
                continue;
            }
            let id = current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(id) = id {
                return id;
            }
        }
    }

    /// Stop file turn `part` (Hermes task `id`) of a task that ended, and
    /// say how submit ends: [`AdapterError::Stopped`] (A's message was
    /// never sent, nothing runs), or [`AdapterError::SubmitOutcomeUnknown`]
    /// when the file turn could not be seen to stop and may still run.
    async fn stop_file_turn(
        &self,
        sub: &RuntimeSubmission,
        id: &str,
        ctx: &str,
        part: usize,
    ) -> AdapterError {
        let baseline = self.serving_instance().await;
        if self
            .stop_turn(id, ctx, baseline, true)
            .await
            .runtime_stopped
        {
            return AdapterError::Stopped;
        }
        batonly_core::elog!(
            "batonly-connector: warning: Hermes file turn {part} of task {} may still run",
            sub.task_id
        );
        AdapterError::SubmitOutcomeUnknown(format!("file part {part} may still run in Hermes"))
    }

    /// The instance ID of the gateway serving the home now, if it is
    /// `ready`.
    async fn serving_instance(&self) -> Option<String> {
        match self.cfg.control.gateway().await {
            Ok(g) if g.ready => Some(g.instance_id),
            _ => None,
        }
    }

    /// Stop the turn of the Hermes task `task_id` in Hermes context
    /// `context_id` (cancel, revocation, caps, wall clock, or the task
    /// ending while a file turn runs), through the gateway's session
    /// authority ([`control`]): find the task's admission (its
    /// `request_id` is the task ID), check it is in `context_id` (the
    /// connector-minted context of this requester's conversation), and
    /// `prompt.cancel` it, again every few seconds while it is queued or
    /// running. That interrupts only this admission's turn, or drops it if
    /// it is still queued; another requester's turn is never touched
    /// (different admission, different session).
    ///
    /// The turn counts as stopped only when the admission is settled
    /// ([`control::Admission::settled`]) **and** the gateway answering then
    /// is `baseline`, still `ready`. `baseline` is the gateway process the
    /// caller knows ran the task (it answered `CancelTask` for it), or else
    /// the one first seen holding the admission queued or running. A
    /// gateway that restarted, or is draining, may have settled the
    /// admission by interrupting it and marked the session `resume_pending`
    /// (`run_shutdown.py`), so its terminal row says nothing about this
    /// stop. Within [`HermesConfig::stop_wait`].
    ///
    /// `known`: Hermes knows the A2A task, so an admission is due; without
    /// it, a missing admission is not waited for. Anything else (an
    /// admission in another context, one handed on to another turn, one
    /// fenced `unknown`, the wait running out) is
    /// [`CancelOutcome::NOT_STOPPED`]; a refused or failed `prompt.cancel`
    /// is retried until the wait runs out.
    async fn stop_turn(
        &self,
        task_id: &str,
        context_id: &str,
        mut baseline: Option<String>,
        known: bool,
    ) -> CancelOutcome {
        let deadline = tokio::time::Instant::now() + self.cfg.stop_wait;
        let mut cancelled: Option<tokio::time::Instant> = None;
        let mut warned = false;
        loop {
            // Whether the admission was read after the latest cancel: the
            // deadline waits for that one read.
            let mut checked = true;
            match self.cfg.control.admission(task_id).await {
                Ok(Some(a)) if a.chat_id != context_id => {
                    batonly_core::elog!(
                        "batonly-connector: warning: Hermes task {task_id} runs in another context; not stopping it"
                    );
                    return CancelOutcome::NOT_STOPPED;
                }
                Ok(Some(a)) if a.settled() => {
                    let now = self.serving_instance().await;
                    return if baseline.is_some() && now == baseline {
                        CancelOutcome {
                            runtime_stopped: true,
                            runtime_may_continue: false,
                        }
                    } else {
                        CancelOutcome::NOT_STOPPED
                    };
                }
                Ok(Some(a)) if a.handed_on() => return CancelOutcome::NOT_STOPPED,
                Ok(Some(a)) => match a.status {
                    AdmissionStatus::Queued | AdmissionStatus::Started => {
                        if baseline.is_none() {
                            baseline = self.serving_instance().await;
                        }
                        if baseline.is_some()
                            && cancelled.is_none_or(|at| at.elapsed() >= RECANCEL_EVERY)
                        {
                            if let Err(e) = self
                                .cfg
                                .control
                                .cancel_admission(&a.session_id, &a.admission_id)
                                .await
                                && !warned
                            {
                                warned = true;
                                batonly_core::elog!(
                                    "batonly-connector: warning: Hermes did not take the stop for task {task_id}: {}",
                                    batonly_core::log::untrusted(&e)
                                );
                            }
                            cancelled = Some(tokio::time::Instant::now());
                            checked = false;
                        }
                    }
                    // `steering`: handed to the running claim, which may
                    // still requeue it; wait.
                    AdmissionStatus::Terminal => {}
                    AdmissionStatus::Unknown | AdmissionStatus::Other(_) => {
                        return CancelOutcome::NOT_STOPPED;
                    }
                },
                Ok(None) if !known => return CancelOutcome::NOT_STOPPED,
                Ok(None) | Err(_) => {}
            }
            if checked && tokio::time::Instant::now() >= deadline {
                return CancelOutcome::NOT_STOPPED;
            }
            tokio::time::sleep(self.cfg.stop_poll).await;
        }
    }

    /// What became of the turn of Hermes task `handle` once the A2A layer
    /// lost the task (`-32001` after a restart, `[client disconnected]`) or
    /// ended it `CANCELED` by itself (a graceful shutdown), from its durable
    /// admission (#214; `session_key` is the one recorded at submission):
    ///
    /// - `queued` or `started`: it runs, or will in this gateway process,
    ///   with nobody waiting for its reply. It is stopped the way cancel
    ///   stops a turn ([`Self::stop_turn`]), then read again: still
    ///   `queued` or `started` (the stop did not take) is
    ///   [`SessionRecovery::Unknown`]; settled goes on below, whoever
    ///   settled it (a draining gateway may have, before the stop could).
    /// - settled ([`control::Admission::settled`]): dropped while queued
    ///   (`cancelled`) is [`SessionRecovery::NotRunning`], as its text never
    ///   reached a turn. Any other outcome is `NotRunning` only if no
    ///   session of the task's context is `resume_pending`
    ///   ([`control::read_resume_pending`]): the session's next turn is
    ///   told about a drain-interrupted turn, and a next message there (one
    ///   queued, an answer to `INPUT_REQUIRED`) cannot be ruled out.
    /// - `unknown`: fenced after a crash. Nothing runs in that conversation
    ///   until B's operator discards the lost turn (the paused notice's
    ///   case, [`super::Interruption::ContextPaused`]), so `NotRunning`.
    /// - none: only a replaced gateway process (the identity in
    ///   `session_key`) with the context not `resume_pending` is
    ///   `NotRunning`; clocks, uptime and a missing record prove nothing.
    /// - handed on (`steering`, `steered`, replaced), in another context,
    ///   any other status, or a read that fails: `Unknown`.
    ///
    /// A `queued` or `started` admission the stop could not settle (the
    /// gateway draining or down for all of `stop_wait`, spike #2's
    /// `CANCELED` arriving as the drain starts) would run in the next
    /// process with nobody waiting: its stop is retried in the background
    /// ([`Self::retry_stop`]).
    async fn lost_turn(
        self: &Arc<Self>,
        handle: &RuntimeHandle,
        session_key: Option<&str>,
    ) -> SessionRecovery {
        let ctl = &self.cfg.control;
        let task_id = handle.task_id.as_str();
        let ctx = handle.context_id.as_str();
        let mut stopped = false;
        let admission = loop {
            let a = match ctl.admission(task_id).await {
                Ok(a) => a,
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: warning: cannot read the admission of Hermes task {task_id}: {}",
                        batonly_core::log::untrusted(&e)
                    );
                    return SessionRecovery::Unknown;
                }
            };
            match a {
                Some(a) if a.chat_id != ctx => {
                    batonly_core::elog!(
                        "batonly-connector: warning: Hermes task {task_id} runs in another context; it may still run"
                    );
                    return SessionRecovery::Unknown;
                }
                Some(a)
                    if !stopped
                        && matches!(
                            a.status,
                            AdmissionStatus::Queued | AdmissionStatus::Started
                        ) =>
                {
                    // The stop needs the gateway's control channel.
                    if !CONTROL_CHANNEL {
                        return SessionRecovery::Unknown;
                    }
                    // Seen to work or not, the admission as the stop left
                    // it decides: still queued or running is `Unknown`
                    // below; settled meanwhile (a draining gateway
                    // interrupting it, which `stop_turn` cannot count as
                    // its own stop) goes by the `resume_pending` mark.
                    let _ = self.stop_turn(task_id, ctx, None, true).await;
                    stopped = true;
                }
                a => break a,
            }
        };
        if admission
            .as_ref()
            .is_some_and(|a| (stopped && a.runs()) || a.steering())
        {
            self.stop_later(task_id, ctx);
        }
        let replaced = || {
            let then = session_key.and_then(parse_session_key);
            matches!((then, self.cfg.home.gateway_identity()), (Some(then), Some(now)) if now != then)
        };
        let checks_resume = match &admission {
            Some(a) if a.settled() => a.outcome.as_deref() != Some("cancelled"),
            Some(a) if a.status == AdmissionStatus::Unknown => return SessionRecovery::NotRunning,
            None if replaced() => true,
            // Handed on, another status, or no admission on the same process.
            Some(_) | None => return SessionRecovery::Unknown,
        };
        if !checks_resume {
            return SessionRecovery::NotRunning;
        }
        match ctl.resume_pending(ctx).await {
            Ok(false) => SessionRecovery::NotRunning,
            Ok(true) => SessionRecovery::Unknown,
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: warning: cannot tell whether Hermes will continue task {task_id}: {}",
                    batonly_core::log::untrusted(&e)
                );
                SessionRecovery::Unknown
            }
        }
    }

    /// Retry the stop of Hermes task `task_id` (in context `ctx`) in the
    /// background, unless a retry for it already runs.
    fn stop_later(self: &Arc<Self>, task_id: &str, ctx: &str) {
        // Without the control channel nothing can be stopped: no retry
        // reading `state.db` for an hour.
        if !CONTROL_CHANNEL || !self.lock().pending_stops.insert(task_id.to_owned()) {
            return;
        }
        batonly_core::elog!(
            "batonly-connector: warning: Hermes task {task_id} could not be stopped yet; retrying in the background"
        );
        tokio::spawn(Self::retry_stop(
            Arc::downgrade(self),
            self.closed.subscribe(),
            task_id.to_owned(),
            ctx.to_owned(),
        ));
    }

    /// Every `stop_wait`, for up to [`PENDING_STOP_FOR`]: while the task's
    /// admission is still `queued` or `started` (or `steering`, which the
    /// running claim may put back in the queue), stop it once a gateway is
    /// `ready` ([`Self::stop_turn`], which sees the new process as its
    /// baseline). Done once the admission is anything else (settled, handed
    /// on, fenced, gone, in another context). A was already told the turn
    /// may continue; this only keeps it from running on unattended. Not
    /// persisted: a connector restart forgets it (its reconciliation does
    /// not revisit a task that already ended).
    ///
    /// It holds the adapter only weakly, and strongly only during one
    /// attempt, so it never keeps the adapter's state (its HTTP client, its
    /// control, its task and context maps) alive after the connector let go
    /// of it (the gateway supervisor is `ManagedHermes`'s), and it ends at once
    /// on [`RuntimeAdapter::stop`] (`closed`), mid-attempt included.
    async fn retry_stop(
        inner: std::sync::Weak<Self>,
        mut closed: watch::Receiver<bool>,
        task_id: String,
        ctx: String,
    ) {
        let give_up = tokio::time::Instant::now() + PENDING_STOP_FOR;
        let wait = match inner.upgrade() {
            Some(i) => i.cfg.stop_wait,
            None => return,
        };
        let outcome = loop {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = closed.wait_for(|c| *c) => break "dropped: the connector is stopping",
            }
            let Some(me) = inner.upgrade() else {
                break "dropped: the adapter is gone";
            };
            let attempt = async {
                match me.cfg.control.admission(&task_id).await {
                    // `steering` may be requeued (`_requeue_transfer`).
                    Ok(Some(a)) if a.chat_id == ctx && (a.runs() || a.steering()) => {}
                    Ok(_) => return Some("settled"),
                    Err(_) => {}
                }
                if tokio::time::Instant::now() >= give_up {
                    return Some("not stopped; giving up");
                }
                if me.serving_instance().await.is_some() {
                    let _ = me.stop_turn(&task_id, &ctx, None, true).await;
                }
                None
            };
            let done = tokio::select! {
                d = attempt => d,
                _ = closed.wait_for(|c| *c) => Some("dropped: the connector is stopping"),
            };
            drop(me);
            if let Some(d) = done {
                break d;
            }
        };
        if let Some(me) = inner.upgrade() {
            me.lock().pending_stops.remove(&task_id);
        }
        batonly_core::elog!("batonly-connector: Hermes task {task_id}: background stop {outcome}");
    }

    async fn uptime_ms(&self) -> Result<i64, AdapterError> {
        let m = self.wire.get_json("metrics").await?;
        let up = m
            .get("uptime_seconds")
            .and_then(Value::as_f64)
            .filter(|u| u.is_finite() && *u >= 0.0)
            .ok_or_else(|| AdapterError::Protocol("Hermes /metrics has no uptime".into()))?;
        #[allow(clippy::cast_possible_truncation)] // seconds since start, far below i64
        Ok((up * 1000.0) as i64)
    }

    /// Note this `/metrics` reading; returns the current boot. `verified`
    /// is the gateway the supervisor's gate verified for this reading, if
    /// it names one.
    fn observe(
        &self,
        up_ms: i64,
        identity: Option<String>,
        verified: Option<identity::GatewayIdentity>,
    ) -> Boot {
        let now = self.clock.now().unix_millis();
        let mut s = self.lock();
        let new = match &s.boot {
            None => true,
            Some(b) => {
                let replaced = matches!((&b.identity, &identity), (Some(a), Some(c)) if a != c)
                    || matches!((&b.verified, &verified), (Some(a), Some(c)) if a != c);
                // Uptime going down is a new process too, record or not (a
                // stale `gateway.pid` must not hide a restart), unless the
                // supervisor verified the same gateway, pid and start time,
                // both times: then only Hermes's wall clock was stepped back
                // (`uptime_seconds` is wall-clock time), and the process
                // stays ready. A new process is a new verified gateway: the
                // supervisor binds every process it starts by its own pid
                // and start time before the gate opens for it.
                // `follow_task` uses only the identity (and only with no
                // admission), never uptime.
                let same_verified =
                    matches!((&b.verified, &verified), (Some(a), Some(c)) if a == c);
                replaced || (!same_verified && up_ms + UPTIME_SLACK_MS < b.last_uptime_ms)
            }
        };
        if new {
            s.generations += 1;
            s.boot = Some(Boot {
                generation: s.generations,
                since_ms: now - up_ms,
                identity,
                verified,
                last_uptime_ms: up_ms,
                token_proven: false,
                ready: false,
            });
            s.last_probe = None;
            // An old process's failed probe says nothing about this one
            // (B may have fixed the key and restarted it).
            s.last_probe_error = None;
        } else if let Some(b) = s.boot.as_mut() {
            b.last_uptime_ms = up_ms;
            if b.identity.is_none() {
                b.identity = identity;
            }
        }
        s.boot.clone().unwrap_or_else(|| unreachable!("set above"))
    }

    /// The live toolset names from the Agent Card's `toolset.<name>` skills,
    /// after checking the card is the launch profile's (it streams).
    async fn card_toolsets(&self) -> Result<Vec<String>, String> {
        let card = self
            .wire
            .get_json(".well-known/agent-card.json")
            .await
            .map_err(|e| e.to_string())?;
        // The process on the port must show the listener name the home's
        // owner-only `.env` holds for this start before anything is sent to
        // it (#438), checked again on every readiness pass.
        self.prove_card(&card)?;
        if card["capabilities"]["streaming"] != Value::Bool(true) {
            return Err(
                "the Agent Card says streaming: false, so this is a forwarded route; serve the shared agent from its own Hermes home".into(),
            );
        }
        Ok(card["skills"]
            .as_array()
            .map(|skills| {
                skills
                    .iter()
                    .filter_map(|s| s["id"].as_str()?.strip_prefix("toolset."))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default())
    }

    fn check_lockdown(&self, toolsets: &[String]) -> Result<(), String> {
        let live: Vec<&str> = toolsets.iter().map(String::as_str).collect();
        self.cfg.home.verify(&live).map(|_| ()).map_err(|e| {
            // A refusal with a code (an older home's missing record or
            // switches) is the app's to explain.
            if let Some(c) = e.coded() {
                *self
                    .refusal
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(c);
            }
            format!("{}{e}", super::LOCKDOWN_PREFIX)
        })
    }

    /// Prove the gateway on the port is this home's: it must refuse a
    /// random token (so it runs with tokens) and accept the connector's
    /// (so it read this home's `.env`).
    async fn prove_token(&self) -> Result<(), String> {
        let q = json!({"id": "batonly-token-check"});
        match self
            .checked_rpc(&profile::random_hex(), "GetTask", &q)
            .await
        {
            Err(RpcError::Unauthorized) => {}
            Err(
                RpcError::Adapter(AdapterError::Unavailable(e))
                | RpcError::AfterSend(AdapterError::Unavailable(e)),
            ) => {
                return Err(e);
            }
            _ => {
                return Err("the gateway on this port accepts a token it was never given: it is not the connector's gateway, or it runs without tokens".into());
            }
        }
        match self.connector_rpc("GetTask", &q).await {
            Ok(_) | Err(RpcError::Adapter(AdapterError::NotFound)) => Ok(()),
            Err(RpcError::Unauthorized) => Err(
                "the gateway on this port does not know the connector's token: it is not this home's gateway".into(),
            ),
            Err(e) => Err(e.into_adapter().to_string()),
        }
    }

    /// The whole readiness check (see [`HermesAdapter::readiness`]).
    async fn readiness(self: &Arc<Self>) -> Readiness {
        // Nothing goes to a gateway the supervisor has not tied to the
        // process it started (#438).
        let verified = match self.gate_view() {
            None => None,
            Some(v) => match v.state {
                GateState::Verified => v.identity,
                GateState::Starting => return Readiness::WarmingUp,
                GateState::Down => {
                    return Readiness::Unavailable("the Hermes gateway is not running".into());
                }
                GateState::Refused(r) => {
                    return Readiness::Unavailable(format!("{}: {r}", identity::NOT_VERIFIED));
                }
            },
        };
        let up = match self.uptime_ms().await {
            Ok(u) => u,
            Err(e) => return Readiness::Unavailable(e.to_string()),
        };
        let gated = verified.is_some();
        let boot = self.observe(up, self.cfg.home.gateway_identity(), verified);
        if self.cfg.attempt && !gated {
            return Readiness::Unavailable("the attempt's gateway has no supervisor gate".into());
        }
        if !self.cfg.attempt {
            let toolsets = match self.card_toolsets().await {
                Ok(t) => t,
                Err(e) => return Readiness::Unavailable(e),
            };
            if let Err(e) = self.check_lockdown(&toolsets) {
                return Readiness::Unavailable(e);
            }
        }
        if !boot.token_proven {
            if let Err(e) = self.prove_token().await {
                return Readiness::Unavailable(e);
            }
            let mut s = self.lock();
            if let Some(b) = s.boot.as_mut()
                && b.generation == boot.generation
            {
                b.token_proven = true;
            }
        }
        // An attempt takes no probe turn: its model profile is off until
        // the turn, and the connector's checks of the home and the gateway
        // run before every submit.
        if self.cfg.attempt {
            return Readiness::Ready {
                since: Timestamp::from_unix_millis(boot.since_ms),
            };
        }
        // Read `ready` again now: a probe may have finished during the
        // awaits above, and `boot` is a snapshot from before them.
        let current = self.lock().boot.clone();
        match current {
            Some(b) if b.generation == boot.generation && b.ready => Readiness::Ready {
                since: Timestamp::from_unix_millis(b.since_ms),
            },
            Some(b) if b.generation == boot.generation => {
                self.maybe_probe(b.generation);
                Readiness::WarmingUp
            }
            // Another call saw a new gateway process meanwhile; it probes.
            _ => Readiness::WarmingUp,
        }
    }

    /// Start a probe turn for gateway process `generation`, unless one is
    /// running, one started less than `probe_retry` ago, or that process is
    /// already known ready (checked here, under the lock, so a caller with
    /// an old view cannot start a redundant probe turn).
    fn maybe_probe(self: &Arc<Self>, generation: u64) {
        {
            let mut s = self.lock();
            let current = s.boot.as_ref().map(|b| (b.generation, b.ready));
            if current != Some((generation, false))
                || s.probe_running
                || s.last_probe
                    .is_some_and(|t| t.elapsed() < self.cfg.probe_retry)
            {
                return;
            }
            s.probe_running = true;
            s.last_probe = Some(tokio::time::Instant::now());
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let result = match tokio::time::timeout(me.cfg.probe_timeout, me.probe_once()).await {
                Ok(r) => r,
                Err(_) => Err("probe turn timed out".to_owned()),
            };
            let mut s = me.lock();
            s.probe_running = false;
            match result {
                Ok(()) => {
                    if let Some(b) = s.boot.as_mut()
                        && b.generation == generation
                    {
                        b.ready = true;
                    }
                    s.last_probe_error = None;
                }
                // A late result for a replaced process is not this
                // gateway's reason.
                Err(e) => {
                    if s.boot.as_ref().is_some_and(|b| b.generation == generation) {
                        s.last_probe_error = Some(probe_error_hint(e));
                    }
                }
            }
        });
    }

    /// One probe turn: a fresh context, the connector's token, and a reply
    /// that must not be empty.
    async fn probe_once(&self) -> Result<(), String> {
        let params = json!({"message": {
            "messageId": new_id(),
            "role": "ROLE_USER",
            "contextId": format!("batonly-probe-{}", new_id()),
            "parts": [{"text": self.cfg.probe_text}],
        }});
        let mut sse = self
            .connector_stream("SendStreamingMessage", &params)
            .await
            .map_err(|e| e.into_adapter().to_string())?;
        let mut view: Option<TaskView> = None;
        while let Some(frame) = sse.next_frame().await.map_err(|e| e.to_string())? {
            if view.is_none() {
                let (id, ctx) = wire::frame_ids(&frame).map_err(|e| e.to_string())?;
                view = Some(TaskView::empty(id, ctx));
            }
            let Some(v) = view.as_mut() else {
                continue;
            };
            v.apply_frame(&frame).map_err(|e| e.to_string())?;
            if v.is_final() {
                break;
            }
        }
        let v = view.ok_or("probe stream ended before any frame")?;
        if let Some(n) = v.notice() {
            // Not expected (each probe has a fresh context), but no turn ran.
            return Err(format!(
                "probe turn came back with a Hermes gateway notice ({n:?}): no turn ran"
            ));
        }
        if v.is_failed_turn() {
            let check = if self.cfg.mode2 {
                "the Mode 2 proxy's log and its upstream key"
            } else {
                "[runtime.model] and its key (the connector's log says when the Mode 1 proxy holds the probe back after a failed one, probe_deferred)"
            };
            return Err(format!(
                "probe turn failed in Hermes (COMPLETED with its failed-turn notice: the model call failed; check {check}, and {})",
                self.cfg
                    .home
                    .root()
                    .join("logs")
                    .join("gateway.log")
                    .display()
            ));
        }
        match v.state {
            RuntimeState::Completed if !v.is_empty_completed() => Ok(()),
            RuntimeState::InputRequired => Ok(()),
            RuntimeState::Completed => {
                Err("probe came back COMPLETED and empty (warming up)".into())
            }
            s => Err(format!("probe ended {s:?}: {}", v.status_text)),
        }
    }

    /// The session key for a message in Hermes context `ctx`: the context
    /// and the gateway process it went to.
    fn session_key_for(&self, ctx: &str) -> String {
        let identity = self
            .lock()
            .boot
            .as_ref()
            .and_then(|b| b.identity.clone())
            .unwrap_or_else(|| UNKNOWN_IDENTITY.to_owned());
        format!("{SESSION_PREFIX}{ctx}:{identity}")
    }

    /// Send the message once in Hermes context `ctx`; returns the first
    /// frame's view and the held stream.
    async fn send_once(
        &self,
        token: &str,
        sub: &RuntimeSubmission,
        parts: &[Value],
        ctx: &str,
    ) -> Result<(TaskView, SseStream), AdapterError> {
        let params = json!({"message": {
            "messageId": sub.message.message_id,
            "role": "ROLE_USER",
            "contextId": ctx,
            "parts": parts,
        }});
        let unknown = |e: AdapterError| AdapterError::SubmitOutcomeUnknown(e.to_string());
        let mut sse = match self
            .checked_stream(token, "SendStreamingMessage", &params)
            .await
        {
            Ok(s) => s,
            Err(RpcError::AfterSend(e)) => return Err(unknown(e)),
            Err(e) => return Err(e.into_adapter()),
        };
        // From here Hermes has the message: anything short of a first frame
        // leaves its fate unknown.
        let first = sse
            .next_frame()
            .await
            .map_err(unknown)?
            .ok_or_else(|| unknown(AdapterError::Unavailable("stream closed early".into())))?;
        let (task_id, context_id) = wire::frame_ids(&first).map_err(unknown)?;
        let mut view = TaskView::empty(task_id, context_id);
        view.apply_frame(&first).map_err(unknown)?;
        Ok((view, sse))
    }
}

/// The update the core sees for `view` ([`TaskView::to_update`]), plus
/// one rule that needs the gateway's age: a `COMPLETED` with no reply (or
/// only Hermes's "Operation interrupted" notice) from a gateway past its
/// warm-up is a turn the gateway interrupted, not a result. Checked live:
/// a stopping gateway (`HERMES_RESTART_DRAIN_TIMEOUT` reached) interrupts the
/// turn and reports the task `COMPLETED` and empty. It is reported as
/// [`RuntimeState::Canceled`], which the core ends as `interrupted`. Within
/// [`WARM_UP_MS`] of the start it stays an empty `COMPLETED`, which the core
/// ends as `runtime_not_ready` (spike #2 §5).
fn shown(view: &TaskView, since_ms: Option<i64>, now_ms: i64) -> RuntimeUpdate {
    let mut u = view.to_update();
    // The guard the adapter put after `@` in A's text is not A's.
    for p in u
        .artifacts
        .iter_mut()
        .flat_map(|a| a.parts.iter_mut())
        .chain(u.message.iter_mut().flat_map(|m| m.parts.iter_mut()))
    {
        if let Some(t) = &mut p.text
            && t.contains(passthrough::DIRECTIVE_GUARD)
        {
            *t = passthrough::restore_references(t).into_owned();
        }
    }
    let warm = since_ms.is_none_or(|b| now_ms - b < WARM_UP_MS);
    if u.state == RuntimeState::Completed
        && (view.is_interrupted_reply() || (view.is_empty_completed() && !warm))
    {
        u.state = RuntimeState::Canceled;
        u.message = None;
        u.artifacts.clear();
    }
    u
}

/// One line in B's log for a turn Hermes failed, once, when its final
/// frame arrives: A is told only `runtime_error`. The line says what kind
/// of failure it was and never holds text of the reply
/// ([`TaskView::failure_note`]).
fn log_failed_turn(view: &TaskView) {
    if let Some(note) = view.failure_note() {
        batonly_core::elog!(
            "batonly-connector: Hermes task {}: the turn failed: {note}",
            batonly_core::log::untrusted(&view.task_id)
        );
    }
}

/// How long [`Inner::retry_stop`] keeps trying: Hermes's auto-continue
/// freshness window, and far more than a drain, restart and warm-up.
const PENDING_STOP_FOR: Duration = Duration::from_secs(3600);

/// How often [`Inner::stop_turn`] repeats `prompt.cancel` while the turn
/// still runs.
const RECANCEL_EVERY: Duration = Duration::from_secs(3);

/// A fresh Hermes context for `base`.
fn rotated(base: &str) -> String {
    let id = new_id();
    format!("{base}-r{}", &id[id.len() - 12..])
}

/// The gateway identity recorded in a session key, if one was known.
fn parse_session_key(key: &str) -> Option<&str> {
    let (_, identity) = key.strip_prefix(SESSION_PREFIX)?.rsplit_once(':')?;
    (identity != UNKNOWN_IDENTITY && !identity.is_empty()).then_some(identity)
}

#[async_trait]
impl RuntimeAdapter for HermesAdapter {
    fn info(&self) -> RuntimeInfo {
        RuntimeInfo {
            kind: "hermes".into(),
            version: self.inner.cfg.version.clone(),
        }
    }

    fn capabilities(&self) -> AdapterCapabilities {
        capabilities_with(
            self.inner.cfg.max_inline_text_bytes,
            self.inner.cfg.poll_interval,
        )
    }

    async fn readiness(&self) -> Readiness {
        self.inner.readiness().await
    }

    fn warm_up_detail(&self) -> Option<String> {
        self.last_probe_error()
    }

    /// `hermes:<runtime context>:<gateway identity>`: the identity is what
    /// [`Self::follow_session`] needs; the context part may differ from
    /// the Hermes context `submit` ends up using (rotation), which the
    /// handle's key then corrects.
    fn session_key(&self, submission: &RuntimeSubmission) -> Option<String> {
        Some(self.inner.session_key_for(&submission.runtime_context_id))
    }

    async fn submit(&self, sub: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        let inner = &self.inner;
        // The core checks readiness before a task starts, but not before an
        // answer to input-required: check here too, lockdown included.
        match inner.readiness().await {
            Readiness::Ready { .. } => {}
            Readiness::WarmingUp => {
                return Err(AdapterError::Unavailable("Hermes is warming up".into()));
            }
            Readiness::Unavailable(why) => return Err(AdapterError::Unavailable(why)),
        }
        let token = inner
            .lock()
            .peers
            .get(&sub.peer)
            .map(|p| p.token.clone())
            .ok_or_else(|| AdapterError::Protocol("no Hermes token for this requester".into()))?;
        let (parts, file_turns) = inner.parts(&sub)?;
        let needed = u32::try_from(file_turns.len() + 1).unwrap_or(u32::MAX);
        if needed > inner.cfg.max_turns_per_context {
            return Err(AdapterError::FileRefused(format!(
                "the files need {} messages, over the {} one Hermes conversation takes",
                needed - 1,
                inner.cfg.max_turns_per_context - 1
            )));
        }
        let base = sub.runtime_context_id.as_str();
        if let Some(prev) = &sub.continues {
            inner.seed_context(base, &prev.context_id);
        }
        let mut retried = false;
        loop {
            let ctx = inner.context_for(base, needed);
            if !inner
                .send_file_turns(&token, &sub, &file_turns, base, &ctx)
                .await?
            {
                if retried {
                    return Err(AdapterError::Protocol(
                        "Hermes refused a file part as over its turn cap".into(),
                    ));
                }
                retried = true;
                inner.rotate(base);
                continue;
            }
            let (view, sse) = inner.send_once(&token, &sub, &parts, &ctx).await?;
            inner.count_turn(base, &ctx);
            if view.is_anti_loop() && !retried {
                // The cap counted turns this adapter does not know about:
                // start a fresh context once. A refusal runs no turn.
                retried = true;
                inner.rotate(base);
                continue;
            }
            let task_id = view.task_id.clone();
            let hermes_ctx = if view.context_id.is_empty() {
                ctx
            } else {
                view.context_id.clone()
            };
            let (tx, _) = watch::channel(inner.shown(&view));
            let fin = view.is_final();
            if fin {
                log_failed_turn(&view);
            }
            {
                let mut s = inner.lock();
                s.tasks.insert(task_id.clone(), Tracked { tx, view });
                if fin {
                    s.finish(&task_id);
                }
            }
            if !fin {
                tokio::spawn(Arc::clone(inner).read_held(sse, task_id.clone()));
            }
            return Ok(RuntimeHandle {
                task_id,
                session_key: Some(inner.session_key_for(&hermes_ctx)),
                context_id: hermes_ctx,
            });
        }
    }

    async fn status(&self, handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        // The held stream's latest update, as decided when it arrived.
        let local = self
            .inner
            .lock()
            .tasks
            .get(&handle.task_id)
            .map(|t| t.tx.borrow().clone());
        if let Some(u) = local {
            return Ok(u);
        }
        self.inner.get_task(&handle.task_id).await
    }

    async fn lookup(&self, handle: &RuntimeHandle) -> Result<TaskPresence, AdapterError> {
        // Restart introspection asks Hermes itself, never the local cache.
        match self.inner.get_task(&handle.task_id).await {
            Ok(u) if u.state != RuntimeState::NotFound => Ok(TaskPresence::Known(u)),
            Ok(_) | Err(AdapterError::NotFound) => Ok(TaskPresence::Unknown),
            Err(e) => Err(e),
        }
    }

    async fn subscribe(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<Option<mpsc::Receiver<RuntimeUpdate>>, AdapterError> {
        let held = self
            .inner
            .lock()
            .tasks
            .get(&handle.task_id)
            .map(|t| t.tx.subscribe());
        let (out, rx) = mpsc::channel(8);
        if let Some(mut w) = held {
            tokio::spawn(async move {
                let mut sent: Option<RuntimeUpdate> = None;
                loop {
                    let u = w.borrow_and_update().clone();
                    if sent.as_ref() != Some(&u) {
                        let fin = u.state.is_final();
                        if out.send(u.clone()).await.is_err() || fin {
                            return;
                        }
                        sent = Some(u);
                    }
                    if w.changed().await.is_err() {
                        return;
                    }
                }
            });
            return Ok(Some(rx));
        }
        // No held stream (the connector restarted): reattach.
        let mut sse = self
            .inner
            .connector_stream("SubscribeToTask", &json!({"id": handle.task_id}))
            .await
            .map_err(RpcError::into_adapter)?;
        let mut view = TaskView::empty(handle.task_id.clone(), handle.context_id.clone());
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            loop {
                let u = match sse.next_frame().await {
                    Ok(Some(frame)) => {
                        if view.apply_frame(&frame).is_err() {
                            return;
                        }
                        inner.shown(&view)
                    }
                    Err(AdapterError::ResponseTooLarge) => {
                        RuntimeUpdate::state(RuntimeState::Failed(RuntimeFailure::ResponseTooLarge))
                    }
                    Ok(None) | Err(_) => return,
                };
                let fin = u.state.is_final();
                if out.send(u).await.is_err() || fin {
                    return;
                }
            }
        });
        Ok(Some(rx))
    }

    /// `CancelTask` (Hermes marks the task `CANCELED` and drops the reply;
    /// the turn runs on, spike #2 §8), then [`Inner::stop_turn`], whatever
    /// `CancelTask` said:
    ///
    /// - answered or `-32002`: Hermes knows the task, so the gateway
    ///   identified just before is the one that ran it (the baseline). A
    ///   task already ended is stopped too: a `COMPLETED` paused or
    ///   "saved and will be answered" notice leaves its admission queued,
    ///   and a `CANCELED` or `[client disconnected]` task's turn may run on;
    /// - `-32001`: the gateway restarted and forgot the task, but its
    ///   admission is durable: a queued one runs in the next gateway, an
    ///   interrupted one may be continued. It is stopped if it is still
    ///   queued or running; with no admission, or one already settled
    ///   (by the old process), A is told the turn may continue.
    ///
    /// Other errors (the gateway down) stay errors, which the core reports
    /// as `runtime_may_continue: true`.
    async fn cancel(&self, handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        let before = self.inner.serving_instance().await;
        let known = match self
            .inner
            .connector_rpc("CancelTask", &json!({"id": handle.task_id}))
            .await
        {
            Ok(_) | Err(RpcError::NotCancelable) => true,
            Err(RpcError::Adapter(AdapterError::NotFound)) => false,
            Err(e) => return Err(e.into_adapter()),
        };
        if !CONTROL_CHANNEL {
            // No control channel to stop it with (`CancelSupport::StateOnly`).
            return Ok(CancelOutcome::NOT_STOPPED);
        }
        let baseline = if known { before } else { None };
        Ok(self
            .inner
            .stop_turn(&handle.task_id, &handle.context_id, baseline, known)
            .await)
    }

    /// Without the task, nothing can be ruled out: a replaced gateway
    /// process does not prove the turn is gone, because admissions outlive
    /// it (#214). The core calls [`Self::follow_task`].
    async fn follow_session(&self, session_key: &str) -> Result<SessionRecovery, AdapterError> {
        let _ = session_key;
        Ok(SessionRecovery::Unknown)
    }

    /// The task's admission decides (`Inner::lost_turn`); without a
    /// handle, [`SessionRecovery::Unknown`].
    async fn follow_task(
        &self,
        session_key: &str,
        handle: Option<&RuntimeHandle>,
    ) -> Result<SessionRecovery, AdapterError> {
        Ok(match handle {
            Some(h) => self.inner.lost_turn(h, Some(session_key)).await,
            None => SessionRecovery::Unknown,
        })
    }

    /// Hermes's graceful shutdown: the drain may have interrupted the turn
    /// and marked its session for the next process to continue, or the turn
    /// may still be unwinding (`Inner::lost_turn`).
    async fn after_unrequested_cancel(
        &self,
        handle: &RuntimeHandle,
    ) -> Result<SessionRecovery, AdapterError> {
        Ok(self
            .inner
            .lost_turn(handle, handle.session_key.as_deref())
            .await)
    }

    async fn drop_peer(&self, peer: &DeviceId) -> Result<(), AdapterError> {
        // The gateway keeps accepting the token until it restarts with a
        // new `.env` (docs/mvp-decisions.md); only the connector holds it.
        self.inner.lock().peers.remove(peer);
        Ok(())
    }

    /// Hermes pauses a conversation whose turn its gateway lost (see the
    /// module docs), so the core moves A's context to a fresh one.
    fn lost_turn_blocks_context(&self) -> bool {
        true
    }

    /// A second message in a busy Hermes conversation interrupts the
    /// running turn (`busy_input_mode: interrupt`, the default) or is
    /// queued and answered with a "saved and will be answered" notice, so
    /// the core runs one task at a time per context (#449).
    fn one_turn_per_context(&self) -> bool {
        true
    }

    /// The ended task's admission in the gateway's session authority: if
    /// it runs (queued, started, `steering`), busy. Otherwise its session:
    /// busy while any admission there runs (a replaced or steered one's
    /// work goes on in its successor or the running claim, in the same
    /// session), idle when none does. Without the session, a settled
    /// admission is idle; anything else cannot be told.
    async fn context_idle(
        &self,
        session_key: Option<&str>,
        handle: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        let _ = session_key;
        let handle = handle?;
        let control = &self.inner.cfg.control;
        let a = control.admission(&handle.task_id).await.ok()??;
        if a.runs() || a.steering() {
            return Some(false);
        }
        match control.session_busy(&a.session_id).await {
            Ok(busy) => Some(!busy),
            Err(_) => a.settled().then_some(true),
        }
    }

    /// Ends the background stop retries ([`Inner::retry_stop`]).
    async fn stop(&self) {
        self.inner.closed.send_replace(true);
    }

    fn file_limits(&self) -> Option<super::FileLimits> {
        // UTF-8 text only, inline or in file turns (`parts`). A connector
        // with Mode 2 serves Mode 2 only.
        let c = &self.inner.cfg;
        Some(files::limits(
            c.mode2 || c.mode1_file_turns,
            c.file_text_per_message,
            c.inline_file_bytes,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_keys_carry_the_gateway_identity() {
        assert_eq!(
            parse_session_key("hermes:ctx-1-rabc:4242-1794511687.16"),
            Some("4242-1794511687.16")
        );
        assert_eq!(parse_session_key("hermes:ctx:unknown"), None);
        assert_eq!(parse_session_key("agent:x"), None);
        assert_eq!(parse_session_key("hermes:ctx"), None);
    }

    #[test]
    fn labels_stay_on_one_line() {
        assert_eq!(files::clean_label("a\n]b[\u{7}c"), "abc");
    }

    #[test]
    fn rotated_contexts_differ() {
        let a = rotated("ctx");
        assert!(a.starts_with("ctx-r") && a.len() == "ctx-r".len() + 12);
        assert_ne!(a, rotated("ctx"));
    }

    #[test]
    fn a_probe_refused_as_task_ended_names_the_probe_secret() {
        let e = probe_error_hint("probe ended Failed: Error code: 403 task_ended".into());
        assert!(
            e.contains("probe secret not passed through by Hermes"),
            "{e}"
        );
        assert_eq!(probe_error_hint("timed out".into()), "timed out");
    }
}
