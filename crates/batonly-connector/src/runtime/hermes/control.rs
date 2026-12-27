//! Stopping a Hermes turn from outside (#204), through the gateway's own
//! session authority.
//!
//! Hermes `b5f15a6` has no A2A abort (the A2A plugin's `tasks/cancel`
//! only marks the task), but every inbound message, A2A ones included, is
//! a durable **admission** in the gateway's session authority
//! (`gateway/run_inbound.py` `_hm_admit_to_fifo` → `session_ingress`
//! `admit_message`). The admission row (`state.db`, table
//! `session_admissions`) records the A2A task ID as its `request_id`, the
//! Hermes session it runs in, and its status (`queued`, `started`,
//! `terminal`, `unknown`). The authority's native client protocol (the one
//! Hermes's own CLI, TUI and Desktop use) can cancel one admission:
//! `prompt.cancel {session_id, admission_id}` (`gateway/session_controls.py`)
//! interrupts that admission's execution generation if it is running
//! (`SessionAuthority.interrupt`, a hard interrupt of the turn's agent) or
//! drops it if it is still queued, and does nothing to any other
//! admission. The turn is over once its row is `terminal`.
//!
//! The protocol, as Hermes's client does it (`hermes_cli/gateway_client.py`,
//! `gateway/control_socket.py`):
//!
//! 1. The gateway's control socket, `$HERMES_HOME/gateway.sock` (or, when
//!    that path is too long for `sun_path`, the socket a `0600`
//!    `gateway.sock.path` pointer names, in a private
//!    `hermes-gw-<hash>/control.sock` directory). Its access control is
//!    the file system (the socket is `0600` in the connector-owned home)
//!    and the peer's uid: only the same OS user is answered. On Windows
//!    the named pipe `\\.\pipe\hermes-gateway-<hash of the home>`, whose
//!    DACL grants only the user that created it
//!    (`gateway/runtime_bootstrap_windows.py`).
//! 2. `identify` names the gateway instance, the profile it serves and its
//!    loopback HTTP origin; `session-ticket` mints a one-use ticket that
//!    expires in 30 s.
//! 3. A WebSocket to `<origin>/api/ws` offering the subprotocols
//!    `hermes-gateway-v1` and `hermes-gateway-ticket.<ticket>`; JSON-RPC
//!    2.0 frames, event frames (with a `method`) skipped.
//!
//! The same channel identifies the gateway serving the home to the
//! supervisor ([`identify_gateway`], #438) and asks it to drain and exit
//! ([`pause_gateway`]).
//!
//! Nothing here is new to the gateway: the control socket and the loopback
//! listener run in every Hermes gateway, and the connector writes no new
//! key or setting for them. Nothing of it is reachable by A.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;

use super::identity::windows_path_key;
#[cfg(any(unix, windows))]
use super::identity::{GatewayIdentity, IdentifyAnswer, Verdict, judge};

/// An admission's status (`session_admissions.status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionStatus {
    /// Waiting in the session's FIFO.
    Queued,
    /// Its turn is running.
    Started,
    /// Its turn is over (completed, failed, interrupted or cancelled).
    Terminal,
    /// Its owner died mid-turn (a crashed gateway); Hermes fences it.
    Unknown,
    /// Anything else.
    Other(String),
}

impl AdmissionStatus {
    fn parse(s: &str) -> Self {
        match s {
            "queued" => Self::Queued,
            "started" => Self::Started,
            "terminal" => Self::Terminal,
            "unknown" => Self::Unknown,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// The admission of one A2A task, as the gateway's `state.db` has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// `admission_id`.
    pub admission_id: String,
    /// The Hermes session it runs in (`target_session_id`).
    pub session_id: String,
    /// That session's `chat_id`: for an A2A message, its `contextId`.
    pub chat_id: String,
    /// Status.
    pub status: AdmissionStatus,
    /// `outcome` once terminal (`completed`, `interrupted`, ...).
    pub outcome: Option<String>,
    /// A `prompt.replace_queued` retired it: its successor carries the work
    /// (a `gateway.queued_replacement.v1.*` binding names it).
    pub replaced: bool,
}

/// The `outcome`s that end an admission's work for good
/// (`hermes_state_runtime.py`: `settle_session_input`, the queued cancel,
/// `resolve_unknown_session_input`). Not `steering` (a queued admission
/// handed to the running claim, which may still requeue it,
/// `_requeue_transfer`) or `steered` (its text ran inside another claim).
const FINAL_OUTCOMES: &[&str] = &[
    "completed",
    "interrupted",
    "rejected",
    "failed",
    "cancelled",
];

impl Admission {
    /// Its work is over and was not handed on: terminal with a final
    /// outcome, and not replaced by a successor.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.status == AdmissionStatus::Terminal
            && !self.replaced
            && self
                .outcome
                .as_deref()
                .is_some_and(|o| FINAL_OUTCOMES.contains(&o))
    }

    /// `queued` or `started`: its turn runs, or will.
    #[must_use]
    pub fn runs(&self) -> bool {
        matches!(
            self.status,
            AdmissionStatus::Queued | AdmissionStatus::Started
        )
    }

    /// Handed to the running claim (`steering`), which may still put it
    /// back in the queue (`_requeue_transfer`).
    #[must_use]
    pub fn steering(&self) -> bool {
        self.status == AdmissionStatus::Terminal
            && !self.replaced
            && self.outcome.as_deref() == Some("steering")
    }

    /// Its work went on elsewhere: replaced by a successor, or steered into
    /// another claim.
    #[must_use]
    pub fn handed_on(&self) -> bool {
        self.status == AdmissionStatus::Terminal
            && (self.replaced || self.outcome.as_deref() == Some("steered"))
    }
}

/// The gateway process answering the control socket now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayInstance {
    /// `identify`'s `instance_id`: a new one for every gateway process.
    pub instance_id: String,
    /// `identify`'s `state` is `ready` (not `starting` or `draining`: a
    /// draining gateway has marked its running sessions `resume_pending`
    /// and may itself settle a turn by interrupting it, #214).
    pub ready: bool,
}

/// The adapter's way to stop a turn. [`GatewayControl`] is the real one;
/// tests use fakes.
#[async_trait]
pub trait HermesControl: Send + Sync + fmt::Debug {
    /// The admission of the A2A task `task_id`, if the gateway has made one.
    async fn admission(&self, task_id: &str) -> Result<Option<Admission>, String>;

    /// `prompt.cancel` for one admission: interrupt its turn if it runs,
    /// drop it if it is queued. Only that admission is touched.
    async fn cancel_admission(&self, session_id: &str, admission_id: &str) -> Result<(), String>;

    /// The gateway process serving the home now (`identify`).
    async fn gateway(&self) -> Result<GatewayInstance, String>;

    /// Whether a session of Hermes context `chat_id` (the A2A `contextId`)
    /// is marked `resume_pending`: a restart's drain interrupted its turn
    /// (or a crash left a turn marker), and the session's next turn is told
    /// about that work ([`read_resume_pending`], #214).
    async fn resume_pending(&self, chat_id: &str) -> Result<bool, String>;

    /// The supervisor's gate (#438): a stop is sent only to the gateway it
    /// verified. The default ignores it (fakes).
    fn set_gate(&self, _gate: super::identity::Gate) {}

    /// Whether Hermes session `session_id` holds work that runs or will
    /// (#449): an admission `queued` or `started`, or one handed to the
    /// running claim (`steering`). A replaced or steered admission's work
    /// is in its successor or the claim, in the same session, so this
    /// covers it. The default cannot tell.
    async fn session_busy(&self, session_id: &str) -> Result<bool, String> {
        let _ = session_id;
        Err("not supported".to_owned())
    }

    /// Every admission in the home that is `queued` or `started`, as
    /// `(session_id, admission_id)`, oldest first (#425 R-B,
    /// [`drain_admissions`]). The default cannot tell, so a drain through
    /// it never passes (fail closed).
    async fn open_admissions(&self) -> Result<Vec<(String, String)>, String> {
        Err("not supported".to_owned())
    }
}

/// How long a copy's gateway start waits for the admissions a crash left
/// in its home to end ([`drain_admissions`], #425 R-B).
pub const STALE_ADMISSION_BOUND: Duration = Duration::from_secs(10);

/// What a start that hit [`STALE_ADMISSION_BOUND`] fails with (the
/// `detail_code` of `gateway_start_failed`).
pub const STALE_ADMISSION: &str = "stale_admission";

/// #425 R-B: at a copy's gateway start, its proxy profile still off, every
/// admission a crash left `queued` or `started` in the home is cancelled
/// (`prompt.cancel`, the path that stops a turn), and the start waits up to
/// `bound` until none is left. A turn left over from before the crash could
/// otherwise run during the copy's next task, on that task's metered
/// session, and mix its answer into it. A cancel that fails is asked again
/// at the next look; a read that fails is looked at again. Every read and
/// cancel ends at the bound's deadline, so one slow call cannot carry the
/// start past it. Returns how many admissions were cancelled.
///
/// # Errors
///
/// [`STALE_ADMISSION`], with the last thing seen, when some admission is
/// still open (or the home cannot be read) at the bound.
pub async fn drain_admissions(
    control: &dyn HermesControl,
    bound: Duration,
    poll: Duration,
) -> Result<usize, String> {
    let deadline = tokio::time::Instant::now() + bound;
    let mut asked = std::collections::HashSet::new();
    let past = || format!("{STALE_ADMISSION}: the bound was reached");
    loop {
        let listed = tokio::time::timeout_at(deadline, control.open_admissions())
            .await
            .map_err(|_| past())?;
        let last = match listed {
            Ok(open) if open.is_empty() => return Ok(asked.len()),
            Ok(open) => {
                for (session, admission) in &open {
                    if asked.contains(admission) {
                        continue;
                    }
                    let cancel = control.cancel_admission(session, admission);
                    match tokio::time::timeout_at(deadline, cancel)
                        .await
                        .map_err(|_| past())?
                    {
                        Ok(()) => {
                            asked.insert(admission.clone());
                        }
                        Err(e) => batonly_core::elog!(
                            "batonly-connector: Hermes: a leftover admission {admission} could not be cancelled yet: {e}"
                        ),
                    }
                }
                format!("{} admission(s) still open", open.len())
            }
            Err(e) => e,
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("{STALE_ADMISSION}: {last}"));
        }
        // Never past the deadline: the last look is at it.
        tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + poll)).await;
    }
}

/// The real control: `state.db` read-only, and the gateway's control socket
/// and loopback WebSocket.
#[derive(Clone)]
pub struct GatewayControl {
    home: PathBuf,
    timeout: Duration,
    /// [`HermesControl::set_gate`].
    gate: std::sync::Arc<std::sync::Mutex<Option<super::identity::Gate>>>,
}

impl GatewayControl {
    /// The control for the gateway running on Hermes home `home`.
    #[must_use]
    pub fn new(home: &Path) -> Self {
        Self {
            home: home.to_owned(),
            timeout: Duration::from_secs(5),
            gate: std::sync::Arc::default(),
        }
    }
}

#[async_trait]
impl HermesControl for GatewayControl {
    async fn admission(&self, task_id: &str) -> Result<Option<Admission>, String> {
        let db = self.home.join("state.db");
        let task_id = task_id.to_owned();
        tokio::task::spawn_blocking(move || read_admission(&db, &task_id))
            .await
            .map_err(|e| format!("state.db read: {e}"))?
    }

    fn set_gate(&self, gate: super::identity::Gate) {
        *self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(gate);
    }

    async fn session_busy(&self, session_id: &str) -> Result<bool, String> {
        let db = self.home.join("state.db");
        let session_id = session_id.to_owned();
        tokio::task::spawn_blocking(move || read_session_busy(&db, &session_id))
            .await
            .map_err(|e| format!("state.db read: {e}"))?
    }

    async fn open_admissions(&self) -> Result<Vec<(String, String)>, String> {
        let db = self.home.join("state.db");
        tokio::task::spawn_blocking(move || read_open_admissions(&db))
            .await
            .map_err(|e| format!("state.db read: {e}"))?
    }

    async fn cancel_admission(&self, session_id: &str, admission_id: &str) -> Result<(), String> {
        #[cfg(any(unix, windows))]
        {
            let expected = self.expected()?;
            let params =
                serde_json::json!({"session_id": session_id, "admission_id": admission_id});
            tokio::time::timeout(
                self.timeout * 3,
                channel::rpc(
                    &self.home,
                    self.timeout,
                    expected.as_ref(),
                    "prompt.cancel",
                    params,
                ),
            )
            .await
            .map_err(|_| "the gateway did not answer in time".to_owned())?
            .map(|_| ())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (session_id, admission_id, self.timeout);
            Err(NO_CHANNEL.into())
        }
    }

    async fn resume_pending(&self, chat_id: &str) -> Result<bool, String> {
        let db = self.home.join("state.db");
        let chat_id = chat_id.to_owned();
        tokio::task::spawn_blocking(move || read_resume_pending(&db, &chat_id))
            .await
            .map_err(|e| format!("state.db read: {e}"))?
    }

    async fn gateway(&self) -> Result<GatewayInstance, String> {
        #[cfg(any(unix, windows))]
        {
            let id = channel::identify(&self.home, self.timeout).await?.id;
            let instance_id = id
                .get("instance_id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "the Hermes gateway named no instance".to_owned())?
                .to_owned();
            let ready = id.get("state").and_then(serde_json::Value::as_str) == Some("ready");
            Ok(GatewayInstance { instance_id, ready })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Err(NO_CHANNEL.into())
        }
    }
}

/// The start of an `identify` error that means no gateway answers on the
/// home's control channel at all (no socket or pipe, or nothing listening
/// on it), as opposed to one that did not answer in time
/// ([`gateway_absent`]).
pub const NO_GATEWAY: &str = "no Hermes gateway answers";

/// Whether an [`identify_gateway`] error says no gateway runs.
#[must_use]
pub fn gateway_absent(error: &str) -> bool {
    error.starts_with(NO_GATEWAY)
}

impl std::fmt::Debug for GatewayControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayControl")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

#[cfg(any(unix, windows))]
impl GatewayControl {
    /// The gateway a request may go to (#438): with a gate, only the one it
    /// verified (none named: any that answers for this home, as before);
    /// without one, any.
    ///
    /// # Errors
    ///
    /// The gate does not allow sending now.
    fn expected(&self) -> Result<Option<GatewayIdentity>, String> {
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(gate) = gate else {
            return Ok(None);
        };
        let view = gate();
        match view.state {
            super::identity::GateState::Verified => Ok(view.identity),
            _ => Err("the Hermes gateway is not verified now".into()),
        }
    }
}

/// Off Unix and Windows there is no control channel client.
#[cfg(not(any(unix, windows)))]
const NO_CHANNEL: &str = "stopping a Hermes turn needs the gateway's control channel";

/// `identify` on the control channel of the gateway serving `home` (#438):
/// the parsed answer, and `home` as the connector resolved it, to judge the
/// answer against ([`super::identity::judge`]).
///
/// # Errors
///
/// No gateway answers, the channel is not private to this user, or the
/// answer names no process or home.
#[cfg(any(unix, windows))]
pub async fn identify_gateway(home: &Path, timeout: Duration) -> Result<Identified, String> {
    let found = channel::identify(home, timeout).await?;
    let mut answer = IdentifyAnswer::parse(&found.id)?;
    answer.peer_pid = found.peer_pid;
    Ok(Identified {
        answer,
        home: channel::home_text(&found.home),
        channel: found.channel,
    })
}

/// An `identify` answer ([`identify_gateway`]) and the channel it came on,
/// to ask that gateway more without identifying it again.
#[cfg(any(unix, windows))]
pub struct Identified {
    /// The answer.
    pub answer: IdentifyAnswer,
    /// The home as the connector resolved it.
    pub home: String,
    channel: channel::Channel,
}

#[cfg(any(unix, windows))]
impl std::fmt::Debug for Identified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identified")
            .field("answer", &self.answer)
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

#[cfg(any(unix, windows))]
impl Identified {
    /// The runtime status (`status`) of the gateway that answered, asked on
    /// the same channel and answered by that process where the OS tells
    /// who answered. Call it only once the answer has been judged.
    ///
    /// # Errors
    ///
    /// No answer in time, a refusal, or another process answered.
    pub async fn status(&self, timeout: Duration) -> Result<serde_json::Value, String> {
        let request = serde_json::json!({"protocol": 1, "id": 1, "verb": "status"});
        let (status, peer) = tokio::time::timeout(timeout, self.channel.send_peer(&request))
            .await
            .map_err(|_| "Hermes status timed out".to_owned())??;
        if peer.is_some_and(|p| p != self.answer.identity.pid) {
            return Err("another process answered status".into());
        }
        Ok(status)
    }
}

/// What a gateway answered to `pause-for-update` ([`pause_gateway`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    /// It is not stopping (it refused).
    Refused,
    /// It is stopping now: it drains its running turns for up to its drain
    /// timeout, interrupts what is left, and exits. A gateway that predates
    /// "restart when idle", or any gateway asked with `force`.
    Draining,
    /// It will stop once idle, interrupting nothing (newer Hermes,
    /// `gateway/restart_when_idle.py`: a pause without `force` serves
    /// running turns to their end, however long). `drain` is the drain
    /// timeout it reported: the caller asks again with `force` once that
    /// has passed, which is how long an older gateway drains.
    WhenIdle {
        /// The gateway's drain timeout.
        drain: Duration,
    },
}

impl Pause {
    /// Whether the gateway is stopping, now or once idle.
    #[must_use]
    pub fn stopping(self) -> bool {
        self != Self::Refused
    }
}

/// Ask the gateway serving `home` to drain its turns and exit
/// (`pause-for-update`, the path Hermes's own service restarts take), but
/// only once `identify` on the same channel names `expected` serving this
/// home: nothing is sent to any other gateway. With `force` (`{"force":
/// true}`, which a gateway that predates it ignores) a newer Hermes stops
/// running turns now instead of waiting for them ([`Pause`]).
///
/// # Errors
///
/// No gateway answers, it is not `expected`, or it refused.
#[cfg(any(unix, windows))]
pub async fn pause_gateway(
    home: &Path,
    expected: &GatewayIdentity,
    timeout: Duration,
    force: bool,
) -> Result<Pause, String> {
    let found = channel::identify(home, timeout).await?;
    let mut answer = IdentifyAnswer::parse(&found.id)?;
    answer.peer_pid = found.peer_pid;
    let home_s = channel::home_text(&found.home);
    if judge(&answer, &home_s, cfg!(windows), Some(expected), false) != Verdict::Ours {
        return Err(format!(
            "the Hermes gateway serving the home is {}, not {expected}",
            answer.identity
        ));
    }
    let mut request = serde_json::json!({"protocol": 1, "id": 1, "verb": "pause-for-update"});
    if force {
        request["params"] = serde_json::json!({"force": true});
    }
    let (ack, peer) = tokio::time::timeout(timeout, found.channel.send_peer(&request))
        .await
        .map_err(|_| "Hermes pause-for-update timed out".to_owned())??;
    // `{"pausing", "already_stopping", "pid", "drain_timeout"}`, plus
    // `"force"` and `"waiting_on"` from a gateway that restarts when idle,
    // from the process it names (where the OS tells who answered).
    if ack.get("pid").and_then(serde_json::Value::as_u64) != Some(u64::from(expected.pid))
        || peer.is_some_and(|p| p != expected.pid)
    {
        return Err("another Hermes gateway answered pause-for-update".into());
    }
    Ok(pause_of(&ack))
}

/// [`Pause`] from a `pause-for-update` answer.
#[must_use]
pub fn pause_of(ack: &serde_json::Value) -> Pause {
    let flag = |k: &str| ack.get(k).and_then(serde_json::Value::as_bool) == Some(true);
    if !(flag("pausing") || flag("already_stopping")) {
        return Pause::Refused;
    }
    // Only a gateway that knows `force` names it: `false` there means it
    // waits for idle. A gateway already stopping is past that wait.
    if ack.get("force").and_then(serde_json::Value::as_bool) == Some(false) && flag("pausing") {
        let drain = ack
            .get("drain_timeout")
            .and_then(serde_json::Value::as_f64)
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map_or(Duration::from_secs(30), |d| {
                Duration::from_secs_f64(d.min(3600.0))
            });
        return Pause::WhenIdle { drain };
    }
    Pause::Draining
}

/// Hermes's `_home_hash`: the first 16 hex digits of the SHA-256 of `key`
/// (the resolved home path, [`windows_path_key`]-folded on Windows).
#[must_use]
pub fn home_hash(key: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(key.as_bytes());
    digest.iter().take(8).fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The Windows control pipe of the gateway on the resolved home
/// `resolved_home` (`gateway/control_socket.py` `windows_pipe_name`:
/// `\\.\pipe\hermes-gateway-<hash of the normcased home>`). Its DACL grants
/// only the user who created it (`runtime_bootstrap_windows.py`).
#[must_use]
pub fn windows_pipe_name(resolved_home: &str) -> String {
    format!(
        r"\\.\pipe\hermes-gateway-{}",
        home_hash(&windows_path_key(resolved_home))
    )
}

/// The latest admission whose `request_id` is `task_id`, with its session's
/// `chat_id`. `None` when there is none (yet).
///
/// # Errors
///
/// The database cannot be opened or read.
// Hermes's own `state.db`: another program's database, not a connector
// store, so not `crate::sqlite_open`'s (#1337).
#[allow(clippy::disallowed_methods)]
pub fn read_admission(db: &Path, task_id: &str) -> Result<Option<Admission>, String> {
    use rusqlite::{OpenFlags, OptionalExtension};
    if !db.is_file() {
        return Err(format!("no {}", db.display()));
    }
    let conn = rusqlite::Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open state.db: {e}"))?;
    conn.busy_timeout(Duration::from_secs(2))
        .map_err(|e| format!("state.db: {e}"))?;
    // The replacement bindings as a key range (`/` follows `.`), so the
    // lookup uses `state_meta`'s primary key instead of scanning a table
    // that holds every admission's result (`LIKE` is case-insensitive and
    // cannot use it).
    conn.query_row(
        "SELECT a.admission_id, a.target_session_id, COALESCE(s.chat_id, ''), a.status, a.outcome, \
           EXISTS (SELECT 1 FROM state_meta m \
                   WHERE m.key >= 'gateway.queued_replacement.v1.' \
                     AND m.key < 'gateway.queued_replacement.v1/' \
                     AND m.value = json_quote(a.admission_id)) \
         FROM session_admissions a LEFT JOIN sessions s ON s.id = a.target_session_id \
         WHERE a.request_id = ?1 ORDER BY a.seq DESC LIMIT 1",
        [task_id],
        |r| {
            Ok(Admission {
                admission_id: r.get(0)?,
                session_id: r.get(1)?,
                chat_id: r.get(2)?,
                status: AdmissionStatus::parse(&r.get::<_, String>(3)?),
                outcome: r.get(4)?,
                replaced: r.get(5)?,
            })
        },
    )
    .optional()
    .map_err(|e| format!("read state.db: {e}"))
}

/// [`HermesControl::session_busy`] from `state.db`, read-only.
///
/// # Errors
///
/// When `state.db` cannot be read.
// Hermes's own `state.db`: another program's database, not a connector
// store, so not `crate::sqlite_open`'s (#1337).
#[allow(clippy::disallowed_methods)]
pub fn read_session_busy(db: &Path, session_id: &str) -> Result<bool, String> {
    if !db.is_file() {
        return Err(format!("no {}", db.display()));
    }
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open state.db: {e}"))?;
    conn.busy_timeout(Duration::from_secs(2))
        .map_err(|e| format!("state.db: {e}"))?;
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM session_admissions            WHERE target_session_id = ?1              AND (status IN ('queued', 'started')                   OR (status = 'terminal' AND outcome = 'steering')))",
        [session_id],
        |r| r.get(0),
    )
    .map_err(|e| format!("read state.db: {e}"))
}

/// [`HermesControl::open_admissions`] from `state.db`, read-only. A home
/// with no `state.db` yet (a gateway that never ran there) has none.
///
/// # Errors
///
/// When `state.db` is there but cannot be read.
// Hermes's own `state.db`: another program's database, not a connector
// store, so not `crate::sqlite_open`'s (#1337).
#[allow(clippy::disallowed_methods)]
pub fn read_open_admissions(db: &Path) -> Result<Vec<(String, String)>, String> {
    if !db.try_exists().map_err(|e| format!("state.db: {e}"))? {
        return Ok(Vec::new());
    }
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open state.db: {e}"))?;
    conn.busy_timeout(Duration::from_secs(2))
        .map_err(|e| format!("state.db: {e}"))?;
    let mut q = conn
        .prepare(
            "SELECT target_session_id, admission_id FROM session_admissions \
             WHERE status IN ('queued', 'started') ORDER BY seq",
        )
        .map_err(|e| format!("read state.db: {e}"))?;
    let rows = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| format!("read state.db: {e}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read state.db: {e}"))
}

/// The bad-routing-row warning is printed once per process.
static BAD_ROUTING_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether a gateway session of Hermes context `chat_id` is marked
/// `resume_pending` (#214).
///
/// Hermes `b5f15a6` keeps its session routing in `state.db`
/// (`gateway_routing`, one JSON `SessionEntry` per routing key;
/// `sessions.json` is only a mirror). A graceful restart marks every
/// running session `resume_pending` before its drain and again before the
/// drain timeout interrupts the remaining turns (`gateway/run_shutdown.py`
/// `_mark_running_sessions_resume_pending`); an unclean start promotes a
/// crash-left turn marker the same way (`gateway/session_lifecycle.py`
/// `recover_interrupted_turns`). Hermes's own startup auto-resume skips
/// sessions that hold admissions, as A2A sessions do
/// (`gateway/run_startup.py` `_schedule_resume_pending_sessions`,
/// `holds_admission`), so Hermes does not continue them by itself. The
/// session's next turn, within an hour, gets a recovery note
/// (`gateway/run_turn_runner.py` `_prepare_turn_message`); for a message
/// with text (every A2A one) it tells the model to answer that message and
/// skip the unfinished work (`gateway/run.py` `build_resume_recovery_note`).
/// The flag is cleared after a turn that finished normally. The adapter
/// still counts a marked session as "may continue" (#214): it cannot rule
/// out a next message there, and the model may act on the note anyway.
///
/// A row whose `entry_json` is not valid JSON is skipped with a warning
/// (Hermes skips such rows too), so one bad row cannot turn every lookup
/// into an error.
///
/// # Errors
///
/// The database cannot be opened or read (an older schema without
/// `gateway_routing` included).
// Hermes's own `state.db`: another program's database, not a connector
// store, so not `crate::sqlite_open`'s (#1337).
#[allow(clippy::disallowed_methods)]
pub fn read_resume_pending(db: &Path, chat_id: &str) -> Result<bool, String> {
    use rusqlite::OpenFlags;
    if !db.is_file() {
        return Err(format!("no {}", db.display()));
    }
    let conn = rusqlite::Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open state.db: {e}"))?;
    conn.busy_timeout(Duration::from_secs(2))
        .map_err(|e| format!("state.db: {e}"))?;
    let bad: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM gateway_routing WHERE NOT json_valid(entry_json)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("read state.db: {e}"))?;
    if bad > 0 && !BAD_ROUTING_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        batonly_core::elog!(
            "batonly-connector: warning: {bad} Hermes routing entr{} in state.db not valid JSON; skipped (said once)",
            if bad == 1 { "y is" } else { "ies are" }
        );
    }
    // `json_extract` reads JSON `true` as 1; it fails on invalid JSON, so
    // every call is guarded by `json_valid` in a `CASE`, which SQLite
    // evaluates in order (a plain `AND` may be reordered).
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM gateway_routing g \
           JOIN sessions s ON s.id = CASE WHEN json_valid(g.entry_json) \
             THEN json_extract(g.entry_json, '$.session_id') END \
           WHERE s.chat_id = ?1 AND CASE WHEN json_valid(g.entry_json) \
             THEN json_extract(g.entry_json, '$.resume_pending') END = 1)",
        [chat_id],
        |r| r.get::<_, bool>(0),
    )
    .map_err(|e| format!("read state.db: {e}"))
}

/// The gateway's control channel: one JSON line in, one out, then the
/// server closes (`gateway/control_socket.py`). The Unix socket or the
/// Windows named pipe, and what is done over it on every platform.
#[cfg(any(unix, windows))]
mod channel {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use futures_util::{SinkExt, StreamExt};
    use serde_json::{Value, json};
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    /// Hermes's native gateway protocol (`gateway/session_contract.py`).
    const WS_PROTOCOL: &str = "hermes-gateway-v1";
    /// The ticket subprotocol prefix (`hermes_cli/gateway_client.py`).
    const TICKET_PREFIX: &str = "hermes-gateway-ticket.";
    /// Largest control answer read (Hermes caps it at 512 KiB).
    pub(super) const MAX_CONTROL_ANSWER: usize = 512 * 1024;
    /// Largest WebSocket frame read.
    const MAX_FRAME: usize = 1024 * 1024;

    /// Where the control channel of one home is.
    pub(super) enum Channel {
        /// The Unix socket, owned by `uid`.
        #[cfg(unix)]
        Socket { path: PathBuf, uid: u32 },
        /// The Windows named pipe.
        #[cfg(windows)]
        Pipe { name: String },
    }

    impl Channel {
        /// The channel of resolved `home`.
        fn of(home: &Path) -> Result<Self, String> {
            #[cfg(unix)]
            {
                let uid = super::unix::owner_uid(home)?;
                let path = super::unix::socket_path(home, uid)?;
                Ok(Self::Socket { path, uid })
            }
            #[cfg(windows)]
            {
                super::pipe::check_home(home)?;
                Ok(Self::Pipe {
                    name: super::windows_pipe_name(&home.to_string_lossy()),
                })
            }
        }

        /// One request; its `result`, and the pid of the process that
        /// answered when the platform tells (Unix peer credentials).
        pub(super) async fn send_peer(
            &self,
            request: &Value,
        ) -> Result<(Value, Option<u32>), String> {
            let mut line = request.to_string();
            line.push('\n');
            let (answer, peer) = match self {
                #[cfg(unix)]
                Self::Socket { path, uid } => super::unix::exchange(path, *uid, &line).await?,
                #[cfg(windows)]
                Self::Pipe { name } => super::pipe::exchange(name, &line).await?,
            };
            Ok((parse_answer(&answer)?, peer))
        }
    }

    /// A control answer line: its `result` object, or why not.
    pub(super) fn parse_answer(line: &str) -> Result<Value, String> {
        let v: Value =
            serde_json::from_str(line).map_err(|_| "invalid control answer".to_owned())?;
        if v.get("ok") != Some(&Value::Bool(true)) || v.get("protocol") != Some(&json!(1)) {
            return Err(format!(
                "Hermes control channel refused: {}",
                bounded(v.get("error"))
            ));
        }
        v.get("result")
            .filter(|r| r.is_object())
            .cloned()
            .ok_or_else(|| "invalid control answer".into())
    }

    /// A resolved home as text, as Hermes reports `hermes_home` (on Windows
    /// without the `\\?\` prefix `canonicalize` adds).
    pub(super) fn home_text(home: &Path) -> String {
        let s = home.to_string_lossy();
        if cfg!(windows) {
            if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
                return format!(r"\\{rest}");
            }
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                return rest.to_owned();
            }
        }
        s.into_owned()
    }

    pub(super) fn bounded(v: Option<&Value>) -> String {
        let s = v.and_then(Value::as_str).unwrap_or("no reason");
        s.chars().take(120).collect()
    }

    /// The loopback `host:port` of an `http://` origin, refusing anything
    /// else (`gateway_runtime._endpoint`).
    pub(super) fn loopback_origin(origin: &str) -> Result<String, String> {
        let rest = origin
            .strip_prefix("http://")
            .ok_or_else(|| "the Hermes gateway's origin is not plain loopback http".to_owned())?;
        let addr: std::net::SocketAddr = rest
            .parse()
            .map_err(|_| "the Hermes gateway's origin is not an IP and port".to_owned())?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return Err("the Hermes gateway's origin is not loopback".into());
        }
        Ok(addr.to_string())
    }

    fn timed_out(what: &'static str) -> impl Fn(tokio::time::error::Elapsed) -> String {
        move |_| format!("Hermes {what} timed out")
    }

    /// An `identify` answer and where it came from.
    pub(super) struct Identified {
        pub(super) id: Value,
        pub(super) home: PathBuf,
        pub(super) channel: Channel,
        /// The answering process, when the platform tells.
        pub(super) peer_pid: Option<u32>,
    }

    /// `identify` on the control channel of the gateway on `home`.
    pub(super) async fn identify(home: &Path, timeout: Duration) -> Result<Identified, String> {
        let home = home
            .canonicalize()
            .map_err(|e| format!("{}: {e}", home.display()))?;
        let channel = Channel::of(&home)?;
        let request = json!({"protocol": 1, "id": 1, "verb": "identify"});
        let (id, peer_pid) = tokio::time::timeout(timeout, channel.send_peer(&request))
            .await
            .map_err(timed_out("identify"))??;
        Ok(Identified {
            id,
            home,
            channel,
            peer_pid,
        })
    }

    /// The gateway's loopback `host:port` and a one-use session ticket,
    /// from its control channel (`identify`, then `session-ticket`).
    async fn ticket(
        home: &Path,
        timeout: Duration,
        expected: Option<&super::GatewayIdentity>,
    ) -> Result<(String, String), String> {
        let Identified {
            id,
            home,
            channel,
            peer_pid,
        } = identify(home, timeout).await?;
        // Only the gateway the supervisor verified, answering itself.
        let mut answer = super::IdentifyAnswer::parse(&id)?;
        answer.peer_pid = peer_pid;
        if let Some(want) = expected
            && super::judge(&answer, &home_text(&home), cfg!(windows), Some(want), false)
                != super::Verdict::Ours
        {
            return Err(
                "the Hermes gateway answering is not the one the connector verified".into(),
            );
        }
        let named = answer.identity.pid;
        let home_s = home.to_string_lossy();
        let profile = id
            .get("served_profiles")
            .and_then(Value::as_array)
            .and_then(|ps| {
                let mut m = ps.iter().filter(|p| {
                    p.get("home")
                        .and_then(Value::as_str)
                        .and_then(|h| Path::new(h).canonicalize().ok())
                        .is_some_and(|h| h.to_string_lossy() == home_s)
                });
                let one = m.next();
                if m.next().is_some() { None } else { one }
            })
            .and_then(|p| p.get("profile_id").and_then(Value::as_str))
            .ok_or_else(|| "the Hermes gateway does not serve this home".to_owned())?
            .to_owned();
        let instance = id
            .get("instance_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "the Hermes gateway named no instance".to_owned())?
            .to_owned();
        let caps_ok = id
            .get("capabilities")
            .and_then(Value::as_array)
            .is_some_and(|c| c.iter().any(|c| c == "session-authority-v1"));
        if id.get("runtime_protocol") != Some(&json!(1)) || !caps_ok {
            return Err("the Hermes gateway has no session authority".into());
        }
        let addr = loopback_origin(id.get("api_origin").and_then(Value::as_str).unwrap_or(""))?;
        let mint = json!({"protocol": 1, "id": 1, "verb": "session-ticket", "params": {
            "profile_id": profile, "instance_id": instance, "purpose": "interactive"}});
        let (grant, peer) = tokio::time::timeout(timeout, channel.send_peer(&mint))
            .await
            .map_err(timed_out("session-ticket"))??;
        if peer.is_some_and(|p| p != named) {
            return Err("another process answered session-ticket".into());
        }
        let ticket = grant
            .get("ticket")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic() && b != b','))
            .ok_or_else(|| "the Hermes gateway minted no ticket".to_owned())?;
        if grant.get("instance_id").and_then(Value::as_str) != Some(instance.as_str()) {
            return Err("the Hermes gateway changed while minting a ticket".into());
        }
        Ok((addr, ticket.to_owned()))
    }

    /// One JSON-RPC call on the gateway's session authority; its `result`.
    pub(super) async fn rpc(
        home: &Path,
        timeout: Duration,
        expected: Option<&super::GatewayIdentity>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let (addr, ticket) = ticket(home, timeout, expected).await?;
        let mut req = format!("ws://{addr}/api/ws")
            .into_client_request()
            .map_err(|e| format!("WebSocket request: {e}"))?;
        req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_str(&format!("{WS_PROTOCOL}, {TICKET_PREFIX}{ticket}"))
                .map_err(|_| "invalid ticket".to_owned())?,
        );
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(timed_out("connect"))?
            .map_err(|e| format!("Hermes gateway listener: {e}"))?;
        let (mut ws, resp) =
            tokio::time::timeout(timeout, tokio_tungstenite::client_async(req, tcp))
                .await
                .map_err(timed_out("WebSocket handshake"))?
                .map_err(|e| format!("Hermes gateway WebSocket: {e}"))?;
        let chosen = resp
            .headers()
            .get("Sec-WebSocket-Protocol")
            .and_then(|v| v.to_str().ok());
        if chosen != Some(WS_PROTOCOL) {
            return Err("the Hermes gateway did not accept its own protocol".into());
        }
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        ws.send(Message::text(call.to_string()))
            .await
            .map_err(|e| format!("Hermes gateway WebSocket: {e}"))?;
        let answer = tokio::time::timeout(timeout, async {
            while let Some(frame) = ws.next().await {
                let frame = frame.map_err(|e| format!("Hermes gateway WebSocket: {e}"))?;
                let Message::Text(text) = frame else { continue };
                if text.len() > MAX_FRAME {
                    return Err("oversized frame from the Hermes gateway".to_owned());
                }
                let Ok(v) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if v.get("id") != Some(&json!(1)) {
                    continue; // an event frame
                }
                if let Some(e) = v.get("error") {
                    let reason = e
                        .get("message")
                        .or_else(|| e.get("data").and_then(|d| d.get("reason")));
                    return Err(format!("Hermes refused {method}: {}", bounded(reason)));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
            Err("the Hermes gateway closed the WebSocket".to_owned())
        })
        .await
        .map_err(timed_out("answer"))?;
        let _ = ws.close(None).await;
        answer
    }
}

/// The Unix control socket (`$HERMES_HOME/gateway.sock`, or the private
/// socket a `gateway.sock.path` pointer names).
#[cfg(unix)]
mod unix {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    use super::channel::MAX_CONTROL_ANSWER;

    /// This process's effective uid, which must own `home` (the connector
    /// created it) and be the control socket's peer.
    pub(super) fn owner_uid(home: &Path) -> Result<u32, String> {
        let uid = rustix::process::geteuid().as_raw();
        let m = std::fs::symlink_metadata(home).map_err(|e| format!("{}: {e}", home.display()))?;
        if !m.is_dir() || m.uid() != uid || m.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} is not a private directory of this user",
                home.display()
            ));
        }
        Ok(uid)
    }

    fn private(path: &Path, uid: u32, socket: bool) -> Result<(), String> {
        let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let kind = if socket {
            m.file_type().is_socket()
        } else {
            m.is_dir()
        };
        if !kind || m.uid() != uid || m.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} is not private to the connector",
                path.display()
            ));
        }
        Ok(())
    }

    /// Hermes's `_home_hash` of a resolved Unix home.
    pub(super) fn home_hash(home: &Path) -> String {
        super::home_hash(&home.to_string_lossy())
    }

    /// The control socket of the gateway on `home` (`gateway_runtime_discovery._socket_path`).
    pub(super) fn socket_path(home: &Path, uid: u32) -> Result<PathBuf, String> {
        let direct = home.join("gateway.sock");
        if std::fs::symlink_metadata(&direct).is_ok() {
            private(&direct, uid, true)?;
            return Ok(direct);
        }
        let pointer = home.join("gateway.sock.path");
        let m = std::fs::symlink_metadata(&pointer)
            .map_err(|e| format!("{}: no control socket ({e})", super::NO_GATEWAY))?;
        if !m.is_file() || m.uid() != uid || m.permissions().mode() & 0o077 != 0 {
            return Err("unsafe Hermes control socket pointer".into());
        }
        let raw = std::fs::read_to_string(&pointer).map_err(|e| format!("{e}"))?;
        if raw.len() > 4096 {
            return Err("invalid Hermes control socket pointer".into());
        }
        let target = PathBuf::from(raw.trim());
        let dir_ok = target
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n.to_string_lossy() == format!("hermes-gw-{}", home_hash(home)));
        if !target.is_absolute()
            || target.file_name().is_none_or(|n| n != "control.sock")
            || !dir_ok
        {
            return Err("invalid Hermes control socket pointer".into());
        }
        private(target.parent().unwrap_or(&target), uid, false)?;
        private(&target, uid, true)?;
        Ok(target)
    }

    /// One request line to the socket at `path`, whose peer must be `uid`;
    /// the answer line and the peer's pid (where the OS reports it).
    pub(super) async fn exchange(
        path: &Path,
        uid: u32,
        line: &str,
    ) -> Result<(String, Option<u32>), String> {
        let mut s = UnixStream::connect(path).await.map_err(|e| {
            // Nothing listens (a gateway that died leaves its socket file):
            // no gateway, not a slow one.
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) {
                format!("{}: {e}", super::NO_GATEWAY)
            } else {
                format!("Hermes control socket: {e}")
            }
        })?;
        let peer = s
            .peer_cred()
            .map_err(|e| format!("peer credentials: {e}"))?;
        if peer.uid() != uid {
            return Err("the Hermes control socket belongs to another user".into());
        }
        let peer_pid = peer.pid().and_then(|p| u32::try_from(p).ok());
        s.write_all(line.as_bytes())
            .await
            .map_err(|e| format!("Hermes control socket: {e}"))?;
        let mut reader = BufReader::new(s).take(MAX_CONTROL_ANSWER as u64);
        let mut answer = String::new();
        reader
            .read_line(&mut answer)
            .await
            .map_err(|e| format!("Hermes control socket: {e}"))?;
        Ok((answer, peer_pid))
    }
}

/// The Windows control pipe (`\\.\pipe\hermes-gateway-<hash>`, a DACL for
/// its creator only), through Tokio's named-pipe client. The client opens it
/// with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (Tokio's default,
/// as Hermes's own client does), so the gateway can identify the connector's
/// user but never act as it.
#[cfg(windows)]
mod pipe {
    use std::path::Path;
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    use super::channel::MAX_CONTROL_ANSWER;

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_PIPE_BUSY: i32 = 231;

    /// The home is a real directory (not a link): the pipe name is derived
    /// from its resolved path.
    pub(super) fn check_home(home: &Path) -> Result<(), String> {
        let m = std::fs::symlink_metadata(home).map_err(|e| format!("{}: {e}", home.display()))?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(format!("{} is not a directory", home.display()));
        }
        Ok(())
    }

    /// One request line to pipe `name`; the answer line, and the pid of
    /// the process that created the pipe instance the connector is
    /// connected to (from Windows, [`batonly_winpipe::server_pid`]), which
    /// must be the gateway the answer names. The caller bounds the time.
    pub(super) async fn exchange(name: &str, line: &str) -> Result<(String, Option<u32>), String> {
        let mut client = loop {
            match ClientOptions::new().open(name) {
                Ok(c) => break c,
                // Every instance is serving another client: wait for one.
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                    return Err(format!("{}: no control pipe", super::NO_GATEWAY));
                }
                Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                    return Err("the Hermes control pipe belongs to another user".into());
                }
                Err(e) => return Err(format!("Hermes control pipe: {e}")),
            }
        };
        // Who created this pipe instance, asked before anything is sent.
        let server = batonly_winpipe::server_pid(&client).map_err(|e| {
            format!("could not tell which process serves the Hermes control pipe: {e}")
        })?;
        client
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("Hermes control pipe: {e}"))?;
        let mut reader = BufReader::new(client).take(MAX_CONTROL_ANSWER as u64);
        let mut answer = String::new();
        reader
            .read_line(&mut answer)
            .await
            .map_err(|e| format!("Hermes control pipe: {e}"))?;
        Ok((answer, Some(server)))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn db_with(rows: &[(&str, &str, &str, &str, Option<&str>)]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, chat_id TEXT);
             CREATE TABLE session_admissions (seq INTEGER PRIMARY KEY, admission_id TEXT,
               request_id TEXT, target_session_id TEXT, status TEXT, outcome TEXT);
             CREATE TABLE state_meta (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE gateway_routing (scope TEXT NOT NULL DEFAULT '',
               session_key TEXT NOT NULL, entry_json TEXT NOT NULL, updated_at REAL NOT NULL,
               PRIMARY KEY (scope, session_key));",
        )
        .unwrap();
        for (adm, req, sid, status, outcome) in rows {
            c.execute(
                "INSERT OR IGNORE INTO sessions (id, chat_id) VALUES (?1, ?2)",
                [*sid, &format!("ctx-{sid}")],
            )
            .unwrap();
            c.execute(
                "INSERT INTO session_admissions (admission_id, request_id, target_session_id, status, outcome) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![adm, req, sid, status, outcome],
            )
            .unwrap();
        }
        (dir, db)
    }

    #[test]
    fn reads_the_latest_admission_of_a_task() {
        let (_d, db) = db_with(&[
            ("a1", "task-1", "s1", "terminal", Some("completed")),
            ("a2", "task-2", "s2", "started", None),
            ("a3", "task-2", "s2", "queued", None),
        ]);
        let a = read_admission(&db, "task-2").unwrap().unwrap();
        assert_eq!(a.admission_id, "a3");
        assert_eq!(a.session_id, "s2");
        assert_eq!(a.chat_id, "ctx-s2");
        assert_eq!(a.status, AdmissionStatus::Queued);
        let a = read_admission(&db, "task-1").unwrap().unwrap();
        assert_eq!(a.status, AdmissionStatus::Terminal);
        assert_eq!(a.outcome.as_deref(), Some("completed"));
        assert!(a.settled() && !a.replaced);
        // A replaced row: a successor binding names it (`retire_replaced_input`).
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute(
                "INSERT INTO state_meta (key, value) VALUES ('gateway.queued_replacement.v1.x', '\"a1\"')",
                [],
            )
            .unwrap();
        let a = read_admission(&db, "task-1").unwrap().unwrap();
        assert!(a.replaced && !a.settled() && a.handed_on());
        assert_eq!(read_admission(&db, "task-9").unwrap(), None);
        assert!(read_admission(&db.with_file_name("nope.db"), "task-1").is_err());
    }

    /// #449: a session is busy while an admission there runs or will (queued,
    /// started) or was handed to the running claim (`steering`); settled
    /// admissions and other sessions' do not count.
    #[test]
    fn reads_whether_a_session_is_busy() {
        let (_d, db) = db_with(&[
            ("a1", "task-1", "s1", "terminal", Some("completed")),
            ("a2", "task-2", "s1", "terminal", Some("interrupted")),
            ("a3", "task-3", "s2", "queued", None),
            ("a4", "task-4", "s3", "started", None),
            ("a5", "task-5", "s4", "terminal", Some("steering")),
            ("a6", "task-6", "s5", "terminal", Some("completed")),
            ("a7", "task-7", "s5", "queued", None),
        ]);
        for (sid, busy) in [
            ("s1", false),
            ("s2", true),
            ("s3", true),
            ("s4", true),
            ("s5", true),
            ("s9", false),
        ] {
            assert_eq!(read_session_busy(&db, sid).unwrap(), busy, "{sid}");
        }
        assert!(read_session_busy(&db.with_file_name("nope.db"), "s1").is_err());
    }

    #[test]
    fn reads_whether_a_context_is_resume_pending() {
        let (_d, db) = db_with(&[
            ("a1", "task-1", "s1", "terminal", Some("interrupted")),
            ("a2", "task-2", "s2", "terminal", Some("completed")),
        ]);
        let c = rusqlite::Connection::open(&db).unwrap();
        // As `SessionEntry.to_dict` writes them (`gateway/session.py`).
        for (key, sid, pending) in [("k1", "s1", true), ("k2", "s2", false)] {
            let entry = serde_json::json!({"session_key": key, "session_id": sid,
                "resume_pending": pending, "resume_reason": pending.then_some("restart_timeout")});
            c.execute(
                "INSERT INTO gateway_routing (scope, session_key, entry_json, updated_at) VALUES ('/h/sessions', ?1, ?2, 0)",
                rusqlite::params![key, entry.to_string()],
            )
            .unwrap();
        }
        assert!(read_resume_pending(&db, "ctx-s1").unwrap());
        assert!(!read_resume_pending(&db, "ctx-s2").unwrap());
        assert!(!read_resume_pending(&db, "ctx-none").unwrap());
        // A row that is not JSON is skipped, not an error for every lookup.
        c.execute(
            "INSERT INTO gateway_routing (scope, session_key, entry_json, updated_at) VALUES ('/h/sessions', 'k3', '{not json', 0)",
            [],
        )
        .unwrap();
        assert!(read_resume_pending(&db, "ctx-s1").unwrap());
        assert!(!read_resume_pending(&db, "ctx-s2").unwrap());
        // No routing table (another schema): an error, never "not pending".
        c.execute_batch("DROP TABLE gateway_routing").unwrap();
        assert!(read_resume_pending(&db, "ctx-s1").is_err());
        assert!(read_resume_pending(&db.with_file_name("nope.db"), "ctx-s1").is_err());
    }

    #[test]
    fn origin_must_be_loopback_http() {
        assert_eq!(
            channel::loopback_origin("http://127.0.0.1:4321").unwrap(),
            "127.0.0.1:4321"
        );
        assert!(channel::loopback_origin("http://[::1]:4321").is_ok());
        for bad in [
            "https://127.0.0.1:4321",
            "http://10.0.0.1:4321",
            "http://localhost:4321",
            "http://127.0.0.1:0",
            "http://127.0.0.1:1/x",
            "",
        ] {
            assert!(channel::loopback_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn home_hash_matches_hermes() {
        // Python: hashlib.sha256(b"/tmp/h").hexdigest()[:16]
        assert_eq!(unix::home_hash(Path::new("/tmp/h")), "1fc60e063670db10");
    }

    #[test]
    fn control_answers_are_checked() {
        let ok = channel::parse_answer(r#"{"ok": true, "protocol": 1, "result": {"pid": 3}}"#);
        assert_eq!(ok.unwrap()["pid"], serde_json::json!(3));
        for bad in [
            r#"{"ok": false, "protocol": 1, "error": "unknown verb"}"#,
            r#"{"ok": true, "protocol": 2, "result": {}}"#,
            r#"{"ok": true, "protocol": 1, "result": 5}"#,
            r#"{"ok": true, "protocol": 1}"#,
            "not json",
            "",
        ] {
            assert!(channel::parse_answer(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn control_socket_pointer_is_checked() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let uid = std::fs::metadata(&home).unwrap().uid();
        assert!(unix::socket_path(&home, uid).is_err(), "no socket at all");
        let pointer = home.join("gateway.sock.path");
        std::fs::write(&pointer, "/tmp/elsewhere/control.sock").unwrap();
        std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(unix::socket_path(&home, uid).is_err(), "wrong directory");
        std::fs::set_permissions(&pointer, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(unix::socket_path(&home, uid).is_err(), "readable by others");
    }
}

/// What runs on every platform (the Windows pipe name is checked on Unix
/// too).
#[cfg(test)]
mod pure_tests {
    use super::*;

    /// #438: what a `pause-for-update` answer means, from a gateway that
    /// predates "restart when idle" and from one that has it.
    #[test]
    fn pause_answers_old_and_new() {
        use serde_json::json;
        // An older gateway: no `force` in the answer, it drains now.
        let old =
            json!({"pausing": true, "already_stopping": false, "pid": 7, "drain_timeout": 30.0});
        assert_eq!(pause_of(&old), Pause::Draining);
        let stopping = json!({"pausing": false, "already_stopping": true, "pid": 7});
        assert_eq!(pause_of(&stopping), Pause::Draining);
        let refused = json!({"pausing": false, "already_stopping": false, "pid": 7});
        assert_eq!(pause_of(&refused), Pause::Refused);
        assert!(!Pause::Refused.stopping());
        // A newer one, not forced: it waits for idle.
        let idle = json!({"pausing": true, "already_stopping": false, "pid": 7,
            "drain_timeout": 30.0, "force": false, "waiting_on": [{"kind": "chat"}]});
        assert_eq!(
            pause_of(&idle),
            Pause::WhenIdle {
                drain: Duration::from_secs(30)
            }
        );
        // A bad or missing drain timeout: 30 s; a huge one is capped.
        let odd = json!({"pausing": true, "force": false, "drain_timeout": "x"});
        assert_eq!(
            pause_of(&odd),
            Pause::WhenIdle {
                drain: Duration::from_secs(30)
            }
        );
        let huge = json!({"pausing": true, "force": false, "drain_timeout": 1e12});
        assert_eq!(
            pause_of(&huge),
            Pause::WhenIdle {
                drain: Duration::from_secs(3600)
            }
        );
        // Forced: it stops now.
        let forced = json!({"pausing": true, "pid": 7, "drain_timeout": 0.0, "force": true});
        assert_eq!(pause_of(&forced), Pause::Draining);
    }

    #[test]
    fn the_windows_pipe_name_matches_hermes() {
        // Python on Windows: os.path.normcase lower-cases and turns `/` into
        // `\`; hashlib.sha256(r"c:\users\b\appdata\batonly\connector\
        // batonly-shared\hermes\research".encode()).hexdigest()[:16]
        let want = r"\\.\pipe\hermes-gateway-f9ba8c07837533f1";
        for home in [
            r"C:\Users\B\AppData\batonly\connector\batonly-shared\hermes\research",
            r"\\?\C:\Users\B\AppData\batonly\connector\batonly-shared\hermes\research",
            "c:/users/b/appdata/batonly/connector/batonly-shared/hermes/research",
        ] {
            assert_eq!(windows_pipe_name(home), want, "{home}");
        }
        assert_ne!(windows_pipe_name(r"C:\Users\B\other"), want);
    }
}

/// #425 R-B: what a crash left in a copy's home is ended before its gateway
/// serves.
#[cfg(test)]
mod drain_tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A home's leftover admissions, as the control sees them.
    #[derive(Debug, Default)]
    struct Leftovers {
        open: Mutex<Vec<(String, String)>>,
        cancels: Mutex<Vec<String>>,
        /// The first cancel fails (the socket not up yet).
        fail_first_cancel: AtomicBool,
        /// A cancel ends the admission (a real one does, soon after).
        cancel_ends: bool,
        /// The home cannot be read.
        read_fails: bool,
        /// An admission that appears after the first cancel (a turn the
        /// gateway admitted meanwhile).
        appears: Mutex<Option<(String, String)>>,
        /// A cancel that never answers.
        cancel_hangs: bool,
    }

    impl Leftovers {
        fn with(open: &[(&str, &str)], cancel_ends: bool) -> Self {
            Self {
                open: Mutex::new(
                    open.iter()
                        .map(|(s, a)| ((*s).to_owned(), (*a).to_owned()))
                        .collect(),
                ),
                cancel_ends,
                ..Self::default()
            }
        }
    }

    #[async_trait]
    impl HermesControl for Leftovers {
        async fn admission(&self, _task_id: &str) -> Result<Option<Admission>, String> {
            Ok(None)
        }
        async fn cancel_admission(&self, _session: &str, admission: &str) -> Result<(), String> {
            self.cancels.lock().unwrap().push(admission.to_owned());
            if self.cancel_hangs {
                std::future::pending::<()>().await;
            }
            if let Some(new) = self.appears.lock().unwrap().take() {
                self.open.lock().unwrap().push(new);
            }
            if self.fail_first_cancel.swap(false, Ordering::SeqCst) {
                return Err("control socket not up yet".into());
            }
            if self.cancel_ends {
                self.open.lock().unwrap().retain(|(_, a)| a != admission);
            }
            Ok(())
        }
        async fn gateway(&self) -> Result<GatewayInstance, String> {
            Err("not used".into())
        }
        async fn resume_pending(&self, _chat_id: &str) -> Result<bool, String> {
            Ok(false)
        }
        async fn open_admissions(&self) -> Result<Vec<(String, String)>, String> {
            if self.read_fails {
                return Err("read state.db: disk I/O error".into());
            }
            Ok(self.open.lock().unwrap().clone())
        }
    }

    /// A control that cannot list admissions (the trait's default).
    #[derive(Debug)]
    struct CannotList;

    #[async_trait]
    impl HermesControl for CannotList {
        async fn admission(&self, _task_id: &str) -> Result<Option<Admission>, String> {
            Ok(None)
        }
        async fn cancel_admission(&self, _s: &str, _a: &str) -> Result<(), String> {
            Ok(())
        }
        async fn gateway(&self) -> Result<GatewayInstance, String> {
            Err("not used".into())
        }
        async fn resume_pending(&self, _chat_id: &str) -> Result<bool, String> {
            Ok(false)
        }
    }

    const POLL: Duration = Duration::from_millis(200);

    /// Only `queued` and `started` admissions are leftovers, oldest first;
    /// a home with no `state.db` has none.
    #[test]
    fn the_open_admissions_are_the_queued_and_started_ones() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        assert_eq!(read_open_admissions(&db).unwrap(), Vec::new());
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE session_admissions (seq INTEGER PRIMARY KEY, admission_id TEXT,
               request_id TEXT, target_session_id TEXT, status TEXT, outcome TEXT);
             INSERT INTO session_admissions (admission_id, request_id, target_session_id, status)
               VALUES ('a1', 't1', 's1', 'terminal'), ('a2', 't2', 's1', 'started'),
                      ('a3', 't3', 's2', 'queued'), ('a4', 't4', 's2', 'unknown');",
        )
        .unwrap();
        assert_eq!(
            read_open_admissions(&db).unwrap(),
            vec![
                ("s1".to_owned(), "a2".to_owned()),
                ("s2".to_owned(), "a3".to_owned())
            ]
        );
    }

    /// Each leftover is cancelled once, and the start goes on once none is
    /// left.
    #[tokio::test(start_paused = true)]
    async fn each_leftover_admission_is_cancelled_before_the_gateway_serves() {
        let c = Leftovers::with(&[("s1", "a2"), ("s2", "a3")], true);
        assert_eq!(
            drain_admissions(&c, STALE_ADMISSION_BOUND, POLL).await,
            Ok(2)
        );
        assert_eq!(*c.cancels.lock().unwrap(), vec!["a2", "a3"]);
        assert!(c.open.lock().unwrap().is_empty());
        // Nothing left: nothing is cancelled.
        let none = Leftovers::with(&[], true);
        assert_eq!(
            drain_admissions(&none, STALE_ADMISSION_BOUND, POLL).await,
            Ok(0)
        );
        assert!(none.cancels.lock().unwrap().is_empty());
    }

    /// A leftover that a cancel does not end fails the start
    /// `stale_admission` at the bound, not before.
    #[tokio::test(start_paused = true)]
    async fn a_leftover_that_does_not_end_fails_the_start_at_the_bound() {
        let c = Leftovers::with(&[("s1", "a2")], false);
        let started = tokio::time::Instant::now();
        // A poll that does not divide the bound: the last look is at the
        // deadline, not one poll past it (kimi3 K4).
        let r = drain_admissions(&c, STALE_ADMISSION_BOUND, Duration::from_millis(300)).await;
        assert!(
            matches!(&r, Err(e) if e.starts_with("stale_admission: 1 admission(s) still open")),
            "{r:?}"
        );
        assert_eq!(started.elapsed(), STALE_ADMISSION_BOUND);
        assert_eq!(*c.cancels.lock().unwrap(), vec!["a2"], "asked once");
    }

    /// A cancel that failed is asked again at the next look.
    #[tokio::test(start_paused = true)]
    async fn a_failed_cancel_is_asked_again() {
        let c = Leftovers::with(&[("s1", "a2")], true);
        c.fail_first_cancel.store(true, Ordering::SeqCst);
        assert_eq!(
            drain_admissions(&c, STALE_ADMISSION_BOUND, POLL).await,
            Ok(1)
        );
        assert_eq!(*c.cancels.lock().unwrap(), vec!["a2", "a2"]);
    }

    /// B5e K3: an admission that appears during the drain is cancelled too
    /// (each look lists them again).
    #[tokio::test(start_paused = true)]
    async fn an_admission_that_appears_during_the_drain_is_cancelled_too() {
        let c = Leftovers::with(&[("s1", "a2")], true);
        *c.appears.lock().unwrap() = Some(("s3".to_owned(), "a9".to_owned()));
        assert_eq!(
            drain_admissions(&c, STALE_ADMISSION_BOUND, POLL).await,
            Ok(2)
        );
        assert_eq!(*c.cancels.lock().unwrap(), vec!["a2", "a9"]);
    }

    /// B5e K2: a cancel that never answers does not carry the start past
    /// the bound.
    #[tokio::test(start_paused = true)]
    async fn a_cancel_that_never_answers_ends_at_the_bound() {
        let c = Leftovers {
            cancel_hangs: true,
            ..Leftovers::with(&[("s1", "a2")], true)
        };
        let started = tokio::time::Instant::now();
        let r = drain_admissions(&c, STALE_ADMISSION_BOUND, POLL).await;
        assert!(
            matches!(&r, Err(e) if e == "stale_admission: the bound was reached"),
            "{r:?}"
        );
        assert_eq!(started.elapsed(), STALE_ADMISSION_BOUND);
    }

    /// What cannot be read is not taken as empty: a home that cannot be
    /// read, and a control that cannot list, fail the start at the bound.
    #[tokio::test(start_paused = true)]
    async fn a_home_that_cannot_be_read_fails_closed() {
        let c = Leftovers {
            read_fails: true,
            ..Leftovers::default()
        };
        let r = drain_admissions(&c, STALE_ADMISSION_BOUND, POLL).await;
        assert!(
            matches!(&r, Err(e) if e == "stale_admission: read state.db: disk I/O error"),
            "{r:?}"
        );
        let r = drain_admissions(&CannotList, STALE_ADMISSION_BOUND, POLL).await;
        assert!(
            matches!(&r, Err(e) if e == "stale_admission: not supported"),
            "{r:?}"
        );
    }
}
