//! `batonly task host`: A's side of this data directory, hosted without a
//! window (#362, the Mode 3A live exit test). Hidden: a tool for scripted
//! runs, not a second user interface.
//!
//! It starts the backend the desktop app starts
//! ([`RelayBackend`], through [`RelayBackend::start_as`]): the same worker,
//! the same hold on the data directory (`requester.lock`), the same Mode 3
//! orchestrator, key minting, keep-awake and wake handling. What the app's
//! window asks through its commands, a script asks here in lines of JSON:
//!
//! ```text
//! stdin   {"id":1,"cmd":"send","peer":"Sam","agent":"research","text":"...","mode":3,"spend":"0.10","keep_s":120}
//! stdout  {"id":1,"ok":true,"result":{...the task...}}
//! stdout  {"event":"task-updated","task":{...}}
//! stdout  {"id":2,"ok":false,"error":{"code":"spend_cap_missing","message":"...","params":{...}}}
//! ```
//!
//! One line in, one answer line out, in order; events come in between as
//! the worker reports them (a reader that falls far behind loses the oldest
//! events, never an answer: [`Out`]). Each command is the app command of the same
//! name and makes the same backend call, so what the app refuses is refused
//! here with the same code. There is no `mark_own_device`: that needs a
//! person at a terminal (`batonly pair own`). `quit`, the end of the input
//! or Ctrl-C stops the backend's worker in order and waits for it, for a
//! bounded time ([`stop_within`]); the last line says whether that worked.
//! Logs go to standard error.

use std::collections::VecDeque;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc};
use std::time::Duration;

use batonly_client::backend::{AppBackend, BackendError, EventSink};
use batonly_client::mode3::view::Mode3Send;
use batonly_client::model::{Caps, PeerStatus, SendTaskRequest, TaskView};
use batonly_client::relay_backend::{ModelKeys, RelayBackend};
use batonly_client::requester::Holder;
use batonly_core::grant::Mode2Provider;
use batonly_core::mode3::{EgressEntry, Resources};
use batonly_core::types::Usd;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::commands::{clean_line, json_line};
use crate::exit;

/// The longest command line read, bytes. A longer one is answered
/// `line_too_long` and skipped.
const MAX_LINE: usize = 1024 * 1024;

/// The event names, as the desktop app emits them to its window.
const TASK_EVENT: &str = "task-updated";
const AGENTS_EVENT: &str = "agents-updated";
const PEERS_EVENT: &str = "peers-updated";
const STATUS_EVENT: &str = "status-updated";

/// The line was not a JSON object.
const BAD_JSON: &str = "bad_json";
/// A field is missing, of the wrong type, or not one the command takes.
const BAD_REQUEST: &str = "bad_request";
/// `cmd` names no command.
const UNKNOWN_COMMAND: &str = "unknown_command";
/// The line is longer than [`MAX_LINE`].
const LINE_TOO_LONG: &str = "line_too_long";
/// A backend failure without a code of its own: what the app's commands
/// that answer `{code, params}` call it too.
const INTERNAL: &str = "internal";

/// How many events wait for a reader that is slow before the oldest is
/// dropped ([`Out`]).
const EVENT_QUEUE: usize = 1024;
/// How many answers wait for a reader that is slow before the host stops
/// taking commands until some are read ([`Out::answer`]). None is dropped.
const ANSWER_QUEUE: usize = 4096;
/// Told once events were dropped, with how many.
const DROPPED_EVENT: &str = "events-dropped";
/// How long the stop waits for the backend's worker ([`stop_within`]).
const STOP_LIMIT: Duration = Duration::from_secs(20);
/// How long the stop waits for the last lines to be written.
const FLUSH_LIMIT: Duration = Duration::from_secs(5);
/// How often the host looks whether it was told to stop, or its worker
/// died, while no command comes.
const LOOK_EVERY: Duration = Duration::from_millis(250);
/// What stands in for any text that names the model key file.
const KEY_TEXT: &str = "the OpenRouter key file is missing or unreadable (see the data directory)";

/// What waits to be written.
struct Queue {
    /// Answers and the first and last lines: never dropped.
    kept: VecDeque<String>,
    /// Events: at most `cap`; a new one pushes the oldest out.
    events: VecDeque<String>,
    cap: usize,
    /// How many kept lines may wait before an answer waits ([`Out::answer`]).
    kept_cap: usize,
    /// Events dropped since the reader was last told.
    dropped: u64,
    /// The last line (`stopped`): written when nothing else waits. Once it
    /// is set nothing more is queued, so nothing can follow it.
    last: Option<String>,
    sealed: bool,
    /// A line is with the writer now.
    writing: bool,
    closed: bool,
}

/// Where answers and events go: one JSON value per line, written by a
/// thread of its own, so a reader that stopped reading never holds up the
/// backend's worker (which reports events) or the commands. Answers are
/// kept and go first (so an answer can overtake events queued before it).
/// Events wait in a bounded queue: when it is full the oldest is dropped,
/// and the reader is told how many were (`events-dropped`) before the next
/// event. The last line comes after everything else.
pub(crate) struct Out(Arc<(Mutex<Queue>, Condvar)>);

impl Out {
    /// # Errors
    ///
    /// The writer thread could not be started: nothing would be written.
    pub(crate) fn new(to: Box<dyn Write + Send>) -> std::io::Result<Self> {
        Self::with_capacity(to, EVENT_QUEUE, ANSWER_QUEUE)
    }

    fn with_capacity(
        mut to: Box<dyn Write + Send>,
        cap: usize,
        kept_cap: usize,
    ) -> std::io::Result<Self> {
        let shared = Arc::new((
            Mutex::new(Queue {
                kept: VecDeque::new(),
                events: VecDeque::new(),
                cap,
                kept_cap,
                dropped: 0,
                last: None,
                sealed: false,
                writing: false,
                closed: false,
            }),
            Condvar::new(),
        ));
        let theirs = Arc::clone(&shared);
        let writer = move || {
            let (queue, changed) = &*theirs;
            loop {
                let line = {
                    let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
                    loop {
                        if let Some(line) = q.kept.pop_front() {
                            // An answer that waited for room may go on.
                            changed.notify_all();
                            break line;
                        }
                        if q.dropped > 0 {
                            let count = std::mem::take(&mut q.dropped);
                            break json_line(&json!({"event": DROPPED_EVENT, "count": count}));
                        }
                        if let Some(line) = q.events.pop_front() {
                            break line;
                        }
                        if let Some(line) = q.last.take() {
                            break line;
                        }
                        q.writing = false;
                        changed.notify_all();
                        if q.closed {
                            return;
                        }
                        q = changed.wait(q).unwrap_or_else(PoisonError::into_inner);
                    }
                };
                // A reader that went away is not an error here: the input
                // ends next, and that stops the host.
                let _ = to.write_all(line.as_bytes());
                let _ = to.write_all(b"\n");
                let _ = to.flush();
            }
        };
        std::thread::Builder::new()
            .name("batonly-host-out".into())
            .spawn(writer)?;
        Ok(Self(shared))
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue a line that is never dropped (`ready`).
    fn keep(&self, value: &Value) {
        let line = json_line(value);
        let mut q = self.queue();
        if q.sealed {
            return;
        }
        q.kept.push_back(line);
        q.writing = true;
        self.0.1.notify_all();
    }

    /// Queue an answer. Answers are never dropped: when [`ANSWER_QUEUE`] of
    /// them wait for a reader that reads nothing, this waits for room, and
    /// with it the host takes no further command, until the reader reads
    /// or `stop` is set.
    fn answer(&self, value: &Value, stop: &AtomicBool) {
        let line = json_line(value);
        let (_, changed) = &*self.0;
        let mut q = self.queue();
        while q.kept.len() >= q.kept_cap && !q.sealed && !stop.load(Ordering::Acquire) {
            q = changed
                .wait_timeout(q, LOOK_EVERY)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if q.sealed {
            return;
        }
        q.kept.push_back(line);
        q.writing = true;
        changed.notify_all();
    }

    /// Queue an event. Never waits for the reader.
    fn event(&self, value: &Value) {
        let line = json_line(value);
        let mut q = self.queue();
        if q.sealed {
            return;
        }
        if q.events.len() >= q.cap {
            q.events.pop_front();
            q.dropped += 1;
        }
        q.events.push_back(line);
        q.writing = true;
        self.0.1.notify_all();
    }

    /// No more lines: wait until everything queued is written, at most
    /// `within`. `false`: the reader did not take it in time.
    fn finish(&self, within: Duration) -> bool {
        let (_, changed) = &*self.0;
        let mut q = self.queue();
        q.closed = true;
        changed.notify_all();
        let (q, _) = changed
            .wait_timeout_while(q, within, |q| q.writing)
            .unwrap_or_else(PoisonError::into_inner);
        !q.writing
    }

    /// [`Self::finish`] with `last` as the last line: it is written after
    /// every answer and event queued so far, and nothing queued from now on
    /// is written at all (a worker that did not stop may still report).
    fn finish_with(&self, last: &Value, within: Duration) -> bool {
        let line = json_line(last);
        {
            let mut q = self.queue();
            if !q.sealed {
                q.sealed = true;
                q.last = Some(line);
                q.writing = true;
            }
        }
        self.finish(within)
    }
}

impl Drop for Out {
    /// The writer ends once what is queued is written.
    fn drop(&mut self) {
        self.queue().closed = true;
        self.0.1.notify_all();
    }
}

/// The backend's updates, as event lines.
struct Events(Arc<Out>);

impl EventSink for Events {
    fn task_updated(&self, _previous: Option<&TaskView>, current: &TaskView) {
        self.0.event(&json!({"event": TASK_EVENT, "task": current}));
    }

    fn agents_changed(&self) {
        self.0.event(&json!({"event": AGENTS_EVENT}));
    }

    fn peers_changed(&self) {
        self.0.event(&json!({"event": PEERS_EVENT}));
    }

    fn status_changed(&self) {
        self.0.event(&json!({"event": STATUS_EVENT}));
    }
}

/// Keeps where the model key is kept out of what the host writes. The
/// backend's texts about a missing or unusable key name the key file (the
/// app shows them to its user, in its own window); a script's output is
/// kept and passed on, so here such a text is replaced whole.
struct Hide(String);

impl Hide {
    fn new(key_file: &Path) -> Self {
        Self(key_file.display().to_string())
    }

    fn text(&self, text: &str) -> String {
        if !self.0.is_empty() && text.contains(&self.0) {
            KEY_TEXT.to_owned()
        } else {
            text.to_owned()
        }
    }

    fn value(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.text(s),
            Value::Array(a) => a.iter_mut().for_each(|v| self.value(v)),
            Value::Object(o) => o.values_mut().for_each(|v| self.value(v)),
            _ => {}
        }
    }

    fn failure(&self, mut e: Failure) -> Failure {
        e.message = self.text(&e.message);
        e.params.values_mut().for_each(|v| self.value(v));
        e
    }
}

/// Why a command was not done.
#[derive(Debug, Clone, PartialEq)]
struct Failure {
    code: String,
    message: String,
    params: Map<String, Value>,
}

impl Failure {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            params: Map::new(),
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(BAD_REQUEST, message)
    }

    /// A failure without a code of its own: `internal`, with the text as
    /// `params.message` too, where the app's commands put it.
    fn internal(message: impl Into<String>) -> Self {
        let mut e = Self::new(INTERNAL, message);
        e.params.insert("message".into(), e.message.clone().into());
        e
    }

    fn json(&self) -> Value {
        json!({"code": self.code, "message": self.message, "params": self.params})
    }
}

/// A backend refusal as the app's commands give it: the backend's own code
/// where it has one, else `internal` with the text as `params.message`.
/// `message` is the text the app shows.
impl From<BackendError> for Failure {
    fn from(e: BackendError) -> Self {
        let message = e.to_string();
        match e {
            BackendError::Coded { code, params } => Self {
                code: code.to_owned(),
                message,
                params,
            },
            e => match e.code() {
                Some(code) => Self::new(code, message),
                None => Self::internal(message),
            },
        }
    }
}

/// `send`: the app's `send_task`, with the agent named as `batonly task
/// send` names it (`peer` and `agent`) or by its key (`agent_key`, as
/// `list_agents` gives it).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SendArgs {
    agent_key: Option<String>,
    /// The paired device: its name, its device ID, or the start of its ID.
    peer: Option<String>,
    /// The agent's ID. Absent: the device's only agent.
    agent: Option<String>,
    text: String,
    /// The compute mode. Absent only with `payer: "them"` (then 1).
    mode: Option<u8>,
    /// `"them"`: one of B's free tasks, B pays and no key is used. It is
    /// mode 1 (`mode`, if given, must be 1).
    payer: Option<Payer>,
    skill: Option<String>,
    /// USD as a string, like `"0.10"`.
    spend: Option<Usd>,
    wall_clock: Option<u64>,
    turns: Option<u64>,
    // Mode 3 only (`Mode3Send`).
    keep_s: Option<u64>,
    battery_ok: Option<bool>,
    keep_for_inspection: Option<bool>,
    resources: Option<Resources>,
    egress: Option<Vec<EgressEntry>>,
}

/// Who pays for a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Payer {
    /// B: one of the free tasks its grant gives.
    Them,
}

/// `send_again_you_pay`: the task, and the user's own caps. `spend` is
/// required and never taken from the old task, B's free limit or the grant.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SendAgain {
    local_id: String,
    /// USD as a string, like `"0.50"`: the user's own cap.
    spend: Usd,
    wall_clock: Option<u64>,
    turns: Option<u64>,
}

/// `auto_pay`: which provider's setting (default: `openrouter`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoPayOf {
    provider: Option<Mode2Provider>,
}

/// `set_auto_pay`: on with `spend` (and `daily`), or off with `spend: null`
/// (or absent). Off is the default.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAutoPay {
    provider: Option<Mode2Provider>,
    spend: Option<Usd>,
    daily: Option<Usd>,
}

/// A command about one task: the app's `local_id` argument.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OneTask {
    local_id: String,
}

/// `unmark_own_device`: the app's `device_id` argument.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OneDevice {
    device_id: String,
}

/// A command that takes nothing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

fn provider_name(p: Mode2Provider) -> &'static str {
    match p {
        Mode2Provider::OpenRouter => "openrouter",
    }
}

fn args<T: serde::de::DeserializeOwned>(given: Map<String, Value>) -> Result<T, Failure> {
    serde_json::from_value(Value::Object(given)).map_err(|e| Failure::bad_request(e.to_string()))
}

fn value<T: serde::Serialize>(v: &T) -> Result<Value, Failure> {
    serde_json::to_value(v).map_err(|e| Failure::internal(e.to_string()))
}

/// The key of the agent `send` names. With `peer`: first the one paired
/// device it names (by name, device ID or the start of its ID; a name two
/// paired devices share names neither), then that device's agent with that
/// agent ID, which must be exactly one. A device whose Agent Card has not
/// arrived has no agent yet: the send is refused, never passed to another
/// device of the same name.
fn agent_key(b: &dyn AppBackend, send: &SendArgs) -> Result<String, Failure> {
    const ONE_WAY: &str = "give `agent_key`, or `peer` (and `agent`), not both";
    let peer = match (&send.agent_key, &send.peer) {
        (Some(_), Some(_)) => return Err(Failure::bad_request(ONE_WAY)),
        (Some(_), None) if send.agent.is_some() => return Err(Failure::bad_request(ONE_WAY)),
        (Some(key), None) => return Ok(key.clone()),
        (None, None) => return Err(Failure::bad_request("missing field `peer` or `agent_key`")),
        (None, Some(peer)) => peer,
    };
    let named = || match &send.agent {
        Some(agent) => format!("{peer}/{agent}"),
        None => peer.clone(),
    };
    // A device that unpaired this one is only a notice: nothing goes to it.
    let peers = b.peers()?;
    let paired = || {
        peers
            .iter()
            .filter(|p| p.status != PeerStatus::UnpairedByPeer)
    };
    let device = if let Some(exact) = paired().find(|p| p.device_id == *peer) {
        exact
    } else {
        let mut found = paired().filter(|p| {
            !peer.is_empty()
                && (p.name.as_deref() == Some(peer.as_str())
                    || p.device_id.starts_with(peer.as_str()))
        });
        match (found.next(), found.next()) {
            (Some(p), None) => p,
            (None, _) => return Err(BackendError::UnknownAgent(named()).into()),
            (Some(_), Some(_)) => {
                return Err(Failure::bad_request(format!(
                    "more than one paired device matches {peer}: give its device ID, or `agent_key`"
                )));
            }
        }
    };
    let agents = b.agents()?;
    let mut found = agents.iter().filter(|a| {
        a.key.split_once('/').map(|(d, _)| d) == Some(device.device_id.as_str())
            && send.agent.as_ref().is_none_or(|id| a.agent_id == *id)
    });
    match (found.next(), found.next()) {
        (Some(a), None) => Ok(a.key.clone()),
        (None, _) => Err(BackendError::UnknownAgent(named()).into()),
        (Some(_), Some(_)) => Err(Failure::bad_request(format!(
            "more than one agent matches {}: name the agent, or give `agent_key`",
            named()
        ))),
    }
}

/// The app's send request for `send`. The Mode 3 options go with Mode 3
/// only; anything else that is wrong with it is the backend's to refuse.
fn send_request(b: &dyn AppBackend, send: SendArgs) -> Result<SendTaskRequest, Failure> {
    let agent_key = agent_key(b, &send)?;
    let mode = match (send.mode, send.payer) {
        (None, None) => return Err(Failure::bad_request("missing field `mode`")),
        (Some(m), Some(Payer::Them)) if m != 1 => {
            return Err(Failure::bad_request(
                "`payer: \"them\"` is a free task: mode 1, or no `mode`",
            ));
        }
        (Some(m), _) => m,
        (None, Some(Payer::Them)) => 1,
    };
    let mode3_given = send.keep_s.is_some()
        || send.battery_ok.is_some()
        || send.keep_for_inspection.is_some()
        || send.resources.is_some()
        || send.egress.is_some();
    if mode3_given && mode != 3 {
        return Err(Failure::bad_request(
            "`keep_s`, `battery_ok`, `keep_for_inspection`, `resources` and `egress` go with mode 3 only",
        ));
    }
    Ok(SendTaskRequest {
        agent_key,
        skill_id: send.skill,
        mode,
        caps: Caps {
            spend_usd: send.spend,
            wall_clock_s: send.wall_clock,
            turns: send.turns,
        },
        prompt: send.text,
        // No files: the app attaches only what its user picked in a dialog,
        // and there is no dialog here.
        attachments: Vec::new(),
        follow_up_of: None,
        notices_shown_ms: None,
        mode3: (mode == 3).then(|| Mode3Send {
            resources: send.resources,
            egress: send.egress,
            keep_s: send.keep_s,
            keep_for_inspection: send.keep_for_inspection.unwrap_or(false),
            battery_ok: send.battery_ok.unwrap_or(false),
        }),
        card: None,
    })
}

/// Every command, for the `unknown_command` answer and the docs.
const COMMANDS: [&str; 13] = [
    "send",
    "send_again_you_pay",
    "auto_pay",
    "set_auto_pay",
    "cancel",
    "resubmit",
    "unmark_own_device",
    "power_status",
    "get_task",
    "list_tasks",
    "list_agents",
    "status",
    "quit",
];

/// Run the command `cmd` with the fields `given`: the backend call the
/// app's command of that name makes.
fn dispatch(b: &dyn AppBackend, cmd: &str, given: Map<String, Value>) -> Result<Value, Failure> {
    match cmd {
        "send" => {
            let request = send_request(b, args(given)?)?;
            value(&b.send(request)?)
        }
        // "Send again, you pay": the user's own command, with their own
        // caps; nothing else in the host pays unless `set_auto_pay` is on.
        "send_again_you_pay" => {
            let a: SendAgain = args(given)?;
            let caps = Caps {
                spend_usd: Some(a.spend),
                wall_clock_s: a.wall_clock,
                turns: a.turns,
            };
            value(&b.send_again_you_pay(&a.local_id, caps)?)
        }
        "auto_pay" => {
            let a: AutoPayOf = args(given)?;
            let p = a.provider.unwrap_or(Mode2Provider::OpenRouter);
            Ok(crate::task::auto_pay_json(
                provider_name(p),
                b.auto_pay(p)?.as_ref(),
            ))
        }
        "set_auto_pay" => {
            let a: SetAutoPay = args(given)?;
            if a.spend.is_none() && a.daily.is_some() {
                return Err(Failure::bad_request("`daily` needs `spend`"));
            }
            let p = a.provider.unwrap_or(Mode2Provider::OpenRouter);
            b.set_auto_pay(
                p,
                a.spend.map(|s| s.to_string()),
                a.daily.map(|d| d.to_string()),
            )?;
            Ok(crate::task::auto_pay_json(
                provider_name(p),
                b.auto_pay(p)?.as_ref(),
            ))
        }
        "cancel" => {
            let t: OneTask = args(given)?;
            value(&b.cancel(&t.local_id)?)
        }
        "resubmit" => {
            let t: OneTask = args(given)?;
            value(&b.resubmit(&t.local_id)?)
        }
        "get_task" => {
            let t: OneTask = args(given)?;
            value(&b.task(&t.local_id)?)
        }
        "unmark_own_device" => {
            let d: OneDevice = args(given)?;
            b.unmark_own_device(&d.device_id)?;
            Ok(Value::Null)
        }
        "list_tasks" => {
            let Nothing {} = args(given)?;
            value(&b.tasks()?)
        }
        "list_agents" => {
            let Nothing {} = args(given)?;
            value(&b.agents()?)
        }
        "power_status" => {
            let Nothing {} = args(given)?;
            value(&b.power_status())
        }
        // What the app's banner reads: the warnings without the one about
        // the model key (the app shows that one its own way), the relay
        // connection, and whether a key for the modes A pays for is missing
        // or unusable. Never where it is kept ([`Hide`]).
        "status" => {
            let Nothing {} = args(given)?;
            let key = b.model_key_warning();
            let mut warnings = b.warnings();
            warnings.retain(|w| Some(w) != key.as_ref());
            Ok(json!({
                "warnings": warnings,
                "relay": b.relay_status(),
                "model_key_missing": b.missing_model_key().is_some(),
            }))
        }
        "quit" => {
            let Nothing {} = args(given)?;
            Ok(Value::Null)
        }
        other => {
            let mut e = Failure::new(UNKNOWN_COMMAND, "no such command");
            let shown: String = other.chars().take(64).collect();
            e.params.insert("cmd".into(), shown.into());
            e.params.insert("commands".into(), json!(COMMANDS));
            Err(e)
        }
    }
}

/// One line of input.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    Text(String),
    /// Longer than [`MAX_LINE`]; what it held was skipped.
    TooLong,
    /// Not UTF-8.
    NotText,
}

/// The next line of `input`, without its line end; `None` at the end. A
/// last line with no line end counts.
fn next_line(input: &mut impl BufRead, max: usize) -> std::io::Result<Option<Line>> {
    let mut line = Vec::new();
    let (mut any, mut too_long) = (false, false);
    loop {
        let buf = match input.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            if !any {
                return Ok(None);
            }
            break;
        }
        any = true;
        let (part, used, ended) = match buf.iter().position(|&c| c == b'\n') {
            Some(at) => (&buf[..at], at + 1, true),
            None => (buf, buf.len(), false),
        };
        if line.len() + part.len() > max {
            too_long = true;
            line.clear();
        } else if !too_long {
            line.extend_from_slice(part);
        }
        input.consume(used);
        if ended {
            break;
        }
    }
    if too_long {
        return Ok(Some(Line::TooLong));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(
        String::from_utf8(line).map_or(Line::NotText, Line::Text),
    ))
}

/// The answer line for a command with the ID `id`, if it gave one.
fn answer(id: Option<Value>, result: Result<Value, Failure>) -> Value {
    let mut line = Map::new();
    if let Some(id) = id {
        line.insert("id".into(), id);
    }
    match result {
        Ok(v) => {
            line.insert("ok".into(), true.into());
            line.insert("result".into(), v);
        }
        Err(e) => {
            line.insert("ok".into(), false.into());
            line.insert("error".into(), e.json());
        }
    }
    Value::Object(line)
}

/// Answer one line: the answer (none for a blank line), and whether to go
/// on reading (not after `quit`).
fn answer_line(b: &dyn AppBackend, line: Line, hide: &Hide) -> (Option<Value>, bool) {
    let text = match line {
        Line::Text(t) => t,
        Line::TooLong => {
            let mut e = Failure::new(LINE_TOO_LONG, "the line is too long");
            e.params.insert("max_bytes".into(), MAX_LINE.into());
            return (Some(answer(None, Err(e))), true);
        }
        Line::NotText => {
            let e = Failure::new(BAD_JSON, "the line is not UTF-8 text");
            return (Some(answer(None, Err(e))), true);
        }
    };
    if text.trim().is_empty() {
        return (None, true);
    }
    let mut given = match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(o)) => o,
        Ok(_) => {
            let e = Failure::new(BAD_JSON, "a command is a JSON object");
            return (Some(answer(None, Err(e))), true);
        }
        Err(e) => {
            let e = Failure::new(BAD_JSON, e.to_string());
            return (Some(answer(None, Err(e))), true);
        }
    };
    // Echoed as given: a string or a number, the script's to choose.
    let id = given.remove("id");
    let cmd = match given.remove("cmd") {
        Some(Value::String(c)) => c,
        Some(_) => {
            let e = Failure::bad_request("`cmd` must be a string");
            return (Some(answer(id, Err(e))), true);
        }
        None => {
            let e = Failure::bad_request("missing field `cmd`");
            return (Some(answer(id, Err(e))), true);
        }
    };
    let result = match dispatch(b, &cmd, given) {
        Ok(mut v) => {
            if cmd == "status" {
                hide.value(&mut v);
            }
            Ok(v)
        }
        Err(e) => Err(hide.failure(e)),
    };
    let go_on = !(cmd == "quit" && result.is_ok());
    (Some(answer(id, result)), go_on)
}

/// What the reader of the input hands to [`serve`].
#[derive(Debug)]
enum Input {
    Line(Line),
    /// The input ended.
    End,
    /// The input could not be read.
    Failed(String),
    /// Nothing to read: look at the stop flag now.
    Wake,
}

/// Read `input` line by line into `to`, until it ends or fails. On a thread
/// of its own in the host: a read can't be interrupted, a wait on `to` can.
fn read_input(input: &mut impl BufRead, to: &mpsc::SyncSender<Input>) {
    loop {
        let next = match next_line(input, MAX_LINE) {
            Ok(Some(line)) => Input::Line(line),
            Ok(None) => Input::End,
            Err(e) => Input::Failed(e.to_string()),
        };
        let last = !matches!(next, Input::Line(_));
        if to.send(next).is_err() || last {
            return;
        }
    }
}

/// Why the host stopped serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// The `quit` command.
    Quit,
    /// The end of the input.
    InputEnded,
    /// Ctrl-C, a request to end, or the console closing.
    Signal,
    /// The input could not be read.
    InputError,
    /// The backend's worker ended by itself.
    WorkerStopped,
}

impl Why {
    /// The `reason` of the `stopped` line.
    fn reason(self) -> &'static str {
        match self {
            Self::Quit => "quit",
            Self::InputEnded => "input_ended",
            Self::Signal => "signal",
            Self::InputError => "input_error",
            Self::WorkerStopped => "worker_stopped",
        }
    }

    /// Whether this is a stop somebody asked for.
    fn asked(self) -> bool {
        matches!(self, Self::Quit | Self::InputEnded | Self::Signal)
    }
}

/// Answer the commands that come in `input` until `quit`, its end, a
/// request to stop (`stop`) or the worker's own end (`dead`).
fn serve(
    b: &dyn AppBackend,
    input: &mpsc::Receiver<Input>,
    out: &Out,
    hide: &Hide,
    stop: &AtomicBool,
    dead: &dyn Fn() -> bool,
) -> Why {
    loop {
        if stop.load(Ordering::Acquire) {
            return Why::Signal;
        }
        if dead() {
            return Why::WorkerStopped;
        }
        let line = match input.recv_timeout(LOOK_EVERY) {
            Ok(Input::Line(line)) => line,
            Ok(Input::Wake) | Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Ok(Input::End) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Why::InputEnded;
            }
            Ok(Input::Failed(why)) => {
                eprintln!("error: the input could not be read: {}", clean_line(&why));
                return Why::InputError;
            }
        };
        let (answered, go_on) = answer_line(b, line, hide);
        if let Some(a) = answered {
            out.answer(&a, stop);
        }
        if !go_on {
            return Why::Quit;
        }
    }
}

/// Ctrl-C, a request to end (`SIGTERM`, `SIGHUP`) or, on Windows, Ctrl-Break
/// or the console closing: registered now.
// Registering can fail on both; what is awaited differs.
fn stop_signal() -> Result<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>, String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
        let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
        Ok(Box::pin(async move {
            tokio::select! {
                _ = int.recv() => {}
                _ = term.recv() => {}
                _ = hup.recv() => {}
            }
        }))
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
        let mut int = ctrl_c().map_err(|e| e.to_string())?;
        let mut brk = ctrl_break().map_err(|e| e.to_string())?;
        let mut close = ctrl_close().map_err(|e| e.to_string())?;
        Ok(Box::pin(async move {
            tokio::select! {
                _ = int.recv() => {}
                _ = brk.recv() => {}
                _ = close.recv() => {}
            }
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(Box::pin(async {
            let _ = tokio::signal::ctrl_c().await;
        }))
    }
}

/// Make Ctrl-C and its like the same stop as `quit`: set `stop` and wake
/// [`serve`]. Without it they would end the process with the backend's
/// worker in the middle of whatever it was doing. Returns once the handlers
/// are registered (or could not be, which is said on standard error).
fn watch_signals(stop: Arc<AtomicBool>, wake: mpsc::SyncSender<Input>) {
    const NOT_CLEAN: &str = "warning: Ctrl-C will not stop the host cleanly";
    let (registered, ready) = mpsc::channel::<()>();
    let watch = move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("{NOT_CLEAN}: {e}");
                return;
            }
        };
        rt.block_on(async move {
            let signal = match stop_signal() {
                Ok(signal) => signal,
                Err(e) => {
                    eprintln!("{NOT_CLEAN}: {e}");
                    return;
                }
            };
            drop(registered);
            signal.await;
            stop.store(true, Ordering::Release);
            // Full: `serve` is busy and looks at `stop` before its next line.
            let _ = wake.try_send(Input::Wake);
        });
    };
    if let Err(e) = std::thread::Builder::new()
        .name("batonly-host-signals".into())
        .spawn(watch)
    {
        eprintln!("{NOT_CLEAN}: {e}");
        return;
    }
    // Until the handlers are registered, or it is known they can't be:
    // either way the sender is dropped.
    let _ = ready.recv();
}

/// Drop `what` on a thread of its own and wait for that at most `limit`.
/// `false`: it is still going.
///
/// For the backend: dropping it tells its worker to stop and joins it. The
/// desktop app does not wait for that (its process ends when its window
/// loop does); the host waits, so that a script knows the queue was flushed
/// and the connection closed, but never without a limit: a worker stuck in
/// a slow step must not keep the host, and its hold on the data directory,
/// alive.
fn stop_within<T: Send + 'static>(what: T, limit: Duration) -> bool {
    let (done, stopped) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("batonly-host-stop".into())
        .spawn(move || {
            drop(what);
            let _ = done.send(());
        });
    spawned.is_ok() && stopped.recv_timeout(limit).is_ok()
}

/// The last line: why the host stopped, and whether everything behind it
/// stopped in order.
fn stopped_line(ended: Why, clean: bool) -> Value {
    json!({"event": "stopped", "clean": clean, "reason": ended.reason()})
}

/// Write `ready`, then hand the backend its event sink. `ready` is queued
/// first so that no event (a worker that connects fast reports a status
/// change at once) can come before it. A change that happened before the
/// sink existed was never reported, so one `status-updated` follows: the
/// reader re-reads the status and loses nothing.
fn announce(out: &Arc<Out>, set_sink: impl FnOnce(Arc<dyn EventSink>)) {
    out.keep(&json!({"event": "ready", "version": batonly_core::VERSION}));
    set_sink(Arc::new(Events(Arc::clone(out))));
    out.event(&json!({"event": STATUS_EVENT}));
}

/// `batonly task host`: host A's side of `dir` until `quit`, the end of
/// standard input, or Ctrl-C. Mode 2 and Mode 3 keys come from `keys`;
/// results are saved under `results_dir`.
pub fn run(dir: &Path, keys: ModelKeys, results_dir: PathBuf) -> u8 {
    let hide = Hide::new(&keys.file);
    // First: without it nothing could be answered.
    let out = match Out::new(Box::new(std::io::stdout())) {
        Ok(out) => Arc::new(out),
        Err(e) => {
            eprintln!("error: could not start writing the output: {e}");
            return exit::NOT_DONE;
        }
    };
    let backend = match RelayBackend::start_as(dir, Some(results_dir), keys, Holder::Host) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {}", clean_line(&hide.text(&e.to_string())));
            return exit::USAGE;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    // A few lines ahead at most: a script that writes faster than its
    // commands run waits, as it would on a full pipe.
    let (lines, input) = mpsc::sync_channel(16);
    // Before `ready`: a script that stops the host as soon as it reads
    // that line gets the stop in order.
    watch_signals(Arc::clone(&stop), lines.clone());
    if let Err(e) = std::thread::Builder::new()
        .name("batonly-host-in".into())
        .spawn(move || read_input(&mut std::io::stdin().lock(), &lines))
    {
        eprintln!("error: could not start reading the input: {e}");
        return exit::NOT_DONE;
    }
    announce(&out, |sink| backend.set_sink(sink));
    let ended = serve(&backend, &input, &out, &hide, &stop, &|| {
        backend.worker_stopped()
    });
    // The worker flushes what is queued, closes its connection and stops,
    // and the Mode 3 orchestrator stops with it (a sandbox left behind is
    // taken up again at the next start). A call it is in the middle of is
    // waited for, within the limit.
    let in_time = stop_within(backend, STOP_LIMIT);
    let clean = ended.asked() && in_time;
    let written = out.finish_with(&stopped_line(ended, clean), FLUSH_LIMIT);
    if clean && written {
        exit::DONE
    } else {
        exit::NOT_DONE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::backend::BackendResult;
    use batonly_client::mock::MockBackend;
    use batonly_client::mode3::view::PowerStatus;
    use batonly_client::model::{AgentSummary, PeerView};

    /// Records every backend call; answers from the simulated backend's
    /// demo tasks and agents.
    struct Fake {
        calls: Mutex<Vec<String>>,
        sent: Mutex<Vec<SendTaskRequest>>,
        tasks: Vec<TaskView>,
        agents: Vec<AgentSummary>,
        peers: Vec<PeerView>,
        /// The warning about the model key, if there is one.
        key_warning: Option<String>,
        /// What `send`, `cancel`, `resubmit` and `unmark_own_device` fail
        /// with, if set.
        refuse: Option<fn() -> BackendError>,
        /// "Use my key automatically", as `set_auto_pay` stored it.
        auto: Mutex<Option<(String, Option<String>)>>,
        /// What `send_again_you_pay` was asked for.
        again: Mutex<Vec<(String, Caps)>>,
    }

    impl Fake {
        fn new() -> Self {
            let mock = MockBackend::with_demo_tasks(None);
            let agents = mock.agents().unwrap();
            // One paired device per device that shares an agent.
            let mut peers: Vec<PeerView> = Vec::new();
            for a in &agents {
                let (device, _) = a.key.split_once('/').unwrap();
                if peers.iter().all(|p| p.device_id != device) {
                    peers.push(peer(device, &a.peer_name, "paired"));
                }
            }
            Self {
                calls: Mutex::new(Vec::new()),
                sent: Mutex::new(Vec::new()),
                tasks: mock.tasks().unwrap(),
                agents,
                peers,
                key_warning: None,
                refuse: None,
                auto: Mutex::new(None),
                again: Mutex::new(Vec::new()),
            }
        }

        fn refusing(refuse: fn() -> BackendError) -> Self {
            Self {
                refuse: Some(refuse),
                ..Self::new()
            }
        }

        fn note(&self, call: impl Into<String>) {
            self.calls.lock().unwrap().push(call.into());
        }

        fn calls(&self) -> Vec<String> {
            std::mem::take(&mut self.calls.lock().unwrap())
        }

        fn refused(&self) -> BackendResult<()> {
            self.refuse.map_or(Ok(()), |f| Err(f()))
        }

        fn first(&self) -> BackendResult<TaskView> {
            self.refused().map(|()| self.tasks[0].clone())
        }
    }

    /// A paired device as the backend lists it.
    fn peer(device_id: &str, name: &str, status: &str) -> PeerView {
        serde_json::from_value(json!({
            "device_id": device_id, "name": name, "relay_host": "relay.example",
            "paired_at": "2026-11-01T00:00:00Z", "safety_code": "one two three",
            "status": status,
        }))
        .unwrap()
    }

    /// Where the fake's model key would be.
    const KEY_FILE: &str = "/somewhere/secret place/openrouter-mgmt";

    impl AppBackend for Fake {
        fn peers(&self) -> BackendResult<Vec<PeerView>> {
            self.note("peers");
            Ok(self.peers.clone())
        }

        fn model_key_warning(&self) -> Option<String> {
            self.key_warning.clone()
        }

        fn agents(&self) -> BackendResult<Vec<AgentSummary>> {
            self.note("agents");
            Ok(self.agents.clone())
        }

        fn power_status(&self) -> PowerStatus {
            self.note("power_status");
            PowerStatus::idle()
        }

        fn tasks(&self) -> BackendResult<Vec<TaskView>> {
            self.note("tasks");
            Ok(self.tasks.clone())
        }

        fn task(&self, local_id: &str) -> BackendResult<TaskView> {
            self.note(format!("task {local_id}"));
            self.tasks
                .iter()
                .find(|t| t.local_id == local_id)
                .cloned()
                .ok_or_else(|| BackendError::UnknownTask(local_id.to_owned()))
        }

        fn send(&self, request: SendTaskRequest) -> BackendResult<TaskView> {
            self.note("send");
            self.sent.lock().unwrap().push(request);
            self.first()
        }

        fn answer(&self, _: &str, _: &str) -> BackendResult<TaskView> {
            self.note("answer");
            self.first()
        }

        fn cancel(&self, local_id: &str) -> BackendResult<TaskView> {
            self.note(format!("cancel {local_id}"));
            self.first()
        }

        fn resubmit(&self, local_id: &str) -> BackendResult<TaskView> {
            self.note(format!("resubmit {local_id}"));
            self.first()
        }

        fn unmark_own_device(&self, device_id: &str) -> BackendResult<()> {
            self.note(format!("unmark_own_device {device_id}"));
            self.refused()
        }

        fn auto_pay(
            &self,
            _: Mode2Provider,
        ) -> BackendResult<Option<batonly_client::requester::AutoPay>> {
            self.note("auto_pay");
            Ok(self.auto.lock().unwrap().clone().map(|(s, d)| {
                serde_json::from_value(json!({
                    "spend": s, "daily": d, "since_ms": 5,
                }))
                .map_or_else(
                    |_| unreachable!(),
                    |v: serde_json::Value| batonly_client::requester::AutoPay {
                        spend: v["spend"].as_str().unwrap().parse().unwrap(),
                        daily: v["daily"].as_str().map(|d| d.parse().unwrap()),
                        since_ms: 5,
                    },
                )
            }))
        }

        fn set_auto_pay(
            &self,
            _: Mode2Provider,
            spend_usd: Option<String>,
            daily_usd: Option<String>,
        ) -> BackendResult<()> {
            self.note("set_auto_pay");
            self.refused()?;
            *self.auto.lock().unwrap() = spend_usd.map(|s| (s, daily_usd));
            Ok(())
        }

        fn send_again_you_pay(&self, local_id: &str, caps: Caps) -> BackendResult<TaskView> {
            self.note(format!("send_again_you_pay {local_id}"));
            self.again.lock().unwrap().push((local_id.to_owned(), caps));
            self.first()
        }

        fn set_sink(&self, _: Arc<dyn EventSink>) {}

        fn warnings(&self) -> Vec<String> {
            self.note("warnings");
            std::iter::once("No paired device yet.".to_owned())
                .chain(self.key_warning.clone())
                .collect()
        }

        fn missing_model_key(&self) -> Option<String> {
            Some(KEY_FILE.into())
        }
    }

    /// The answer to one line, and whether the host goes on.
    fn ask(b: &Fake, line: &str) -> (Value, bool) {
        let hide = Hide::new(Path::new(KEY_FILE));
        let (a, go_on) = answer_line(b, Line::Text(line.to_owned()), &hide);
        (a.expect("an answer"), go_on)
    }

    /// A failed answer; an uncoded one carries its text as `params.message`
    /// too, as the app's commands do.
    fn failed(code: &str, message: &str) -> Value {
        let params = if code == INTERNAL {
            json!({"message": message})
        } else {
            json!({})
        };
        json!({"ok": false, "error": {"code": code, "message": message, "params": params}})
    }

    /// The lines of `input`, as the host's reader hands them over.
    fn lines_of(input: &[u8]) -> mpsc::Receiver<Input> {
        let (tx, rx) = mpsc::sync_channel(64);
        read_input(&mut &input[..], &tx);
        rx
    }

    fn never() -> bool {
        false
    }

    /// What is written, to read back.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Write for Written {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Written {
        fn lines(&self) -> Vec<Value> {
            String::from_utf8(self.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }

    #[test]
    fn send_makes_the_apps_request_from_peer_and_agent() {
        let b = Fake::new();
        let agent = b.agents[0].clone();
        let (device, _) = agent.key.split_once('/').unwrap();
        let line = json!({
            "id": 7, "cmd": "send", "peer": device, "agent": agent.agent_id,
            "text": "Summarise it", "mode": 3, "spend": "0.10", "wall_clock": 600,
            "turns": 4, "skill": "summarise", "keep_s": 120, "battery_ok": true,
            "keep_for_inspection": true,
            "resources": {"vcpus": 1, "memory_mib": 512, "disk_mib": 1024},
            "egress": ["pypi.org:443"],
        });
        let (a, go_on) = ask(&b, &line.to_string());
        assert!(go_on);
        assert_eq!(
            a,
            json!({"id": 7, "ok": true, "result": serde_json::to_value(&b.tasks[0]).unwrap()})
        );
        assert_eq!(b.calls(), ["peers", "agents", "send"]);
        let sent = b.sent.lock().unwrap().clone();
        assert_eq!(
            sent,
            [SendTaskRequest {
                agent_key: agent.key.clone(),
                skill_id: Some("summarise".into()),
                mode: 3,
                caps: Caps {
                    spend_usd: Some("0.10".parse().unwrap()),
                    wall_clock_s: Some(600),
                    turns: Some(4),
                },
                prompt: "Summarise it".into(),
                attachments: Vec::new(),
                follow_up_of: None,
                notices_shown_ms: None,
                mode3: Some(Mode3Send {
                    resources: Some(Resources {
                        vcpus: 1,
                        memory_mib: 512,
                        disk_mib: 1024,
                    }),
                    egress: Some(vec![serde_json::from_value(json!("pypi.org:443")).unwrap()]),
                    keep_s: Some(120),
                    keep_for_inspection: true,
                    battery_ok: true,
                }),
                card: None,
            }]
        );
    }

    #[test]
    fn send_names_the_agent_by_key_name_or_the_start_of_the_id() {
        let b = Fake::new();
        let agent = b.agents[0].clone();
        let (device, _) = agent.key.split_once('/').unwrap();
        let only_agent_of_its_device = |by: Value| {
            let mut line = json!({"cmd": "send", "text": "Hi", "mode": 1, "agent": agent.agent_id});
            line.as_object_mut()
                .unwrap()
                .extend(by.as_object().unwrap().clone());
            if line.get("agent_key").is_some() {
                line.as_object_mut().unwrap().remove("agent");
            }
            let (a, _) = ask(&b, &line.to_string());
            assert_eq!(a["ok"], true, "{by}: {a}");
            let sent = b.sent.lock().unwrap().pop().unwrap();
            assert_eq!(sent.agent_key, agent.key, "{by}");
            // Mode 1: no Mode 3 part, no caps unless given.
            assert_eq!(
                (sent.mode, sent.mode3, sent.caps),
                (1, None, Caps::default())
            );
        };
        only_agent_of_its_device(json!({"agent_key": agent.key}));
        only_agent_of_its_device(json!({"peer": device}));
        only_agent_of_its_device(json!({"peer": agent.peer_name}));
        only_agent_of_its_device(json!({"peer": &device[..device.len() - 1]}));
        // By key, the backend is not asked for the agents first.
        b.calls();
        ask(
            &b,
            &json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "mode": 1}).to_string(),
        );
        assert_eq!(b.calls(), ["send"]);
    }

    #[test]
    fn a_free_task_is_sent_with_payer_them_and_no_mode() {
        let b = Fake::new();
        let agent = b.agents[0].clone();
        for line in [
            json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "payer": "them"}),
            json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "payer": "them", "mode": 1}),
        ] {
            let (a, _) = ask(&b, &line.to_string());
            assert_eq!(a["ok"], true, "{a}");
        }
        let sent = b.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        for r in &sent {
            // Mode 1, no key, no cap of its own unless the caller gave one.
            assert_eq!((r.mode, r.caps.spend_usd.clone()), (1, None));
        }
        // "them" pays only in mode 1; anything else is refused unsent.
        let (a, _) = ask(
            &b,
            &json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "payer": "them", "mode": 2})
                .to_string(),
        );
        assert_eq!(a["ok"], false, "{a}");
        assert_eq!(a["error"]["code"], BAD_REQUEST);
        // Any other payer is not a value; "me" is not a way to pay here.
        for payer in ["me", "B", ""] {
            let (a, _) = ask(
                &b,
                &json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "payer": payer})
                    .to_string(),
            );
            assert_eq!(a["error"]["code"], BAD_REQUEST, "{payer}: {a}");
        }
        // No payer and no mode: still the old refusal.
        let (a, _) = ask(
            &b,
            &json!({"cmd": "send", "agent_key": agent.key, "text": "Hi"}).to_string(),
        );
        assert_eq!(a, failed(BAD_REQUEST, "missing field `mode`"));
        assert_eq!(b.sent.lock().unwrap().len(), 2);
    }

    #[test]
    fn send_again_you_pay_takes_only_the_users_own_caps() {
        let b = Fake::new();
        let id = b.tasks[0].local_id.clone();
        let (a, _) = ask(
            &b,
            &json!({"id": 3, "cmd": "send_again_you_pay", "local_id": id, "spend": "0.50",
                    "wall_clock": 600, "turns": 4})
            .to_string(),
        );
        assert_eq!(
            a,
            json!({"id": 3, "ok": true, "result": serde_json::to_value(&b.tasks[0]).unwrap()})
        );
        assert_eq!(
            b.again.lock().unwrap().clone(),
            [(
                id.clone(),
                Caps {
                    spend_usd: Some("0.50".parse().unwrap()),
                    wall_clock_s: Some(600),
                    turns: Some(4),
                }
            )]
        );
        // No spend: nothing is taken from the old task or B, and nothing
        // reaches the backend. Nor does a field the command does not know.
        b.calls();
        for line in [
            json!({"cmd": "send_again_you_pay", "local_id": id}),
            json!({"cmd": "send_again_you_pay", "local_id": id, "spend": null}),
            json!({"cmd": "send_again_you_pay", "spend": "0.5"}),
            json!({"cmd": "send_again_you_pay", "local_id": id, "spend": "0.5", "mode": 2}),
            json!({"cmd": "send_again_you_pay", "local_id": id, "spend": "lots"}),
        ] {
            let (a, go_on) = ask(&b, &line.to_string());
            assert_eq!(a["ok"], false, "{line}: {a}");
            assert_eq!(a["error"]["code"], BAD_REQUEST, "{line}: {a}");
            assert!(go_on);
        }
        assert_eq!(b.calls(), Vec::<String>::new());
        assert_eq!(b.again.lock().unwrap().len(), 1);
    }

    #[test]
    fn auto_pay_is_off_until_set_and_shows_what_was_set() {
        let b = Fake::new();
        let (a, _) = ask(&b, r#"{"id":1,"cmd":"auto_pay"}"#);
        assert_eq!(
            a,
            json!({"id": 1, "ok": true, "result": {"provider": "openrouter", "enabled": false}})
        );
        let (a, _) = ask(
            &b,
            r#"{"cmd":"set_auto_pay","provider":"openrouter","spend":"0.25","daily":"1.00"}"#,
        );
        assert_eq!(
            a,
            json!({"ok": true, "result": {"provider": "openrouter", "enabled": true,
                "spend_usd": "0.25", "daily_usd": "1.00", "since_ms": 5}})
        );
        let (a, _) = ask(&b, r#"{"cmd":"set_auto_pay","spend":"0.10"}"#);
        assert_eq!(a["result"]["daily_usd"], Value::Null, "{a}");
        // Off: no spend.
        let (a, _) = ask(&b, r#"{"cmd":"set_auto_pay","spend":null}"#);
        assert_eq!(a["result"]["enabled"], false, "{a}");
        let (a, _) = ask(&b, r#"{"cmd":"set_auto_pay"}"#);
        assert_eq!(a["result"]["enabled"], false, "{a}");
        b.calls();
        // A daily total with no per-task cap, another provider, a stray
        // field: refused before the backend.
        for line in [
            r#"{"cmd":"set_auto_pay","daily":"1.00"}"#,
            r#"{"cmd":"set_auto_pay","provider":"other","spend":"1"}"#,
            r#"{"cmd":"set_auto_pay","spend":"1","enabled":true}"#,
            r#"{"cmd":"auto_pay","provider":"other"}"#,
        ] {
            let (a, _) = ask(&b, line);
            assert_eq!(a["error"]["code"], BAD_REQUEST, "{line}: {a}");
        }
        assert_eq!(b.calls(), Vec::<String>::new());
        // A backend refusal keeps its code (a cap over the ceiling, say).
        let b = Fake::refusing(|| BackendError::Other("over your ceiling".into()));
        let (a, _) = ask(&b, r#"{"cmd":"set_auto_pay","spend":"999"}"#);
        assert_eq!(a["ok"], false, "{a}");
        assert_eq!(*b.auto.lock().unwrap(), None);
    }

    #[test]
    fn the_new_commands_are_listed_as_commands() {
        let b = Fake::new();
        let (a, _) = ask(&b, r#"{"cmd":"nope"}"#);
        let listed = a["error"]["params"]["commands"].as_array().unwrap().clone();
        for c in ["send_again_you_pay", "auto_pay", "set_auto_pay"] {
            assert!(listed.contains(&json!(c)), "{c}: {listed:?}");
        }
    }

    #[test]
    fn send_refuses_what_it_cannot_name_before_the_backend_sees_it() {
        let b = Fake::new();
        let agent = b.agents[0].clone();
        let cases = [
            (
                json!({"cmd": "send", "peer": "nobody", "agent": "research", "text": "Hi", "mode": 1}),
                failed(INTERNAL, "no such agent: nobody/research"),
            ),
            (
                json!({"cmd": "send", "peer": "", "text": "Hi", "mode": 1}),
                failed(INTERNAL, "no such agent: "),
            ),
            (
                json!({"cmd": "send", "text": "Hi", "mode": 1}),
                failed(BAD_REQUEST, "missing field `peer` or `agent_key`"),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "peer": "x", "text": "Hi", "mode": 1}),
                failed(
                    BAD_REQUEST,
                    "give `agent_key`, or `peer` (and `agent`), not both",
                ),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "agent": "x", "text": "Hi", "mode": 1}),
                failed(
                    BAD_REQUEST,
                    "give `agent_key`, or `peer` (and `agent`), not both",
                ),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "mode": 1}),
                failed(BAD_REQUEST, "missing field `text`"),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "text": "Hi"}),
                failed(BAD_REQUEST, "missing field `mode`"),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "mode": 2, "keep_s": 60}),
                failed(
                    BAD_REQUEST,
                    "`keep_s`, `battery_ok`, `keep_for_inspection`, `resources` and `egress` go with mode 3 only",
                ),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "mode": 1, "files": ["a.txt"]}),
                failed(
                    BAD_REQUEST,
                    "unknown field `files`, expected one of `agent_key`, `peer`, `agent`, `text`, `mode`, `payer`, `skill`, `spend`, `wall_clock`, `turns`, `keep_s`, `battery_ok`, `keep_for_inspection`, `resources`, `egress`",
                ),
            ),
            (
                json!({"cmd": "send", "agent_key": agent.key, "text": "Hi", "mode": 1, "confirmed": true}),
                failed(
                    BAD_REQUEST,
                    "unknown field `confirmed`, expected one of `agent_key`, `peer`, `agent`, `text`, `mode`, `payer`, `skill`, `spend`, `wall_clock`, `turns`, `keep_s`, `battery_ok`, `keep_for_inspection`, `resources`, `egress`",
                ),
            ),
        ];
        for (line, want) in cases {
            let (a, go_on) = ask(&b, &line.to_string());
            assert_eq!(a, want, "{line}");
            assert!(go_on);
        }
        assert!(b.sent.lock().unwrap().is_empty());
        // Two agents on one device: the device alone doesn't name one.
        let mut two = Fake::new();
        let mut second = two.agents[0].clone();
        let (device, _) = second.key.split_once('/').unwrap();
        let device = device.to_owned();
        second.key = format!("{device}/other");
        second.agent_id = "other".into();
        two.agents = vec![two.agents[0].clone(), second];
        let (a, _) = ask(
            &two,
            &json!({"cmd": "send", "peer": device, "text": "Hi", "mode": 1}).to_string(),
        );
        assert_eq!(
            a,
            failed(
                BAD_REQUEST,
                &format!(
                    "more than one agent matches {device}: name the agent, or give `agent_key`"
                )
            )
        );
        let (a, _) = ask(
            &two,
            &json!({"cmd": "send", "peer": device, "agent": "other", "text": "Hi", "mode": 1})
                .to_string(),
        );
        assert_eq!(a["ok"], true, "{a}");
        assert_eq!(
            two.sent.lock().unwrap()[0].agent_key,
            format!("{device}/other")
        );
    }

    #[test]
    fn a_backend_refusal_keeps_its_code_and_parameters() {
        let b = Fake::refusing(|| BackendError::Coded {
            code: "spend_cap_missing",
            params: json!({"field": "spend_usd", "mode": 3})
                .as_object()
                .unwrap()
                .clone(),
        });
        let key = b.agents[0].key.clone();
        let (a, _) = ask(
            &b,
            &json!({"id": "s1", "cmd": "send", "agent_key": key, "text": "Hi", "mode": 3})
                .to_string(),
        );
        assert_eq!(
            a,
            json!({"id": "s1", "ok": false, "error": {
                "code": "spend_cap_missing",
                "message": r#"spend_cap_missing {"field":"spend_usd","mode":3}"#,
                "params": {"field": "spend_usd", "mode": 3},
            }})
        );
        let b = Fake::refusing(|| BackendError::Refused {
            code: "peer_unpaired",
            message: "That device is no longer paired.".into(),
        });
        let (a, _) = ask(&b, r#"{"cmd":"unmark_own_device","device_id":"dev"}"#);
        assert_eq!(
            a,
            failed("peer_unpaired", "That device is no longer paired.")
        );
        let b = Fake::refusing(|| BackendError::WrongState {
            action: "canceled",
            status: "Done".into(),
        });
        let (a, _) = ask(&b, r#"{"cmd":"cancel","local_id":"t"}"#);
        assert_eq!(
            a,
            failed(INTERNAL, "this task can't be canceled now: it is Done")
        );
    }

    #[test]
    fn each_task_command_makes_the_apps_call() {
        let b = Fake::new();
        let task = serde_json::to_value(&b.tasks[0]).unwrap();
        let id = b.tasks[0].local_id.clone();
        for (cmd, call) in [
            ("cancel", format!("cancel {id}")),
            ("resubmit", format!("resubmit {id}")),
            ("get_task", format!("task {id}")),
        ] {
            let (a, go_on) = ask(
                &b,
                &json!({"id": cmd, "cmd": cmd, "local_id": id}).to_string(),
            );
            assert_eq!(a, json!({"id": cmd, "ok": true, "result": task}), "{cmd}");
            assert_eq!(b.calls(), [call], "{cmd}");
            assert!(go_on);
            // The task is named, and nothing else is taken.
            let (a, _) = ask(&b, &json!({"cmd": cmd}).to_string());
            assert_eq!(a, failed(BAD_REQUEST, "missing field `local_id`"), "{cmd}");
            let (a, _) = ask(
                &b,
                &json!({"cmd": cmd, "local_id": id, "even_if_running": true}).to_string(),
            );
            assert_eq!(
                a,
                failed(
                    BAD_REQUEST,
                    "unknown field `even_if_running`, expected `local_id`"
                ),
                "{cmd}"
            );
            let (a, _) = ask(&b, &json!({"cmd": cmd, "local_id": 5}).to_string());
            assert_eq!(
                a,
                failed(BAD_REQUEST, "invalid type: integer `5`, expected a string"),
                "{cmd}"
            );
            assert_eq!(b.calls(), Vec::<String>::new(), "{cmd}");
        }
        let (a, _) = ask(&b, r#"{"cmd":"get_task","local_id":"nope"}"#);
        assert_eq!(a, failed(INTERNAL, "no such task: nope"));
    }

    #[test]
    fn the_commands_without_arguments() {
        let b = Fake::new();
        let (a, _) = ask(&b, r#"{"cmd":"list_tasks"}"#);
        assert_eq!(
            a,
            json!({"ok": true, "result": serde_json::to_value(&b.tasks).unwrap()})
        );
        assert_eq!(b.calls(), ["tasks"]);
        let (a, _) = ask(&b, r#"{"cmd":"list_agents"}"#);
        assert_eq!(
            a,
            json!({"ok": true, "result": serde_json::to_value(&b.agents).unwrap()})
        );
        assert_eq!(b.calls(), ["agents"]);
        let (a, _) = ask(&b, r#"{"id":"p","cmd":"power_status"}"#);
        assert_eq!(
            a,
            json!({"id": "p", "ok": true, "result": {
                "keep_awake": "unsupported", "running_turns": 0, "on_battery": null,
            }})
        );
        assert_eq!(b.calls(), ["power_status"]);
        // The key's place is never part of an answer.
        let (a, _) = ask(&b, r#"{"cmd":"status"}"#);
        assert_eq!(
            a,
            json!({"ok": true, "result": {
                "warnings": ["No paired device yet."],
                "relay": {"clock_off": false},
                "model_key_missing": true,
            }})
        );
        assert_eq!(b.calls(), ["warnings"]);
        for cmd in [
            "list_tasks",
            "list_agents",
            "power_status",
            "status",
            "quit",
        ] {
            let (a, go_on) = ask(&b, &json!({"cmd": cmd, "local_id": "x"}).to_string());
            assert_eq!(
                a,
                failed(BAD_REQUEST, "unknown field `local_id`, there are no fields"),
                "{cmd}"
            );
            assert!(go_on, "{cmd}");
        }
        assert_eq!(b.calls(), Vec::<String>::new());
    }

    #[test]
    fn unmark_own_device_is_the_only_own_device_command() {
        let b = Fake::new();
        let (a, _) = ask(
            &b,
            r#"{"id":1,"cmd":"unmark_own_device","device_id":"dev"}"#,
        );
        assert_eq!(a, json!({"id": 1, "ok": true, "result": null}));
        assert_eq!(b.calls(), ["unmark_own_device dev"]);
        let (a, _) = ask(&b, r#"{"cmd":"unmark_own_device"}"#);
        assert_eq!(a, failed(BAD_REQUEST, "missing field `device_id`"));
        // Marking needs a person at a terminal: there is no such command.
        let (a, go_on) = ask(&b, r#"{"id":2,"cmd":"mark_own_device","device_id":"dev"}"#);
        assert_eq!(
            a,
            json!({"id": 2, "ok": false, "error": {
                "code": UNKNOWN_COMMAND,
                "message": "no such command",
                "params": {"cmd": "mark_own_device", "commands": COMMANDS},
            }})
        );
        assert!(go_on);
        assert_eq!(b.calls(), Vec::<String>::new());
        assert!(!COMMANDS.contains(&"mark_own_device"));
    }

    #[test]
    fn lines_that_are_not_commands_are_answered_not_fatal() {
        let b = Fake::new();
        for (line, want) in [
            (
                "{not json",
                failed(BAD_JSON, "key must be a string at line 1 column 2"),
            ),
            ("[1,2]", failed(BAD_JSON, "a command is a JSON object")),
            ("\"quit\"", failed(BAD_JSON, "a command is a JSON object")),
            ("{}", failed(BAD_REQUEST, "missing field `cmd`")),
            (
                r#"{"cmd":5}"#,
                failed(BAD_REQUEST, "`cmd` must be a string"),
            ),
        ] {
            let (a, go_on) = ask(&b, line);
            assert_eq!(a, want, "{line}");
            assert!(go_on, "{line}");
        }
        // An unknown command's name is cut, and its ID still echoed.
        let long = "x".repeat(200);
        let (a, _) = ask(&b, &json!({"id": [1], "cmd": long}).to_string());
        assert_eq!(a["id"], json!([1]));
        assert_eq!(a["error"]["code"], UNKNOWN_COMMAND);
        assert_eq!(a["error"]["params"]["cmd"], "x".repeat(64));
        // A blank line is nothing.
        assert_eq!(
            answer_line(
                &b,
                Line::Text("  \t".into()),
                &Hide::new(Path::new(KEY_FILE))
            ),
            (None, true)
        );
        let (a, go_on) = answer_line(&b, Line::TooLong, &Hide::new(Path::new(KEY_FILE)));
        assert_eq!(
            a.unwrap(),
            json!({"ok": false, "error": {
                "code": LINE_TOO_LONG, "message": "the line is too long",
                "params": {"max_bytes": MAX_LINE},
            }})
        );
        assert!(go_on);
        let (a, go_on) = answer_line(&b, Line::NotText, &Hide::new(Path::new(KEY_FILE)));
        assert_eq!(a.unwrap(), failed(BAD_JSON, "the line is not UTF-8 text"));
        assert!(go_on);
        assert_eq!(b.calls(), Vec::<String>::new());
    }

    #[test]
    fn lines_are_read_whole_whatever_the_buffer() {
        let text = b"one\r\n\ntwo is long\nthree\n\xff\xfe\nlast";
        // A one-byte buffer and a large one read the same lines.
        for capacity in [1, 4, 4096] {
            let mut input = std::io::BufReader::with_capacity(capacity, &text[..]);
            let mut lines = Vec::new();
            while let Some(l) = next_line(&mut input, 5).unwrap() {
                lines.push(l);
            }
            assert_eq!(
                lines,
                [
                    Line::Text("one".into()),
                    Line::Text(String::new()),
                    Line::TooLong,
                    Line::Text("three".into()),
                    Line::NotText,
                    Line::Text("last".into()),
                ],
                "capacity {capacity}"
            );
        }
        let mut empty = std::io::BufReader::new(&b""[..]);
        assert_eq!(next_line(&mut empty, 5).unwrap(), None);
    }

    #[test]
    fn serving_answers_in_order_and_stops_at_quit_or_the_end() {
        let b = Fake::new();
        let hide = Hide::new(Path::new(KEY_FILE));
        let written = Written::default();
        let out = Out::new(Box::new(written.clone())).unwrap();
        let input = concat!(
            "{\"id\":1,\"cmd\":\"power_status\"}\n",
            "\n",
            "nonsense\n",
            "{\"id\":2,\"cmd\":\"nope\"}\n",
            "{\"id\":3,\"cmd\":\"quit\",\"now\":true}\n",
            "{\"id\":4,\"cmd\":\"quit\"}\n",
            "{\"id\":5,\"cmd\":\"list_tasks\"}\n",
        );
        let go = AtomicBool::new(false);
        let ended = serve(&b, &lines_of(input.as_bytes()), &out, &hide, &go, &never);
        assert_eq!(ended, Why::Quit);
        assert!(out.finish(Duration::from_secs(30)));
        let lines = written.lines();
        let ids: Vec<Value> = lines.iter().map(|l| l["id"].clone()).collect();
        assert_eq!(ids, [json!(1), Value::Null, json!(2), json!(3), json!(4)]);
        let oks: Vec<Value> = lines.iter().map(|l| l["ok"].clone()).collect();
        assert_eq!(
            oks,
            [
                json!(true),
                json!(false),
                json!(false),
                json!(false),
                json!(true)
            ]
        );
        assert_eq!(lines[4], json!({"id": 4, "ok": true, "result": null}));
        // Nothing after `quit` was run.
        assert_eq!(b.calls(), ["power_status"]);

        // The end of the input stops it too, after the last answer.
        let written = Written::default();
        let out = Out::new(Box::new(written.clone())).unwrap();
        let ended = serve(
            &b,
            &lines_of(b"{\"cmd\":\"list_tasks\"}"),
            &out,
            &hide,
            &go,
            &never,
        );
        assert_eq!(ended, Why::InputEnded);
        assert!(out.finish(Duration::from_secs(30)));
        assert_eq!(written.lines().len(), 1);
        assert_eq!(b.calls(), ["tasks"]);
    }

    /// An input that fails mid-way.
    struct Broken(&'static [u8]);

    impl std::io::Read for Broken {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("the pipe broke"));
            }
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn a_stop_request_an_unreadable_input_and_a_dead_worker_each_end_it() {
        let b = Fake::new();
        let hide = Hide::new(Path::new(KEY_FILE));
        let out = Out::new(Box::new(Written::default())).unwrap();
        let go = AtomicBool::new(false);

        // What Ctrl-C does (no signal is sent here): the flag, then a wake.
        // The command that waits behind it is not run.
        let (tx, rx) = mpsc::sync_channel(4);
        let stop = AtomicBool::new(true);
        tx.send(Input::Wake).unwrap();
        tx.send(Input::Line(Line::Text(r#"{"cmd":"list_tasks"}"#.into())))
            .unwrap();
        assert_eq!(serve(&b, &rx, &out, &hide, &stop, &never), Why::Signal);
        assert_eq!(b.calls(), Vec::<String>::new());
        // A wake alone changes nothing: the next command is answered.
        let (tx, rx) = mpsc::sync_channel(4);
        tx.send(Input::Wake).unwrap();
        tx.send(Input::Line(Line::Text(r#"{"cmd":"quit"}"#.into())))
            .unwrap();
        assert_eq!(serve(&b, &rx, &out, &hide, &go, &never), Why::Quit);

        // An input that can't be read is not the end of the input: the
        // lines before it are answered, then the host stops and says so.
        let (tx, rx) = mpsc::sync_channel(4);
        let mut broken = std::io::BufReader::new(Broken(b"{\"cmd\":\"list_tasks\"}\n{\"cmd\":"));
        read_input(&mut broken, &tx);
        assert_eq!(serve(&b, &rx, &out, &hide, &go, &never), Why::InputError);
        assert_eq!(b.calls(), ["tasks"]);

        // The worker ended by itself: nothing more is served, though the
        // input is still open and holds a command.
        let (tx, rx) = mpsc::sync_channel(4);
        tx.send(Input::Line(Line::Text(r#"{"cmd":"list_tasks"}"#.into())))
            .unwrap();
        assert_eq!(
            serve(&b, &rx, &out, &hide, &go, &|| true),
            Why::WorkerStopped
        );
        assert_eq!(b.calls(), Vec::<String>::new());
        // ... also when it ends while the host waits for a command.
        let died = AtomicBool::new(false);
        let (_open, rx) = mpsc::sync_channel::<Input>(4);
        let ended = serve(&b, &rx, &out, &hide, &go, &|| {
            died.swap(true, Ordering::AcqRel)
        });
        assert_eq!(ended, Why::WorkerStopped);

        // Only a stop somebody asked for is a clean one.
        let lines: Vec<Value> = [
            Why::Quit,
            Why::InputEnded,
            Why::Signal,
            Why::InputError,
            Why::WorkerStopped,
        ]
        .into_iter()
        .map(|e| stopped_line(e, e.asked()))
        .collect();
        assert_eq!(
            lines,
            [
                json!({"event": "stopped", "clean": true, "reason": "quit"}),
                json!({"event": "stopped", "clean": true, "reason": "input_ended"}),
                json!({"event": "stopped", "clean": true, "reason": "signal"}),
                json!({"event": "stopped", "clean": false, "reason": "input_error"}),
                json!({"event": "stopped", "clean": false, "reason": "worker_stopped"}),
            ]
        );
        assert_eq!(
            stopped_line(Why::Quit, false),
            json!({"event": "stopped", "clean": false, "reason": "quit"})
        );
    }

    /// Opened by the test; until then whoever waits on it stays there.
    #[derive(Clone, Default)]
    struct Gate(Arc<(Mutex<bool>, Condvar)>);

    impl Gate {
        fn open(&self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }

        fn pass(&self) {
            let mut open = self.0.0.lock().unwrap();
            while !*open {
                open = self.0.1.wait(open).unwrap();
            }
        }
    }

    /// A reader that takes nothing until the gate opens.
    struct Stalled(Gate, Written);

    impl Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.pass();
            self.1.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_reader_that_stalls_holds_nothing_up_and_loses_only_old_events() {
        let (gate, written) = (Gate::default(), Written::default());
        let out =
            Out::with_capacity(Box::new(Stalled(gate.clone(), written.clone())), 3, 100).unwrap();
        // None of these waits for the reader, which takes nothing: were one
        // to wait, the test would stop here.
        out.keep(&json!({"event": "ready"}));
        // The writer holds `ready` now (or will): the events queue up.
        for n in 0..8 {
            out.event(&json!({"event": "task-updated", "n": n}));
        }
        out.keep(&json!({"id": 1, "ok": true}));
        out.keep(&json!({"id": 2, "ok": true}));
        // Stopping does not wait for it beyond its limit.
        let asked = std::time::Instant::now();
        let stopped = json!({"event": "stopped", "clean": true, "reason": "quit"});
        assert!(!out.finish_with(&stopped, Duration::from_millis(50)));
        assert!(asked.elapsed() < Duration::from_secs(20));
        assert_eq!(written.lines(), Vec::<Value>::new());
        // What a worker that did not stop still reports is not written:
        // nothing follows the last line.
        out.event(&json!({"event": "task-updated", "n": 99}));
        out.keep(&json!({"id": 3, "ok": true}));
        out.answer(&json!({"id": 4, "ok": true}), &AtomicBool::new(false));

        // The reader comes back: every answer, the newest events, and how
        // many were lost, said before them.
        gate.open();
        assert!(out.finish(Duration::from_secs(30)));
        assert_eq!(
            written.lines(),
            [
                json!({"event": "ready"}),
                json!({"id": 1, "ok": true}),
                json!({"id": 2, "ok": true}),
                json!({"event": "events-dropped", "count": 5}),
                json!({"event": "task-updated", "n": 5}),
                json!({"event": "task-updated", "n": 6}),
                json!({"event": "task-updated", "n": 7}),
                stopped,
            ]
        );
    }

    #[test]
    fn answers_wait_for_room_and_none_is_dropped() {
        let (gate, written) = (Gate::default(), Written::default());
        let out = Arc::new(
            Out::with_capacity(Box::new(Stalled(gate.clone(), written.clone())), 3, 2).unwrap(),
        );
        let never = AtomicBool::new(false);
        // The writer takes the first line and stays with it.
        out.keep(&json!({"n": 0}));
        let asked = std::time::Instant::now();
        while !out.queue().kept.is_empty() {
            assert!(asked.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(5));
        }
        // Room for two answers; the third waits for the reader.
        out.answer(&json!({"n": 1}), &never);
        out.answer(&json!({"n": 2}), &never);
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let third = {
            let (out, stop, done) = (Arc::clone(&out), Arc::clone(&stop), Arc::clone(&done));
            std::thread::spawn(move || {
                out.answer(&json!({"n": 3}), &stop);
                done.store(true, Ordering::Release);
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(!done.load(Ordering::Acquire), "it must wait for room");
        assert_eq!(out.queue().kept.len(), 2);
        // The reader reads: the answer goes in, in its place.
        gate.open();
        third.join().unwrap();
        assert!(out.finish(Duration::from_secs(30)));
        assert_eq!(
            written.lines(),
            [
                json!({"n": 0}),
                json!({"n": 1}),
                json!({"n": 2}),
                json!({"n": 3})
            ]
        );

        // A stop request ends the wait: the answer is queued all the same.
        let (gate, written) = (Gate::default(), Written::default());
        let out =
            Out::with_capacity(Box::new(Stalled(gate.clone(), written.clone())), 3, 0).unwrap();
        out.answer(&json!({"n": 1}), &AtomicBool::new(true));
        gate.open();
        assert!(out.finish(Duration::from_secs(30)));
        assert_eq!(written.lines(), [json!({"n": 1})]);
    }

    /// Stays where it is when dropped, until its gate opens.
    struct Stuck(Gate);

    impl Drop for Stuck {
        fn drop(&mut self) {
            self.0.pass();
        }
    }

    #[test]
    fn stopping_waits_for_the_worker_only_so_long() {
        // A worker that stops: waited for.
        assert!(stop_within(Fake::new(), Duration::from_secs(30)));
        // One that does not: given up on at the limit, and said.
        let gate = Gate::default();
        let asked = std::time::Instant::now();
        assert!(!stop_within(Stuck(gate.clone()), Duration::from_millis(50)));
        assert!(asked.elapsed() < Duration::from_secs(20));
        // Let the stand-in's thread go.
        gate.open();
    }

    /// A backend whose texts name the key file.
    struct Leaky(Fake);
    impl AppBackend for Leaky {
        fn agents(&self) -> BackendResult<Vec<AgentSummary>> {
            self.0.agents()
        }
        fn tasks(&self) -> BackendResult<Vec<TaskView>> {
            self.0.tasks()
        }
        fn task(&self, id: &str) -> BackendResult<TaskView> {
            self.0.task(id)
        }
        fn send(&self, _: SendTaskRequest) -> BackendResult<TaskView> {
            // As the backend refuses a send A pays for with no key (#762).
            // Built here, not by the real backend: reaching its key check
            // needs a paired device and its Agent Card behind a running
            // worker; `a_send_without_a_model_key_is_refused_with_a_code`
            // (relay_backend) pins what the backend builds.
            Err(BackendError::Refused {
                code: batonly_client::relay_backend::BILLING_KEY_MISSING,
                message: format!(
                    "Mode 2 needs your OpenRouter management key: save it in {KEY_FILE} (readable only by you), then try again."
                ),
            })
        }
        fn answer(&self, id: &str, text: &str) -> BackendResult<TaskView> {
            self.0.answer(id, text)
        }
        fn cancel(&self, _: &str) -> BackendResult<TaskView> {
            Err(BackendError::Coded {
                code: "key_unreadable",
                params: json!({"path": KEY_FILE, "why": [format!("see {KEY_FILE}")], "n": 1})
                    .as_object()
                    .unwrap()
                    .clone(),
            })
        }
        fn set_sink(&self, _: Arc<dyn EventSink>) {}
        fn warnings(&self) -> Vec<String> {
            vec![format!("The key in {KEY_FILE} is odd."), "Offline.".into()]
        }
    }

    #[test]
    fn where_the_model_key_is_kept_is_never_written() {
        let key_warning = format!("Mode 2 keys can't be minted: unreadable ({KEY_FILE})");
        let mut b = Fake::new();
        b.key_warning = Some(key_warning.clone());
        // The app's banner list leaves the key warning out; so does this.
        let (a, _) = ask(&b, r#"{"cmd":"status"}"#);
        assert_eq!(
            a,
            json!({"ok": true, "result": {
                "warnings": ["No paired device yet."],
                "relay": {"clock_off": false},
                "model_key_missing": true,
            }})
        );
        // A warning that names the file some other way is replaced whole.
        let leaky = Leaky(Fake::new());
        let hide = Hide::new(Path::new(KEY_FILE));
        let ask = |line: Value| {
            answer_line(&leaky, Line::Text(line.to_string()), &hide)
                .0
                .unwrap()
        };
        assert_eq!(
            ask(json!({"cmd": "status"}))["result"]["warnings"],
            json!([KEY_TEXT, "Offline."])
        );
        // A send A pays for with no key (Mode 2 or 3): a code of its own,
        // not `internal` (#762); the app's text names the file.
        let key = leaky.0.agents[0].key.clone();
        for mode in [2, 3] {
            let a = ask(
                json!({"cmd": "send", "agent_key": key, "text": "x", "mode": mode, "spend": "0.10"}),
            );
            assert_eq!(a, failed("billing_key_missing", KEY_TEXT), "mode {mode}");
        }
        let a = ask(json!({"cmd": "cancel", "local_id": "t"}));
        assert_eq!(
            a["error"],
            json!({
                "code": "key_unreadable",
                "message": KEY_TEXT,
                "params": {"path": KEY_TEXT, "why": [KEY_TEXT], "n": 1},
            })
        );
        for line in [
            json!({"cmd": "status"}),
            json!({"cmd": "cancel", "local_id": "t"}),
        ] {
            assert!(!ask(line).to_string().contains("secret place"));
        }
        // Texts that don't name it are the backend's own.
        assert_eq!(hide.text("no such task: nope"), "no such task: nope");
        assert_eq!(Hide(String::new()).text("anything"), "anything");
    }

    #[test]
    fn a_peer_names_one_paired_device_or_nothing_is_sent() {
        let mut b = Fake::new();
        let agent = b.agents[0].clone();
        let (device, _) = agent.key.split_once('/').unwrap();
        let name = agent.peer_name.clone();
        let send = |b: &Fake, peer: &str| {
            ask(
                b,
                &json!({"cmd": "send", "peer": peer, "agent": agent.agent_id, "text": "Hi", "mode": 1})
                    .to_string(),
            )
            .0
        };
        // A second paired device of the same name, whose Agent Card has not
        // arrived: the name names neither, and nothing goes to the first.
        b.peers.push(peer("zzNewDevice", &name, "paired"));
        assert_eq!(
            send(&b, &name),
            failed(
                BAD_REQUEST,
                &format!(
                    "more than one paired device matches {name}: give its device ID, or `agent_key`"
                )
            )
        );
        // Named by its ID, it has no agent yet: refused, not sent elsewhere.
        assert_eq!(
            send(&b, "zzNewDevice"),
            failed(
                INTERNAL,
                &format!("no such agent: zzNewDevice/{}", agent.agent_id)
            )
        );
        assert_eq!(
            send(&b, "zzNew"),
            failed(
                INTERNAL,
                &format!("no such agent: zzNew/{}", agent.agent_id)
            )
        );
        assert!(b.sent.lock().unwrap().is_empty());
        // The first device by its ID still works, also when the ID of
        // another starts with it.
        b.peers.push(peer(&format!("{device}x"), "Other", "paired"));
        assert_eq!(send(&b, device)["ok"], true);
        assert_eq!(b.sent.lock().unwrap().pop().unwrap().agent_key, agent.key);
        b.peers.pop();
        b.peers.pop();
        // A device that unpaired this one is a notice, not a peer: its name
        // neither matches nor gets in the way.
        b.peers.push(peer("zzGone", &name, "unpaired_by_peer"));
        assert_eq!(send(&b, &name)["ok"], true);
        assert_eq!(
            send(&b, "zzGone"),
            failed(
                INTERNAL,
                &format!("no such agent: zzGone/{}", agent.agent_id)
            )
        );
        // An agent whose device is not among the paired ones is not found
        // by that device's name.
        b.peers.clear();
        assert_eq!(
            send(&b, &name),
            failed(
                INTERNAL,
                &format!("no such agent: {name}/{}", agent.agent_id)
            )
        );
    }

    #[test]
    fn ready_is_the_first_line_even_when_the_sink_fires_at_once() {
        for _ in 0..200 {
            let written = Written::default();
            let out = Arc::new(Out::new(Box::new(written.clone())).unwrap());
            announce(&out, |sink| {
                // A worker that connects as soon as the sink exists.
                sink.status_changed();
                sink.peers_changed();
            });
            assert!(out.finish(Duration::from_secs(30)));
            let lines = written.lines();
            assert_eq!(
                lines[0],
                json!({"event": "ready", "version": batonly_core::VERSION}),
                "{lines:?}"
            );
            assert_eq!(lines.last().unwrap(), &json!({"event": "status-updated"}));
        }
    }

    #[test]
    fn events_are_one_line_each_under_the_apps_names() {
        let b = Fake::new();
        let written = Written::default();
        let out = Arc::new(Out::new(Box::new(written.clone())).unwrap());
        let sink = Events(Arc::clone(&out));
        sink.task_updated(None, &b.tasks[0]);
        sink.agents_changed();
        sink.peers_changed();
        sink.status_changed();
        assert!(out.finish(Duration::from_secs(30)));
        assert_eq!(
            written.lines(),
            [
                json!({"event": "task-updated", "task": serde_json::to_value(&b.tasks[0]).unwrap()}),
                json!({"event": "agents-updated"}),
                json!({"event": "peers-updated"}),
                json!({"event": "status-updated"}),
            ]
        );
        // One line each, in ASCII, whatever the task holds.
        let mut odd = b.tasks[0].clone();
        odd.prompt = "line one\nline two \u{1b}[31m \u{202e}reversed \u{2028}".into();
        let written = Written::default();
        let out = Arc::new(Out::new(Box::new(written.clone())).unwrap());
        Events(Arc::clone(&out)).task_updated(None, &odd);
        assert!(out.finish(Duration::from_secs(30)));
        let raw = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
        assert_eq!(raw.matches('\n').count(), 1);
        assert!(raw.ends_with('\n') && raw.is_ascii(), "{raw}");
        assert!(!raw.contains('\u{1b}'));
        assert_eq!(written.lines()[0]["task"]["prompt"], odd.prompt);
    }
}
