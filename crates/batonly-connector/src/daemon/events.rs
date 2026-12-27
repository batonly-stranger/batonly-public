//! The connector's event log (#387 PR F1; ui-contract.md § 5.4): the
//! in-process sink the daemon owns, fed by the daemon's own state changes,
//! and read by the control socket's `events.subscribe`.
//!
//! - **Producers** are the daemon's existing changes, never the socket:
//!   the task store's commits ([`crate::store::TaskObserver`]: `task.changed`,
//!   `approval.waiting`, `approval.ended`), B's pause and resume
//!   (`sharing.changed`, from the executor's handlers), the starter
//!   log (`starter.*`, [`super::starter_ctl`]), which keeps its own
//!   `starter.events` numbering and copies each event here, and (F2) the
//!   status board ([`super::status`]: `health.changed`, `agents.changed`,
//!   `peer.changed`, `pairing.changed`, `warnings.changed`), fed by the
//!   relay loop, the orchestrator's readiness checks and the ticker, and
//!   emitting only when a value changed; (G1) the status board's look at
//!   the grants (`grant.changed`), run after each grant write the task
//!   store commits ([`TaskObserver::grants_written`]) and at each tick, and
//!   the executor's sink once a command's result is stored
//!   (`command.done`).
//! - **The log**: the last [`LOG_LEN`] events in memory, `seq` from 1 at
//!   each start (a fresh `boot`), one more per event across all types.
//! - **Readers** (the Unix socket, or the Windows pipe from PR E2c): one queue
//!   per subscription, at most [`READER_QUEUE_MAX`] lines. A reader that
//!   falls further behind has its backlog dropped and a `resync`
//!   (`overflow`) queued in its place: an emit never waits for a reader,
//!   so a slow reader slows neither the daemon nor another reader.
//!
//! **Only codes, numbers, times and B's own IDs.** Every event is built
//! here from typed values: task and device IDs, the A2A state, a reason
//! only when it is in the catalogue ([`TaskReason`]), `waiting_on` only as
//! `provider` or `requester`, an approval's kind code and deadline, and an
//! `agent_id` only when it names one of B's configured agents (one A named
//! is left out). Never A's text, a device's name, a path, or a runtime's or
//! relay's text.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use batonly_core::a2a::TaskState;
use batonly_core::protocol::TaskReason;
use batonly_core::types::Timestamp;
use serde_json::{Map, Value, json};

use crate::clock::Clock;
use crate::store::{TaskObserver, TaskRecord};

/// How many events the log keeps (ui-contract.md § 5.4, *Replay*).
pub(crate) const LOG_LEN: usize = 1024;

/// How many lines may wait for one reader; one more and its backlog is
/// dropped for a `resync` (`overflow`).
#[cfg(any(unix, windows))]
pub(crate) const READER_QUEUE_MAX: usize = 256;

/// The event types the log emits (F1, F2 and G1), every one built by a
/// function here.
#[cfg(test)]
pub(crate) const TYPES: &[&str] = &[
    "sharing.changed",
    "approval.waiting",
    "approval.ended",
    "task.changed",
    "starter.changed",
    "starter.budget",
    "starter.key_failed",
    "health.changed",
    "agents.changed",
    "peer.changed",
    "pairing.changed",
    "warnings.changed",
    "grant.changed",
    "command.done",
    "invite.joined",
    "invite.replaced",
    "invite.refused",
    "invite.not_let_in",
    "notices.changed",
    "reverify.changed",
];

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a reader is told to read again (`resync`'s `cause`).
#[cfg(any(unix, windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// `since` came without `boot`, with another `boot`, or above the
    /// current `seq`.
    Restarted,
    /// `since` is older than the oldest event kept.
    TooOld,
    /// More than [`READER_QUEUE_MAX`] lines waited for this reader.
    Overflow,
}

#[cfg(any(unix, windows, test))]
impl Cause {
    fn as_str(self) -> &'static str {
        match self {
            Self::Restarted => "restarted",
            Self::TooOld => "too_old",
            Self::Overflow => "overflow",
        }
    }
}

/// The `resync` event: no `seq` of its own; `last_seq` is the last `seq`
/// this reader was given (at subscribe: the current one), so the next
/// event's `seq` is above it.
#[cfg(any(unix, windows, test))]
pub(crate) fn resync(cause: Cause, last_seq: u64, at: Timestamp) -> Value {
    json!({"type": "resync", "at": at, "data": {"cause": cause.as_str(), "last_seq": last_seq}})
}

/// One subscription's queue (read by the control socket).
#[cfg(any(unix, windows))]
pub(crate) struct Reader {
    state: Mutex<ReaderState>,
    ready: tokio::sync::Notify,
}

#[cfg(any(unix, windows))]
struct ReaderState {
    /// Event bodies (without the `{"event": …}` line around them).
    lines: VecDeque<Arc<Value>>,
    /// The last `seq` taken from the queue (or, before any, the one the
    /// subscription started at).
    last_seq: u64,
    /// The subscription ended: nothing more is queued.
    closed: bool,
}

#[cfg(any(unix, windows))]
impl Reader {
    fn new(lines: VecDeque<Arc<Value>>, last_seq: u64) -> Self {
        Self {
            state: Mutex::new(ReaderState {
                lines,
                last_seq,
                closed: false,
            }),
            ready: tokio::sync::Notify::new(),
        }
    }

    /// Queue one event; past the limit the backlog goes and a `resync`
    /// (`overflow`) takes its place. Never waits.
    fn push(&self, ev: &Arc<Value>, at: Timestamp) {
        let mut st = lock(&self.state);
        if st.closed {
            return;
        }
        if st.lines.len() >= READER_QUEUE_MAX {
            st.lines.clear();
            let last = st.last_seq;
            st.lines
                .push_back(Arc::new(resync(Cause::Overflow, last, at)));
        }
        st.lines.push_back(Arc::clone(ev));
        drop(st);
        self.ready.notify_one();
    }

    /// The next line for this reader, waiting for one.
    pub(crate) async fn next(&self) -> Arc<Value> {
        loop {
            let ready = self.ready.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut st = lock(&self.state);
                if let Some(v) = st.lines.pop_front() {
                    if let Some(s) = v.get("seq").and_then(Value::as_u64) {
                        st.last_seq = s;
                    }
                    return v;
                }
            }
            ready.await;
        }
    }
}

struct Inner {
    /// The last `seq` given (0: none yet).
    seq: u64,
    log: VecDeque<Arc<Value>>,
    #[cfg(any(unix, windows))]
    readers: Vec<Arc<Reader>>,
}

/// The daemon's event log ([module docs](self)).
pub(crate) struct EventLog {
    /// This start's ID (the socket's `hello`, `status.get` and
    /// subscriptions).
    #[cfg(any(unix, windows))]
    boot: String,
    clock: Arc<dyn Clock>,
    /// B's configured agents: the only `agent_id`s an event names.
    agents: HashSet<String>,
    inner: Mutex<Inner>,
    /// Called after each grant write the task store commits (G1).
    grants_hook: OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl EventLog {
    /// A log for one connector start: a fresh `boot`, `seq` from 1.
    pub(crate) fn new(clock: Arc<dyn Clock>, agents: impl IntoIterator<Item = String>) -> Self {
        Self {
            #[cfg(any(unix, windows))]
            boot: uuid::Uuid::now_v7().simple().to_string(),
            clock,
            agents: agents.into_iter().collect(),
            inner: Mutex::new(Inner {
                seq: 0,
                log: VecDeque::new(),
                #[cfg(any(unix, windows))]
                readers: Vec::new(),
            }),
            grants_hook: OnceLock::new(),
        }
    }

    /// A log with a fixed `boot`, for tests of the socket.
    #[cfg(all(test, any(unix, windows)))]
    pub(crate) fn with_boot(boot: &str) -> Self {
        let mut log = Self::new(Arc::new(crate::clock::SystemClock), Vec::new());
        boot.clone_into(&mut log.boot);
        log
    }

    /// This start's ID (`hello`'s and `status.get`'s `boot`).
    #[cfg(any(unix, windows))]
    pub(crate) fn boot(&self) -> &str {
        &self.boot
    }

    /// The last `seq` given: what a read answers with, taken before it
    /// reads.
    #[cfg(any(unix, windows))]
    pub(crate) fn seq(&self) -> u64 {
        lock(&self.inner).seq
    }

    /// Add one event: `kind`, the IDs and `data` in `body` (an object).
    /// Numbered, kept, and queued to every reader, under one lock; never
    /// waits for a reader.
    fn emit(&self, kind: &str, body: Map<String, Value>) {
        let at = self.clock.now();
        let mut inner = lock(&self.inner);
        inner.seq += 1;
        let mut ev = Map::new();
        ev.insert("seq".into(), json!(inner.seq));
        ev.insert("type".into(), json!(kind));
        ev.insert("at".into(), json!(at));
        ev.extend(body);
        let ev = Arc::new(Value::Object(ev));
        inner.log.push_back(Arc::clone(&ev));
        while inner.log.len() > LOG_LEN {
            inner.log.pop_front();
        }
        #[cfg(any(unix, windows))]
        for r in &inner.readers {
            r.push(&ev, at);
        }
    }

    /// `agent` when it is one of B's agents.
    fn own_agent<'a>(&self, agent: &'a str) -> Option<&'a str> {
        self.agents.contains(agent).then_some(agent)
    }

    /// `sharing.changed`: B paused (since then) or resumed (`None`).
    pub(crate) fn sharing_changed(&self, paused_since: Option<Timestamp>) {
        let mut body = Map::new();
        body.insert("data".into(), json!({"paused_since": paused_since}));
        self.emit("sharing.changed", body);
    }

    /// A starter event from the starter log ([`super::starter_ctl`]):
    /// `starter.changed`, `starter.budget` or `starter.key_failed`, with
    /// its `requester_id` (an ID the connector made), its `agent_id` when
    /// it is one of B's, and its `data` (counts, a level code, amounts,
    /// an HTTP status number).
    pub(crate) fn starter(&self, kind: &str, v: &Value) {
        let mut body = Map::new();
        if let Some(r) = v.get("requester_id").and_then(Value::as_str) {
            body.insert("requester_id".into(), json!(r));
        }
        if let Some(a) = v
            .get("agent_id")
            .and_then(Value::as_str)
            .and_then(|a| self.own_agent(a))
        {
            body.insert("agent_id".into(), json!(a));
        }
        if let Some(d) = v.get("data") {
            body.insert("data".into(), d.clone());
        }
        self.emit(kind, body);
    }

    /// `health.changed` (F2): `data` holds only the `status.get` members
    /// that changed (`relay`, `runtimes`, `commands`, `health`,
    /// `connector.restart_needed`), built by [`super::status`] from codes,
    /// numbers and times.
    pub(crate) fn health_changed(&self, data: Map<String, Value>) {
        if data.is_empty() {
            return;
        }
        let mut body = Map::new();
        body.insert("data".into(), Value::Object(data));
        self.emit("health.changed", body);
    }

    /// `agents.changed` (F2) for one of B's agents: re-read `status.get`'s
    /// `agents[]`. An agent that is not B's is never named.
    pub(crate) fn agents_changed(&self, agent: &str) {
        let mut body = Map::new();
        if let Some(a) = self.own_agent(agent) {
            body.insert("agent_id".into(), json!(a));
        }
        self.emit("agents.changed", body);
    }

    /// `peer.changed` (F2): a pairing of B's changed (`change`: `paired`,
    /// `unpaired`, `key_rotated`, `key_invalid`, `key_valid`, `confirmed`,
    /// `unverified`, `named` or `paused`, the last two C49's).
    pub(crate) fn peer_changed(&self, peer: &str, change: &'static str) {
        let mut body = Map::new();
        body.insert("peer".into(), json!(peer));
        body.insert("data".into(), json!({"change": change}));
        self.emit("peer.changed", body);
    }

    /// `invite.joined` (C13): a device got in on invite link `invite` (the
    /// record's own ID, never the link) with no action by B. `kind` is what
    /// the device says it is, from the closed list (invite.md § The kind of
    /// device): a hint, never a person's name (N15). `peer` is its device
    /// ID (what "Remove" names). A device that took the link from another
    /// is [`Self::invite_replaced`] instead.
    pub(crate) fn invite_joined(
        &self,
        invite: &str,
        kind: batonly_core::pairing::invite::JoinerKind,
        peer: &str,
    ) {
        let mut body = Map::new();
        body.insert("peer".into(), json!(peer));
        body.insert(
            "data".into(),
            json!({"invite": invite, "kind": kind.as_str()}),
        );
        self.emit("invite.joined", body);
    }

    /// `invite.replaced` (C14; errors.md's owner-side code for a swap):
    /// device `peer` took invite link `invite` from the device that held it,
    /// which was removed completely first (invite.md § A second device). It
    /// names only the device now in (`peer`, `kind` as for
    /// [`Self::invite_joined`]), never the one pushed out, and replaces that
    /// link's earlier notice. `out_passed`: how many cards of the device
    /// pushed out its removal stopped (the tasks its revocation canceled; 0
    /// by N3's rule, more only when a card raced the swap); `None` when that
    /// is not known.
    pub(crate) fn invite_replaced(
        &self,
        invite: &str,
        kind: batonly_core::pairing::invite::JoinerKind,
        peer: &str,
        out_passed: Option<u64>,
    ) {
        let mut body = Map::new();
        body.insert("peer".into(), json!(peer));
        body.insert(
            "data".into(),
            json!({"invite": invite, "kind": kind.as_str(), "out_passed": out_passed}),
        );
        self.emit("invite.replaced", body);
    }

    /// `invite.refused` (C13, C14): a device was refused on invite link
    /// `invite`, and B is told (invite.md § The owner's answer, rows 5 and
    /// 6). `reason` `link_used`: the event names the device that holds the
    /// link (`peer`, and its `kind` from the admission), which is what
    /// "Remove" acts on; the device that tried is refused and not named
    /// (N3). `reason` `agent_busy`: `kind` is the device that asked, and
    /// there is no `peer` (C17's notice).
    pub(crate) fn invite_refused(
        &self,
        invite: &str,
        reason: &'static str,
        kind: Option<batonly_core::pairing::invite::JoinerKind>,
        peer: Option<&str>,
    ) {
        let mut body = Map::new();
        if let Some(peer) = peer {
            body.insert("peer".into(), json!(peer));
        }
        body.insert(
            "data".into(),
            json!({"invite": invite, "reason": reason, "kind": kind.map(batonly_core::pairing::invite::JoinerKind::as_str)}),
        );
        self.emit("invite.refused", body);
    }

    /// `invite.not_let_in` (C13): a device answered an invite link but
    /// could not be let in, and nothing of its admission was kept; the
    /// connector tries again a minute later while the link lives. `invite`
    /// is the record's ID when it is known; `reason` a code
    /// (`replace_failed`, `pin_failed`, `grant_failed`, `send_failed`,
    /// `store_failed`). Once per request.
    pub(crate) fn invite_not_let_in(&self, invite: Option<&str>, reason: &'static str) {
        let mut body = Map::new();
        body.insert("data".into(), json!({"invite": invite, "reason": reason}));
        self.emit("invite.not_let_in", body);
    }

    /// `notices.changed` (C49): the owner's notices changed (one raised,
    /// closed, or gone with its cause). It carries nothing: the app reads
    /// `notices.list`.
    pub(crate) fn notices_changed(&self) {
        self.emit("notices.changed", Map::new());
    }

    /// `reverify.changed` (C49, part 4a): the six-word check with `peer`
    /// changed (it started, its words can be shown, it ended, it went):
    /// read `reverify.view {peer}` again. The words are never in the event.
    pub(crate) fn reverify_changed(&self, peer: &str) {
        let mut body = Map::new();
        body.insert("peer".into(), json!(peer));
        self.emit("reverify.changed", body);
    }

    /// `pairing.changed` (F2): a pairing started or ended on this device.
    pub(crate) fn pairing_changed(&self, in_progress: bool) {
        let mut body = Map::new();
        body.insert("data".into(), json!({"in_progress": in_progress}));
        self.emit("pairing.changed", body);
    }

    /// `warnings.changed` (F2): the whole `{code, params}` list now.
    pub(crate) fn warnings_changed(&self, warnings: &[Value]) {
        let mut body = Map::new();
        body.insert("data".into(), json!(warnings));
        self.emit("warnings.changed", body);
    }

    /// `grant.changed` (G1): grant `grant_id` to requester `peer` has a
    /// new revision, status or holder state ([`super::status`]).
    pub(crate) fn grant_changed(&self, peer: &str, grant_id: &str, g: &super::status::GrantSeen) {
        let mut body = Map::new();
        body.insert("peer".into(), json!(peer));
        body.insert(
            "data".into(),
            json!({"grant_id": grant_id, "revision": g.revision,
                "status": g.status, "holder_state": g.holder_state}),
        );
        self.emit("grant.changed", body);
    }

    /// `command.done` (G1): queued command `n` has its result stored. Only
    /// the row number, `ok`, and for a refusal its code when it is shaped
    /// like one ([`result_code`]); never the result's other members.
    pub(crate) fn command_done(&self, n: i64, result: &Value) {
        let ok = result.get("ok") == Some(&Value::Bool(true));
        let mut data = Map::new();
        data.insert("command".into(), json!(n));
        data.insert("ok".into(), json!(ok));
        if !ok {
            data.insert("code".into(), json!(result_code(result)));
        }
        let mut body = Map::new();
        body.insert("data".into(), Value::Object(data));
        self.emit("command.done", body);
    }

    /// Call `hook` after each grant write the task store commits (G1: the
    /// status board's look, [`super::status::StatusBoard::grants_written`]).
    /// Once: a second call changes nothing.
    pub(crate) fn on_grants_written(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.grants_hook.set(hook);
    }

    /// The IDs of task `t`: `task_id`, `peer`, and `agent_id` when B's.
    fn task_ids(&self, t: &TaskRecord) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("task_id".into(), json!(t.task_id));
        m.insert("peer".into(), json!(t.requester.as_str()));
        if let Some(a) = self.own_agent(&t.agent_id) {
            m.insert("agent_id".into(), json!(a));
        }
        m
    }

    /// `task.changed`: the A2A state, a catalogued reason, `waiting_on`.
    fn task_changed(&self, t: &TaskRecord) {
        let mut data = Map::new();
        data.insert("state".into(), json!(t.state.as_str()));
        if let Some(r) = catalogued_reason(t.meta.get("reason")) {
            data.insert("reason".into(), json!(r));
        }
        if !t.state.is_terminal()
            && let Some(w) = t
                .meta
                .get("waiting_on")
                .and_then(Value::as_str)
                .filter(|w| matches!(*w, "provider" | "requester"))
        {
            data.insert("waiting_on".into(), json!(w));
        }
        let mut body = self.task_ids(t);
        body.insert("data".into(), Value::Object(data));
        self.emit("task.changed", body);
    }

    /// `approval.waiting`: its kind code and deadline.
    fn approval_waiting(&self, t: &TaskRecord) {
        let mut data = Map::new();
        data.insert(
            "kind".into(),
            serde_json::to_value(crate::approval_view::approval_kind(t)).unwrap_or(Value::Null),
        );
        if let Some(d) = t.approval_deadline {
            data.insert("deadline".into(), json!(d));
        }
        let mut body = self.task_ids(t);
        body.insert("data".into(), Value::Object(data));
        self.emit("approval.waiting", body);
    }

    /// `approval.ended` for task `task_id`.
    fn approval_ended(&self, task_id: &str, outcome: &str) {
        let mut body = Map::new();
        body.insert("task_id".into(), json!(task_id));
        body.insert("data".into(), json!({"outcome": outcome}));
        self.emit("approval.ended", body);
    }

    /// Subscribe (`events.subscribe {since?, boot?}`): under the log's
    /// lock, decide the replay or the `resync`, register the reader, and
    /// call `answer` with `{boot, seq}`, so no event falls between the
    /// answer and the first event line. Returns the reader's queue.
    #[cfg(any(unix, windows))]
    pub(crate) fn subscribe(
        &self,
        since: Option<u64>,
        boot: Option<&str>,
        answer: impl FnOnce(&str, u64),
    ) -> Arc<Reader> {
        let mut inner = lock(&self.inner);
        let seq = inner.seq;
        let oldest = inner
            .log
            .front()
            .and_then(|e| e.get("seq"))
            .and_then(Value::as_u64)
            .unwrap_or(seq + 1);
        let now = self.clock.now();
        // What the reader gets first, and the last `seq` it then holds: a
        // replay of every kept event above `since`, or a `resync` (at the
        // current `seq`), or nothing (live from now).
        let (lines, start) = match since {
            None => (VecDeque::new(), seq),
            Some(_) if boot != Some(self.boot.as_str()) => (
                VecDeque::from([Arc::new(resync(Cause::Restarted, seq, now))]),
                seq,
            ),
            Some(s) if s > seq => (
                VecDeque::from([Arc::new(resync(Cause::Restarted, seq, now))]),
                seq,
            ),
            Some(s) if s + 1 < oldest => (
                VecDeque::from([Arc::new(resync(Cause::TooOld, seq, now))]),
                seq,
            ),
            Some(s) => {
                let replay: VecDeque<Arc<Value>> = inner
                    .log
                    .iter()
                    .filter(|e| e.get("seq").and_then(Value::as_u64).unwrap_or(0) > s)
                    .cloned()
                    .collect();
                // A replay longer than a reader's queue is one `overflow`
                // resync, as a backlog that long would be.
                if replay.len() > READER_QUEUE_MAX {
                    (
                        VecDeque::from([Arc::new(resync(Cause::Overflow, seq, now))]),
                        seq,
                    )
                } else {
                    (replay, s)
                }
            }
        };
        let reader = Arc::new(Reader::new(lines, start));
        inner.readers.push(Arc::clone(&reader));
        answer(&self.boot, seq);
        reader
    }

    /// End a subscription: its queue is dropped.
    #[cfg(any(unix, windows))]
    pub(crate) fn unsubscribe(&self, reader: &Arc<Reader>) {
        lock(&reader.state).closed = true;
        lock(&self.inner)
            .readers
            .retain(|r| !Arc::ptr_eq(r, reader));
    }

    /// Readers registered now (tests).
    #[cfg(all(test, unix))]
    pub(crate) fn readers(&self) -> usize {
        lock(&self.inner).readers.len()
    }

    /// The events kept now, oldest first (tests).
    #[cfg(test)]
    pub(crate) fn kept(&self) -> Vec<Value> {
        lock(&self.inner)
            .log
            .iter()
            .map(|e| (**e).clone())
            .collect()
    }

    /// Emit a `sharing.changed` without a daemon (tests of the socket).
    #[cfg(test)]
    pub(crate) fn test_emit(&self, n: usize) {
        for _ in 0..n {
            self.sharing_changed(None);
        }
    }
}

/// A refused command's `code` for `command.done`: the stored `code` when it
/// is shaped like a code (a lowercase letter, then lowercase letters,
/// digits, `_` or `.`, at most 64 bytes: the connector's own codes, errors.md
/// § B command results), else `command_failed`, as the socket's answer
/// says for a stored refusal without one ([`crate::control`]'s `answer`).
fn result_code(result: &Value) -> &str {
    result
        .get("code")
        .and_then(Value::as_str)
        .filter(|c| {
            c.len() <= 64
                && c.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.".contains(&b))
        })
        .unwrap_or(super::cmd_code::COMMAND_FAILED)
}

/// `reason` when it is a catalogued task reason (errors.md § Task
/// reasons); anything else is left out.
fn catalogued_reason(v: Option<&Value>) -> Option<&'static str> {
    let r: TaskReason = serde_json::from_value(v?.clone()).ok()?;
    Some(r.as_str())
}

/// How a wait for B's approval ended, from the task as it is now.
fn approval_outcome(t: &TaskRecord) -> &'static str {
    if !t.state.is_terminal() {
        return "approved";
    }
    match catalogued_reason(t.meta.get("reason")) {
        Some("approval_denied") => "denied",
        Some("approval_timeout") => "timed_out",
        Some("canceled_by_requester") => "withdrawn",
        _ => "stopped",
    }
}

impl TaskObserver for EventLog {
    fn task_written(&self, before: Option<TaskState>, t: &TaskRecord) {
        if before == Some(t.state) {
            return;
        }
        let waiting = TaskState::AuthRequired;
        if before == Some(waiting) {
            self.approval_ended(&t.task_id, approval_outcome(t));
        }
        self.task_changed(t);
        if t.state == waiting {
            self.approval_waiting(t);
        }
    }

    fn task_failed_unreadable(&self, task_id: &str, before: Option<TaskState>) {
        if before == Some(TaskState::AuthRequired) {
            self.approval_ended(task_id, "stopped");
        }
        let mut body = Map::new();
        body.insert("task_id".into(), json!(task_id));
        body.insert("data".into(), json!({"state": TaskState::Failed.as_str()}));
        self.emit("task.changed", body);
    }

    fn grants_written(&self) {
        if let Some(hook) = self.grants_hook.get() {
            hook();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;

    /// Every string an event holds is a code, a number, a time or an ID:
    /// no spaces, nothing outside `[A-Za-z0-9_.:+-]`, and none of the free
    /// text the test put into the task (A's message, a device name, an
    /// agent A named, a path, a runtime's text).
    fn assert_no_free_text(v: &Value, planted: &[&str]) {
        match v {
            Value::String(s) => {
                assert!(
                    s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:+-".contains(&b)),
                    "free text in an event: {s:?}"
                );
                for p in planted {
                    assert!(!s.contains(p), "{p:?} reached an event: {s:?}");
                }
            }
            Value::Array(a) => a.iter().for_each(|x| assert_no_free_text(x, planted)),
            Value::Object(m) => {
                for (k, x) in m {
                    assert!(
                        k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                        "{k}"
                    );
                    assert_no_free_text(x, planted);
                }
            }
            _ => {}
        }
    }

    /// An event has only the members the contract names (ui-contract § 5.4),
    /// so a free-text member of one word cannot hide behind the character
    /// check above.
    fn assert_known_members(e: &Value) {
        const KNOWN: &[&str] = &[
            "seq",
            "type",
            "at",
            "peer",
            "requester_id",
            "agent_id",
            "instance_id",
            "task_id",
            "generation",
            "from",
            "to",
            "cause",
            "data",
        ];
        for k in e.as_object().expect("an event is an object").keys() {
            assert!(KNOWN.contains(&k.as_str()), "unknown event member {k}: {e}");
        }
    }

    fn all_events(log: &EventLog) -> Vec<Value> {
        log.kept()
    }

    /// Build every event type F1 emits, from a task full of A's free text,
    /// and check that no event holds any of it, nor any free text at all.
    #[test]
    #[allow(clippy::too_many_lines)] // every event type, built once
    fn events_hold_no_free_text() {
        use batonly_core::a2a::Part;
        let planted = [
            "SECRET request text",
            "Alice's MacBook",
            "agent named by A",
            "/Users/b/private/file.txt",
            "runtime said: boom",
        ];
        let log = Arc::new(EventLog::new(
            Arc::new(SystemClock),
            ["research".to_owned()],
        ));
        let mut t = crate::store::tests::record("task-1", "m-1", TaskState::Submitted);
        t.agent_id = planted[2].to_owned();
        t.messages[0].parts = vec![
            Part::text(planted[0]),
            Part::text(planted[3]),
            Part::text(planted[1]),
        ];
        t.meta.insert("note".into(), json!(planted[4]));
        t.meta.insert("reason".into(), json!(planted[4]));
        t.meta.insert("waiting_on".into(), json!(planted[0]));
        // New, then waiting for B, approved, working, ended.
        log.task_written(None, &t);
        t.state = TaskState::AuthRequired;
        t.approval_deadline = Some(Timestamp::from_unix_seconds(1_800_000_000));
        t.meta.insert("waiting_on".into(), json!("provider"));
        t.meta
            .insert("reason".into(), json!("awaiting_provider_approval"));
        log.task_written(Some(TaskState::Submitted), &t);
        t.state = TaskState::Working;
        log.task_written(Some(TaskState::AuthRequired), &t);
        // One of B's agents is named; A's text in the reason is not.
        t.agent_id = "research".to_owned();
        t.state = TaskState::Failed;
        t.meta.insert("reason".into(), json!("cap_spend"));
        log.task_written(Some(TaskState::Working), &t);
        log.task_failed_unreadable("task-2", Some(TaskState::AuthRequired));
        log.sharing_changed(Some(Timestamp::from_unix_seconds(1_800_000_000)));
        log.sharing_changed(None);
        log.starter(
            "starter.changed",
            &json!({"requester_id": "req-1", "agent_id": planted[2],
                "data": {"counted": 1, "reserved": 0, "remaining": 2}}),
        );
        log.starter(
            "starter.budget",
            &json!({"data": {"level": "low", "spent_today_usd": "1.50", "used_usd": "1.60"}}),
        );
        log.starter("starter.key_failed", &json!({"data": {"status": 401}}));
        // F2: the status board's events, fed the runtime's and the relay's
        // free text where the daemon has it (a readiness reason, a relay
        // error's message), and an agent A named.
        {
            use super::super::status::{
                AgentInfo, Commands, Fixed, HealthCounts, Observed, PeerSeen, RelayState,
                StatusBoard, relay_cause,
            };
            let board = StatusBoard::new(
                Arc::clone(&log),
                Arc::new(SystemClock),
                Fixed {
                    runtime_kind: "openclaw".into(),
                    agents: vec![AgentInfo {
                        id: "research".into(),
                        modes: vec![1],
                        per_requester: false,
                    }],
                    multiple_requesters: false,
                },
                None,
            );
            let relay = batonly_relay_client::client::ClientError::Relay {
                code: batonly_relay_client::frames::ErrorCode::Unavailable,
                message: planted[4].into(),
                retry_after_ms: None,
            };
            board.set_relay(
                RelayState::Retrying,
                Some(std::time::Duration::from_secs(5)),
                Some(relay_cause(&relay)),
            );
            board.saw_readiness(&crate::runtime::Readiness::Unavailable(planted[4].into()));
            board.saw_readiness(&crate::runtime::Readiness::Unavailable(format!(
                "{}{}",
                crate::runtime::LOCKDOWN_PREFIX,
                planted[3]
            )));
            let peer = crate::sharing::tests::dev(7).to_string();
            let look = |n: u64, peers: bool, warn: bool| Observed {
                health: Some(HealthCounts {
                    restarts: n,
                    down: n,
                    step_panics: n,
                    poisoned: n,
                }),
                commands: Some(Commands {
                    urgent: n,
                    slow: n,
                    oldest_wait_ms: n,
                }),
                pairing: Some(n > 0),
                peers: Some(
                    peers
                        .then(|| {
                            (
                                peer.clone(),
                                PeerSeen {
                                    enc_key: "k".into(),
                                    key_invalid: false,
                                    unverified: false,
                                },
                            )
                        })
                        .into_iter()
                        .collect(),
                ),
                agents: Some(vec![("research".into(), json!({"n": n}))]),
                warnings: Some(if warn {
                    vec![json!({"code": "starter_budget_reached",
                        "params": {"day": "2026-12-02", "spent_usd": "1.50"}})]
                } else {
                    Vec::new()
                }),
            };
            board.observe(look(0, false, false));
            board.observe(look(1, true, true));
            log.agents_changed(planted[2]);
            // G1: the board's look at the grants (the first primes), and
            // the sink's `command.done`, fed a result full of free text.
            let looks = Arc::new(std::sync::atomic::AtomicU64::new(0));
            board.set_grants_reader({
                let looks = Arc::clone(&looks);
                let peer = peer.clone();
                Arc::new(move || {
                    let n = looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let g = super::super::status::GrantSeen {
                        peer: peer.clone(),
                        revision: 3 + n,
                        status: if n == 0 { "active" } else { "revoked" },
                        holder_state: if n == 0 { "active" } else { "revoking" },
                    };
                    Some(
                        [("019a7a3e-4000-7000-8000-000000000001".to_owned(), g)]
                            .into_iter()
                            .collect(),
                    )
                })
            });
            board.look_grants();
        }
        log.command_done(
            7,
            &json!({"ok": false, "code": planted[4], "error": planted[0],
                "reason": planted[1], "params": {"path": planted[3]}}),
        );
        log.command_done(
            8,
            &crate::daemon::command_refusal("not_confirmed", planted[0], json!({})),
        );
        log.command_done(9, &json!({"ok": true, "task": {"text": planted[0]}}));
        // C13, C14: a device joined, took a link, was refused, or could not
        // be let in: codes, counts, the record's ID and the kind from the
        // closed list only.
        {
            use batonly_core::pairing::invite::JoinerKind;
            let dev = "x".repeat(43);
            log.invite_joined("0123456789abcdef0123456789abcdef", JoinerKind::Iphone, &dev);
            log.invite_replaced(
                "0123456789abcdef0123456789abcdef",
                JoinerKind::Mac,
                &dev,
                Some(0),
            );
            log.invite_refused(
                "0123456789abcdef0123456789abcdef",
                "link_used",
                Some(JoinerKind::Other),
                Some(&dev),
            );
            log.invite_refused(
                "0123456789abcdef0123456789abcdef",
                "agent_busy",
                Some(JoinerKind::Windows),
                None,
            );
            log.invite_not_let_in(None, "grant_failed");
        }
        // C49: the owner's notices changed; nothing in it.
        log.notices_changed();
        // C49, part 4a: the check with a device changed; its ID only.
        log.reverify_changed("dev");
        let events = all_events(&log);
        let mut seen: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
        seen.sort_unstable();
        seen.dedup();
        let mut want = TYPES.to_vec();
        want.sort_unstable();
        assert_eq!(seen, want, "not every event type was built");
        for (i, e) in events.iter().enumerate() {
            assert_eq!(e["seq"], json!(i + 1), "{e}");
            assert_no_free_text(e, &planted);
            assert_known_members(e);
        }
        for cause in [Cause::Restarted, Cause::TooOld, Cause::Overflow] {
            let r = resync(cause, 3, Timestamp::from_unix_seconds(0));
            assert!(r.get("seq").is_none(), "{r}");
            assert_no_free_text(&r, &planted);
        }
        // What the task events say: catalogued reasons only, B's agent
        // only, the approval's outcome.
        let changed: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "task.changed")
            .collect();
        assert!(changed[0]["data"].get("reason").is_none(), "{}", changed[0]);
        assert!(changed[0].get("agent_id").is_none(), "{}", changed[0]);
        assert_eq!(changed[1]["data"]["waiting_on"], "provider");
        assert_eq!(changed[3]["data"]["reason"], "cap_spend");
        assert_eq!(changed[3]["agent_id"], "research");
        let ended: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "approval.ended")
            .collect();
        assert_eq!(ended[0]["data"]["outcome"], "approved");
        assert_eq!(ended[1]["data"]["outcome"], "stopped");
        let waiting = events
            .iter()
            .find(|e| e["type"] == "approval.waiting")
            .unwrap();
        assert_eq!(waiting["data"]["kind"], "task_start");
        assert!(waiting["data"]["deadline"].is_string());
        let starter = events
            .iter()
            .find(|e| e["type"] == "starter.changed")
            .unwrap();
        assert!(starter.get("agent_id").is_none(), "{starter}");
        // G1: one `grant.changed` (the first look primed); `command.done`
        // carries the row, `ok` and a code shaped like one only.
        let grants: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "grant.changed")
            .collect();
        assert_eq!(grants.len(), 1, "{grants:?}");
        assert_eq!(
            grants[0]["data"],
            json!({"grant_id": "019a7a3e-4000-7000-8000-000000000001", "revision": 4,
                "status": "revoked", "holder_state": "revoking"})
        );
        let done: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "command.done")
            .collect();
        assert_eq!(
            done[0]["data"],
            json!({"command": 7, "ok": false, "code": "command_failed"})
        );
        assert_eq!(
            done[1]["data"],
            json!({"command": 8, "ok": false, "code": "not_confirmed"})
        );
        assert_eq!(done[2]["data"], json!({"command": 9, "ok": true}));
    }

    /// How a wait for B ended, from the reason the task ended with.
    #[test]
    fn events_approval_outcomes_follow_the_reason() {
        let log = EventLog::new(Arc::new(SystemClock), Vec::new());
        for (state, reason, want) in [
            (TaskState::Rejected, Some("approval_denied"), "denied"),
            (TaskState::Failed, Some("approval_timeout"), "timed_out"),
            (
                TaskState::Canceled,
                Some("canceled_by_requester"),
                "withdrawn",
            ),
            (TaskState::Canceled, Some("sharing_paused"), "stopped"),
            (TaskState::Canceled, None, "stopped"),
            (TaskState::Submitted, None, "approved"),
        ] {
            let mut t = crate::store::tests::record("t", "m", state);
            if let Some(r) = reason {
                t.meta.insert("reason".into(), json!(r));
            }
            log.task_written(Some(TaskState::AuthRequired), &t);
            let last = all_events(&log)
                .into_iter()
                .rfind(|e| e["type"] == "approval.ended")
                .unwrap();
            assert_eq!(last["data"]["outcome"], want, "{state:?} {reason:?}");
        }
        // A write that leaves the state as it was is no event.
        let n = all_events(&log).len();
        let t = crate::store::tests::record("t", "m", TaskState::Working);
        log.task_written(Some(TaskState::Working), &t);
        assert_eq!(all_events(&log).len(), n);
    }

    /// The log keeps the last 1,024 events, `seq` rising by one.
    #[test]
    fn events_log_keeps_the_last_1024() {
        let log = EventLog::new(Arc::new(SystemClock), Vec::new());
        log.test_emit(LOG_LEN + 10);
        let events = all_events(&log);
        assert_eq!(events.len(), LOG_LEN);
        assert_eq!(events[0]["seq"], 11);
        assert_eq!(events[LOG_LEN - 1]["seq"], LOG_LEN + 10);
    }
}
