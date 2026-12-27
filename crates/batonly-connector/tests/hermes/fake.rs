//! A fake Hermes A2A listener modelling spike #2 (Hermes `b5f15a6`):
//!
//! - `SendMessage` blocks until the task is final;
//! - `SendStreamingMessage` sends the `task` frame (`SUBMITTED`), then
//!   `WORKING`, keepalives while the turn runs, then the artifact and the
//!   final state; a client that disconnects fails the task with
//!   `[client disconnected]`;
//! - during warm-up a task completes at once, `COMPLETED` and empty;
//! - `CancelTask` marks the task `CANCELED` (the "turn" is not stopped);
//!   [`FakeHermes::control`] is the gateway's session authority, which can
//!   (`prompt.cancel` on the task's admission, [`StopMode`]);
//! - a graceful shutdown completes running tasks empty (as the live test
//!   saw); [`FakeHermes::graceful_restart_canceled`] is spike #2's variant,
//!   an unrequested `CANCELED`. Either way the drain timeout interrupted
//!   the turns: their admissions are `terminal`/`interrupted` and their
//!   contexts `resume_pending` (`run_shutdown.py`, #214);
//! - a restart forgets every task (`-32001`) and writes a new
//!   `gateway.pid` record into the home;
//! - a SIGKILL ([`FakeHermes::kill_restart`]) fences the admission of every
//!   running turn `unknown` (`recover_session_inputs`), marks its context
//!   `resume_pending` (`recover_interrupted_turns`) and pauses every context
//!   that had a turn running (`gateway/session_ingress.py` `pause_notice`): the
//!   next message there completes at once with the paused notice, and later
//!   ones get no answer at all; a graceful stop settles its turns first and
//!   pauses nothing;
//! - an anti-loop cap per context, per-peer bearer tokens (401 and `-32050`
//!   otherwise), `/metrics` uptime and an Agent Card with
//!   `toolset.<name>` skills.
//!
//! Not verified against real Hermes (read from its code, or assumed):
//! `CancelTask` resetting the context's turn count (`adapter.py` does
//! `self._turns.reset`), anti-loop refusals counting as turns (the counter
//! is bumped before the check), the exact `gateway.pid` fields beyond `pid`
//! and `start_time`, and the accept-any and drop-after-headers modes, which
//! stand in for a gateway without tokens and a connection lost mid-submit.
//!
//! Turns do not finish by themselves: a test calls [`FakeHermes::finish`],
//! or sets [`FakeHermes::set_auto_reply`].

#![allow(dead_code)] // each test binary uses part of it

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use batonly_connector::runtime::hermes::control::{
    Admission, AdmissionStatus, GatewayInstance, HermesControl,
};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

pub const CONNECTOR_TOKEN: &str = "tok-connector";

#[derive(Debug, Clone)]
pub struct FakeTask {
    pub id: String,
    pub ctx: String,
    pub state: String,
    pub reply: String,
    pub text: String,
    pub token: String,
}

struct Task {
    t: FakeTask,
    tx: watch::Sender<u64>,
}

#[allow(clippy::struct_excessive_bools)] // independent switches
struct S {
    tokens: HashMap<String, String>,
    tasks: HashMap<String, Task>,
    turns: HashMap<String, u32>,
    cap: u32,
    warmup_left: u32,
    boot: Instant,
    streaming: bool,
    skills: Vec<String>,
    /// `(peer name, method)` of every authenticated call.
    calls: Vec<(String, String)>,
    auto_reply: bool,
    next: u64,
    keepalive: Duration,
    down: bool,
    /// Accept any bearer token (a gateway without tokens).
    accept_any: bool,
    /// Split every SSE write into pieces of this many bytes.
    chunk: Option<usize>,
    /// The home whose `gateway.pid` this "process" writes.
    home: Option<PathBuf>,
    pid_file: bool,
    /// Accept a `SendStreamingMessage`, then close the stream before any frame.
    drop_after_headers: bool,
    /// Accept a `SendStreamingMessage`, then send nothing at all (no frame,
    /// no keepalive) while the connection stays open.
    silent: bool,
    generation: u64,
    /// Contexts paused by a turn lost in a SIGKILL, and whether their
    /// notice was sent yet (once per pause, per process).
    paused: HashMap<String, bool>,
    /// What `prompt.cancel` does.
    stop_mode: StopMode,
    /// Tasks whose turn the control stopped.
    stopped: std::collections::HashSet<String>,
    /// `(session, admission)` of every `prompt.cancel`.
    cancels: Vec<(String, String)>,
    /// Admissions reported in another context than their task's.
    moved: HashMap<String, String>,
    /// Admissions set explicitly (a test, or a restart that interrupted a
    /// running turn): they outlive restarts, as `state.db` does.
    admissions: HashMap<String, FakeAdmission>,
    /// The gateway process, as `identify` names it.
    instance: u64,
    /// `identify` says `draining`.
    draining: bool,
    /// Contexts whose session is marked `resume_pending` (durable, as in
    /// `state.db`).
    resume_pending: std::collections::HashSet<String>,
}

/// An admission set explicitly ([`FakeHermes::set_admission`]).
#[derive(Debug, Clone)]
pub struct FakeAdmission {
    pub ctx: String,
    pub status: AdmissionStatus,
    pub outcome: Option<String>,
    pub replaced: bool,
}

/// What the fake session authority's `prompt.cancel` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopMode {
    /// Stops the turn: its admission is `terminal` from then on.
    Stops,
    /// Answers but the turn runs on.
    Ignores,
    /// Refuses (an error).
    Refuses,
    /// Every admission reads `unknown` (a fenced turn).
    Unknown,
    /// The gateway starts draining instead: the drain interrupts the turn
    /// (terminal, `interrupted`) and `identify` says `draining`.
    Drains,
    /// The gateway restarts instead: the turn is interrupted and a new
    /// process (another instance ID) answers, `ready`.
    Restarts,
}

/// Hermes `b5f15a6`'s notice for a conversation paused by a lost turn.
pub const PAUSED_NOTICE: &str = "\u{23f8}\u{fe0f} This conversation is paused: a previous turn did not finish when Hermes restarted, and only you know whether to send it again. Your message is saved. Send /discard to drop the lost turn and continue (it is not re-run), or /reset to start a fresh conversation.";

#[derive(Clone)]
pub struct FakeHermes {
    s: Arc<Mutex<S>>,
    pub addr: SocketAddr,
}

const TERMINAL: &[&str] = &[
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
    "TASK_STATE_INPUT_REQUIRED",
];

fn is_terminal(s: &str) -> bool {
    TERMINAL.contains(&s)
}

fn task_json(t: &FakeTask) -> Value {
    let mut status = json!({"state": t.state, "timestamp": "2026-11-12T18:44:18.193Z"});
    if !t.reply.is_empty() {
        status["message"] = json!({"role": "ROLE_AGENT", "messageId": "m", "parts": [{"text": t.reply, "mediaType": "text/plain"}]});
    }
    let mut v = json!({"id": t.id, "contextId": t.ctx, "status": status});
    if t.state == "TASK_STATE_COMPLETED" && !t.reply.is_empty() {
        v["artifacts"] = json!([{"artifactId": "a", "parts": [{"text": t.reply}]}]);
    }
    v
}

fn frame(id: &Value, result: &Value) -> Bytes {
    Bytes::from(format!(
        "data: {}\n\n",
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    ))
}

fn status_update(t: &FakeTask, with_text: bool) -> Value {
    let mut status = json!({"state": t.state});
    if with_text && !t.reply.is_empty() {
        status["message"] = json!({"role": "ROLE_AGENT", "parts": [{"text": t.reply}]});
    }
    json!({"statusUpdate": {"taskId": t.id, "contextId": t.ctx, "status": status}})
}

/// The terminal frames Hermes's `_emit_terminal` sends.
fn terminal_frames(id: &Value, t: &FakeTask) -> Vec<Bytes> {
    let completed = t.state == "TASK_STATE_COMPLETED" && !t.reply.is_empty();
    let mut out = Vec::new();
    if completed {
        out.push(frame(
            id,
            &json!({"artifactUpdate": {"taskId": t.id, "contextId": t.ctx,
                "artifact": {"artifactId": "a", "parts": [{"text": t.reply, "mediaType": "text/plain"}]}}}),
        ));
    }
    out.push(frame(id, &status_update(t, !completed)));
    out.push(Bytes::from_static(b": done\n\n"));
    out
}

fn rpc_err(id: &Value, code: i64, msg: &str) -> Response {
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}}))
        .into_response()
}

impl FakeHermes {
    pub async fn start(peers: &[(&str, &str)]) -> Self {
        let mut tokens: HashMap<String, String> = peers
            .iter()
            .map(|(n, t)| ((*t).to_owned(), (*n).to_owned()))
            .collect();
        tokens.insert(CONNECTOR_TOKEN.into(), "batonly-connector".into());
        let s = Arc::new(Mutex::new(S {
            tokens,
            tasks: HashMap::new(),
            turns: HashMap::new(),
            cap: 5,
            warmup_left: 0,
            boot: Instant::now(),
            streaming: true,
            skills: vec!["a2a".into(), "terminal".into(), "todo".into()],
            calls: Vec::new(),
            auto_reply: false,
            next: 1,
            keepalive: Duration::from_millis(50),
            down: false,
            accept_any: false,
            chunk: None,
            home: None,
            pid_file: true,
            drop_after_headers: false,
            silent: false,
            generation: 1,
            paused: HashMap::new(),
            stop_mode: StopMode::Stops,
            stopped: std::collections::HashSet::new(),
            cancels: Vec::new(),
            moved: HashMap::new(),
            admissions: HashMap::new(),
            instance: 1,
            draining: false,
            resume_pending: std::collections::HashSet::new(),
        }));
        let app = Router::new()
            .route("/metrics", get(metrics))
            .route("/health", get(health))
            .route("/.well-known/agent-card.json", get(card))
            .route("/", post(rpc))
            .with_state(s.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { s, addr }
    }

    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    fn lock(&self) -> MutexGuard<'_, S> {
        self.s.lock().unwrap()
    }

    /// Run as the gateway of `home`: write its `gateway.pid`.
    pub fn set_home(&self, home: &std::path::Path) {
        let mut s = self.lock();
        s.home = Some(home.to_owned());
        write_pid(&s);
    }

    /// Write `gateway.pid` (or not: an older Hermes, or a record not yet
    /// written).
    pub fn set_pid_file(&self, on: bool) {
        let mut s = self.lock();
        s.pid_file = on;
        write_pid(&s);
    }

    /// Accept any bearer token, as a gateway running without tokens does.
    pub fn set_accept_any(&self, on: bool) {
        self.lock().accept_any = on;
    }

    /// Send SSE in pieces of `n` bytes, splitting frames anywhere.
    pub fn set_chunked(&self, n: Option<usize>) {
        self.lock().chunk = n;
    }

    /// Accept the next `SendStreamingMessage`, then drop the connection
    /// before the first frame.
    pub fn set_drop_after_headers(&self, on: bool) {
        self.lock().drop_after_headers = on;
    }

    /// Accept each `SendStreamingMessage`, then keep its connection open
    /// without a byte more: no frame, no keepalive (a hung gateway).
    pub fn set_silent(&self, on: bool) {
        self.lock().silent = on;
    }

    /// The next `n` tasks complete at once, empty (warm-up race).
    pub fn set_warmup(&self, n: u32) {
        self.lock().warmup_left = n;
    }

    /// Tasks complete by themselves with `fake-llm ok: <text>`.
    pub fn set_auto_reply(&self, on: bool) {
        self.lock().auto_reply = on;
    }

    pub fn set_cap(&self, cap: u32) {
        self.lock().cap = cap;
    }

    /// Pretend `n` turns already happened in `ctx`.
    pub fn seed_turns(&self, ctx: &str, n: u32) {
        self.lock().turns.insert(ctx.into(), n);
    }

    pub fn set_streaming(&self, on: bool) {
        self.lock().streaming = on;
    }

    pub fn set_skills(&self, skills: &[&str]) {
        self.lock().skills = skills.iter().map(|s| (*s).to_owned()).collect();
    }

    /// Pretend the gateway started `secs` seconds ago.
    pub fn set_age(&self, secs: u64) {
        self.lock().boot = Instant::now()
            .checked_sub(Duration::from_secs(secs))
            .unwrap();
    }

    /// Stop answering at all (connection refused is not modelled; every
    /// request gets a 503).
    pub fn set_down(&self, down: bool) {
        self.lock().down = down;
    }

    /// The gateway's session authority, as `HermesConfig::control`.
    pub fn control(&self) -> Arc<dyn HermesControl> {
        Arc::new(FakeControl(self.clone()))
    }

    pub fn set_stop_mode(&self, mode: StopMode) {
        self.lock().stop_mode = mode;
    }

    /// `(session, admission)` of every `prompt.cancel` so far.
    pub fn cancels(&self) -> Vec<(String, String)> {
        self.lock().cancels.clone()
    }

    /// Whether the control stopped `id`'s turn.
    pub fn turn_stopped(&self, id: &str) -> bool {
        self.lock().stopped.contains(id)
    }

    /// Set `id`'s admission explicitly, in its task's context.
    pub fn set_admission(
        &self,
        id: &str,
        status: AdmissionStatus,
        outcome: Option<&str>,
        replaced: bool,
    ) {
        let mut s = self.lock();
        let ctx = s
            .tasks
            .get(id)
            .map(|t| t.t.ctx.clone())
            .or_else(|| s.admissions.get(id).map(|a| a.ctx.clone()))
            .expect("a known task");
        s.admissions.insert(
            id.into(),
            FakeAdmission {
                ctx,
                status,
                outcome: outcome.map(str::to_owned),
                replaced,
            },
        );
    }

    pub fn set_draining(&self, on: bool) {
        self.lock().draining = on;
    }

    /// Mark (or clear) `ctx`'s session `resume_pending`.
    pub fn set_resume_pending(&self, ctx: &str, on: bool) {
        let mut s = self.lock();
        if on {
            s.resume_pending.insert(ctx.into());
        } else {
            s.resume_pending.remove(ctx);
        }
    }

    /// The admission the control reports for `id` now, if any.
    pub fn admission_of(&self, id: &str) -> Option<FakeAdmission> {
        self.lock().admissions.get(id).cloned()
    }

    /// Report `id`'s admission in context `ctx` instead of its own.
    pub fn move_admission(&self, id: &str, ctx: &str) {
        self.lock().moved.insert(id.into(), ctx.into());
    }

    pub fn calls(&self) -> Vec<(String, String)> {
        self.lock().calls.clone()
    }

    pub fn tasks(&self) -> Vec<FakeTask> {
        let mut v: Vec<FakeTask> = self.lock().tasks.values().map(|t| t.t.clone()).collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    pub fn task(&self, id: &str) -> Option<FakeTask> {
        self.lock().tasks.get(id).map(|t| t.t.clone())
    }

    fn set_state(&self, id: &str, state: &str, reply: &str) {
        let mut s = self.lock();
        if let Some(t) = s.tasks.get_mut(id)
            && !is_terminal(&t.t.state)
        {
            t.t.state = state.into();
            t.t.reply = reply.into();
            t.tx.send_modify(|v| *v += 1);
        }
    }

    /// The turn finishes with `reply` (`COMPLETED`, or `INPUT_REQUIRED` for
    /// a reply starting with `[INPUT_REQUIRED]`).
    pub fn finish(&self, id: &str, reply: &str) {
        match reply.strip_prefix("[INPUT_REQUIRED]") {
            Some(q) => self.set_state(id, "TASK_STATE_INPUT_REQUIRED", q.trim()),
            None => self.set_state(id, "TASK_STATE_COMPLETED", reply),
        }
    }

    pub fn fail(&self, id: &str, text: &str) {
        self.set_state(id, "TASK_STATE_FAILED", text);
    }

    /// SIGTERM as the live test saw it (`HERMES_RESTART_DRAIN_TIMEOUT`
    /// reached): every running turn is interrupted and its task reported
    /// `COMPLETED` with an empty reply; then the process "restarts" and
    /// forgets everything.
    pub async fn graceful_restart(&self, warmup: u32) {
        self.stop_running("TASK_STATE_COMPLETED").await;
        self.kill_restart(warmup);
    }

    /// SIGTERM as spike #2 saw it: running tasks `CANCELED`, nobody asked.
    pub async fn graceful_restart_canceled(&self, warmup: u32) {
        self.stop_running("TASK_STATE_CANCELED").await;
        self.kill_restart(warmup);
    }

    async fn stop_running(&self, state: &str) {
        {
            // The drain timeout: the sessions are marked resume_pending
            // before the turns are interrupted (and their admissions settle).
            let mut s = self.lock();
            let running: Vec<(String, String)> = s
                .tasks
                .values()
                .filter(|t| !is_terminal(&t.t.state) && !s.admissions.contains_key(&t.t.id))
                .map(|t| (t.t.id.clone(), t.t.ctx.clone()))
                .collect();
            for (id, ctx) in running {
                s.resume_pending.insert(ctx.clone());
                s.admissions.insert(
                    id,
                    FakeAdmission {
                        ctx,
                        status: AdmissionStatus::Terminal,
                        outcome: Some("interrupted".into()),
                        replaced: false,
                    },
                );
            }
        }
        let ids: Vec<String> = self.lock().tasks.keys().cloned().collect();
        for id in ids {
            self.set_state(&id, state, "");
        }
        // The old process sends the final frames before it exits.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// SIGKILL: streams just end, the new process knows no task, and each
    /// context with a turn running is paused (its lost turn is fenced
    /// `unknown` in `state.db`, so the pause outlives later restarts).
    pub fn kill_restart(&self, warmup: u32) {
        let mut s = self.lock();
        let lost: Vec<String> = s
            .tasks
            .values()
            .filter(|t| !is_terminal(&t.t.state))
            .map(|t| t.t.ctx.clone())
            .collect();
        for v in s.paused.values_mut() {
            *v = false; // a new process notifies once again
        }
        for ctx in lost {
            s.paused.insert(ctx, false);
        }
        let running: Vec<(String, String)> = s
            .tasks
            .values()
            .filter(|t| !is_terminal(&t.t.state) || t.t.state == "TASK_STATE_CANCELED")
            .map(|t| (t.t.id.clone(), t.t.ctx.clone()))
            .collect();
        for (id, ctx) in running {
            // A turn the old process did not settle: fenced by the new one,
            // and its session's crash-left turn marker promoted.
            if !s.admissions.contains_key(&id) {
                s.resume_pending.insert(ctx.clone());
            }
            s.admissions.entry(id).or_insert(FakeAdmission {
                ctx,
                status: AdmissionStatus::Unknown,
                outcome: None,
                replaced: false,
            });
        }
        s.instance += 1;
        s.draining = false;
        s.tasks.clear(); // dropping the watch senders ends every stream
        s.turns.clear();
        s.boot = Instant::now();
        s.warmup_left = warmup;
        s.generation += 1;
        write_pid(&s);
    }

    /// Pause `ctx` as a lost turn would (one the connector never heard of).
    pub fn pause_context(&self, ctx: &str) {
        self.lock().paused.insert(ctx.into(), false);
    }

    /// Contexts paused by a lost turn.
    pub fn paused(&self) -> Vec<String> {
        let mut v: Vec<String> = self.lock().paused.keys().cloned().collect();
        v.sort();
        v
    }

    /// Wait until a task exists in WORKING and return it. The time limit is
    /// a backstop against a hang, not a bound on a loaded machine.
    pub async fn wait_working(&self, n: usize) -> Vec<FakeTask> {
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            let w: Vec<FakeTask> = self
                .tasks()
                .into_iter()
                .filter(|t| t.state == "TASK_STATE_WORKING")
                .collect();
            if w.len() >= n {
                return w;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no {n} working tasks: {:?}", self.tasks());
    }
}

/// The `gateway.pid` record Hermes writes (`gateway/status.py`).
fn write_pid(s: &S) {
    let Some(home) = &s.home else {
        return;
    };
    let p = home.join("gateway.pid");
    if s.pid_file {
        let rec = json!({"pid": 40_000 + s.generation, "kind": "hermes-gateway",
            "start_time": 1_794_000_000.5 + f64::from(u32::try_from(s.generation).unwrap())});
        std::fs::write(p, rec.to_string()).unwrap();
    } else {
        let _ = std::fs::remove_file(p);
    }
}

async fn metrics(State(s): State<Arc<Mutex<S>>>) -> Response {
    let s = s.lock().unwrap();
    if s.down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    axum::Json(json!({"uptime_seconds": (s.boot.elapsed().as_secs_f64() * 10.0).round() / 10.0, "inbound_total": 0}))
        .into_response()
}

async fn health(State(s): State<Arc<Mutex<S>>>) -> Response {
    if s.lock().unwrap().down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    axum::Json(json!({"status": "ok"})).into_response()
}

async fn card(State(s): State<Arc<Mutex<S>>>) -> Response {
    let s = s.lock().unwrap();
    if s.down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let skills: Vec<Value> = s
        .skills
        .iter()
        .map(|t| json!({"id": format!("toolset.{t}"), "name": t}))
        .collect();
    // Like Hermes: the card's name is the home's `A2A_AGENT_NAME`.
    let name = s
        .home
        .as_ref()
        .and_then(|h| std::fs::read_to_string(h.join(".env")).ok())
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("A2A_AGENT_NAME=").map(str::to_owned))
        })
        .unwrap_or_else(|| "fake-hermes".into());
    axum::Json(json!({
        "name": name,
        "capabilities": {"streaming": s.streaming, "pushNotifications": true},
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "skills": skills,
    }))
    .into_response()
}

fn sse(rx: mpsc::Receiver<Result<Bytes, Infallible>>, chunk: Option<usize>) -> Response {
    use futures_util::StreamExt as _;
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
    .flat_map(move |item: Result<Bytes, Infallible>| {
        let Ok(b) = item;
        let n = chunk.unwrap_or(usize::MAX).max(1);
        let pieces: Vec<Result<Bytes, Infallible>> = (0..b.len())
            .step_by(n.min(b.len().max(1)))
            .map(|i| Ok(b.slice(i..i.saturating_add(n).min(b.len()))))
            .collect();
        futures_util::stream::iter(pieces)
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// Follow a task on `tx` until it is final (or forgotten).
async fn follow(
    s: Arc<Mutex<S>>,
    id: String,
    req_id: Value,
    tx: mpsc::Sender<Result<Bytes, Infallible>>,
    submitting: bool,
) {
    let (mut w, keepalive) = {
        let g = s.lock().unwrap();
        let Some(t) = g.tasks.get(&id) else {
            return;
        };
        (t.tx.subscribe(), g.keepalive)
    };
    loop {
        let snap = s.lock().unwrap().tasks.get(&id).map(|t| t.t.clone());
        let Some(t) = snap else {
            return; // killed: the stream just ends
        };
        if is_terminal(&t.state) {
            for f in terminal_frames(&req_id, &t) {
                if tx.send(Ok(f)).await.is_err() {
                    return;
                }
            }
            return;
        }
        tokio::select! {
            r = w.changed() => if r.is_err() { return; },
            () = tokio::time::sleep(keepalive) => {
                if tx.send(Ok(Bytes::from_static(b": keepalive\n\n"))).await.is_err() {
                    if submitting {
                        let mut g = s.lock().unwrap();
                        if let Some(t) = g.tasks.get_mut(&id) && !is_terminal(&t.t.state) {
                            t.t.state = "TASK_STATE_FAILED".into();
                            t.t.reply = "[client disconnected]".into();
                            t.tx.send_modify(|v| *v += 1);
                        }
                    }
                    return;
                }
            }
        }
    }
}

/// The message's text parts, each without the core's framing line
/// (`passthrough::frame_peer_text`), as the fake's scripts read them.
fn text_of(params: &Value) -> String {
    let header = format!("{}\n", batonly_connector::passthrough::PEER_TEXT_HEADER);
    params["message"]["parts"]
        .as_array()
        .map(|ps| {
            // Data parts as Hermes's `protocol.extract_text` renders them.
            ps.iter()
                .filter_map(|p| match p["text"].as_str() {
                    Some(t) => Some(t.strip_prefix(&header).unwrap_or(t).to_owned()),
                    None => p
                        .get("data")
                        .map(|d| format!("[data (application/json)]\n{d}")),
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

async fn rpc(State(s): State<Arc<Mutex<S>>>, headers: HeaderMap, body: Bytes) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned();
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let id = req["id"].clone();
    let method = req["method"].as_str().unwrap_or_default().to_owned();
    let params = req["params"].clone();
    let peer = {
        let mut g = s.lock().unwrap();
        if g.down {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let known = g.tokens.get(&token).cloned();
        let accept_any = g.accept_any;
        let Some(peer) = known.or_else(|| accept_any.then(|| "ip:127.0.0.1".to_owned())) else {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32050, "message": "unauthorized"}})),
            )
                .into_response();
        };
        g.calls.push((peer.clone(), method.clone()));
        peer
    };
    let _ = peer;
    match method.as_str() {
        "SendMessage" | "SendStreamingMessage" => {
            send(s, id, &params, token, method == "SendStreamingMessage").await
        }
        "SubscribeToTask" => {
            let tid = params["id"].as_str().unwrap_or_default().to_owned();
            if !s.lock().unwrap().tasks.contains_key(&tid) {
                return rpc_err(&id, -32001, &format!("task not found: {tid}"));
            }
            let (tx, rx) = mpsc::channel(4);
            let chunk = s.lock().unwrap().chunk;
            tokio::spawn(follow(s.clone(), tid, id, tx, false));
            sse(rx, chunk)
        }
        "GetTask" => {
            let tid = params["id"].as_str().unwrap_or_default();
            match s.lock().unwrap().tasks.get(tid) {
                Some(t) => {
                    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": task_json(&t.t)}))
                        .into_response()
                }
                None => rpc_err(&id, -32001, &format!("task not found: {tid}")),
            }
        }
        "CancelTask" => {
            let tid = params["id"].as_str().unwrap_or_default().to_owned();
            let mut g = s.lock().unwrap();
            let Some(t) = g.tasks.get_mut(&tid) else {
                return rpc_err(&id, -32001, &format!("task not found: {tid}"));
            };
            if is_terminal(&t.t.state) {
                let msg = format!("task {tid} already {}", t.t.state);
                return rpc_err(&id, -32002, &msg);
            }
            t.t.state = "TASK_STATE_CANCELED".into();
            t.t.reply.clear();
            t.tx.send_modify(|v| *v += 1);
            let ctx = t.t.ctx.clone();
            let out = task_json(&t.t);
            g.turns.remove(&ctx);
            axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": out})).into_response()
        }
        _ => rpc_err(&id, -32601, &format!("method not found: {method}")),
    }
}

async fn send(
    s: Arc<Mutex<S>>,
    id: Value,
    params: &Value,
    token: String,
    streaming: bool,
) -> Response {
    let ctx = params["message"]["contextId"]
        .as_str()
        .map_or_else(|| "ctx-generated".to_owned(), str::to_owned);
    let text = text_of(params);
    let (tid, terminal_now, auto) = {
        let mut g = s.lock().unwrap();
        let n = g.next;
        g.next += 1;
        let tid = format!("task-{n:04}");
        let turn = {
            let c = g.turns.entry(ctx.clone()).or_insert(0);
            *c += 1;
            *c
        };
        let (state, reply) = if turn > g.cap {
            (
                "TASK_STATE_REJECTED".to_owned(),
                format!(
                    "Anti-loop protection: context {ctx} exceeded {} turns. Start a new context or increase A2A_MAX_PINGPONG_TURNS.",
                    g.cap
                ),
            )
        } else if text.is_empty() {
            (
                "TASK_STATE_REJECTED".to_owned(),
                "Empty task — nothing to do.".to_owned(),
            )
        } else {
            ("TASK_STATE_WORKING".to_owned(), String::new())
        };
        let rejected = state == "TASK_STATE_REJECTED";
        // Queued behind a lost turn: the first message gets the notice,
        // later ones nothing (they stay WORKING).
        let paused = if rejected {
            None
        } else {
            g.paused
                .get_mut(&ctx)
                .map(|notified| !std::mem::replace(notified, true))
        };
        let (tx, _) = watch::channel(0);
        g.tasks.insert(
            tid.clone(),
            Task {
                t: FakeTask {
                    id: tid.clone(),
                    ctx: ctx.clone(),
                    state,
                    reply,
                    text: text.clone(),
                    token,
                },
                tx,
            },
        );
        let warm = !rejected && paused.is_none() && g.warmup_left > 0;
        if warm {
            g.warmup_left -= 1;
        }
        (
            tid,
            rejected,
            if let Some(notify) = paused {
                notify.then(|| PAUSED_NOTICE.to_owned())
            } else if warm {
                Some(String::new())
            } else if g.auto_reply {
                Some(format!(
                    "fake-llm ok: {}",
                    text.chars().take(80).collect::<String>()
                ))
            } else {
                None
            },
        )
    };
    let me = FakeHermes {
        s: s.clone(),
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    if let Some(reply) = auto.clone() {
        let me = me.clone();
        let tid = tid.clone();
        let warm = reply.is_empty();
        tokio::spawn(async move {
            if !warm {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            me.set_state(&tid, "TASK_STATE_COMPLETED", &reply);
        });
    }
    if !streaming {
        // SendMessage blocks until the task is final (spike #2 §1).
        loop {
            let t = me.task(&tid);
            match t {
                Some(t) if is_terminal(&t.state) => {
                    return axum::Json(
                        json!({"jsonrpc": "2.0", "id": id, "result": {"task": task_json(&t)}}),
                    )
                    .into_response();
                }
                Some(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                None => return rpc_err(&id, -32603, "lost"),
            }
        }
    }
    let (tx, rx) = mpsc::channel(4);
    let (chunk, drop_early, silent) = {
        let mut g = s.lock().unwrap();
        (g.chunk, std::mem::take(&mut g.drop_after_headers), g.silent)
    };
    if drop_early {
        // Hermes has the task; the client never hears about it.
        drop(tx);
        return sse(rx, chunk);
    }
    if silent {
        // Hermes has the task; the stream stays open, silent, until the
        // client lets go of it.
        tokio::spawn(async move { tx.closed().await });
        return sse(rx, chunk);
    }
    let req_id = id.clone();
    let s2 = s.clone();
    tokio::spawn(async move {
        if terminal_now {
            if let Some(t) = me.task(&tid) {
                for f in terminal_frames(&req_id, &t) {
                    let _ = tx.send(Ok(f)).await;
                }
            }
            return;
        }
        let t = me.task(&tid).unwrap();
        let mut submitted = t.clone();
        submitted.state = "TASK_STATE_SUBMITTED".into();
        let _ = tx
            .send(Ok(frame(&req_id, &json!({"task": task_json(&submitted)}))))
            .await;
        let _ = tx.send(Ok(frame(&req_id, &status_update(&t, false)))).await;
        follow(s2, tid, req_id, tx, true).await;
    });
    sse(rx, chunk)
}

/// The fake gateway's session authority: one admission per task (ID
/// `adm-<task>`, session `sess-<context>`), `started` while its turn runs
/// (a `CANCELED` or failed task's turn runs on), `terminal` once the turn
/// replied or `prompt.cancel` stopped it, unless set explicitly
/// ([`FakeHermes::set_admission`]); explicit ones outlive restarts.
#[derive(Debug)]
struct FakeControl(FakeHermes);

impl std::fmt::Debug for FakeHermes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeHermes")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl HermesControl for FakeControl {
    async fn admission(&self, task_id: &str) -> Result<Option<Admission>, String> {
        let s = self.0.lock();
        if s.down {
            return Err("gateway down".into());
        }
        let (ctx, status, outcome, replaced) = if let Some(a) = s.admissions.get(task_id) {
            (
                a.ctx.clone(),
                a.status.clone(),
                a.outcome.clone(),
                a.replaced,
            )
        } else if let Some(t) = s.tasks.get(task_id) {
            let replied = matches!(
                t.t.state.as_str(),
                "TASK_STATE_COMPLETED" | "TASK_STATE_INPUT_REQUIRED" | "TASK_STATE_REJECTED"
            );
            let (status, outcome) = if s.stopped.contains(task_id) {
                (AdmissionStatus::Terminal, Some("interrupted".to_owned()))
            } else if replied {
                (AdmissionStatus::Terminal, Some("completed".to_owned()))
            } else {
                (AdmissionStatus::Started, None)
            };
            (t.t.ctx.clone(), status, outcome, false)
        } else {
            return Ok(None);
        };
        let status = if s.stop_mode == StopMode::Unknown {
            AdmissionStatus::Unknown
        } else {
            status
        };
        let ctx = s.moved.get(task_id).cloned().unwrap_or(ctx);
        Ok(Some(Admission {
            admission_id: format!("adm-{task_id}"),
            session_id: format!("sess-{ctx}"),
            chat_id: ctx,
            status,
            outcome,
            replaced,
        }))
    }

    async fn cancel_admission(&self, session_id: &str, admission_id: &str) -> Result<(), String> {
        let mut s = self.0.lock();
        if s.down {
            return Err("gateway down".into());
        }
        s.cancels.push((session_id.into(), admission_id.into()));
        let id = admission_id.trim_start_matches("adm-").to_owned();
        let ctx = session_id.trim_start_matches("sess-").to_owned();
        let ends = |s: &mut S, outcome: &str| {
            let queued = s
                .admissions
                .get(&id)
                .is_some_and(|a| a.status == AdmissionStatus::Queued);
            s.admissions.insert(
                id.clone(),
                FakeAdmission {
                    ctx: ctx.clone(),
                    status: AdmissionStatus::Terminal,
                    outcome: Some(if queued { "cancelled" } else { outcome }.into()),
                    replaced: false,
                },
            );
        };
        match s.stop_mode {
            StopMode::Refuses => Err("permission_denied".into()),
            StopMode::Ignores | StopMode::Unknown => Ok(()),
            StopMode::Stops => {
                ends(&mut s, "interrupted");
                s.stopped.insert(id.clone());
                Ok(())
            }
            // A drain marks the session resume_pending before it
            // interrupts the turn (`run_shutdown.py`, #214).
            StopMode::Drains => {
                ends(&mut s, "interrupted");
                s.resume_pending.insert(ctx.clone());
                s.draining = true;
                Ok(())
            }
            StopMode::Restarts => {
                ends(&mut s, "interrupted");
                s.resume_pending.insert(ctx.clone());
                s.instance += 1;
                Ok(())
            }
        }
    }

    async fn resume_pending(&self, chat_id: &str) -> Result<bool, String> {
        let s = self.0.lock();
        if s.down {
            return Err("gateway down".into());
        }
        Ok(s.resume_pending.contains(chat_id))
    }

    async fn gateway(&self) -> Result<GatewayInstance, String> {
        let s = self.0.lock();
        if s.down {
            return Err("gateway down".into());
        }
        Ok(GatewayInstance {
            instance_id: format!("inst-{}", s.instance),
            ready: !s.draining,
        })
    }
}
