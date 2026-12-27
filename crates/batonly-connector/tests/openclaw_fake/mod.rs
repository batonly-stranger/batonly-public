//! A fake OpenClaw 2026.11.3 gateway on 127.0.0.1, modelling what spike #1
//! (and the #72 runs) saw of its A2A channel, plus a fake operator side
//! ([`FakeControl`]: `openclaw config patch` and `chat.history`).
//!
//! Message text, without the core's framing line, drives each turn:
//! - `SLOW <n>`: `WORKING` for `n` polls, then a reply;
//! - `BIG`: a reply over 1 MiB, so every `GetTask` answers `-32000`;
//! - `ASK`: `INPUT_REQUIRED` with a question;
//! - anything else: a reply after one poll (`ok: <text>`).
//!
//! Like OpenClaw: tasks are per peer, a repeated `messageId` returns the same
//! task, an over-cap body gets a plain-JSON HTTP 413, the per-peer rate limit
//! answers `-32000` with HTTP 200 (polls count), a restart or an A2A channel
//! reload (any `channels.a2a` change) forgets every task, even finished
//! ones, and a restart can re-run the interrupted turn in its session. Like
//! OpenClaw's default queue mode (`steer`, #449), a message that arrives in
//! a session while a turn runs there is folded into that turn: it is in the
//! transcript, but its A2A task stays `WORKING` for good. Like
//! OpenClaw, that re-run starts a little after the gateway is back
//! ([`FakeOpenClaw::restart_delayed`]): until then the turn looks ended.
#![allow(dead_code, clippy::missing_panics_doc)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use batonly_connector::passthrough::PEER_TEXT_HEADER;
use batonly_connector::runtime::AdapterError;
use batonly_connector::runtime::openclaw::{
    GatewayStatus, OpenClawConfig, OpenClawControl, unreachable,
};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct Task {
    pub peer: String,
    pub context: String,
    pub message_id: String,
    /// The parts' text, each without the core's framing line.
    pub text: String,
    /// The parts' text as sent.
    pub wire_text: String,
    pub polls: u32,
    pub state: &'static str,
    pub reply: Option<String>,
    /// Folded into the turn running in its session when it arrived
    /// (OpenClaw's `steer`): never ends.
    pub folded: bool,
    /// The failure text a failed task's status message carries.
    pub error: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Session {
    pub messages: Vec<Value>,
    pub active: bool,
}

#[derive(Debug)]
pub struct S {
    pub peers: BTreeMap<String, String>,
    pub tasks: HashMap<String, Task>,
    by_message: HashMap<(String, String), String>,
    pub sessions: HashMap<String, Session>,
    pub rate_limit: usize,
    sent: HashMap<String, Vec<Instant>>,
    pub body_cap: usize,
    /// Requests that reached the RPC handler, per peer.
    pub requests: HashMap<String, usize>,
    /// Requests refused with 401.
    pub unauthorized: usize,
    pub version: String,
    pub skills: Vec<String>,
    pub down: bool,
    /// The next this many HTTP requests (Agent Card or RPC) answer 503
    /// without reaching OpenClaw, as a gateway that does not answer (#528).
    pub no_answer: u32,
    pub next: u64,
    pub agent: String,
    /// Sessions whose recovery starts after this many more transcript reads.
    pub recovery_in: HashMap<String, u32>,
    /// When set, OpenClaw routes A2A turns to this agent (its sessions),
    /// not to `agent`.
    pub routed_to: Option<String>,
    /// When set, OpenClaw's state directory: each turn's text is written as
    /// OpenClaw keeps it (C16 erase, #1417), see [`write_turn`].
    pub state_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub struct FakeOpenClaw {
    pub state: Arc<Mutex<S>>,
    pub url: String,
}

impl FakeOpenClaw {
    /// The port the fake gateway listens on (`url`'s).
    #[allow(dead_code)]
    pub fn port(&self) -> u16 {
        self.url.rsplit(':').next().unwrap().parse().unwrap()
    }

    pub async fn start(agent: &str) -> Self {
        let state = Arc::new(Mutex::new(S {
            peers: BTreeMap::new(),
            tasks: HashMap::new(),
            by_message: HashMap::new(),
            sessions: HashMap::new(),
            rate_limit: 30,
            sent: HashMap::new(),
            body_cap: 1024 * 1024,
            requests: HashMap::new(),
            unauthorized: 0,
            version: "2026.11.3".into(),
            skills: vec![agent.to_owned()],
            down: false,
            no_answer: 0,
            next: 0,
            agent: agent.to_owned(),
            recovery_in: HashMap::new(),
            routed_to: None,
            state_dir: None,
        }));
        let app = Router::new()
            .route("/.well-known/agent-card.json", get(card))
            .route("/a2a/v1", post(rpc))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { state, url }
    }

    pub fn lock(&self) -> MutexGuard<'_, S> {
        self.state.lock().unwrap()
    }

    /// The gateway restarts: every task is gone. Sessions with a turn in
    /// flight get OpenClaw's recovery notice and keep running when `rerun`;
    /// otherwise the turn just stops.
    pub fn restart(&self, rerun: bool) {
        let mut s = self.lock();
        s.tasks.clear();
        s.by_message.clear();
        s.sent.clear();
        for sess in s.sessions.values_mut() {
            if sess.active {
                if rerun {
                    sess.messages.push(json!({"role":"user",
                        "content":"[System] Your previous turn was interrupted while OpenClaw was waiting on tool/model work."}));
                } else {
                    sess.active = false;
                }
            }
        }
    }

    /// The gateway restarts and recovery re-runs interrupted turns only after
    /// `reads` more transcript reads: meanwhile they look ended, no reply.
    pub fn restart_delayed(&self, reads: u32) {
        let mut s = self.lock();
        s.tasks.clear();
        s.by_message.clear();
        s.sent.clear();
        let active: Vec<String> = s
            .sessions
            .iter()
            .filter(|(_, v)| v.active)
            .map(|(k, _)| k.clone())
            .collect();
        for k in active {
            s.sessions.get_mut(&k).unwrap().active = false;
            s.recovery_in.insert(k, reads);
        }
    }

    /// The re-run turn in `session` ends with `reply`.
    pub fn finish_recovered(&self, session: &str, reply: &str) {
        let mut s = self.lock();
        let sess = s.sessions.get_mut(session).unwrap();
        sess.messages.push(assistant(reply));
        sess.active = false;
    }

    /// Finish a task's turn now (without a poll).
    pub fn finish(&self, task_id: &str) {
        let mut s = self.lock();
        complete(&mut s, task_id);
    }

    pub fn requests(&self, peer: &str) -> usize {
        self.lock().requests.get(peer).copied().unwrap_or(0)
    }
}

fn assistant(text: &str) -> Value {
    json!({"role":"assistant","content":[{"type":"text","text":text}],"stopReason":"stop"})
}

/// The ID a session's transcript file is named by (OpenClaw mints a UUID;
/// the fake derives one from the key).
pub fn session_file_id(key: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    format!("sess-{:016x}", h.finish())
}

/// A turn's text where OpenClaw keeps it, under its state directory `dir`
/// for `agent`: the session's transcript `sessions/<id>.jsonl`, its entry in
/// `sessions/sessions.json`, and the agent's database
/// `agent/openclaw-agent.sqlite` (here a plain file standing in for it: the
/// real one keeps turn content too, instances.md § 3.1).
fn write_turn(dir: &Path, agent: &str, key: &str, text: &str) {
    use std::io::Write as _;
    let base = dir.join("agents").join(agent);
    let sessions = base.join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::create_dir_all(base.join("agent")).unwrap();
    let id = session_file_id(key);
    let line = json!({"role": "user", "content": text}).to_string();
    let append = |p: PathBuf| {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap();
        writeln!(f, "{line}").unwrap();
    };
    append(sessions.join(format!("{id}.jsonl")));
    append(base.join("agent").join("openclaw-agent.sqlite"));
    let index = sessions.join("sessions.json");
    let mut v: Value = std::fs::read_to_string(&index)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}));
    v[key] = json!({"sessionId": id});
    std::fs::write(index, v.to_string()).unwrap();
}

/// `sessions.delete` as OpenClaw 2026.11.3 does it to the files (spike
/// #1405 § 4): the transcript is kept as an archive,
/// `<id>.jsonl.deleted.<time>.<hash>.zst` (the fake's is not compressed).
/// The fake leaves the session's entry in `sessions.json`, so the erase's
/// own removal of it is exercised.
fn archive_session(dir: &Path, agent: &str, key: &str) {
    let sessions = dir.join("agents").join(agent).join("sessions");
    let id = session_file_id(key);
    let from = sessions.join(format!("{id}.jsonl"));
    if from.exists() {
        std::fs::rename(
            &from,
            sessions.join(format!(
                "{id}.jsonl.deleted.2026-12-15T00-00-00.000Z.ab12.zst"
            )),
        )
        .unwrap();
    }
}

fn session_key(agent: &str, peer: &str, ctx: &str) -> String {
    format!("agent:{agent}:a2a:default:direct:{peer}:{ctx}")
}

/// The ID of the run active in a session: one per turn in the fake.
pub fn run_of(sess: &Session) -> String {
    format!("run-{}", sess.messages.len())
}

fn session_key_of(agent: &str, t: &Task) -> String {
    session_key(agent, &t.peer, &t.context)
}

/// OpenClaw 2026.11.3's idempotency key for an A2A turn
/// (`buildChannelSourceTurnId`, conversation `a2a:<peer>`).
pub fn source_turn_id(peer: &str, message_id: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let json = format!(r#"["a2a","default","a2a:{peer}","{message_id}"]"#);
    let d = Sha256::digest(json.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in d {
        let _ = write!(hex, "{b:02x}");
    }
    format!("channel-user:v1:{hex}")
}

/// The agent OpenClaw routes `peer`'s A2A turns to: a per-requester copy's
/// peer goes to its copy, a Mode 3 slot's own
/// peer goes to its slot agent (the slot's `match.peer` binding, which
/// OpenClaw tries before the channel-wide ones), every other peer to the
/// shared agent. `routed_to` overrides both.
fn routed(s: &S, peer: &str) -> String {
    if let Some(r) = &s.routed_to {
        return r.clone();
    }
    // A copy's peer is bound to the copy (exact `match.peer` binding), a
    // slot's to its slot.
    if peer.starts_with("rh-slot-") || peer.starts_with("rh-req-") {
        return peer.to_owned();
    }
    s.agent.clone()
}

fn complete(s: &mut S, id: &str) {
    let Some(peer) = s.tasks.get(id).map(|t| t.peer.clone()) else {
        return;
    };
    let agent = routed(s, &peer);
    let Some(t) = s.tasks.get_mut(id) else { return };
    if t.state != "TASK_STATE_WORKING" {
        return;
    }
    if t.text.contains("FAIL-TURN") {
        t.state = "TASK_STATE_FAILED";
        // The failed run is over: the session is idle again.
        let key = session_key(&agent, &t.peer, &t.context);
        if let Some(sess) = s.sessions.get_mut(&key) {
            sess.active = false;
        }
        return;
    }
    let reply = if t.text.starts_with("BIG") {
        "x".repeat(1_500_000)
    } else if t.text.contains("UNMARKED-QUESTION") {
        // A question without the marker (C22): OpenClaw ends the turn
        // with it as the reply.
        "Which year do you mean?".to_owned()
    } else if t.text.contains("MARKED-QUESTION") {
        // The shared agent asks as Batonly's AGENTS.md block tells it to.
        "[INPUT_REQUIRED] Which year do you mean?".to_owned()
    } else {
        format!("ok: {}", t.text)
    };
    t.state = "TASK_STATE_COMPLETED";
    t.reply = Some(reply.clone());
    let key = session_key(&agent, &t.peer, &t.context);
    if let Some(sess) = s.sessions.get_mut(&key) {
        sess.messages.push(assistant(&reply));
        sess.active = false;
    }
}

fn wire(id: &str, t: &Task) -> Value {
    let mut v = json!({"id": id, "contextId": t.context,
        "status": {"state": t.state, "timestamp": "2026-11-12T18:00:00.000Z"},
        "artifacts": [], "history": []});
    if let Some(r) = &t.reply {
        v["artifacts"] = json!([{"artifactId": format!("a-{id}"), "parts": [{"text": r}]}]);
    }
    if let (Some(e), "TASK_STATE_FAILED") = (&t.error, t.state) {
        v["status"]["message"] = json!({"messageId":"e","role":"ROLE_AGENT","parts":[{"text":e}]});
    }
    if t.state == "TASK_STATE_INPUT_REQUIRED" {
        v["status"]["message"] =
            json!({"messageId":"q","role":"ROLE_AGENT","parts":[{"text":"which one?"}]});
    }
    v
}

async fn card(State(st): State<Arc<Mutex<S>>>) -> Response {
    let mut s = st.lock().unwrap();
    if s.no_answer > 0 {
        s.no_answer -= 1;
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if s.down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // OpenClaw starts the A2A channel only once a peer is configured.
    if s.peers.is_empty() {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    let skills: Vec<Value> = s
        .skills
        .iter()
        .map(|id| json!({"id": id, "name": id}))
        .collect();
    axum::Json(json!({"name":"OpenClaw","version": s.version,
        "capabilities":{"streaming":false,"pushNotifications":false},"skills": skills}))
    .into_response()
}

fn rpc_err(id: &Value, code: i64, message: &str) -> Response {
    axum::Json(json!({"jsonrpc":"2.0","id": id,"error":{"code":code,"message":message}}))
        .into_response()
}

async fn rpc(State(st): State<Arc<Mutex<S>>>, headers: HeaderMap, body: Bytes) -> Response {
    // A request OpenClaw takes but answers late (well past the adapter's
    // timeout): the turn exists, the caller never hears. Long, so the
    // test's timeout can leave room for the answered turns under CI load.
    if body.windows(9).any(|w| w == b"HANG-SEND") {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
    let mut s = st.lock().unwrap();
    if s.no_answer > 0 {
        s.no_answer -= 1;
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if s.down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if body.len() > s.body_cap {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            axum::Json(json!({"error":"Request body exceeds the 1 MiB limit"})),
        )
            .into_response();
    }
    let token = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("");
    let Some(peer) = s
        .peers
        .iter()
        .find(|(_, t)| t.as_str() == token)
        .map(|(p, _)| p.clone())
    else {
        s.unauthorized += 1;
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"error":"Unauthorized; configure channels.a2a.peers with a matching Bearer token"})),
        )
            .into_response();
    };
    *s.requests.entry(peer.clone()).or_default() += 1;
    let now = Instant::now();
    let limit = s.rate_limit;
    let sent = s.sent.entry(peer.clone()).or_default();
    sent.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if sent.len() >= limit {
        return rpc_err(&id, -32000, "Peer is rate limited");
    }
    sent.push(now);
    match req.get("method").and_then(Value::as_str) {
        Some("SendMessage") => {
            let m = &req["params"]["message"];
            assert_eq!(
                req["params"]["configuration"]["returnImmediately"],
                json!(true)
            );
            assert!(m.get("taskId").is_none(), "no task continuation");
            let message_id = m["messageId"].as_str().unwrap().to_owned();
            let context = m["contextId"].as_str().unwrap().to_owned();
            let text: Vec<String> = m["parts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| {
                    p.get("text")
                        .and_then(Value::as_str)
                        .map_or_else(|| p["data"].to_string(), str::to_owned)
                })
                .collect();
            let mut wire_text = text.join("\n");
            wire_text.truncate(64 * 1024);
            // The script reads A's text without the core's framing lines
            // (`passthrough::frame_peer_text`); `wire_text` keeps them.
            let header = format!("{PEER_TEXT_HEADER}\n");
            let text: Vec<&str> = text
                .iter()
                .map(|t| t.strip_prefix(&header).unwrap_or(t))
                .collect();
            let mut text = text.join("\n");
            text.truncate(64 * 1024);
            if let Some(existing) = s
                .by_message
                .get(&(peer.clone(), message_id.clone()))
                .cloned()
            {
                let t = s.tasks[&existing].clone();
                return axum::Json(
                    json!({"jsonrpc":"2.0","id":id,"result":{"task": wire(&existing, &t)}}),
                )
                .into_response();
            }
            s.next += 1;
            let task_id = format!("00000000-0000-4000-8000-{:012}", s.next);
            let state = if text.starts_with("ASK") {
                "TASK_STATE_INPUT_REQUIRED"
            } else {
                "TASK_STATE_WORKING"
            };
            let key = session_key(&routed(&s, &peer), &peer, &context);
            let sess = s.sessions.entry(key.clone()).or_default();
            // `steer`: the running turn takes this message too.
            let folded = state == "TASK_STATE_WORKING" && sess.active;
            let t = Task {
                peer: peer.clone(),
                context: context.clone(),
                message_id: message_id.clone(),
                text: text.clone(),
                wire_text,
                polls: 0,
                state,
                reply: None,
                folded,
                error: None,
            };
            let now_ms = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap();
            sess.messages
                .push(json!({"role":"user","content": text, "timestamp": now_ms,
                "__openclaw":{"senderIsOwner":false,"senderId":peer,
                    "transport":{"channel":"a2a","messageId":message_id},
                    "idempotencyKey": source_turn_id(&peer, &message_id)}}));
            sess.active = state == "TASK_STATE_WORKING";
            if let Some(dir) = s.state_dir.clone() {
                write_turn(&dir, &routed(&s, &peer), &key, &text);
            }
            s.by_message.insert((peer, message_id), task_id.clone());
            let w = wire(&task_id, &t);
            s.tasks.insert(task_id, t);
            axum::Json(json!({"jsonrpc":"2.0","id":id,"result":{"task": w}})).into_response()
        }
        Some("GetTask") => {
            let tid = req["params"]["id"].as_str().unwrap_or("").to_owned();
            let Some(t) = s.tasks.get_mut(&tid).filter(|t| t.peer == peer) else {
                return rpc_err(&id, -32001, "Task not found");
            };
            t.polls += 1;
            let needed = t
                .text
                .strip_prefix("SLOW ")
                .and_then(|n| n.split_whitespace().next())
                .and_then(|n| n.parse().ok())
                // A file turn that keeps running (its text says so).
                .unwrap_or(if t.text.contains("SLOW-TURN") {
                    9999
                } else {
                    1
                });
            if t.state == "TASK_STATE_WORKING" && !t.folded && t.polls >= needed {
                complete(&mut s, &tid);
            }
            let t = s.tasks[&tid].clone();
            let w = wire(&tid, &t);
            let out = json!({"jsonrpc":"2.0","id":id,"result": w});
            if out.to_string().len() > 1024 * 1024 {
                return rpc_err(&id, -32000, "A2A response exceeds the 1 MiB limit");
            }
            axum::Json(out).into_response()
        }
        Some("CancelTask") => rpc_err(
            &id,
            -32004,
            "Unsupported operation; supported methods are SendMessage and GetTask",
        ),
        _ => rpc_err(&id, -32601, "Method not found"),
    }
}

/// `openclaw config patch` and `chat.history` against the fake gateway and
/// a config file on disk.
pub struct FakeControl {
    pub oc: FakeOpenClaw,
    pub config_path: PathBuf,
    pub patches: Mutex<Vec<(Value, Vec<String>)>>,
    pub history_reads: Mutex<usize>,
    /// The `tools.catalog` answer (the 2026.11.3 fixture by default).
    pub catalog: Mutex<Value>,
    /// When set, `config.get` answers this instead of the file (a gateway
    /// that has not applied a write).
    pub stale_live: Mutex<Option<Value>>,
    /// Agent ID -> the entry `config.get` shows for it instead of the
    /// file's, until a `config patch` writes that agent's entry (a gateway
    /// whose running copy of one entry drifted from the file).
    pub live_entry_drift: Mutex<std::collections::BTreeMap<String, Value>>,
    pub version: Mutex<String>,
    /// The `tools.effective` answer (nothing available by default).
    pub effective: Mutex<Value>,
    /// Session keys `tools.effective` does not know.
    pub unknown_effective: Mutex<std::collections::HashSet<String>>,
    /// Per session key, the next `tools.effective` answers (each used once, first
    /// first), before every other rule; once a key's list is spent its calls
    /// answer as before.
    pub effective_script:
        Mutex<HashMap<String, std::collections::VecDeque<Result<Value, AdapterError>>>>,
    /// Session keys whose next `chat.history` is rate limited (once each).
    pub history_limited_once: Mutex<std::collections::HashSet<String>>,
    /// How long each `tools.effective` takes (a gateway call that costs a
    /// Node start).
    pub effective_delay: Mutex<Duration>,
    /// Gateway session asks (`tools.effective`, `chat.history`) running now,
    /// and the most that ran at once.
    pub asks_in_flight: std::sync::atomic::AtomicUsize,
    pub max_asks_in_flight: std::sync::atomic::AtomicUsize,
    /// How long `config patch` takes after writing the file (a gateway
    /// still reloading).
    pub patch_delay: Mutex<Duration>,
    /// The `(modelProvider, model)` `chat.history` reports in `sessionInfo`
    /// (none by default).
    pub session_model: Mutex<Option<(String, String)>>,
    /// `tools.catalog` gets no answer although `config.get` does.
    pub catalog_down: Mutex<bool>,
    /// When set, `config.get` answers this many more times, then gets no
    /// answer (a gateway that hangs between two calls).
    pub config_get_answers: Mutex<Option<u32>>,
    /// Run once after the `n`-th (0-based) `config.get` answered.
    #[allow(clippy::type_complexity)]
    pub after_live: Mutex<Option<(u32, Box<dyn FnOnce() + Send>)>>,
    /// The next `config.get` reads its answer, then signals the first
    /// `Notify` and waits for the second before it returns: a live check
    /// held open while another runs (#919).
    #[allow(clippy::type_complexity)]
    pub live_hold: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// When set, the next config write, once applied (the file and the
    /// gateway show it), notifies the first and waits for the second
    /// before it returns: a write held in flight, without a fixed sleep.
    #[allow(clippy::type_complexity)]
    pub patch_hold: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// When set, `config.get` fails with this (an answered error).
    pub live_error: Mutex<Option<AdapterError>>,
    /// When set, `tools.effective` fails with this.
    pub effective_error: Mutex<Option<AdapterError>>,
    /// When set, `chat.history` fails with this.
    pub history_error: Mutex<Option<AdapterError>>,
    /// `sessions.abort` calls, by session key.
    pub aborts: Mutex<Vec<String>>,
    /// When set, `sessions.abort` fails with this (an older OpenClaw, a
    /// refused scope).
    pub abort_error: Mutex<Option<AdapterError>>,
    /// `sessions.abort` answers `aborted` but the run goes on.
    pub abort_ignored: Mutex<bool>,
    /// The `runId` of each `sessions.abort` call.
    pub abort_runs: Mutex<Vec<Option<String>>>,
    /// `chat.history` lists no `activeRunIds` (an older OpenClaw).
    pub hide_run_ids: Mutex<bool>,
    /// A copy's session reports the copy's own provider
    /// (`batonly-proxy-<hex>`) in `chat.history`'s `sessionInfo`, as a real
    /// gateway does (when `session_model` names none).
    pub copy_providers: Mutex<bool>,
    /// The session key of each `tools.effective` call.
    pub effective_calls: Mutex<Vec<String>>,
    /// Run once while the next `tools.effective` is answered (what changes
    /// on the connector's side during a result's check).
    #[allow(clippy::type_complexity)]
    pub on_effective: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The version the gateway's `status` names (2026.11.3 by default;
    /// `None`: it names none, and nothing is written until it does).
    pub gateway_version: Mutex<Option<String>>,
    /// What `cron.list` lists.
    pub cron_jobs: Mutex<Vec<Value>>,
    /// What `hooks.status` lists (for any agent without its own list).
    pub hooks: Mutex<Vec<Value>>,
    /// What `hooks.status` lists for one agent.
    pub agent_hooks: Mutex<std::collections::HashMap<String, Vec<Value>>>,
    /// The agents `hooks.status` was asked about.
    pub hooks_agents: Mutex<Vec<String>>,
    /// What `plugins.list` lists.
    pub plugins: Mutex<Vec<Value>>,
    /// `skills.status` entries besides the ones the fake derives from the
    /// config (each skill the agent's entry lists, read from its
    /// workspace's `skills/<name>/SKILL.md`); one of the same name
    /// replaces the derived one.
    pub skills_extra: Mutex<Vec<Value>>,
    /// When set, `skills.status` returns this instead of deriving from the
    /// config (overrides the whole answer, not just extras).
    pub skills_status_override: Mutex<Option<Value>>,
    /// When set, `skills.status` fails with this error.
    pub skills_status_error: Mutex<Option<AdapterError>>,
    /// When set, `plugins.list` fails with this error (OpenClaw not
    /// answering whether Codex is installed, item 937).
    pub plugins_list_error: Mutex<Option<AdapterError>>,
    /// The next write loses `tools.agentToAgent` (a gateway rewriting it).
    pub drop_allow_once: Mutex<bool>,
    /// `status` gets no answer (a gateway still starting).
    pub gateway_down: Mutex<bool>,
    /// When set, `sandbox explain` answers this (a widened OpenClaw)
    /// instead of what it derives from the config file.
    pub explain_override: Mutex<Option<Value>>,
    /// `sandbox explain` calls, by agent.
    pub explains: Mutex<Vec<String>>,
    /// `sessions.delete` calls, by session key.
    pub deletes: Mutex<Vec<String>>,
    /// When set, `sessions.delete` fails with this.
    pub delete_error: Mutex<Option<AdapterError>>,
    /// How long each `chat.history` takes (widens races in tests).
    pub history_delay: Mutex<Duration>,
    /// Like OpenClaw's `chat.history`: a message whose JSON is over this
    /// many bytes is replaced by a placeholder keeping only its
    /// idempotency key and IDs.
    pub oversize_over: Mutex<Option<usize>>,
    /// The gateway's process ID (`status`); a test changes it to model a
    /// restart.
    pub pid: Mutex<u64>,
    /// `status` names no pid.
    pub no_pid: Mutex<bool>,
    /// How many `status` answers were asked for.
    pub status_calls: Mutex<usize>,
    /// The agent's `sandbox.ssh.target` in the config file at each
    /// `sessions.abort` (what a run starting then would see).
    pub abort_targets: Mutex<Vec<Value>>,
    /// When set, `config patch` fails with this and writes nothing.
    #[allow(dead_code)]
    pub patch_error: Mutex<Option<AdapterError>>,
    /// When set to `n`, every `config patch` from the `n`-th on (counting
    /// the ones applied so far) reports success and writes nothing.
    #[allow(dead_code)]
    pub patch_noop_from: Mutex<Option<usize>>,
}

impl FakeControl {
    fn live_config_read(&self) -> Result<Value, AdapterError> {
        // What `openclaw gateway call config.get` gives for a gateway that
        // is down or hung (seen live, #39).
        let hung = match &mut *self.config_get_answers.lock().unwrap() {
            Some(0) => true,
            Some(n) => {
                *n -= 1;
                false
            }
            None => false,
        };
        if self.oc.lock().down || hung {
            return Err(unreachable("openclaw config.get failed: UNKNOWN"));
        }
        if let Some(e) = self.live_error.lock().unwrap().clone() {
            return Err(e);
        }
        if let Some(v) = self.stale_live.lock().unwrap().clone() {
            return Ok(v);
        }
        let mut cfg: Value =
            json5::from_str(&std::fs::read_to_string(&self.config_path).unwrap()).unwrap();
        for (k, v) in self.live_entry_drift.lock().unwrap().iter() {
            cfg["agents"]["entries"][k] = v.clone();
        }
        // OpenClaw redacts secrets in config.get.
        if let Some(ps) = cfg
            .pointer_mut("/models/providers")
            .and_then(Value::as_object_mut)
        {
            for p in ps.values_mut() {
                if p.get("apiKey").is_some() {
                    p["apiKey"] = json!("__OPENCLAW_REDACTED__");
                }
            }
        }
        if let Some(peers) = cfg
            .pointer_mut("/channels/a2a/peers")
            .and_then(Value::as_object_mut)
        {
            for p in peers.values_mut() {
                p["token"] = json!("__OPENCLAW_REDACTED__");
            }
        }
        Ok(cfg)
    }

    pub fn new(oc: &FakeOpenClaw, config_path: &Path) -> Arc<Self> {
        let catalog = serde_json::from_str(
            &std::fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/openclaw-tools-catalog.json"),
            )
            .unwrap(),
        )
        .unwrap();
        Arc::new(Self {
            oc: oc.clone(),
            config_path: config_path.to_owned(),
            patches: Mutex::new(Vec::new()),
            history_reads: Mutex::new(0),
            catalog: Mutex::new(catalog),
            stale_live: Mutex::new(None),
            live_entry_drift: Mutex::new(std::collections::BTreeMap::new()),
            version: Mutex::new("2026.11.3".into()),
            effective: Mutex::new(json!({"toolAccess": {"tools": []}, "groups": []})),
            patch_delay: Mutex::new(Duration::ZERO),
            unknown_effective: Mutex::new(std::collections::HashSet::new()),
            effective_script: Mutex::new(HashMap::new()),
            history_limited_once: Mutex::new(std::collections::HashSet::new()),
            effective_delay: Mutex::new(Duration::ZERO),
            asks_in_flight: std::sync::atomic::AtomicUsize::new(0),
            max_asks_in_flight: std::sync::atomic::AtomicUsize::new(0),
            session_model: Mutex::new(None),
            catalog_down: Mutex::new(false),
            config_get_answers: Mutex::new(None),
            after_live: Mutex::new(None),
            live_hold: Mutex::new(None),
            patch_hold: Mutex::new(None),
            live_error: Mutex::new(None),
            effective_error: Mutex::new(None),
            history_error: Mutex::new(None),
            aborts: Mutex::new(Vec::new()),
            abort_error: Mutex::new(None),
            abort_ignored: Mutex::new(false),
            abort_runs: Mutex::new(Vec::new()),
            hide_run_ids: Mutex::new(false),
            copy_providers: Mutex::new(false),
            effective_calls: Mutex::new(Vec::new()),
            on_effective: Mutex::new(None),
            gateway_version: Mutex::new(Some("2026.11.3".into())),
            cron_jobs: Mutex::new(Vec::new()),
            hooks: Mutex::new(Vec::new()),
            agent_hooks: Mutex::new(std::collections::HashMap::new()),
            hooks_agents: Mutex::new(Vec::new()),
            plugins: Mutex::new(Vec::new()),
            skills_extra: Mutex::new(Vec::new()),
            skills_status_override: Mutex::new(None),
            skills_status_error: Mutex::new(None),
            plugins_list_error: Mutex::new(None),
            drop_allow_once: Mutex::new(false),
            gateway_down: Mutex::new(false),
            explain_override: Mutex::new(None),
            explains: Mutex::new(Vec::new()),
            deletes: Mutex::new(Vec::new()),
            delete_error: Mutex::new(None),
            history_delay: Mutex::new(Duration::ZERO),
            oversize_over: Mutex::new(None),
            pid: Mutex::new(4242),
            no_pid: Mutex::new(false),
            status_calls: Mutex::new(0),
            abort_targets: Mutex::new(Vec::new()),
            patch_error: Mutex::new(None),
            patch_noop_from: Mutex::new(None),
        })
    }
    /// The pid `status` names, if it names one.
    fn status_pid(&self) -> Option<u64> {
        (!*self.no_pid.lock().unwrap()).then(|| *self.pid.lock().unwrap())
    }
    pub fn patch_count(&self) -> usize {
        self.patches.lock().unwrap().len()
    }
}

/// The adapter's config for a test against the fake: OpenClaw's state
/// directory is `root/openclaw-state`, so the subscription check (#525)
/// never reads the tester's own `~/.openclaw`. Every OpenClaw test helper
/// builds its config here ([`adapter_config_sets_the_state_dir`]).
pub fn adapter_config(
    url: &str,
    agent: &str,
    config_path: PathBuf,
    root: &Path,
    journal: PathBuf,
) -> OpenClawConfig {
    let mut cfg = OpenClawConfig::new(url, agent, config_path, root.to_owned(), journal);
    cfg.state_dir = Some(root.join("openclaw-state"));
    cfg
}

#[test]
fn adapter_config_sets_the_state_dir() {
    let root = Path::new("/nonexistent/batonly-test");
    let cfg = adapter_config(
        "http://127.0.0.1:1",
        "research",
        root.join("openclaw.json"),
        root,
        root.join("journal.json"),
    );
    assert_eq!(
        cfg.state_dir.as_deref(),
        Some(root.join("openclaw-state").as_path())
    );
}

/// Apply a merge patch the way `openclaw config patch` does.
pub fn merge(target: &mut Value, patch: &Value, at: &str, replace: &[String]) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) if !replace.iter().any(|r| r == at) => {
            for (k, v) in p {
                let sub = if at.is_empty() {
                    k.clone()
                } else {
                    format!("{at}.{k}")
                };
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge(t.entry(k.clone()).or_insert(Value::Null), v, &sub, replace);
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// One session ask running ([`FakeControl::ask_started`]).
pub struct AskGuard<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl FakeControl {
    /// A session ask starts: counts it, and the most at once.
    fn ask_started(&self) -> AskGuard<'_> {
        use std::sync::atomic::Ordering::SeqCst;
        let now = self.asks_in_flight.fetch_add(1, SeqCst) + 1;
        self.max_asks_in_flight.fetch_max(now, SeqCst);
        AskGuard(&self.asks_in_flight)
    }
}

#[async_trait]
impl OpenClawControl for FakeControl {
    async fn patch_config(
        &self,
        patch: &Value,
        replace_paths: &[String],
    ) -> Result<(), AdapterError> {
        if let Some(e) = self.patch_error.lock().unwrap().clone() {
            return Err(e);
        }
        let applied = self.patches.lock().unwrap().len();
        if self
            .patch_noop_from
            .lock()
            .unwrap()
            .is_some_and(|n| applied >= n)
        {
            return Ok(());
        }
        self.patches
            .lock()
            .unwrap()
            .push((patch.clone(), replace_paths.to_vec()));
        let mut cfg: Value =
            json5::from_str(&std::fs::read_to_string(&self.config_path).unwrap()).unwrap();
        let before_a2a = cfg.pointer("/channels/a2a").cloned();
        if let Some(e) = patch.pointer("/agents/entries").and_then(Value::as_object) {
            let mut d = self.live_entry_drift.lock().unwrap();
            for k in e.keys() {
                d.remove(k);
            }
        }
        merge(&mut cfg, patch, "", replace_paths);
        if std::mem::take(&mut *self.drop_allow_once.lock().unwrap())
            && let Some(t) = cfg.get_mut("tools").and_then(Value::as_object_mut)
        {
            t.remove("agentToAgent");
        }
        // What OpenClaw 2026.11.3 adds by itself on a write.
        cfg["meta"] =
            json!({"migrations":{"modelPolicyAllowlist":true},"lastTouchedVersion":"2026.11.3"});
        std::fs::write(
            &self.config_path,
            serde_json::to_string_pretty(&cfg).unwrap(),
        )
        .unwrap();
        if cfg.pointer("/channels/a2a") != before_a2a.as_ref() {
            let mut s = self.oc.lock();
            // The A2A channel restarts and forgets every task.
            s.tasks.clear();
            s.by_message.clear();
            // Like OpenClaw (`listAgentIds(config).filter(exposed)`): the
            // card lists the exposed agents in `agents.entries` order (here
            // sorted, as serde_json keeps object keys), not `exposeAgents`
            // order.
            if let Some(x) = cfg
                .pointer("/channels/a2a/exposeAgents")
                .and_then(Value::as_array)
            {
                let exposed: Vec<&str> = x.iter().filter_map(Value::as_str).collect();
                s.skills = cfg
                    .pointer("/agents/entries")
                    .and_then(Value::as_object)
                    .map(|e| {
                        e.keys()
                            .filter(|k| exposed.contains(&k.as_str()))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
            }
            s.peers = cfg
                .pointer("/channels/a2a/peers")
                .and_then(Value::as_object)
                .map(|p| {
                    p.iter()
                        .map(|(n, c)| (n.clone(), c["token"].as_str().unwrap().to_owned()))
                        .collect()
                })
                .unwrap_or_default();
        }
        let delay = *self.patch_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let hold = self.patch_hold.lock().unwrap().take();
        if let Some((held, release)) = hold {
            held.notify_one();
            release.notified().await;
        }
        Ok(())
    }

    async fn chat_history(
        &self,
        session_key: &str,
        limit: u32,
    ) -> Result<Option<Value>, AdapterError> {
        *self.history_reads.lock().unwrap() += 1;
        let _ask = self.ask_started();
        if self
            .history_limited_once
            .lock()
            .unwrap()
            .remove(session_key)
        {
            return Err(AdapterError::RateLimited);
        }
        let delay = *self.history_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if let Some(e) = self.history_error.lock().unwrap().clone() {
            return Err(e);
        }
        let mut s = self.oc.lock();
        if s.down {
            return Err(unreachable("openclaw chat.history failed: UNKNOWN"));
        }
        if let Some(n) = s.recovery_in.get_mut(session_key) {
            if *n == 0 {
                s.recovery_in.remove(session_key);
                let sess = s.sessions.get_mut(session_key).unwrap();
                sess.messages.push(json!({"role":"user",
                    "content":"[System] Your previous turn was interrupted while OpenClaw was waiting on tool/model work."}));
                sess.active = true;
            } else {
                *n -= 1;
            }
        }
        let model = self.session_model.lock().unwrap().clone();
        let copy_providers = *self.copy_providers.lock().unwrap();
        let hide_ids = *self.hide_run_ids.lock().unwrap();
        let oversize = *self.oversize_over.lock().unwrap();
        Ok(s.sessions.get(session_key).map(|sess| {
            let n = sess.messages.len();
            let from = n.saturating_sub(limit as usize);
            let shown: Vec<Value> = sess.messages[from..]
                .iter()
                .map(|m| match oversize {
                    Some(max) if m.to_string().len() > max => json!({
                        "role": m["role"], "timestamp": m["timestamp"],
                        "content": [{"type":"text","text":"[chat.history omitted: message too large]"}],
                        "__openclaw": {"idempotencyKey": m["__openclaw"]["idempotencyKey"],
                                       "truncated": true, "reason": "oversized"}}),
                    _ => m.clone(),
                })
                .collect();
            let mut info = json!({"status": if sess.active {"running"} else {"done"}, "hasActiveRun": sess.active});
            if !hide_ids {
                info["activeRunIds"] = if sess.active { json!([run_of(sess)]) } else { json!([]) };
            }
            if let Some((p, m)) = &model {
                info["modelProvider"] = json!(p);
                info["model"] = json!(m);
            } else if copy_providers
                && let Some(hex) = session_key
                    .strip_prefix("agent:rh-req-")
                    .and_then(|k| k.split(':').next())
            {
                info["modelProvider"] = json!(format!("batonly-proxy-{hex}"));
                info["model"] = json!("openai/gpt-4o-mini");
            }
            let sid = if s.state_dir.is_some() { session_file_id(session_key) } else { "s-1".to_owned() };
            json!({"sessionKey": session_key, "sessionId": sid, "messages": shown,
                   "hasMore": from > 0, "sessionInfo": info})
        }))
    }

    async fn abort_session(
        &self,
        agent_id: &str,
        session_key: &str,
        run_id: Option<&str>,
    ) -> Result<Value, AdapterError> {
        self.aborts.lock().unwrap().push(session_key.to_owned());
        if let Ok(text) = std::fs::read_to_string(&self.config_path)
            && let Ok(cfg) = json5::from_str::<Value>(&text)
        {
            self.abort_targets.lock().unwrap().push(
                cfg.pointer(&format!("/agents/entries/{agent_id}/sandbox/ssh/target"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        self.abort_runs
            .lock()
            .unwrap()
            .push(run_id.map(str::to_owned));
        if let Some(e) = self.abort_error.lock().unwrap().clone() {
            return Err(e);
        }
        let mut guard = self.oc.lock();
        let s = &mut *guard;
        if s.down {
            return Err(unreachable("openclaw sessions.abort failed: UNKNOWN"));
        }
        assert!(
            agent_id == s.agent
                || agent_id.starts_with("rh-slot-")
                || agent_id.starts_with("rh-req-"),
            "{agent_id}"
        );
        let ignored = *self.abort_ignored.lock().unwrap();
        let aborted = match s.sessions.get_mut(session_key) {
            Some(sess) if sess.active && run_id.is_none_or(|r| r == run_of(sess)) => {
                if !ignored {
                    // Like OpenClaw: the run stops; the A2A task is left
                    // as it was, without a reply.
                    sess.active = false;
                    let (to, shared) = (s.routed_to.clone(), s.agent.clone());
                    for t in s.tasks.values_mut() {
                        // As `routed`: a slot's peer runs in its slot agent.
                        let agent = match &to {
                            Some(r) => r.clone(),
                            None if t.peer.starts_with("rh-slot-")
                                || t.peer.starts_with("rh-req-") =>
                            {
                                t.peer.clone()
                            }
                            None => shared.clone(),
                        };
                        if t.state == "TASK_STATE_WORKING"
                            && session_key == session_key_of(&agent, t)
                        {
                            t.state = "TASK_STATE_FAILED";
                        }
                    }
                }
                true
            }
            _ => false,
        };
        Ok(
            json!({"ok": true, "abortedRunId": aborted.then_some("run-1"),
                  "status": if aborted {"aborted"} else {"no-active-run"}}),
        )
    }

    /// Like OpenClaw's `sessions.delete`: drains the session's run, then
    /// removes it (so restart recovery has nothing to resume).
    async fn delete_session(
        &self,
        agent_id: &str,
        session_key: &str,
    ) -> Result<Value, AdapterError> {
        self.deletes.lock().unwrap().push(session_key.to_owned());
        if let Some(e) = self.delete_error.lock().unwrap().clone() {
            return Err(e);
        }
        let mut s = self.oc.lock();
        // Restart recovery walks the session store: a deleted session has
        // no entry left to resume.
        s.recovery_in.remove(session_key);
        let deleted = s.sessions.remove(session_key).is_some();
        if deleted && let Some(dir) = s.state_dir.clone() {
            archive_session(&dir, agent_id, session_key);
        }
        Ok(json!({"ok": true, "key": session_key, "deleted": deleted}))
    }

    /// Like OpenClaw's `agents.delete` without files (#1770): the agent's
    /// entry and bindings leave the config and its sessions go; its files
    /// stay for the caller.
    async fn delete_agent(&self, agent_id: &str) -> Result<Value, AdapterError> {
        let mut cfg: Value =
            json5::from_str(&std::fs::read_to_string(&self.config_path).unwrap()).unwrap();
        if cfg
            .pointer(&format!("/agents/entries/{agent_id}"))
            .is_none()
        {
            return Err(AdapterError::NotFound);
        }
        if let Some(e) = cfg
            .pointer_mut("/agents/entries")
            .and_then(Value::as_object_mut)
        {
            e.remove(agent_id);
        }
        if let Some(b) = cfg.get_mut("bindings").and_then(Value::as_array_mut) {
            b.retain(|b| b.get("agentId").and_then(Value::as_str) != Some(agent_id));
        }
        std::fs::write(
            &self.config_path,
            serde_json::to_string_pretty(&cfg).unwrap(),
        )
        .unwrap();
        let prefix = format!("agent:{agent_id}:");
        self.oc
            .lock()
            .sessions
            .retain(|k, _| !k.starts_with(&prefix));
        Ok(json!({"ok": true, "agentId": agent_id}))
    }

    async fn list_sessions(&self, agent_id: &str) -> Result<Vec<String>, AdapterError> {
        let s = self.oc.lock();
        if s.down {
            return Err(unreachable("openclaw sessions.list failed: UNKNOWN"));
        }
        let prefix = format!("agent:{agent_id}:");
        let mut keys: Vec<String> = s
            .sessions
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        keys.sort();
        Ok(keys)
    }

    async fn gateway_pid(&self) -> Result<Option<u64>, AdapterError> {
        if *self.gateway_down.lock().unwrap() || self.oc.lock().down {
            return Err(unreachable("openclaw status failed: UNKNOWN"));
        }
        *self.status_calls.lock().unwrap() += 1;
        Ok(self.status_pid())
    }

    async fn tools_catalog(&self, _agent_id: &str) -> Result<Value, AdapterError> {
        if self.oc.lock().down || *self.catalog_down.lock().unwrap() {
            return Err(unreachable("openclaw tools.catalog failed: UNKNOWN"));
        }
        Ok(self.catalog.lock().unwrap().clone())
    }

    async fn live_config(&self) -> Result<Value, AdapterError> {
        let r = self.live_config_read();
        // A hook that changes the gateway after its n-th `config.get`
        // answered (a write that ran between two reads).
        let hook = {
            let mut h = self.after_live.lock().unwrap();
            match h.take() {
                Some((0, f)) => Some(f),
                Some((n, f)) => {
                    *h = Some((n - 1, f));
                    None
                }
                None => None,
            }
        };
        if let Some(f) = hook {
            f();
        }
        let hold = self.live_hold.lock().unwrap().take();
        if let Some((held, release)) = hold {
            held.notify_one();
            release.notified().await;
        }
        r
    }

    async fn tools_effective(&self, session_key: &str) -> Result<Value, AdapterError> {
        self.effective_calls
            .lock()
            .unwrap()
            .push(session_key.to_owned());
        let _ask = self.ask_started();
        let delay = *self.effective_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let scripted = self
            .effective_script
            .lock()
            .unwrap()
            .get_mut(session_key)
            .and_then(std::collections::VecDeque::pop_front);
        if let Some(r) = scripted {
            return r;
        }
        let hook = self.on_effective.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
        if let Some(e) = self.effective_error.lock().unwrap().clone() {
            return Err(e);
        }
        if self.unknown_effective.lock().unwrap().contains(session_key) {
            return Err(AdapterError::Unavailable(
                "openclaw tools.effective failed: NOT_FOUND".into(),
            ));
        }
        Ok(self.effective.lock().unwrap().clone())
    }

    async fn version(&self) -> Result<String, AdapterError> {
        Ok(self.version.lock().unwrap().clone())
    }

    /// Like OpenClaw 2026.11.3's `sandbox explain --json`, from the config
    /// file: the entry's sandbox (defaults `off`, `docker`, `none`), its
    /// sandbox tool policy (`image` denied also denies `view_image`, which
    /// is otherwise added to an allow list), and the elevated gate.
    async fn sandbox_explain(&self, agent_id: &str) -> Result<Value, AdapterError> {
        self.explains.lock().unwrap().push(agent_id.to_owned());
        if let Some(v) = self.explain_override.lock().unwrap().clone() {
            return Ok(v);
        }
        let cfg: Value =
            json5::from_str(&std::fs::read_to_string(&self.config_path).unwrap()).unwrap();
        let Some(e) = cfg.pointer(&format!("/agents/entries/{agent_id}")) else {
            return Err(AdapterError::Unavailable(
                "openclaw sandbox explain gave no JSON explanation".into(),
            ));
        };
        let str_or =
            |p: &str, d: &str| e.pointer(p).and_then(Value::as_str).unwrap_or(d).to_owned();
        let mode = str_or("/sandbox/mode", "off");
        let list = |p: &str| -> Vec<String> {
            e.pointer(p)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut allow = list("/tools/sandbox/tools/allow");
        let mut deny = list("/tools/sandbox/tools/deny");
        if deny.iter().any(|d| d == "image") && !deny.iter().any(|d| d == "view_image") {
            deny.push("view_image".into());
        }
        if !allow.is_empty() && !deny.iter().any(|d| d == "view_image") {
            allow.push("view_image".into());
        }
        let elevated = e.pointer("/tools/elevated/enabled") != Some(&json!(false));
        Ok(json!({
            "agentId": agent_id,
            "sandbox": {
                "mode": mode,
                "backend": str_or("/sandbox/backend", "docker"),
                "scope": "agent",
                "workspaceAccess": str_or("/sandbox/workspaceAccess", "none"),
                "sessionIsSandboxed": mode == "all",
                "tools": {"allow": allow, "deny": deny},
            },
            "elevated": {"enabled": elevated, "allowedByConfig": false},
        }))
    }

    async fn gateway_version(&self) -> Result<Option<String>, AdapterError> {
        if *self.gateway_down.lock().unwrap() {
            return Err(unreachable("openclaw status failed: UNKNOWN"));
        }
        *self.status_calls.lock().unwrap() += 1;
        Ok(self.gateway_version.lock().unwrap().clone())
    }

    /// One `status` answer with both, as the CLI control gives it.
    async fn gateway_status(&self) -> Result<GatewayStatus, AdapterError> {
        if *self.gateway_down.lock().unwrap() {
            return Err(unreachable("openclaw status failed: UNKNOWN"));
        }
        *self.status_calls.lock().unwrap() += 1;
        Ok(GatewayStatus {
            version: self.gateway_version.lock().unwrap().clone(),
            pid: self.status_pid(),
        })
    }

    async fn cron_list(&self) -> Result<Value, AdapterError> {
        Ok(json!({"jobs": self.cron_jobs.lock().unwrap().clone()}))
    }

    async fn hooks_status(&self, agent_id: &str) -> Result<Value, AdapterError> {
        self.hooks_agents.lock().unwrap().push(agent_id.to_owned());
        let hooks = self.agent_hooks.lock().unwrap().get(agent_id).cloned();
        Ok(json!({"hooks": hooks.unwrap_or_else(|| self.hooks.lock().unwrap().clone())}))
    }

    async fn plugins_list(&self) -> Result<Value, AdapterError> {
        if let Some(e) = self.plugins_list_error.lock().unwrap().clone() {
            return Err(e);
        }
        Ok(json!({"plugins": self.plugins.lock().unwrap().clone()}))
    }

    async fn skills_status(&self, agent_id: &str) -> Result<Value, AdapterError> {
        if let Some(e) = self.skills_status_error.lock().unwrap().clone() {
            return Err(e);
        }
        if let Some(v) = self.skills_status_override.lock().unwrap().clone() {
            return Ok(v);
        }
        // As OpenClaw resolves an agent's skills: the entry's `skills`
        // list, read from the workspace's `skills/` (B's own and the
        // bundled ones are outside the list, so not visible).
        let cfg: Value = std::fs::read_to_string(&self.config_path)
            .ok()
            .and_then(|t| json5::from_str(&t).ok())
            .unwrap_or_default();
        let entry = &cfg["agents"]["entries"][agent_id];
        let ws = entry["workspace"].as_str().unwrap_or_default();
        let mut skills: Vec<Value> = entry["skills"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|n| {
                json!({"name": n, "source": "openclaw-workspace", "modelVisible": true,
                       "filePath": format!("{ws}/skills/{n}/SKILL.md")})
            })
            .collect();
        for x in self.skills_extra.lock().unwrap().iter() {
            skills.retain(|k| k["name"] != x["name"]);
            skills.push(x.clone());
        }
        Ok(json!({"skills": skills}))
    }
}
