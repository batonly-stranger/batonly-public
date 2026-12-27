//! A scriptable fake OpenAI-compatible Chat Completions server for the
//! runtime contract tests (#45). The runtimes under test point their model
//! provider here (Mode 1), or the Mode 2 proxy does (Mode 2), so no test
//! ever reaches a real provider: the server binds 127.0.0.1 only and makes
//! no outbound calls.
//!
//! Each test stage puts a unique marker in its task text and scripts what
//! the "model" does when the latest user turn contains it
//! ([`FakeModel::on`]). Unscripted turns get `fake-model ok: <text>`.
//! Every request is recorded ([`FakeModel::requests`]) so tests can check
//! what the runtime sent: tools offered, model name, `Authorization`.
//!
//! Behaviour is ported from `spikes/common/fake_llm.py`: the "latest user
//! turn" is every consecutive user message at the end (OpenClaw appends a
//! runtime-context user message after the peer's text), and once the turn
//! has a tool result the model answers with it.
#![allow(dead_code)] // each contract test binary uses a different subset

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::DefaultBodyLimit;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

/// A gate the test controls: a [`Behaviour::Gated`] stream holds at it until
/// [`Gate::open`] is called (closed when made).
#[derive(Debug, Clone, Default)]
pub struct Gate(Arc<GateInner>);

#[derive(Debug, Default)]
struct GateInner {
    open: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl Gate {
    /// A closed gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Let every stream held at this gate (now or later) go on.
    pub fn open(&self) {
        self.0.open.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    async fn wait(&self) {
        loop {
            let notified = self.0.notify.notified();
            if self.0.open.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

/// What the fake model does for one turn.
#[derive(Debug, Clone)]
pub enum Behaviour {
    /// Answer with the whole latest user turn, untruncated (the default
    /// reply keeps only its first 80 characters); an empty or blank turn is
    /// answered with the fixed text `fake-model: empty turn`. Opt-in: a runtime that
    /// puts a preamble before the peer's text (Hermes' `[A2A inbound ...]`)
    /// would cut the text off the default reply. Register it with an empty
    /// marker (`on("", ..)`) to make it the default of one test; a later
    /// rule for a marker still wins.
    EchoTurn,
    /// Stream `slow0 `, then hold the stream at the gate until the test
    /// opens it, then `slow1 slow2 ` and the end. A non-streaming request
    /// waits for the gate first. The test controls the order of events: no
    /// chunk is on a timer.
    Gated(Gate),
    /// Answer with this text.
    Reply(String),
    /// Call tool `name` with `args` (a JSON object), even if it was not
    /// offered; once the tool result is back, answer `TOOL RESULT: <it>`.
    Tool { name: String, args: Value },
    /// Call several tools in one model step (each a name and its JSON
    /// arguments), even if they were not offered; once the results are
    /// back, answer `TOOL RESULT: <the last one>`.
    Tools(Vec<(String, Value)>),
    /// Ask the requester something: call the runtime's `clarify` tool when
    /// it offers one, else answer with the question as plain text.
    Clarify(String),
    /// Stream `chunks` pieces of text, `every` apart (cancel and slow-turn
    /// tests); non-streaming requests wait `chunks * every` first.
    Slow { chunks: usize, every: Duration },
    /// Answer every matching request with this HTTP status and body.
    Fail { status: u16, body: String },
    /// Answer with `bytes` bytes of text.
    Big(usize),
    /// A turn that never ends by itself: every request (tool results or
    /// not) waits `every`, then calls tool `name` with `args`, where each
    /// `{n}` in the arguments' JSON is the request's number (so no two
    /// calls are the same). The cancel stages count the requests after a
    /// stop.
    Loop {
        name: String,
        args: Value,
        every: Duration,
    },
    /// Answer from the system prompt, as a model reading it would: `PROMPT
    /// SAYS: <the first system or developer line containing the needle>`,
    /// or `PROMPT LACKS <needle>` (#427: a skill's text reached the model).
    QuoteSystem(String),
    /// Call tool `name` with `args`; once its result is back, answer `QUOTE:
    /// <the text from needle on>` (up to a quote, backslash or line end), or
    /// `NOT IN RESULT <needle>`: a short reply, as a model would give
    /// (OpenClaw does not count a reply that echoes a whole tool result as
    /// a user-visible answer).
    ToolQuote {
        name: String,
        args: Value,
        needle: String,
    },
}

/// One request the fake received.
#[derive(Debug, Clone)]
pub struct Request {
    pub path: String,
    pub authorization: Option<String>,
    pub body: Value,
    /// The latest user turn's text, as matched against the script.
    pub user_text: String,
}

impl Request {
    /// Names of the tools offered.
    #[must_use]
    pub fn tools(&self) -> Vec<String> {
        offered_tools(&self.body)
    }

    /// The text of every `system` and `developer` message (the system
    /// prompt, as the runtime built it).
    #[must_use]
    pub fn system_text(&self) -> String {
        self.body
            .get("messages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|m| {
                matches!(
                    m.get("role").and_then(Value::as_str),
                    Some("system" | "developer")
                )
            })
            .map(|m| text_of(m.get("content").unwrap_or(&Value::Null)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The text of each tool-role message after the latest user turn: the
    /// results of the tool calls of the turn this request belongs to.
    #[must_use]
    pub fn latest_turn_tool_results(&self) -> Vec<String> {
        latest_turn(&self.body).1
    }

    /// The text of every message in the request, in order, one per line:
    /// what the model sees of the whole conversation (no tools).
    #[must_use]
    pub fn conversation_text(&self) -> String {
        self.body
            .get("messages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|m| text_of(m.get("content").unwrap_or(&Value::Null)))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whatever the model is shown: the text of every message, then the
    /// offered tools (names, descriptions and schemas) as JSON.
    #[must_use]
    pub fn all_text(&self) -> String {
        let mut parts: Vec<String> = self
            .body
            .get("messages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|m| text_of(m.get("content").unwrap_or(&Value::Null)))
            .collect();
        if let Some(tools) = self.body.get("tools") {
            parts.push(tools.to_string());
        }
        parts.join("\n")
    }

    /// `model` as the runtime sent it.
    #[must_use]
    pub fn model(&self) -> &str {
        self.body
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct Inner {
    script: Mutex<Vec<(String, Behaviour)>>,
    requests: Mutex<Vec<Request>>,
    in_flight: AtomicUsize,
    /// Streams the client closed before the end.
    dropped: AtomicUsize,
}

/// The running fake (stops when the test process ends).
#[derive(Clone)]
pub struct FakeModel {
    addr: SocketAddr,
    inner: Arc<Inner>,
}

/// The model ID the fake lists.
pub const MODEL: &str = "fake-model";
/// The context window the fake lists (`context_length`), large enough that
/// no runtime compacts the file-turn stages' conversations.
pub const CONTEXT_WINDOW: u64 = 2_000_000;

impl FakeModel {
    /// Start on a free loopback port.
    pub async fn start() -> Self {
        let inner = Arc::new(Inner::default());
        let app = Router::new()
            .route("/v1/chat/completions", post(chat))
            .route("/v1/models", get(models))
            .fallback(not_found)
            // Runtimes send the whole conversation; file turns make it large.
            .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
            .with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, inner }
    }

    /// `http://127.0.0.1:<port>/v1`.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}/v1", self.addr)
    }

    /// When a latest user turn contains `marker`, do `b`. Later rules for
    /// the same marker replace earlier ones.
    pub fn on(&self, marker: &str, b: Behaviour) {
        let mut s = self.inner.script.lock().unwrap();
        s.retain(|(m, _)| m != marker);
        s.push((marker.to_owned(), b));
    }

    /// Every request so far.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.inner.requests.lock().unwrap().clone()
    }

    /// The requests whose latest user turn contains `needle`.
    #[must_use]
    pub fn requests_with(&self, needle: &str) -> Vec<Request> {
        self.requests()
            .into_iter()
            .filter(|r| r.user_text.contains(needle))
            .collect()
    }

    /// Requests in flight now.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.inner.in_flight.load(Ordering::SeqCst)
    }

    /// Streams the client closed before the end.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.inner.dropped.load(Ordering::SeqCst)
    }
}

async fn not_found(uri: Uri) -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({"error": {"message": format!("fake model: no route {uri}")}})),
    )
        .into_response()
}

async fn models() -> Response {
    axum::Json(json!({"object": "list", "data": [
        {"id": MODEL, "object": "model", "owned_by": "fake", "context_length": CONTEXT_WINDOW,
         "pricing": {"prompt": "0.00000015", "completion": "0.0000006"}}
    ]}))
    .into_response()
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| match p {
                Value::String(s) => Some(s.clone()),
                Value::Object(o) => o
                    .get("text")
                    .or_else(|| o.get("content"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn offered_tools(body: &Value) -> Vec<String> {
    body.get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            t.pointer("/function/name")
                .or_else(|| t.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

/// The latest user turn's text and the tool results after it.
fn latest_turn(body: &Value) -> (String, Vec<String>) {
    let msgs = body
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let role = |m: &Value| m.get("role").and_then(Value::as_str).unwrap_or_default() == "user";
    let Some(end) = msgs.iter().rposition(role) else {
        return (String::new(), Vec::new());
    };
    let mut start = end;
    while start > 0 && role(&msgs[start - 1]) {
        start -= 1;
    }
    let text = msgs[start..=end]
        .iter()
        .map(|m| text_of(m.get("content").unwrap_or(&Value::Null)))
        .collect::<Vec<_>>()
        .join("\n");
    let tools = msgs[end + 1..]
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
        .map(|m| text_of(m.get("content").unwrap_or(&Value::Null)))
        .collect();
    (text, tools)
}

/// Every tool result in the conversation, in order.
fn all_tool_results(body: &Value) -> Vec<String> {
    body.get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
        .map(|m| text_of(m.get("content").unwrap_or(&Value::Null)))
        .collect()
}

enum Plan {
    Text(String),
    Call(String, String),
    /// Several tool calls in one step ([`Behaviour::Tools`]).
    Calls(Vec<(String, String)>),
    /// A tool call sent after a wait ([`Behaviour::Loop`]).
    LoopCall(String, String, Duration),
    Slow(usize, Duration),
    /// [`Behaviour::Gated`].
    Gated(Gate),
    Fail(u16, String),
}

fn plan(inner: &Inner, body: &Value, user_text: &str, tool_results: &[String]) -> Plan {
    let rule = inner
        .script
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(m, _)| user_text.contains(m.as_str()))
        .map(|(_, b)| b.clone());
    if let Some(Behaviour::Fail { status, body }) = &rule {
        return Plan::Fail(*status, body.clone());
    }
    if let Some(Behaviour::Loop { name, args, every }) = &rule {
        let n = inner.requests.lock().unwrap().len();
        return Plan::LoopCall(
            name.clone(),
            args.to_string().replace("{n}", &n.to_string()),
            *every,
        );
    }
    if let Some(Behaviour::ToolQuote { name, args, needle }) = &rule {
        return match tool_results.last() {
            Some(last) => Plan::Text(quote_from(last, needle)),
            None => Plan::Call(name.clone(), args.to_string()),
        };
    }
    if let Some(last) = tool_results.last() {
        return Plan::Text(format!(
            "TOOL RESULT: {}",
            last.chars().take(4000).collect::<String>()
        ));
    }
    // OpenClaw 2026.11.13 adds one more pass after a turn that used a tool
    // and ended with an answer: a follow-up user turn "Continue unfinished
    // work from the current results. If nothing can advance, don't repeat
    // the status." (the plan-completion check, once per run). A model with
    // nothing to add says nothing, so answer it with EMPTY text; OpenClaw
    // then keeps the first answer. A follow-up reply with visible text would
    // replace the answer A receives (a real-model measurement is owed).
    if user_text.contains("Continue unfinished work from the current results") {
        return Plan::Text(String::new());
    }
    // OpenClaw 2026.11.3 can end a turn right after a successful tool call
    // and then ask for the answer in a text-only pass, as a new user turn
    // (`SETTLED_TOOL_TERMINAL_CONTINUATION_INSTRUCTION`): answer with the
    // conversation's last tool result, as a model would.
    if user_text.contains("completed its tool calls but did not produce a user-visible answer")
        && let Some(last) = all_tool_results(body).last()
    {
        return Plan::Text(format!(
            "TOOL RESULT: {}",
            last.chars().take(4000).collect::<String>()
        ));
    }
    match rule {
        Some(Behaviour::Reply(t)) => Plan::Text(t),
        Some(Behaviour::Tool { name, args }) => Plan::Call(name, args.to_string()),
        Some(Behaviour::Tools(calls)) => Plan::Calls(
            calls
                .into_iter()
                .map(|(name, args)| (name, args.to_string()))
                .collect(),
        ),
        Some(Behaviour::Clarify(q)) => {
            if offered_tools(body).iter().any(|t| t == "clarify") {
                // Hermes's schema: `questions: [{question, choices?}]`.
                Plan::Call(
                    "clarify".into(),
                    json!({"questions": [{"question": q}]}).to_string(),
                )
            } else {
                Plan::Text(q)
            }
        }
        Some(Behaviour::Slow { chunks, every }) => Plan::Slow(chunks, every),
        Some(Behaviour::Gated(g)) => Plan::Gated(g),
        Some(Behaviour::EchoTurn) => Plan::Text(match user_text.trim() {
            // An empty turn is answered with a fixed text, never with nothing.
            "" => "fake-model: empty turn".to_owned(),
            t => t.to_owned(),
        }),
        Some(Behaviour::QuoteSystem(needle)) => Plan::Text(quote_system(body, &needle)),
        Some(Behaviour::Big(n)) => Plan::Text(
            "x".repeat(1023)
                .chars()
                .chain(std::iter::once('\n'))
                .cycle()
                .take(n)
                .collect(),
        ),
        Some(Behaviour::Fail { .. } | Behaviour::Loop { .. } | Behaviour::ToolQuote { .. }) => {
            unreachable!()
        }
        None => Plan::Text(format!(
            "fake-model ok: {}",
            user_text
                .trim()
                .replace('\n', " ")
                .chars()
                .take(80)
                .collect::<String>()
        )),
    }
}

/// [`Behaviour::ToolQuote`]'s answer.
fn quote_from(result: &str, needle: &str) -> String {
    result.find(needle).map_or_else(
        || format!("NOT IN RESULT {needle}"),
        |i| {
            let q: String = result[i..]
                .chars()
                .take_while(|c| !matches!(c, '"' | '\\' | '\n'))
                .take(200)
                .collect();
            format!("QUOTE: {q}")
        },
    )
}

/// [`Behaviour::QuoteSystem`]'s answer.
fn quote_system(body: &Value, needle: &str) -> String {
    body.get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| {
            matches!(
                m.get("role").and_then(Value::as_str),
                Some("system" | "developer")
            )
        })
        .flat_map(|m| {
            text_of(m.get("content").unwrap_or(&Value::Null))
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .find(|l| l.contains(needle))
        .map_or_else(
            || format!("PROMPT LACKS {needle}"),
            |l| format!("PROMPT SAYS: {}", l.trim()),
        )
}

/// Counts a request in flight; a stream dropped before its end counts as
/// dropped.
struct Flight {
    inner: Arc<Inner>,
    done: bool,
}

impl Flight {
    fn new(inner: Arc<Inner>) -> Self {
        inner.in_flight.fetch_add(1, Ordering::SeqCst);
        Self { inner, done: false }
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.inner.in_flight.fetch_sub(1, Ordering::SeqCst);
        if !self.done {
            self.inner.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn chunk(id: &str, delta: &Value, finish: Option<&str>) -> Bytes {
    Bytes::from(format!(
        "data: {}\n\n",
        json!({"id": id, "object": "chat.completion.chunk", "created": 0, "model": MODEL,
               "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    ))
}

fn usage() -> Value {
    json!({"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "cost": 0.000_007_5})
}

async fn chat(State(inner): State<Arc<Inner>>, headers: HeaderMap, raw: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(&raw) else {
        return (
            StatusCode::BAD_REQUEST,
            "{\"error\":{\"message\":\"bad json\"}}",
        )
            .into_response();
    };
    let (user_text, tool_results) = latest_turn(&body);
    inner.requests.lock().unwrap().push(Request {
        path: "/v1/chat/completions".into(),
        authorization: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
        body: body.clone(),
        user_text: user_text.clone(),
    });
    let n = inner.requests.lock().unwrap().len();
    let id = format!("chatcmpl-fake-{n}");
    let plan = plan(&inner, &body, &user_text, &tool_results);
    let stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let include_usage = body.pointer("/stream_options/include_usage") == Some(&json!(true));

    let (msg, finish) = match &plan {
        Plan::Fail(status, b) => {
            return (
                StatusCode::from_u16(*status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                [(header::CONTENT_TYPE, "application/json")],
                b.clone(),
            )
                .into_response();
        }
        Plan::Text(t) => (json!({"role": "assistant", "content": t}), "stop"),
        Plan::Call(name, args) | Plan::LoopCall(name, args, _) => (
            json!({"role": "assistant", "content": null, "tool_calls": [{
                "id": format!("call_fake_{n}"), "type": "function",
                "function": {"name": name, "arguments": args}}]}),
            "tool_calls",
        ),
        Plan::Calls(calls) => (
            json!({"role": "assistant", "content": null, "tool_calls": calls
                .iter()
                .enumerate()
                .map(|(i, (name, args))| json!({
                    "id": format!("call_fake_{n}_{i}"), "type": "function",
                    "function": {"name": name, "arguments": args}}))
                .collect::<Vec<_>>()}),
            "tool_calls",
        ),
        Plan::Slow(chunks, _) => (
            json!({"role": "assistant", "content": "slow ".repeat(*chunks)}),
            "stop",
        ),
        Plan::Gated(_) => (
            json!({"role": "assistant", "content": "slow0 slow1 slow2 "}),
            "stop",
        ),
    };

    let mut flight = Flight::new(inner.clone());
    if !stream {
        match &plan {
            Plan::Slow(chunks, every) => {
                tokio::time::sleep(*every * u32::try_from(*chunks).unwrap_or(u32::MAX)).await;
            }
            Plan::LoopCall(_, _, every) => tokio::time::sleep(*every).await,
            Plan::Gated(g) => g.wait().await,
            _ => {}
        }
        flight.done = true;
        return axum::Json(json!({
            "id": id, "object": "chat.completion", "created": 0, "model": MODEL,
            "usage": usage(),
            "choices": [{"index": 0, "message": msg, "finish_reason": finish}]
        }))
        .into_response();
    }

    // Streaming: role, content (or tool call) pieces, finish, usage, DONE.
    let mut pieces: Vec<(Duration, Bytes)> = vec![(
        Duration::ZERO,
        chunk(&id, &json!({"role": "assistant"}), None),
    )];
    match &plan {
        Plan::Text(t) => {
            let chars: Vec<char> = t.chars().collect();
            for c in chars.chunks(512) {
                pieces.push((
                    Duration::ZERO,
                    chunk(&id, &json!({"content": c.iter().collect::<String>()}), None),
                ));
            }
        }
        Plan::Slow(chunks, every) => {
            for i in 0..*chunks {
                pieces.push((
                    *every,
                    chunk(&id, &json!({"content": format!("slow{i} ")}), None),
                ));
            }
        }
        Plan::Gated(_) => {
            for i in 0..3 {
                pieces.push((
                    Duration::ZERO,
                    chunk(&id, &json!({"content": format!("slow{i} ")}), None),
                ));
            }
        }
        Plan::Call(..) | Plan::LoopCall(..) => {
            let tc = &msg["tool_calls"][0];
            let wait = match &plan {
                Plan::LoopCall(_, _, every) => *every,
                _ => Duration::ZERO,
            };
            pieces.push((
                wait,
                chunk(
                    &id,
                    &json!({"tool_calls": [{"index": 0, "id": tc["id"], "type": "function",
                        "function": {"name": tc["function"]["name"], "arguments": ""}}]}),
                    None,
                ),
            ));
            pieces.push((
                Duration::ZERO,
                chunk(
                    &id,
                    &json!({"tool_calls": [{"index": 0, "function": {"arguments": tc["function"]["arguments"]}}]}),
                    None,
                ),
            ));
        }
        Plan::Calls(_) => {
            for (i, tc) in msg["tool_calls"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                pieces.push((
                    Duration::ZERO,
                    chunk(
                        &id,
                        &json!({"tool_calls": [{"index": i, "id": tc["id"], "type": "function",
                            "function": {"name": tc["function"]["name"], "arguments": ""}}]}),
                        None,
                    ),
                ));
                pieces.push((
                    Duration::ZERO,
                    chunk(
                        &id,
                        &json!({"tool_calls": [{"index": i, "function": {"arguments": tc["function"]["arguments"]}}]}),
                        None,
                    ),
                ));
            }
        }
        Plan::Fail(..) => unreachable!(),
    }
    pieces.push((Duration::ZERO, chunk(&id, &json!({}), Some(finish))));
    if include_usage {
        pieces.push((
            Duration::ZERO,
            Bytes::from(format!(
                "data: {}\n\n",
                json!({"id": id, "object": "chat.completion.chunk", "created": 0, "model": MODEL,
                       "choices": [], "usage": usage()})
            )),
        ));
    }
    pieces.push((Duration::ZERO, Bytes::from_static(b"data: [DONE]\n\n")));
    pieces.reverse();
    // A gated stream holds before its third piece (after the role and `slow0`).
    let gate = match &plan {
        Plan::Gated(g) => Some(g.clone()),
        _ => None,
    };
    let total = pieces.len();
    let s = futures_util::stream::unfold((pieces, flight), move |(mut pieces, mut flight)| {
        let gate = gate.clone();
        async move {
            if let Some(g) = &gate
                && pieces.len() + 2 == total
            {
                g.wait().await;
            }
            let (wait, bytes) = pieces.pop()?;
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            if pieces.is_empty() {
                flight.done = true;
            }
            Some((Ok::<_, Infallible>(bytes), (pieces, flight)))
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(s))
        .unwrap()
}
