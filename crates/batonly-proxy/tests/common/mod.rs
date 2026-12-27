//! A fake OpenAI-compatible upstream that streams, honours (or ignores)
//! `max_tokens`, reports `usage.cost`, and records what it billed; plus a
//! small HTTP client and session helpers.

#![allow(dead_code)] // each test binary uses a different subset
#![allow(
    clippy::format_push_string,
    clippy::struct_excessive_bools,
    clippy::too_many_lines
)] // test fixture

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use batonly_core::grant::Caps;
use batonly_core::types::{DeviceId, Timestamp};
use batonly_proxy::{
    Credential, ModelPrice, PriceSource, Proxy, ProxyConfig, Secret, SessionParams, TaskRef,
    UsageTotals,
};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

/// Fake prices: $0.15 / M input, $0.60 / M output (gpt-4o-mini, spike #6).
pub const IN_PICO: u128 = 150_000;
pub const OUT_PICO: u128 = 600_000;
pub const MODEL: &str = "test/model";
pub const KEY: &str = "sk-or-v1-0123456789abcdef-TEST-KEY";

/// How the fake reports BYOK usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Byok {
    /// Not BYOK: `usage.cost` is the whole charge.
    No,
    /// BYOK: `usage.cost` is a small fee and
    /// `cost_details.upstream_inference_cost` the provider's charge.
    WithUpstream,
    /// BYOK without the provider's charge.
    Missing,
}

/// OpenRouter's BYOK fee in the fake: 1 µ$ per request.
pub const BYOK_FEE_PICO: u128 = 1_000_000;

#[derive(Debug, Clone)]
pub struct Behaviour {
    /// Output tokens the model "wants" to write.
    pub tokens: u64,
    /// Write `tokens` whatever `max_tokens` says.
    pub ignore_max_tokens: bool,
    /// Delay before each streamed token, or before a non-streamed answer.
    pub delay: Duration,
    /// Report `usage` at all (in the stream: only when asked for).
    pub report_usage: bool,
    /// Include `usage.cost`.
    pub report_cost: bool,
    /// BYOK usage shape.
    pub byok: Byok,
    /// Answer every request with this status and body.
    pub error: Option<(u16, String)>,
    /// Answer every request for one of these models with its status and
    /// body (a model OpenRouter refuses for this key, C16).
    pub refuse_models: Vec<(String, u16, String)>,
    /// Output tokens the model keeps generating (and billing) after the
    /// client drops a stream, as OpenRouter may.
    pub bill_after_drop: u64,
    /// `GET /generation` answers 404 this many times per generation before
    /// it has the record.
    pub generation_404s: usize,
    /// `GET /models` never answers.
    pub models_hang: bool,
    /// Added to every generation record's `total_cost` (a provider that
    /// billed more than the stream showed).
    pub generation_extra_pico: u128,
    /// Bill this many percent more output tokens than a stream wrote, at
    /// its end, as Amazon Bedrock did past `max_tokens` (spike #6: 757
    /// against 700). The usage it reports (if any) does not include them.
    pub overbill_percent: u64,
    /// Every streamed chunk carries a `usage` with the figures so far, as
    /// some OpenAI-compatible servers send.
    pub running_usage: bool,
    /// The stream ends after its last `usage` with no `data: [DONE]`.
    pub omit_done: bool,
    /// The stream's `data: [DONE]` is its last bytes, with no newline.
    pub done_unterminated: bool,
    /// A streamed answer carries this error event (`data: {"error": …}`)
    /// just before its finish chunk, and still ends as usual.
    pub stream_error: Option<Value>,
    /// `GET /endpoints/zdr`: the status and body it answers with.
    pub zdr_list: (u16, Value),
    /// `GET /endpoints/zdr` never answers.
    pub zdr_hang: bool,
    /// `GET /models` answers HTTP 503.
    pub models_down: bool,
    /// The first this many `GET /models` calls answer HTTP 503.
    pub models_down_first: usize,
    /// `GET /models` waits this long before answering.
    pub models_delay: Duration,
    /// `GET /models` answers HTTP 200 with this body instead.
    pub models_body: Option<Value>,
    /// Generation records show a BYOK attempt that failed before a shared
    /// endpoint answered (`provider_responses[]`), while the response's
    /// usage says `is_byok: false`.
    pub byok_attempt: bool,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            tokens: 4000,
            ignore_max_tokens: false,
            delay: Duration::ZERO,
            report_usage: true,
            report_cost: true,
            byok: Byok::No,
            error: None,
            refuse_models: Vec::new(),
            bill_after_drop: 0,
            generation_404s: 0,
            models_hang: false,
            generation_extra_pico: 0,
            overbill_percent: 0,
            running_usage: false,
            omit_done: false,
            done_unterminated: false,
            stream_error: None,
            zdr_list: (
                200,
                json!({"data": [{"model_id": MODEL, "provider_name": "Azure", "tag": "azure",
                    "pricing": {"prompt": "0.00000015", "completion": "0.0000006"},
                    "status": 0, "safety_retention": false}]}),
            ),
            zdr_hang: false,
            models_down: false,
            models_body: None,
            models_down_first: 0,
            models_delay: Duration::ZERO,
            byok_attempt: false,
        }
    }
}

#[derive(Default)]
pub struct FakeState {
    pub behaviour: Mutex<Behaviour>,
    pub in_flight: AtomicUsize,
    pub max_in_flight: AtomicUsize,
    pub requests: AtomicUsize,
    /// Picodollars billed: prompt cost at start plus each token written.
    pub billed: Mutex<u128>,
    /// The most a single request was billed.
    pub max_single: Mutex<u128>,
    /// Billed per generation ID.
    pub generations: Mutex<HashMap<String, u128>>,
    /// Output tokens written per generation ID.
    pub generation_tokens: Mutex<HashMap<String, u64>>,
    /// `GET /generation` calls per ID.
    pub generation_calls: Mutex<HashMap<String, usize>>,
    /// Every `GET /generation` received, counted before any hold (so a
    /// lookup that timed out while held is counted too).
    pub generation_attempts: std::sync::atomic::AtomicUsize,
    pub auth: Mutex<Vec<String>>,
    pub bodies: Mutex<Vec<Value>>,
    /// Each chat request's body as the bytes that arrived.
    pub raw_bodies: Mutex<Vec<Bytes>>,
    /// Streams the client dropped before the end.
    pub dropped: AtomicUsize,
    /// Answers sent in full (a stream through its `[DONE]`). A test that
    /// must prove the proxy did not wait for a long stream to end asserts
    /// this stays 0, rather than timing the wait.
    pub finished: AtomicUsize,
    /// `GET /models` calls.
    pub model_fetches: AtomicUsize,
    /// `GET /endpoints/zdr` calls, with the `Authorization` header each
    /// carried (empty when none).
    pub zdr_fetches: Mutex<Vec<String>>,
    /// While set, `GET /generation` waits before answering (see
    /// [`FakeState::hold_generations`]).
    generations_held: AtomicBool,
    generations_released: tokio::sync::Notify,
}

impl FakeState {
    pub fn billed(&self) -> u128 {
        *self.billed.lock().unwrap()
    }
    pub fn last_body(&self) -> Value {
        self.bodies.lock().unwrap().last().cloned().unwrap()
    }
    pub fn set(&self, f: impl FnOnce(&mut Behaviour)) {
        f(&mut self.behaviour.lock().unwrap());
    }
    /// Hold every `GET /generation` until [`FakeState::release_generations`],
    /// so no reconciliation can land before the test has looked at the
    /// provisional charge, however loaded the runner. Release well within
    /// the proxy's generation fetch timeout (10 s).
    pub fn hold_generations(&self) {
        self.generations_held.store(true, Ordering::SeqCst);
    }
    pub fn release_generations(&self) {
        self.generations_held.store(false, Ordering::SeqCst);
        self.generations_released.notify_waiters();
    }
    async fn generations_open(&self) {
        loop {
            // Created before the check, so a release in between still wakes it.
            let released = self.generations_released.notified();
            if !self.generations_held.load(Ordering::SeqCst) {
                return;
            }
            released.await;
        }
    }
}

pub struct Fake {
    pub addr: SocketAddr,
    pub state: Arc<FakeState>,
}

impl Fake {
    pub fn base_url(&self) -> String {
        format!("http://{}/v1", self.addr)
    }
}

/// Counts a request in flight; on drop before `done`, counts a dropped
/// stream and bills what the model goes on to generate.
struct Guard {
    state: Arc<FakeState>,
    id: String,
    done: bool,
    billed_here: u128,
    after_drop: u64,
}

impl Guard {
    fn new(state: Arc<FakeState>, id: String, after_drop: u64) -> Self {
        let now = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        state.max_in_flight.fetch_max(now, Ordering::SeqCst);
        Self {
            state,
            id,
            done: false,
            billed_here: 0,
            after_drop,
        }
    }
    fn bill(&mut self, pico: u128) {
        *self.state.billed.lock().unwrap() += pico;
        *self
            .state
            .generations
            .lock()
            .unwrap()
            .entry(self.id.clone())
            .or_default() += pico;
        self.billed_here += pico;
        let mut m = self.state.max_single.lock().unwrap();
        *m = (*m).max(self.billed_here);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.state.in_flight.fetch_sub(1, Ordering::SeqCst);
        if !self.done {
            self.state.dropped.fetch_add(1, Ordering::SeqCst);
            let extra = u128::from(self.after_drop) * OUT_PICO;
            self.bill(extra);
        }
    }
}

/// The provider the fake names: `OpenAI` on A's own key, else `Azure`.
pub fn provider_of(byok: Byok) -> &'static str {
    if byok == Byok::No { "Azure" } else { "OpenAI" }
}

fn cost_json(pico: u128) -> Value {
    #[allow(clippy::cast_precision_loss)]
    let v = pico as f64 / 1e12;
    json!(v)
}

async fn chat(State(state): State<Arc<FakeState>>, headers: HeaderMap, body: Bytes) -> Response {
    let n = state.requests.fetch_add(1, Ordering::SeqCst) + 1;
    let id = format!("gen-{n}");
    state.auth.lock().unwrap().push(
        headers
            .get(header::AUTHORIZATION)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default(),
    );
    state.raw_bodies.lock().unwrap().push(body.clone());
    let req: Value = serde_json::from_slice(&body).unwrap();
    state.bodies.lock().unwrap().push(req.clone());
    let b = state.behaviour.lock().unwrap().clone();
    let refused = req.get("model").and_then(Value::as_str).and_then(|m| {
        b.refuse_models
            .iter()
            .find(|(r, _, _)| r == m)
            .map(|(_, s, body)| (*s, body.clone()))
    });
    if let Some((status, body)) = b.error.clone().or(refused) {
        tokio::time::sleep(b.delay).await;
        return (
            StatusCode::from_u16(status).unwrap(),
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response();
    }
    let max = req
        .get("max_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let n_out = if b.ignore_max_tokens {
        b.tokens
    } else {
        b.tokens.min(max)
    };
    let prompt_tokens = (body.len() / 4) as u64;
    let prompt_cost = u128::from(prompt_tokens) * IN_PICO;
    let total = prompt_cost + u128::from(n_out) * OUT_PICO;
    let usage = |with_cost: bool| {
        let mut u = json!({"prompt_tokens": prompt_tokens, "completion_tokens": n_out, "total_tokens": prompt_tokens + n_out});
        if with_cost {
            match b.byok {
                // As live OpenRouter does: without BYOK, the provider's
                // part of `cost` is also reported, and is not extra.
                Byok::No => {
                    u["cost"] = cost_json(total);
                    u["is_byok"] = json!(false);
                    u["cost_details"] = json!({"upstream_inference_cost": cost_json(total)});
                }
                Byok::WithUpstream => {
                    u["cost"] = cost_json(BYOK_FEE_PICO);
                    u["is_byok"] = json!(true);
                    u["cost_details"] = json!({"upstream_inference_cost": cost_json(total)});
                }
                Byok::Missing => {
                    u["cost"] = cost_json(BYOK_FEE_PICO);
                    u["is_byok"] = json!(true);
                }
            }
        }
        u
    };
    let mut guard = Guard::new(state.clone(), id.clone(), b.bill_after_drop);
    guard.bill(prompt_cost);
    if req.get("stream").and_then(Value::as_bool) != Some(true) {
        tokio::time::sleep(b.delay).await;
        guard.bill(u128::from(n_out) * OUT_PICO);
        guard.done = true;
        state.finished.fetch_add(1, Ordering::SeqCst);
        let mut resp = json!({"id": id, "object": "chat.completion", "model": MODEL,
            "provider": provider_of(b.byok),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "x".repeat(usize::try_from(n_out.min(10_000)).unwrap())}, "finish_reason": "stop"}]});
        if b.report_usage {
            resp["usage"] = usage(b.report_cost);
        }
        return axum::Json(resp).into_response();
    }
    let include_usage = req.pointer("/stream_options/include_usage") == Some(&json!(true));
    let tail_usage = (include_usage && b.report_usage).then(|| usage(b.report_cost));
    let overbill = u128::from(n_out) * u128::from(b.overbill_percent) * OUT_PICO / 100;
    let byok = b.byok;
    // State: (guard, tokens written, tail sent, delay, tokens, tail usage,
    // id, error event)
    let running_usage = b.running_usage;
    let omit_done = b.omit_done;
    let done_unterminated = b.done_unterminated;
    let stream = futures_util::stream::unfold(
        (
            guard,
            0u64,
            false,
            b.delay,
            n_out,
            tail_usage,
            id,
            b.stream_error,
        ),
        move |(mut guard, i, finished, delay, n_out, tail, id, error)| async move {
            if finished {
                guard.bill(overbill);
                guard.done = true;
                guard.state.finished.fetch_add(1, Ordering::SeqCst);
                drop(guard);
                return None;
            }
            if i < n_out {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                guard.bill(OUT_PICO);
                *guard
                    .state
                    .generation_tokens
                    .lock()
                    .unwrap()
                    .entry(id.clone())
                    .or_default() += 1;
                let mut chunk = json!({"id": id, "object": "chat.completion.chunk", "provider": provider_of(byok),
                    "choices": [{"index": 0, "delta": {"content": "x"}}]});
                if running_usage {
                    let so_far = prompt_cost + u128::from(i + 1) * OUT_PICO;
                    let mut u = json!({"prompt_tokens": prompt_tokens, "completion_tokens": i + 1,
                        "total_tokens": prompt_tokens + i + 1, "cost": cost_json(so_far), "is_byok": false});
                    // Shaped as the tail usage is, under BYOK.
                    if byok != Byok::No {
                        u["cost"] = cost_json(BYOK_FEE_PICO);
                        u["is_byok"] = json!(true);
                    }
                    if byok == Byok::WithUpstream {
                        u["cost_details"] = json!({"upstream_inference_cost": cost_json(so_far)});
                    }
                    chunk["usage"] = u;
                }
                let chunk = format!("data: {chunk}\n\n");
                return Some((
                    Ok::<_, Infallible>(Bytes::from(chunk)),
                    (guard, i + 1, false, delay, n_out, tail, id, error),
                ));
            }
            let mut out = String::from(": OPENROUTER PROCESSING\n\n");
            if let Some(e) = &error {
                out += &format!("data: {}\n\n", json!({"error": e}));
            }
            out += &format!(
                "data: {}\n\n",
                json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
            );
            if let Some(u) = &tail {
                out += &format!("data: {}\n\n", json!({"choices": [], "usage": u}));
            }
            if done_unterminated {
                out += "data: [DONE]";
            } else if !omit_done {
                out += "data: [DONE]\n\n";
            }
            Some((
                Ok(Bytes::from(out)),
                (guard, i, true, delay, n_out, tail, id, error),
            ))
        },
    );
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn generation(State(state): State<Arc<FakeState>>, uri: axum::http::Uri) -> Response {
    state
        .generation_attempts
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    state.generations_open().await;
    let id = uri
        .query()
        .unwrap_or_default()
        .split('&')
        .find_map(|kv| kv.strip_prefix("id="))
        .unwrap_or_default()
        .to_owned();
    let calls = {
        let mut c = state.generation_calls.lock().unwrap();
        let n = c.entry(id.clone()).or_default();
        *n += 1;
        *n
    };
    let b = state.behaviour.lock().unwrap().clone();
    let billed = state.generations.lock().unwrap().get(&id).copied();
    let out = state
        .generation_tokens
        .lock()
        .unwrap()
        .get(&id)
        .copied()
        .unwrap_or(0);
    match billed {
        Some(total) if calls > b.generation_404s => {
            let total = total + b.generation_extra_pico;
            let mut d = json!({"id": id, "total_cost": cost_json(total),
                "native_tokens_completion": out, "is_byok": false,
                "provider_name": provider_of(b.byok)});
            if b.byok_attempt {
                d["provider_responses"] = json!([
                    {"provider_name": "OpenAI", "status": 429, "is_byok": true},
                    {"provider_name": "Azure", "status": 200, "is_byok": false},
                ]);
            }
            match b.byok {
                Byok::No => {}
                Byok::WithUpstream => {
                    d["is_byok"] = json!(true);
                    d["total_cost"] = cost_json(BYOK_FEE_PICO);
                    d["upstream_inference_cost"] = cost_json(total);
                }
                Byok::Missing => {
                    d["is_byok"] = json!(true);
                    d["total_cost"] = cost_json(BYOK_FEE_PICO);
                }
            }
            axum::Json(json!({"data": d})).into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            "{\"error\":{\"message\":\"not found\"}}",
        )
            .into_response(),
    }
}

async fn models(State(state): State<Arc<FakeState>>) -> Response {
    let n = state.model_fetches.fetch_add(1, Ordering::SeqCst) + 1;
    let b = state.behaviour.lock().unwrap().clone();
    if b.models_hang {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(b.models_delay).await;
    if b.models_down || n <= b.models_down_first {
        return (StatusCode::SERVICE_UNAVAILABLE, "{}").into_response();
    }
    if let Some(body) = b.models_body {
        return axum::Json(body).into_response();
    }
    axum::Json(json!({"data": [{"id": MODEL, "pricing": {"prompt": "0.00000015", "completion": "0.0000006"}}]}))
        .into_response()
}

async fn zdr_endpoints(State(state): State<Arc<FakeState>>, headers: HeaderMap) -> Response {
    state.zdr_fetches.lock().unwrap().push(
        headers
            .get(header::AUTHORIZATION)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default(),
    );
    let (status, body, hang) = {
        let b = state.behaviour.lock().unwrap();
        (b.zdr_list.0, b.zdr_list.1.clone(), b.zdr_hang)
    };
    if hang {
        std::future::pending::<()>().await;
    }
    (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
}

pub async fn fake_upstream(b: Behaviour) -> Fake {
    let state = Arc::new(FakeState::default());
    *state.behaviour.lock().unwrap() = b;
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/generation", get(generation))
        .route("/v1/models", get(models))
        .route("/v1/endpoints/zdr", get(zdr_endpoints))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Fake { addr, state }
}

pub fn price_table() -> PriceSource {
    PriceSource::Fixed(HashMap::from([(
        MODEL.to_owned(),
        ModelPrice {
            input_per_token: IN_PICO,
            output_per_token: OUT_PICO,
            per_request: 0,
            max_completion_tokens: None,
        },
    )]))
}

/// Test settings: fast reconciliation and price-fetch timeout.
pub fn test_config(fake: &Fake, interim: Duration) -> ProxyConfig {
    ProxyConfig {
        port: 0,
        upstream_base_url: fake.base_url(),
        prices: price_table(),
        interim_interval: interim,
        connect_timeout: Duration::from_secs(5),
        price_fetch_timeout: Duration::from_millis(300),
        reconcile_delays: vec![Duration::from_millis(30); 4],
        // Generous: longer than a chain of slow lookups on a loaded CI
        // runner, so a test reading the final record never ends on the
        // provisional charge. stop() returns as soon as the chain ends, so
        // passing runs are not slower.
        reconcile_wait: Duration::from_secs(60),
        completion_grace: Duration::from_secs(2),
        profile_token: None,
        probe_secret: None,
        cancel_routing: batonly_proxy::CancelRouting::default(),
        zero_retention: batonly_proxy::ZeroRetentionSource::OpenRouter,
        // Fetched for every check, so tests can change the list between them.
        zero_retention_ttl: Duration::ZERO,
        friends_route_max_age: batonly_proxy::friends::ROUTE_MAX_AGE,
        refuse_profile_tools: false,
        profile_tools_allowed: Vec::new(),
        passthrough: None,
        starter_key: None,
    }
}

pub async fn proxy_for(fake: &Fake, interim: Duration) -> Proxy {
    Proxy::bind(test_config(fake, interim)).await.unwrap()
}

pub fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub fn params(caps: Caps) -> SessionParams {
    SessionParams {
        task: TaskRef {
            requester: DeviceId::from_verifying_key(
                &SigningKey::from_bytes(&[9u8; 32]).verifying_key(),
            ),
            grant_id: "019a7a3e-4000-7000-8000-000000000001".parse().unwrap(),
            task_id: "tsk_test".into(),
            context_id: "019a7a3e-5c00-7000-8000-0000000000c1".into(),
            attempt: 1,
        },
        credential: Credential {
            api_key: Secret::new(KEY),
            expires_at: None,
        },
        payer: batonly_proxy::Payer::Requester,
        caps,
        started_at: None,
        signer: signer(),
        prior: UsageTotals::default(),
        upstream_base_url: None,
        // The shared profile's model: its price ends a session that cannot
        // buy the smallest call (M2-06).
        model: Some(MODEL.into()),
        prior_seq: 0,
        end_on_byok: false,
        starter: false,
    }
}

pub fn spend(usd: &str) -> Caps {
    Caps {
        spend_usd: Some(usd.parse().unwrap()),
        ..Caps::default()
    }
}

pub fn now_plus(secs: i64) -> Timestamp {
    Timestamp::now().plus_seconds(secs)
}

pub type HttpClient = Client<HttpConnector, Full<Bytes>>;

pub fn client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build_http()
}

pub fn chat_body(stream: bool) -> Value {
    json!({"model": MODEL, "stream": stream, "messages": [{"role": "user", "content": "Write a long story."}]})
}

pub async fn send(
    client: &HttpClient,
    base: &str,
    secret: Option<&str>,
    body: &Value,
) -> hyper::Response<Incoming> {
    let mut req = hyper::Request::post(format!("{base}/chat/completions"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(s) = secret {
        req = req.header(header::AUTHORIZATION, format!("Bearer {s}"));
    }
    client
        .request(req.body(Full::new(Bytes::from(body.to_string()))).unwrap())
        .await
        .unwrap()
}

/// Send a body given as raw text (a duplicate key, say) and read the
/// whole answer.
pub async fn call_raw(
    client: &HttpClient,
    base: &str,
    secret: Option<&str>,
    body: &str,
) -> (StatusCode, Bytes) {
    let mut req = hyper::Request::post(format!("{base}/chat/completions"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(s) = secret {
        req = req.header(header::AUTHORIZATION, format!("Bearer {s}"));
    }
    let resp = client
        .request(req.body(Full::new(Bytes::from(body.to_owned()))).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

/// Send and read the whole body.
pub async fn call(
    client: &HttpClient,
    base: &str,
    secret: Option<&str>,
    body: &Value,
) -> (StatusCode, Bytes) {
    let resp = send(client, base, secret, body).await;
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

pub fn error_code(body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap();
    v["error"]["code"].as_str().unwrap_or_default().to_owned()
}

/// Wait up to 3 s for `f` to hold.
pub async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..300 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}
