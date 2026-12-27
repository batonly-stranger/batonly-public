//! A local stand-in for OpenRouter, for tests: the key management API
//! (`/keys`), the model list, the list of zero-retention endpoints
//! (`/endpoints/zdr`), and Chat Completions that only answer keys it
//! minted that are neither deleted, disabled nor expired, and that bill
//! each key, with each completion's generation record (`GET /generation`).
//! No network, no real keys. Feature `mock-openrouter`.

#![allow(clippy::missing_panics_doc)] // test fixture

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use batonly_core::types::Timestamp;
use serde_json::{Value, json};

/// The mock's management key.
pub const MGMT_KEY: &str = "sk-or-v1-mock-management-key";
/// A working management key of another account: OpenRouter accepts it,
/// and it sees none of this account's keys ("API key not found").
pub const OTHER_MGMT_KEY: &str = "sk-or-v1-mock-other-account-key";
/// The model it serves.
pub const MODEL: &str = "test/model";
/// Its prices: $10 per million input tokens, $100 per million output.
pub const PROMPT_USD_PER_TOKEN: &str = "0.00001";
/// Output price per token.
pub const COMPLETION_USD_PER_TOKEN: &str = "0.0001";

/// One minted key.
#[derive(Debug, Clone)]
pub struct MockKey {
    /// Its hash.
    pub hash: String,
    /// Its name.
    pub name: String,
    /// The secret.
    pub key: String,
    /// Limit, USD.
    pub limit: f64,
    /// `expires_at` as sent.
    pub expires_at: Option<String>,
    /// Deleted.
    pub deleted: bool,
    /// Disabled (`PATCH disabled: true`).
    pub disabled: bool,
    /// Billed, USD.
    pub usage: f64,
    /// Spent but not booked yet ([`MockState::hold_usage`]), USD.
    pub unbooked: f64,
    /// Booked under BYOK (the provider's charges on the account's own
    /// provider key), USD.
    pub byok_usage: f64,
    /// Minted with `include_byok_in_limit: true` (BYOK spend counts
    /// against `limit`). A key added with [`MockState::insert`] has it.
    pub include_byok_in_limit: bool,
}

/// The mock's state.
#[derive(Debug, Default)]
pub struct MockState {
    /// Keys by hash (deleted ones kept, marked).
    pub keys: Mutex<BTreeMap<String, MockKey>>,
    /// Output tokens a completion writes before `max_tokens` cuts it.
    pub tokens: Mutex<u64>,
    /// Completions served.
    pub completions: Mutex<u64>,
    /// `max_tokens` of every completion request.
    pub max_tokens: Mutex<Vec<Option<u64>>>,
    /// Hold each completion's cost back from the key's `usage` until
    /// [`MockState::book`], as OpenRouter books usage some seconds late.
    pub hold_usage: Mutex<bool>,
    /// Key reads show no usage booked: an eventually consistent read from
    /// before the booking (spike 6 saw a later read show less than an
    /// earlier one).
    pub stale_reads: Mutex<bool>,
    /// How long a completion takes before it answers (and is billed).
    pub delay: Mutex<std::time::Duration>,
    /// How long a key update (`PATCH`, a disable) takes before it is
    /// applied and answered: a slow but answering OpenRouter.
    pub update_delay: Mutex<std::time::Duration>,
    /// Hold each completion, after it is received and before it answers,
    /// until [`MockState::release_completions`]: a call kept in flight for
    /// as long as a test needs, with no fixed delay to race.
    holding: Mutex<bool>,
    released: tokio::sync::Notify,
    /// What `GET /key` answers instead of the key's record, if set: an
    /// HTTP status and a body (rate limiting, an outage).
    pub key_answer: Mutex<Option<(u16, Value)>>,
    /// What `GET /keys/{hash}` answers instead of the key, if set.
    pub read_answer: Mutex<Option<(u16, Value)>>,
    /// A key update's `limit` is answered as applied but not applied: the
    /// key keeps the limit it had (read back, it shows that one).
    pub ignore_limit_updates: Mutex<bool>,
    /// Key updates (`PATCH /keys/{hash}`) that asked for a new `limit`.
    pub limit_updates: Mutex<u64>,
    /// What a key update (`PATCH /keys/{hash}`, a disable) answers instead
    /// of applying it, if set: a disable that keeps failing.
    pub update_answer: Mutex<Option<(u16, Value)>>,
    /// The `budgets` list in the management key's `GET /key` record, if
    /// set; left out of the record otherwise.
    pub budgets: Mutex<Option<Value>>,
    /// The account's credit bought and used, USD, as `GET /credits`
    /// answers it; with none set, the mock has no such page (404).
    pub credits: Mutex<Option<(f64, f64)>>,
    /// How many times `GET /credits` was asked.
    pub credits_asked: Mutex<u64>,
    /// How long `GET /credits` takes to answer.
    pub credits_delay: Mutex<std::time::Duration>,
    /// How long `GET /key` takes to answer: a slow OpenRouter.
    pub key_delay: Mutex<std::time::Duration>,
    /// What a mint answers for `include_byok_in_limit` instead of what was
    /// asked, if set: an OpenRouter that ignored the flag.
    pub byok_flag_answer: Mutex<Option<bool>>,
    /// A last change to the `data` of a mint's answer, if set: an
    /// OpenRouter whose answer is not what was asked (another limit, no
    /// expiry, a renamed field). The key itself is kept as asked.
    pub mint_answer: Mutex<Option<fn(&mut Value)>>,
    /// What `GET /keys` answers instead of a page, if set.
    pub list_answer: Mutex<Option<(u16, Value)>>,
    /// Keys per page of the list; 0 is OpenRouter's 100.
    pub page_size: Mutex<usize>,
    /// Completions report `is_byok: true` (the account's own provider key
    /// served them; the whole charge stays in `cost`).
    pub byok: Mutex<bool>,
    /// What `GET /endpoints/zdr` answers instead of listing [`MODEL`] at
    /// its price, if set: an HTTP status and a body.
    pub zdr_answer: Mutex<Option<(u16, Value)>>,
    /// `GET /endpoints/zdr` requests received.
    pub zdr_fetches: Mutex<u64>,
    /// More models listed, beside [`MODEL`], at its price in `GET /models`
    /// and with a zero-retention endpoint of their own (tag `mock-<id>`) in
    /// `GET /endpoints/zdr`: friends' models (C16).
    pub more_models: Mutex<Vec<String>>,
    /// Models a completion refuses with 403, as OpenRouter refuses a model
    /// not offered in the caller's region.
    pub refused_models: Mutex<Vec<String>>,
    /// Every completion is answered with this HTTP status and JSON body
    /// while set, as OpenRouter refuses a key over its limit (a 403 whose
    /// `error.metadata.limit_source` names it).
    pub chat_refusal: Mutex<Option<(u16, Value)>>,
    /// The `model` of each completion asked for, in order.
    pub chat_models: Mutex<Vec<String>>,
    /// Each completion's generation record, by its ID (`gen-N`): the key's
    /// hash that made it and the record's `data`, as `GET /generation`
    /// answers it to that key.
    pub generations: Mutex<BTreeMap<String, (String, Value)>>,
    next: Mutex<u64>,
}

impl MockState {
    /// Keys not deleted.
    #[must_use]
    pub fn live(&self) -> Vec<MockKey> {
        self.keys
            .lock()
            .unwrap()
            .values()
            .filter(|k| !k.deleted)
            .cloned()
            .collect()
    }

    /// Every key ever minted.
    #[must_use]
    pub fn all(&self) -> Vec<MockKey> {
        self.keys.lock().unwrap().values().cloned().collect()
    }

    /// Hold completions in flight from now on (see
    /// [`MockState::release_completions`]). A held completion is already
    /// counted in [`MockState::max_tokens`].
    pub fn hold_completions(&self) {
        *self.holding.lock().unwrap() = true;
    }

    /// Let held completions, and later ones, answer.
    pub fn release_completions(&self) {
        *self.holding.lock().unwrap() = false;
        self.released.notify_waiters();
    }

    /// Completion requests received so far, answered or not.
    #[must_use]
    pub fn completions_received(&self) -> usize {
        self.max_tokens.lock().unwrap().len()
    }

    /// Book every held cost on its key's `usage`.
    pub fn book(&self) {
        for k in self.keys.lock().unwrap().values_mut() {
            k.usage += k.unbooked;
            k.unbooked = 0.0;
        }
    }

    /// Add a key directly (as if another app minted it).
    pub fn insert(&self, name: &str) -> String {
        self.insert_with(name, None, false)
    }

    /// Add a key with an expiry and a disabled flag.
    pub fn insert_with(&self, name: &str, expires_at: Option<&str>, disabled: bool) -> String {
        let mut n = self.next.lock().unwrap();
        *n += 1;
        let hash = format!("h{:08}", *n);
        self.keys.lock().unwrap().insert(
            hash.clone(),
            MockKey {
                hash: hash.clone(),
                name: name.into(),
                key: format!("sk-or-v1-mock-{}", *n),
                limit: 1.0,
                expires_at: expires_at.map(str::to_owned),
                deleted: false,
                disabled,
                usage: 0.0,
                unbooked: 0.0,
                byok_usage: 0.0,
                include_byok_in_limit: true,
            },
        );
        hash
    }
}

/// A running mock.
pub struct MockOpenRouter {
    /// `http://127.0.0.1:<port>/api/v1`.
    pub base_url: String,
    /// Its state.
    pub state: Arc<MockState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockOpenRouter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        axum::Json(json!({"error": {"code": status.as_u16(), "message": msg}})),
    )
        .into_response()
}

fn bearer(h: &HeaderMap) -> String {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned()
}

impl MockOpenRouter {
    /// Start on a free loopback port.
    pub async fn start() -> Self {
        let state = Arc::new(MockState {
            tokens: Mutex::new(400),
            ..MockState::default()
        });
        let app = Router::new()
            .route("/api/v1/keys", post(create).get(list))
            .route(
                "/api/v1/keys/{hash}",
                get(read).delete(delete).patch(update),
            )
            .route("/api/v1/key", get(current_key))
            .route("/api/v1/credits", get(credits))
            .route("/api/v1/models", get(models))
            .route("/api/v1/endpoints/zdr", get(zdr_endpoints))
            .route("/api/v1/chat/completions", post(chat))
            .route("/api/v1/generation", get(generation))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base_url: format!("http://{addr}/api/v1"),
            state,
            task,
        }
    }
}

/// `GET /key`: the record of the key that asks. The management key is
/// marked as one and has no limit; a minted key is an ordinary key with
/// its limit; anything else is unknown (401).
async fn current_key(State(s): State<Arc<MockState>>, h: HeaderMap) -> Response {
    let delay = *s.key_delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    if let Some((status, body)) = s.key_answer.lock().unwrap().clone() {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status, axum::Json(body)).into_response();
    }
    let record = |management: bool, limit: Option<f64>, usage: f64| {
        axum::Json(json!({"data": {
            "label": "sk-or-v1-moc...key",
            "is_management_key": management,
            "is_provisioning_key": management,
            "limit": limit,
            "limit_remaining": limit.map(|l| (l - usage).max(0.0)),
            "usage": usage,
            "is_free_tier": false,
        }}))
        .into_response()
    };
    if mgmt_ok(&h) || other_account(&h) {
        let budgets = s.budgets.lock().unwrap().clone();
        let mut data = json!({
            "label": "sk-or-v1-moc...key",
            "is_management_key": true,
            "is_provisioning_key": true,
            "limit": null,
            "limit_remaining": null,
            "usage": 0.0,
            "is_free_tier": false,
        });
        if let Some(b) = budgets {
            data["budgets"] = b;
        }
        return axum::Json(json!({ "data": data })).into_response();
    }
    let token = bearer(&h);
    let keys = s.keys.lock().unwrap();
    match keys
        .values()
        .find(|k| !k.deleted && !k.disabled && k.key == token)
    {
        Some(k) => record(false, Some(k.limit), k.usage),
        None => err(StatusCode::UNAUTHORIZED, "User not found."),
    }
}

/// `GET /credits`: the account's credit, for a management key.
async fn credits(State(s): State<Arc<MockState>>, h: HeaderMap) -> Response {
    *s.credits_asked.lock().unwrap() += 1;
    let delay = *s.credits_delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    if !mgmt_ok(&h) && !other_account(&h) {
        return err(StatusCode::UNAUTHORIZED, "bad management key");
    }
    let figures = *s.credits.lock().unwrap();
    match figures {
        Some((bought, used)) => axum::Json(json!({"data": {
            "total_credits": bought,
            "total_usage": used,
        }}))
        .into_response(),
        None => err(StatusCode::NOT_FOUND, "Not found"),
    }
}

/// The management key of another account: it sees none of the keys here.
fn other_account(h: &HeaderMap) -> bool {
    bearer(h) == OTHER_MGMT_KEY
}

fn mgmt_ok(h: &HeaderMap) -> bool {
    bearer(h) == MGMT_KEY
}

async fn create(State(s): State<Arc<MockState>>, h: HeaderMap, body: String) -> Response {
    if !mgmt_ok(&h) {
        return err(StatusCode::UNAUTHORIZED, "bad management key");
    }
    let Ok(b) = serde_json::from_str::<Value>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad body");
    };
    let name = b["name"].as_str().unwrap_or_default().to_owned();
    let expires_at = b["expires_at"].as_str().map(str::to_owned);
    if let Some(e) = &expires_at
        && (e.contains('.') || !e.ends_with('Z'))
    {
        return err(StatusCode::BAD_REQUEST, "Invalid request field: expires_at");
    }
    // Every key A mints must count BYOK spend against its limit; the mock
    // refuses one that doesn't ask, so every mint in every test checks it.
    if b["include_byok_in_limit"] != Value::Bool(true) {
        return err(
            StatusCode::BAD_REQUEST,
            "mock: a minted key must ask include_byok_in_limit: true",
        );
    }
    let byok_flag = s.byok_flag_answer.lock().unwrap().unwrap_or(true);
    let hash = s.insert(&name);
    let mut keys = s.keys.lock().unwrap();
    let k = keys.get_mut(&hash).unwrap();
    k.limit = b["limit"].as_f64().unwrap_or(0.0);
    k.expires_at = expires_at;
    k.include_byok_in_limit = byok_flag;
    // An expiry with milliseconds and `Z`: the form OpenRouter answers
    // with (confirmed live 2026-11-20: an expiry asked without
    // milliseconds came back with `.000Z`). A test can answer another
    // RFC 3339 form through `mint_answer`.
    let expires = k.expires_at.as_ref().map(|e| e.replace('Z', ".000Z"));
    let mut data = json!({
        "hash": hash,
        "name": name,
        "limit": k.limit,
        "disabled": false,
        "expires_at": expires,
        "include_byok_in_limit": byok_flag,
    });
    if let Some(change) = *s.mint_answer.lock().unwrap() {
        change(&mut data);
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({"key": k.key, "data": data})),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
struct ListQ {
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    include_disabled: Option<String>,
    #[serde(default)]
    include_expired: Option<String>,
}

async fn list(State(s): State<Arc<MockState>>, h: HeaderMap, Query(q): Query<ListQ>) -> Response {
    if let Some((status, body)) = s.list_answer.lock().unwrap().clone() {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status, axum::Json(body)).into_response();
    }
    if other_account(&h) {
        return axum::Json(json!({"data": []})).into_response();
    }
    if !mgmt_ok(&h) {
        return err(StatusCode::UNAUTHORIZED, "bad management key");
    }
    // The real API hides disabled and expired keys unless asked.
    let disabled = q.include_disabled.as_deref() == Some("true");
    let expired = q.include_expired.as_deref() == Some("true");
    let now = Timestamp::now().to_string();
    let page: Vec<Value> = s
        .live()
        .into_iter()
        .filter(|k| disabled || !k.disabled)
        .filter(|k| expired || k.expires_at.as_deref().is_none_or(|e| e > now.as_str()))
        .skip(q.offset)
        .take(match *s.page_size.lock().unwrap() {
            0 => 100,
            n => n,
        })
        .map(|k| json!({"hash": k.hash, "name": k.name, "limit": k.limit, "usage": k.usage}))
        .collect();
    axum::Json(json!({"data": page})).into_response()
}

async fn read(State(s): State<Arc<MockState>>, h: HeaderMap, Path(hash): Path<String>) -> Response {
    if let Some((status, body)) = s.read_answer.lock().unwrap().clone() {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status, axum::Json(body)).into_response();
    }
    if other_account(&h) {
        return err(StatusCode::NOT_FOUND, "API key not found");
    }
    if !mgmt_ok(&h) {
        return err(StatusCode::UNAUTHORIZED, "bad management key");
    }
    let stale = *s.stale_reads.lock().unwrap();
    match s.keys.lock().unwrap().get(&hash).filter(|k| !k.deleted) {
        Some(k) => {
            let (usage, byok_usage) = if stale {
                (0.0, 0.0)
            } else {
                (k.usage, k.byok_usage)
            };
            axum::Json(json!({"data": {"hash": k.hash, "name": k.name, "limit": k.limit, "usage": usage, "byok_usage": byok_usage, "disabled": k.disabled}}))
                .into_response()
        }
        None => err(StatusCode::NOT_FOUND, "API key not found"),
    }
}

async fn delete(
    State(s): State<Arc<MockState>>,
    h: HeaderMap,
    Path(hash): Path<String>,
) -> Response {
    if other_account(&h) {
        return err(StatusCode::NOT_FOUND, "API key not found");
    }
    if !mgmt_ok(&h) {
        return err(StatusCode::UNAUTHORIZED, "bad management key");
    }
    match s.keys.lock().unwrap().get_mut(&hash).filter(|k| !k.deleted) {
        Some(k) => {
            k.deleted = true;
            axum::Json(json!({"deleted": true})).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "API key not found"),
    }
}

async fn update(
    State(s): State<Arc<MockState>>,
    h: HeaderMap,
    Path(hash): Path<String>,
    body: String,
) -> Response {
    if other_account(&h) {
        return err(StatusCode::NOT_FOUND, "API key not found");
    }
    if !mgmt_ok(&h) {
        return err(StatusCode::UNAUTHORIZED, "bad management key");
    }
    let Ok(b) = serde_json::from_str::<Value>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad body");
    };
    let delay = *s.update_delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    if let Some((status, body)) = s.update_answer.lock().unwrap().clone() {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status, axum::Json(body)).into_response();
    }
    match s.keys.lock().unwrap().get_mut(&hash).filter(|k| !k.deleted) {
        Some(k) => {
            if let Some(d) = b["disabled"].as_bool() {
                k.disabled = d;
            }
            if let Some(l) = b["limit"].as_f64() {
                *s.limit_updates.lock().unwrap() += 1;
                if !*s.ignore_limit_updates.lock().unwrap() {
                    k.limit = l;
                }
            }
            axum::Json(json!({"data": {"hash": k.hash, "name": k.name, "limit": k.limit, "disabled": k.disabled}}))
                .into_response()
        }
        None => err(StatusCode::NOT_FOUND, "API key not found"),
    }
}

async fn models(State(s): State<Arc<MockState>>) -> Response {
    let ids: Vec<String> = std::iter::once(MODEL.to_owned())
        .chain(s.more_models.lock().unwrap().iter().cloned())
        .collect();
    let data: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({"id": id, "pricing": {
            "prompt": PROMPT_USD_PER_TOKEN, "completion": COMPLETION_USD_PER_TOKEN, "request": "0"}})
        })
        .collect();
    axum::Json(json!({ "data": data })).into_response()
}

async fn zdr_endpoints(State(s): State<Arc<MockState>>) -> Response {
    *s.zdr_fetches.lock().unwrap() += 1;
    if let Some((status, body)) = s.zdr_answer.lock().unwrap().clone() {
        return (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            axum::Json(body),
        )
            .into_response();
    }
    let mut data = vec![
        json!({"model_id": MODEL, "provider_name": "Mock", "tag": "mock",
        "pricing": {"prompt": PROMPT_USD_PER_TOKEN, "completion": COMPLETION_USD_PER_TOKEN},
        "safety_retention": false}),
    ];
    for id in s.more_models.lock().unwrap().iter() {
        data.push(
            json!({"model_id": id, "provider_name": "Mock", "tag": format!("mock-{id}"),
            "status": 0, "supported_parameters": ["tools", "tool_choice"],
            "pricing": {"prompt": PROMPT_USD_PER_TOKEN, "completion": COMPLETION_USD_PER_TOKEN},
            "safety_retention": false}),
        );
    }
    axum::Json(json!({ "data": data })).into_response()
}

async fn chat(State(s): State<Arc<MockState>>, h: HeaderMap, body: String) -> Response {
    let key = bearer(&h);
    let now = Timestamp::now().to_string();
    let found = {
        let keys = s.keys.lock().unwrap();
        keys.values().find(|k| k.key == key).cloned()
    };
    let Some(k) = found.filter(|k| !k.deleted && !k.disabled) else {
        return err(StatusCode::UNAUTHORIZED, "User not found.");
    };
    if k.expires_at.as_deref().is_some_and(|e| e <= now.as_str()) {
        return err(StatusCode::UNAUTHORIZED, "API key expired.");
    }
    let Ok(b) = serde_json::from_str::<Value>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad body");
    };
    let model = b["model"].as_str().unwrap_or_default().to_owned();
    s.chat_models.lock().unwrap().push(model.clone());
    let refusal = s.chat_refusal.lock().unwrap().clone();
    if let Some((status, body)) = refusal {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
        return (status, axum::Json(body)).into_response();
    }
    if s.refused_models.lock().unwrap().contains(&model) {
        return err(
            StatusCode::FORBIDDEN,
            "This model is not available in your region.",
        );
    }
    let max = b["max_tokens"]
        .as_u64()
        .or(b["max_completion_tokens"].as_u64());
    s.max_tokens.lock().unwrap().push(max);
    let delay = *s.delay.lock().unwrap();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    loop {
        // Made before the check, so a release in between is not lost.
        let released = s.released.notified();
        if !*s.holding.lock().unwrap() {
            break;
        }
        released.await;
    }
    let want = *s.tokens.lock().unwrap();
    let out = max.map_or(want, |m| want.min(m));
    let input = (body.len() / 4) as u64;
    #[allow(clippy::cast_precision_loss)]
    let cost = input as f64 * 0.000_01 + out as f64 * 0.000_1;
    {
        let mut keys = s.keys.lock().unwrap();
        let hold = *s.hold_usage.lock().unwrap();
        if let Some(k) = keys.get_mut(&k.hash) {
            if hold {
                k.unbooked += cost;
            } else {
                k.usage += cost;
            }
        }
    }
    // Counted and numbered under one lock: two completions at once get
    // two generation IDs, so neither record overwrites the other.
    let number = {
        let mut count = s.completions.lock().unwrap();
        *count += 1;
        *count
    };
    let text = "x".repeat(usize::try_from(out).unwrap_or(0).min(64));
    let mut usage = json!({"prompt_tokens": input, "completion_tokens": out, "total_tokens": input + out, "cost": cost});
    let byok = *s.byok.lock().unwrap();
    if byok {
        usage["is_byok"] = json!(true);
        usage["cost_details"] = json!({"upstream_inference_cost": 0});
    }
    let id = format!("gen-{number}");
    // Its generation record, as OpenRouter keeps one per completion: the
    // cost and whether the account's own provider key served it.
    let mut record = json!({
        "id": id, "model": model, "total_cost": cost, "is_byok": byok,
        "tokens_prompt": input, "tokens_completion": out,
    });
    if byok {
        record["upstream_inference_cost"] = json!(0);
    }
    s.generations
        .lock()
        .unwrap()
        .insert(id.clone(), (k.hash.clone(), record));
    axum::Json(json!({
        "id": id,
        "object": "chat.completion",
        "model": MODEL,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": usage
    }))
    .into_response()
}

#[derive(serde::Deserialize)]
struct GenerationQ {
    id: String,
}

/// `GET /generation?id=`: a completion's record, `{"data": {...}}`, to the
/// key that made it; 404 for an ID it does not know or another key's.
async fn generation(
    State(s): State<Arc<MockState>>,
    h: HeaderMap,
    Query(q): Query<GenerationQ>,
) -> Response {
    let key = bearer(&h);
    let hash = {
        let keys = s.keys.lock().unwrap();
        keys.values()
            .find(|k| k.key == key && !k.deleted)
            .map(|k| k.hash.clone())
    };
    let Some(hash) = hash else {
        return err(StatusCode::UNAUTHORIZED, "User not found.");
    };
    match s.generations.lock().unwrap().get(&q.id) {
        Some((by, data)) if *by == hash => axum::Json(json!({ "data": data })).into_response(),
        _ => err(StatusCode::NOT_FOUND, "Generation not found"),
    }
}
