//! The loopback HTTP server the agent talks to, and the upstream exchange.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use http_body_util::{BodyExt as _, Limited};
use hyper::body::Incoming;
use serde_json::{Map, Value};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::privacy::{ByokSource, byok_in};
use crate::reason::{CAP_ERROR_TYPE, Reason, error_body};
use crate::routing::CancelRouting;
use crate::secret::Secret;
use crate::session::{
    Admission, ByokCheckGuard, Charge, EndCause, KeyUse, Payer, PendingGuard, Refusal, SessionInner,
};
use crate::upstream::{
    UpstreamErrorClass, UpstreamVerdict, map_upstream_error, post_json, starter_key_failure,
};
use crate::{Bearer, ProfileHit, ProxyInner};

/// Largest request body the agent may send.
const MAX_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// Largest readiness probe: the most read with a profile token while no
/// session runs (only the probe can be answered then), and the most a
/// probe may be at all, so a metered Mode 1 probe sent to B's model is
/// small even while a session runs. A real Hermes probe carries the
/// system prompt and tool schemas.
const MAX_PROBE_BYTES: usize = 1024 * 1024;
/// A per-requester copy's probe body (any profile but the legacy one): a
/// probe is one short turn, and a copy's is read with no session to bound
/// it, so the cap is small.
const MAX_COPY_PROBE_BYTES: usize = 64 * 1024;

/// The largest probe body `profile`'s token may send.
fn probe_cap(profile: &crate::ProfileId) -> usize {
    if profile.as_str() == crate::ProfileId::DEFAULT {
        MAX_PROBE_BYTES
    } else {
        MAX_COPY_PROBE_BYTES
    }
}
/// Largest non-streaming response body read from upstream.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Largest upstream error body read.
const MAX_ERROR_BYTES: usize = 1024 * 1024;
/// Longest SSE line scanned for `usage`; longer lines are forwarded but not
/// parsed.
const MAX_SSE_LINE: usize = 4 * 1024 * 1024;
/// How long the agent has to send its request body.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Timeout of one `GET /generation` call.
pub(crate) const GENERATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn router(proxy: Arc<ProxyInner>) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(chat_completions))
        .route("/chat/completions", post(chat_completions))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(proxy)
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn not_found() -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        &error_body(
            "Batonly: this proxy serves only POST /v1/chat/completions",
            "batonly_proxy",
            "unsupported_endpoint",
        ),
    )
}

fn bad_request(message: &str, code: &str) -> Response {
    json_response(
        StatusCode::BAD_REQUEST,
        &error_body(&format!("Batonly: {message}"), "batonly_proxy", code),
    )
}

fn unauthorized() -> Response {
    json_response(
        StatusCode::UNAUTHORIZED,
        &error_body(
            "Batonly: missing or wrong per-task proxy secret",
            "batonly_auth",
            "proxy_unauthorized",
        ),
    )
}

/// The spec's refusal: HTTP 403 with an OpenAI-shaped body, so agents do
/// not retry.
fn refusal(session: &SessionInner, reason: Reason) -> Response {
    json_response(session.refusal_status, &refusal_body(session, reason))
}

fn refusal_body(session: &SessionInner, reason: Reason) -> Value {
    error_body(&session.message(reason), CAP_ERROR_TYPE, reason.code())
}

/// [`Refusal::OverCap`]: 413, and the task's session goes on.
fn over_cap() -> Response {
    json_response(
        StatusCode::PAYLOAD_TOO_LARGE,
        &error_body(
            "Batonly: this request alone does not fit in what is left of the task's spend cap; send a smaller one",
            "batonly_proxy",
            "request_over_cap",
        ),
    )
}

fn ended(session: &SessionInner, reason: Option<Reason>) -> Response {
    match reason {
        Some(r) => refusal(session, r),
        None => task_ended_as(session.refusal_status),
    }
}

/// The refusal of a request whose session ended, with `status` (a profile
/// token's or session's [`crate::IdleRefusal`]: 403, or 400 for an
/// OpenClaw copy); the body is the cap or key reason, else `task_ended`.
fn ended_with_as(ended: Option<crate::EndedWith>, status: StatusCode) -> Response {
    match ended {
        Some(e) => json_response(
            status,
            &error_body(&e.message, CAP_ERROR_TYPE, e.reason.code()),
        ),
        None => task_ended_as(status),
    }
}

/// A request with profile `p`'s token that no session of it may serve.
fn idle_refused(proxy: &ProxyInner, p: &ProfileHit) -> Response {
    ended_with_as(proxy.idle_profile_request(&p.id), p.idle_refusal.status())
}

fn task_ended_as(status: StatusCode) -> Response {
    json_response(
        status,
        &error_body("Batonly: this task has ended", "batonly_task", "task_ended"),
    )
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// Checks on the agent's request that do not depend on the session.
struct Parsed {
    req: Map<String, Value>,
    model: String,
    stream: bool,
}

/// Request fields the proxy reads, rewrites or refuses. A field whose name
/// differs from one of these only in case is refused, so it can't reach
/// upstream beside the one the proxy checked.
const GUARDED_FIELDS: [&str; 18] = [
    "model",
    "models",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "modalities",
    "prediction",
    "provider",
    "usage",
    "reasoning",
    "reasoning_effort",
    "plugins",
    "preset",
    "web_search_options",
    "tools",
    "functions",
];

fn unsupported<T>(m: &str) -> Result<T, (String, &'static str)> {
    Err((
        format!("{m} is not supported through the Batonly proxy"),
        "unsupported_parameter",
    ))
}

/// A non-empty `plugins` (OpenRouter's web search and other plugins), or
/// one in another shape.
fn asks_plugins(req: &Map<String, Value>) -> bool {
    match req.get("plugins") {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    }
}

/// Any `web_search_options` (OpenRouter's web search).
fn asks_web_search(req: &Map<String, Value>) -> bool {
    req.get("web_search_options").is_some_and(|v| !v.is_null())
}

/// A model with OpenRouter's `:online` suffix (web search on every call),
/// in any case.
fn is_online(model: &str) -> bool {
    model.to_ascii_lowercase().ends_with(":online")
}

/// #524: OpenRouter's zero-data-retention routing covers model endpoints
/// only, not its plugins, server tools (web search and others) or presets,
/// which may be run by third parties with their own retention; a preset
/// can also carry provider routing and tools of its own. Refused: a
/// non-empty `plugins`, any `web_search_options` or `preset`, a `model`
/// naming a preset (`@preset/…`) or the `:online` web-search shortcut, and
/// any `tools[]` entry that is not a plain `function` tool (such as
/// `openrouter:web_search`). OpenClaw and Hermes send only function tools.
fn refuse_unprotected(req: &Map<String, Value>, model: &str) -> Result<(), (String, &'static str)> {
    if asks_plugins(req) {
        return unsupported(
            "`plugins` (OpenRouter plugins run outside zero-data-retention routing)",
        );
    }
    if asks_web_search(req) {
        return unsupported(
            "`web_search_options` (web search runs outside zero-data-retention routing)",
        );
    }
    if req.get("preset").is_some_and(|v| !v.is_null()) || model.contains('@') {
        return unsupported("an OpenRouter preset (`preset`, or `@preset/…` in `model`)");
    }
    if is_online(model) {
        return unsupported("the `:online` model suffix (web search)");
    }
    match req.get("tools") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(tools)) => {
            if tools
                .iter()
                .all(|t| t.get("type").and_then(Value::as_str) == Some("function"))
            {
                Ok(())
            } else {
                unsupported(
                    "a `tools` entry other than `{\"type\": \"function\"}` (OpenRouter server tools run outside zero-data-retention routing)",
                )
            }
        }
        Some(_) => Err(("`tools` must be an array".to_owned(), "invalid_request")),
    }
}

/// The agent's request body as a JSON object.
fn decode(body: &[u8]) -> Result<Map<String, Value>, (String, &'static str)> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(req)) => Ok(req),
        _ => Err((
            "the body must be a JSON object".to_owned(),
            "invalid_request",
        )),
    }
}

/// A top-level key that an upstream could read as a field the proxy
/// checked: one differing from a [`GUARDED_FIELDS`] name only in ASCII
/// case, or any non-ASCII key (no OpenAI field has one, and a decoder that
/// folds Unicode case, as Go's does, reads `toolſ` as `tools`, or the
/// Kelvin sign `\u{212a}` as the `k` of `max_tokens`). Refused in both
/// modes, after the shared agent's tools refusal.
fn refuse_lookalike_keys(req: &Map<String, Value>) -> Result<(), (String, &'static str)> {
    if let Some(k) = req.keys().find(|k| !k.is_ascii()) {
        return unsupported(&format!(
            "`{}` (field names must be ASCII)",
            k.escape_default()
        ));
    }
    if let Some((k, g)) = req.keys().find_map(|k| {
        GUARDED_FIELDS
            .iter()
            .find(|g| **g != k.as_str() && g.eq_ignore_ascii_case(k))
            .map(|g| (k, g))
    }) {
        return unsupported(&format!(
            "`{k}` (field names are case-sensitive; did you mean `{g}`?)"
        ));
    }
    Ok(())
}

fn parse(req: Map<String, Value>) -> Result<Parsed, (String, &'static str)> {
    let invalid = |m: &str| Err((m.to_owned(), "invalid_request"));
    refuse_lookalike_keys(&req)?;
    let Some(model) = req.get("model").and_then(Value::as_str).map(str::to_owned) else {
        return invalid("`model` is required");
    };
    refuse_unprotected(&req, &model)?;
    let stream = match req.get("stream") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return invalid("`stream` must be a boolean"),
    };
    for field in ["max_tokens", "max_completion_tokens", "n"] {
        match req.get(field) {
            None | Some(Value::Null) => {}
            Some(v) if v.as_u64().is_some_and(|n| n >= 1) => {}
            Some(_) => return invalid(&format!("`{field}` must be a positive integer")),
        }
    }
    // A fallback list could route to a model priced above the one we
    // clamped for.
    if req.get("models").is_some_and(|m| !m.is_null()) {
        return Err((
            "`models` (fallback routing) is not supported through the Batonly proxy".to_owned(),
            "unsupported_parameter",
        ));
    }
    // Image or audio output and predicted outputs are priced outside the
    // token prices the clamp uses.
    let text_only = match req.get("modalities") {
        None | Some(Value::Null) => true,
        Some(Value::Array(m)) => m.iter().all(|v| v.as_str() == Some("text")),
        Some(_) => false,
    };
    if !text_only {
        return Err((
            "only text output (`modalities: [\"text\"]`) is supported through the Batonly proxy"
                .to_owned(),
            "unsupported_parameter",
        ));
    }
    if req.get("prediction").is_some_and(|p| !p.is_null()) {
        return Err((
            "`prediction` is not supported through the Batonly proxy".to_owned(),
            "unsupported_parameter",
        ));
    }
    Ok(Parsed { req, model, stream })
}

/// Unmetered Mode 1: forward one profile-token request to the upstream
/// with B's key ([`crate::Passthrough`]), streaming the answer back as it
/// comes. The profile is checked again once the body is in: a disable
/// that came while it was arriving sends nothing upstream.
async fn pass_through(proxy: &ProxyInner, profile: &ProfileHit, body: Body) -> Response {
    let body = match request_body(body, MAX_REQUEST_BYTES).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let req = match decode(&body) {
        Ok(req) => req,
        Err((message, code)) => return bad_request(&message, code),
    };
    if !proxy.profile_enabled(&profile.id) {
        return idle_refused(proxy, profile);
    }
    forward_unmetered(proxy, &profile.tools, req).await
}

/// Forward `req` to B's endpoint with B's key, unmetered, after the
/// shared agent's tools refusal and the look-alike and fallback checks:
/// unmetered Mode 1, and a metered Mode 1 proxy's readiness probe.
/// `tools`: what the profile may offer ([`crate::ProfileSpec::refuse_tools`]
/// and [`crate::ProfileSpec::allowed_tools`]).
async fn forward_unmetered(
    proxy: &ProxyInner,
    tools: &ToolRule,
    req: Map<String, Value>,
) -> Response {
    if let Some(refused) = unmetered_refusal(tools, &req) {
        return refused;
    }
    let stream = req.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let key = proxy.passthrough.as_ref().and_then(|p| p.key.as_ref());
    // The map that was checked goes upstream, never the raw bytes: with a
    // key given twice the parser kept the last, and an upstream that keeps
    // the first would see one the checks never did.
    let out = Bytes::from(serde_json::to_vec(&Value::Object(req)).expect("JSON serialises"));
    let Ok(request) = crate::upstream::post_passthrough(&proxy.chat_url, key, out, stream) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &error_body("Batonly: proxy fault", "batonly_proxy", "proxy_internal"),
        );
    };
    match proxy.client.request(request).await {
        Ok(resp) => {
            let (parts, incoming) = resp.into_parts();
            let mut out = Response::new(Body::new(incoming));
            *out.status_mut() = parts.status;
            if let Some(ct) = parts.headers.get(header::CONTENT_TYPE) {
                out.headers_mut().insert(header::CONTENT_TYPE, ct.clone());
            }
            out
        }
        Err(e) => {
            tracing::warn!(error = %e, "Mode 1 model endpoint unreachable");
            json_response(
                StatusCode::BAD_GATEWAY,
                &error_body(
                    "Batonly: the model endpoint could not be reached",
                    "batonly_proxy",
                    "upstream_unreachable",
                ),
            )
        }
    }
}

/// [`forward_unmetered`]'s own refusals, made here with nothing sent:
/// tools offered to a profile allowed none, then (the same 403-then-400
/// order as Mode 2) a case variant or look-alike of a checked field, so it
/// can't reach upstream beside it, and a fallback list, which could name a
/// model (an `:online` one, say) the checks never saw.
fn unmetered_refusal(tools: &ToolRule, req: &Map<String, Value>) -> Option<Response> {
    if tools.refuses(req) {
        return Some(refuse_tools());
    }
    if let Err((message, code)) = refuse_lookalike_keys(req) {
        return Some(bad_request(&message, code));
    }
    if req.get("models").is_some_and(|m| !m.is_null()) {
        return Some(bad_request(
            "`models` (fallback routing) is not supported through the Batonly proxy",
            "unsupported_parameter",
        ));
    }
    None
}

/// The refusal code for a shared-agent request that offers tools.
pub const SHARED_AGENT_TOOLS: &str = "shared_agent_tools";

/// Whether a chat request offers the model tools or anything that acts like
/// one: a non-empty `tools`, `functions` (legacy) or `plugins` (OpenRouter's
/// web search and other plugins) array, or either in another shape; any
/// `web_search_options`; a model with OpenRouter's `:online` suffix (web
/// search on every call); or an OpenRouter preset (a `preset` field, or a
/// model starting with `@` or naming `@preset`), which can carry tools,
/// plugins and routing of its own.
fn offers_tools(req: &Map<String, Value>) -> bool {
    let listed = ["tools", "functions"].iter().any(|k| match req.get(*k) {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    });
    let preset_model = |m: &str| m.starts_with('@') || m.to_ascii_lowercase().contains("@preset");
    listed
        || asks_plugins(req)
        || asks_web_search(req)
        || req.get("preset").is_some_and(|v| !v.is_null())
        || req
            .get("model")
            .and_then(Value::as_str)
            .is_some_and(|m| is_online(m) || preset_model(m))
}

/// What a profile's requests may offer the model (#438; C62): nothing at
/// all when it refuses tools, but function tools named on `allowed` (the
/// lookup tool's exact name, when the agent's lookups are on); anything
/// else that acts like a tool stays refused. A profile that does not
/// refuse tools may offer any.
#[derive(Debug, Clone, Default)]
pub(crate) struct ToolRule {
    pub(crate) refuse: bool,
    pub(crate) allowed: std::sync::Arc<[String]>,
}

impl ToolRule {
    /// Whether `req` is refused under this rule.
    pub(crate) fn refuses(&self, req: &Map<String, Value>) -> bool {
        self.refuse && offers_tools_beyond(req, &self.allowed)
    }
}

/// [`offers_tools`], but a `tools` array whose every entry is a function
/// tool named on `allowed` (`{"type": "function", "function": {"name": ...}}`)
/// does not count. Any other entry, a `functions` array, plugins, web
/// search options, an `:online` model or a preset still do.
fn offers_tools_beyond(req: &Map<String, Value>, allowed: &[String]) -> bool {
    // Exactly the shape OpenAI-style function tools have, and no other key
    // (a look-alike `Type` beside `type` would read differently upstream).
    let only_keys = |v: &Value, keys: &[&str]| {
        v.as_object()
            .is_some_and(|o| o.keys().all(|k| keys.contains(&k.as_str())))
    };
    let allowed_entry = |t: &Value| {
        only_keys(t, &["type", "function"])
            && t.get("type").and_then(Value::as_str) == Some("function")
            && t.get("function")
                .is_some_and(|f| only_keys(f, &["name", "description", "parameters", "strict"]))
            && t.pointer("/function/name")
                .and_then(Value::as_str)
                .is_some_and(|n| allowed.iter().any(|a| a == n))
    };
    let only_allowed = !allowed.is_empty()
        && matches!(req.get("tools"), Some(Value::Array(a)) if a.iter().all(allowed_entry));
    if !only_allowed {
        return offers_tools(req);
    }
    let mut rest = req.clone();
    rest.remove("tools");
    offers_tools(&rest)
}

/// [`parse`], and whether the request is one of a profile allowed no
/// tools (#438; `no_tools`, [`crate::ProfileSpec::refuse_tools`]) that
/// offers some ([`offers_tools`]). Such a profile gets [`refuse_tools`]
/// before the checks every request gets (#524's among them), so its
/// gateway sees the same 403 in every mode (#438).
fn parse_checking_tools(
    tools: &ToolRule,
    body: &[u8],
) -> (Result<Parsed, (String, &'static str)>, bool) {
    let decoded = decode(body);
    let shared_tools = decoded.as_ref().is_ok_and(|r| tools.refuses(r));
    (decoded.and_then(parse), shared_tools)
}

/// A shared agent allowed no tools is never offered one (#438): a
/// profile-token request that offers tools is refused 403 like a cap, so
/// the agent fails the turn instead of retrying.
fn refuse_tools() -> Response {
    tracing::warn!("refused a shared-agent model request that offers tools");
    json_response(
        StatusCode::FORBIDDEN,
        &error_body(
            "Batonly: the shared agent may not be offered tools; its gateway is not locked down",
            "batonly_proxy",
            SHARED_AGENT_TOOLS,
        ),
    )
}

/// The agent's request body, within the size and time limits.
#[allow(clippy::result_large_err)] // the error is the reply, built once per request
async fn request_body(body: Body, limit: usize) -> Result<Bytes, Response> {
    match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(b)) => Ok(b),
        Ok(Err(_)) => Err(json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &error_body(
                "Batonly: the request body is too large or was cut off",
                "batonly_proxy",
                "invalid_request",
            ),
        )),
        Err(_) => Err(json_response(
            StatusCode::REQUEST_TIMEOUT,
            &error_body(
                "Batonly: the request body did not arrive in time",
                "batonly_proxy",
                "invalid_request",
            ),
        )),
    }
}

/// A request with no session to charge and no possible probe. After the
/// session closed, a cap or key reason it ended with is still the answer
/// (an agent's next call may land on either side of the close); a profile
/// token gets its profile's last reason, else `task_ended`; anything else
/// 401.
fn no_session(proxy: &ProxyInner, token: Option<&str>, profile: Option<&ProfileHit>) -> Response {
    if let Some(t) = token
        && let Some((ended, status)) = proxy.ended_secret(t)
    {
        return ended_with_as(ended, status);
    }
    if let Some(p) = profile {
        return idle_refused(proxy, p);
    }
    tracing::debug!("refused a request without the per-task secret");
    unauthorized()
}

/// The tool rule of the profile a request's token named, if any; a
/// request with no profile token may offer any (it has a per-task secret).
fn tool_rule_of(profile: Option<&ProfileHit>) -> ToolRule {
    profile.map(|p| p.tools.clone()).unwrap_or_default()
}

async fn chat_completions(
    State(proxy): State<Arc<ProxyInner>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Authenticate before reading the body. A profile token may carry its
    // profile's readiness probe (`ProfileSpec::probe_secret`), so its body
    // is read even when no session runs.
    let token = bearer(&headers);
    // A profile token names one profile (instances.md § 5.3) and spends
    // only on that profile's session, and only while it is enabled; a
    // per-task secret names its own session.
    let (session, profile) = match token.and_then(|t| proxy.resolve(t)) {
        Some(Bearer::Secret(s)) => (Some(s), None),
        Some(Bearer::Profile(p)) => (p.session.clone(), Some(p)),
        None => (None, None),
    };
    let tools = tool_rule_of(profile.as_ref());
    // Unmetered Mode 1 (#438): the profile token's requests go to B's
    // endpoint as they are, after the tools refusal. Metered Mode 1 (#284)
    // goes on below, as Mode 2 does: the profile's session, or none.
    if proxy.passthrough.as_ref().is_some_and(|p| !p.metered)
        && let Some(p) = &profile
    {
        if !p.enabled {
            return idle_refused(&proxy, p);
        }
        return pass_through(&proxy, p, body).await;
    }
    // Only the profile's own probe secret makes a probe.
    let probe_possible = profile.as_ref().is_some_and(|p| p.probe_secret.is_some());
    if session.is_none() && !probe_possible {
        return no_session(&proxy, token, profile.as_ref());
    }
    // A profile token with no session it may spend on and no probe: the
    // answer it got before the probe existed, and it counts as idle
    // activity (O22).
    let idle_answer = || match &profile {
        Some(p) => idle_refused(&proxy, p),
        None => unauthorized(),
    };
    // With no session only a probe can be answered: read
    // at most 1 MiB, and answer anything bigger or slower as above.
    let probe_limit = profile
        .as_ref()
        .map_or(MAX_PROBE_BYTES, |p| probe_cap(&p.id));
    let limit = if session.is_some() {
        MAX_REQUEST_BYTES
    } else {
        probe_limit
    };
    let body = match request_body(body, limit).await {
        Ok(b) => b,
        Err(_) if session.is_none() => {
            // Distinct from a probe without the secret (both answer
            // `task_ended`), so the two are not confused.
            tracing::warn!(
                limit = probe_limit,
                "idle profile-token body over limit (or too slow); answered task_ended"
            );
            return idle_answer();
        }
        Err(r) => return r,
    };
    let (parsed, shared_tools) = parse_checking_tools(&tools, &body);
    // The connector's readiness probe is charged to no task: in Mode 2
    // answered here, never upstream (connector overhead, zero spend); in
    // Mode 1 sent to B's model at a bounded rate.
    let is_probe = matches!((&parsed, &profile), (Ok(p), Some(hit)) if hit.is_probe(&p.req));
    let parsed = match (parsed, &profile) {
        (Ok(p), Some(hit)) if is_probe => {
            return probe_answer(&proxy, hit, p, shared_tools, body.len()).await;
        }
        (other, _) => other,
    };
    let Some(session) = session else {
        return idle_answer();
    };
    if shared_tools {
        return refuse_tools();
    }
    let Parsed {
        mut req,
        model,
        stream,
    } = match parsed {
        Ok(p) => p,
        Err((message, code)) => return bad_request(&message, code),
    };
    let (model, price, session_price) = match model_and_prices(&proxy, &session, model).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let guard = match take_turn(&proxy, &session, profile.as_ref()).await {
        Ok(g) => g,
        Err(r) => return r,
    };
    let admitted = session.admit(&mut req, &model, price, session_price, body.len(), stream);
    let admission = match admitted {
        Ok(a) => a,
        Err(r) => return refused(&session, r),
    };
    let out = Bytes::from(serde_json::to_vec(&Value::Object(req)).expect("JSON serialises"));
    let (tx, rx) = oneshot::channel();
    let exchange = Exchange {
        proxy,
        session: session.clone(),
        admission,
    };
    tokio::spawn(async move {
        exchange.run(out, stream, tx).await;
        drop(guard);
    });
    match rx.await {
        Ok(reply) => reply,
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &error_body("Batonly: proxy fault", "batonly_proxy", "proxy_internal"),
        ),
    }
}

/// The model a call is admitted for, its price, and the session's price
/// (M2-06). A friend's card on the owner's key (C16): the route's first
/// model and its ceiling, whatever model the agent named (the route
/// rewrites the rest at admission). Otherwise the request's model, priced;
/// fetched before the turn is taken, so nothing awaits between
/// `take_turn`'s profile re-check and admission.
#[allow(clippy::result_large_err)] // the error is the reply, built once per request
async fn model_and_prices(
    proxy: &ProxyInner,
    session: &SessionInner,
    model: String,
) -> Result<
    (
        String,
        Option<crate::price::ModelPrice>,
        Option<crate::price::ModelPrice>,
    ),
    Response,
> {
    if let Some(route) = &session.friends {
        return Ok((
            route.models[0].clone(),
            Some(route.price),
            Some(route.price),
        ));
    }
    let price = price_for(proxy, session, &model).await?;
    let session_price = session_price(proxy, session, &model, price).await;
    Ok((model, price, session_price))
}

/// Wait for this request's turn on `session`: one request in flight per
/// task (later ones queue here), and no reconciliation pending (an earlier
/// aborted stream's true cost is still being fetched, so the clamp would
/// not see it). Then, for a profile-token request, the profile must still
/// serve this session: one disabled or removed while the request queued
/// spends nothing (instances.md § 5.3). A session's own secret is not the
/// profile's and is not checked here.
#[allow(clippy::result_large_err)] // the error is the reply, built once per request
async fn take_turn(
    proxy: &ProxyInner,
    session: &Arc<SessionInner>,
    profile: Option<&ProfileHit>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, Response> {
    let guard = tokio::select! {
        g = session.in_flight.clone().lock_owned() => g,
        () = session.cancel.cancelled() => return Err(ended(session, session.end_reason())),
    };
    tokio::select! {
        () = session.reconciled() => {}
        () = session.cancel.cancelled() => return Err(ended(session, session.end_reason())),
    }
    if let Some(p) = profile
        && !proxy.profile_serves(&p.id, session)
    {
        drop(guard);
        return Err(idle_refused(proxy, p));
    }
    Ok(guard)
}

/// The answer to a request admission refused. A cap or key reason ends
/// the session (its lock is held); [`Refusal::OverCap`] refuses only this
/// request (M2-06).
fn refused(session: &Arc<SessionInner>, r: Refusal) -> Response {
    match r {
        Refusal::Ended(r) => ended(session, r),
        Refusal::Trip(r) => {
            session.trip_holding_lock(r);
            refusal(session, r)
        }
        Refusal::OverCap => over_cap(),
    }
}

/// M2-06: the price of the model the session's profile is configured
/// with, which (not the request's) decides whether a request that does not
/// fit ends the session; `price` when the request names that model.
async fn session_price(
    proxy: &ProxyInner,
    session: &SessionInner,
    model: &str,
    price: Option<crate::price::ModelPrice>,
) -> Option<crate::price::ModelPrice> {
    match session.model.as_deref() {
        Some(m) if m == model => price,
        Some(m) => proxy.price(m).await,
        None => None,
    }
}

/// The model's price for a call of `session`'s task, or the refusal. A
/// Mode 1 task without a spend cap needs none: a model that has no price
/// (an endpoint other than OpenRouter's) is metered by what its responses
/// report.
#[allow(clippy::result_large_err)] // the error is the reply, built once per request
async fn price_for(
    proxy: &ProxyInner,
    session: &SessionInner,
    model: &str,
) -> Result<Option<crate::price::ModelPrice>, Response> {
    match proxy.price(model).await {
        Some(p) => Ok(Some(p)),
        None if session.payer == Payer::Provider && !session.spend_capped() => Ok(None),
        None => Err(bad_request(
            &format!("no price is known for model {model:?}, so its spend cannot be capped"),
            "model_price_unknown",
        )),
    }
}

/// A readiness probe over [`MAX_PROBE_BYTES`]: 413, nothing upstream.
fn probe_too_large() -> Response {
    json_response(
        StatusCode::PAYLOAD_TOO_LARGE,
        &error_body(
            "Batonly: the readiness check is too large",
            "batonly_proxy",
            "invalid_request",
        ),
    )
}

/// The friends' route a probe goes with (C16): `None` off a friends'
/// proxy; refused with [`crate::friends::FRIENDS_ROUTE_UNSET`] when none is
/// set.
#[allow(clippy::result_large_err)] // the error is the reply
fn probe_route(
    proxy: &ProxyInner,
    pass: &crate::Passthrough,
) -> Result<Option<Arc<crate::friends::FriendsRoute>>, Response> {
    if !pass.friends {
        return Ok(None);
    }
    proxy.friends_route().map(Some).ok_or_else(|| {
        bad_request(
            "Batonly: friends' cards are not served: no model passed the start check",
            crate::friends::FRIENDS_ROUTE_UNSET,
        )
    })
}

/// The connector's readiness probe, recognised by a profile's token and
/// that profile's own probe secret. Mode 2: answered here. Metered Mode 1 (#284): sent to
/// B's model as its [`crate::probe::Budget`] allows, with the secret taken
/// out and after the shared agent's tools refusal; else answered here, or
/// refused while the budget holds it back.
async fn probe_answer(
    proxy: &ProxyInner,
    profile: &ProfileHit,
    p: Parsed,
    shared_tools: bool,
    body_len: usize,
) -> Response {
    // A probe is small, even with a session running (then up to
    // `MAX_REQUEST_BYTES` was read): a bigger one is refused, sent nowhere
    // and charged to nobody.
    let cap = probe_cap(&profile.id);
    if body_len > cap {
        tracing::warn!(limit = cap, "readiness probe body over limit; refused");
        return probe_too_large();
    }
    let Some(pass) = &proxy.passthrough else {
        proxy.count_probe_answered();
        return crate::probe::reply(&p.model, p.stream);
    };
    if shared_tools {
        return refuse_tools();
    }
    // A disabled profile's token reaches nothing upstream, the probe
    // included: answered here (instances.md § 5.3), at no cost to B. Read
    // now, under the profiles lock: the profile may have been disabled
    // while the body was arriving.
    if !proxy.profile_enabled(&profile.id) {
        proxy.count_probe_answered();
        return crate::probe::reply(&p.model, p.stream);
    }
    // A probe the forwarder would refuse here is refused before it takes
    // a turn of the budget: it spends nothing and backs nothing off.
    if let Some(refused) = unmetered_refusal(&profile.tools, &p.req) {
        return refused;
    }
    // A proxy serving friends' cards (C16) sends nothing to the owner's key
    // without the route the start check set: refused before a turn.
    let friends_route = match probe_route(proxy, pass) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let turn =
        crate::session::lock(&proxy.probe_budget).take(profile.id.as_str(), crate::probe::now_ms());
    match turn {
        crate::probe::ProbeTurn::Local => {
            proxy.count_probe_answered();
            crate::probe::reply(&p.model, p.stream)
        }
        crate::probe::ProbeTurn::Deferred(wait) => {
            tracing::warn!(
                retry_in_s = wait.as_secs(),
                "Mode 1 readiness probe held back: the last one sent to the model failed or is still running"
            );
            crate::probe::deferred(wait, profile.idle_refusal.status())
        }
        crate::probe::ProbeTurn::Upstream => {
            // Settled when dropped: a probe whose agent hung up mid-call,
            // or that timed out, counts as failed, so the budget is never
            // left in flight. So does every answer but a well-formed 2xx:
            // with the model pinned, a 4xx is most likely B's own setup.
            let mut settle = ProbeSettle {
                proxy,
                profile: profile.id.as_str(),
                outcome: crate::probe::Outcome::Failed,
            };
            let mut req = p.req;
            if let Some(secret) = &profile.probe_secret {
                crate::probe::redact(&mut req, secret);
            }
            // A one-word answer: the probe's output is capped small.
            crate::probe::clamp_output(&mut req);
            // B's configured model, not one the caller chose
            // (`Passthrough::probe_model`); on a proxy serving friends'
            // cards, the route's first model and its routing (C16).
            if let Some(route) = &friends_route {
                crate::friends::route_probe(&mut req, route);
            } else if let Some(m) = &pass.probe_model {
                req.insert("model".to_owned(), Value::String(m.clone()));
            }
            // Read whole (it is small), so only a well-formed answer
            // vouches for the model, then passed on as it came; all of it
            // within the probe's timeout, so a stalled endpoint can't hold
            // the profile's removal (`Proxy::remove_profile`).
            let limit = pass.probe.upstream_timeout;
            let exchange = async {
                let resp = forward_unmetered(proxy, &profile.tools, req).await;
                let (parts, body) = resp.into_parts();
                let bytes = axum::body::to_bytes(body, crate::probe::MAX_PROBE_ANSWER_BYTES)
                    .await
                    .unwrap_or_default();
                (parts, bytes)
            };
            let Ok((parts, bytes)) = tokio::time::timeout(limit, exchange).await else {
                tracing::warn!(
                    timeout_s = limit.as_secs(),
                    "Mode 1 readiness probe: B's model did not answer in time; the next waits for a backoff"
                );
                return json_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    &error_body(
                        "Batonly: the model endpoint did not answer the readiness check in time",
                        "batonly_proxy",
                        "upstream_timeout",
                    ),
                );
            };
            let sse = parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/event-stream"));
            settle.outcome = if !parts.status.is_success() {
                crate::probe::Outcome::Failed
            } else if crate::probe::answered(&bytes, sse) {
                crate::probe::Outcome::Answered
            } else {
                crate::probe::Outcome::Malformed
            };
            if settle.outcome != crate::probe::Outcome::Answered {
                tracing::warn!(
                    status = parts.status.as_u16(),
                    "Mode 1 readiness probe: B's model did not answer it well-formed; the next waits for a backoff"
                );
            }
            Response::from_parts(parts, Body::from(bytes))
        }
    }
}

/// Settles the probe budget when a Mode 1 probe sent to the model ends.
struct ProbeSettle<'a> {
    proxy: &'a ProxyInner,
    profile: &'a str,
    outcome: crate::probe::Outcome,
}

impl Drop for ProbeSettle<'_> {
    fn drop(&mut self) {
        crate::session::lock(&self.proxy.probe_budget).settle(
            self.profile,
            crate::probe::now_ms(),
            self.outcome,
        );
    }
}

struct Exchange {
    proxy: Arc<ProxyInner>,
    session: Arc<SessionInner>,
    admission: Admission,
}

enum Read {
    Body(Bytes),
    TooLarge,
    Failed,
    Canceled,
}

async fn read_body(body: Incoming, limit: usize, cancel: &CancellationToken) -> Read {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Read::Canceled,
        r = Limited::new(body, limit).collect() => match r {
            Ok(c) => Read::Body(c.to_bytes()),
            Err(e) if e.is::<http_body_util::LengthLimitError>() => Read::TooLarge,
            Err(_) => Read::Failed,
        },
    }
}

/// Scans an SSE stream for the last `usage` object, the generation ID, how
/// many bytes of output (content, reasoning, tool arguments) arrived, and
/// the stream's own end (`data: [DONE]`).
#[derive(Default)]
struct SseUsage {
    line: Vec<u8>,
    skipping: bool,
    usage: Option<Value>,
    id: Option<String>,
    /// The provider OpenRouter names in the chunks.
    provider: Option<String>,
    /// An error event showed a BYOK attempt (#524): the providers named.
    byok_error: Option<Vec<String>>,
    output_bytes: u64,
    /// `data: [DONE]` was read: the `usage` seen is the call's last.
    finished: bool,
}

fn str_len(v: Option<&Value>) -> u64 {
    v.and_then(Value::as_str)
        .map_or(0, |s| u64::try_from(s.len()).unwrap_or(u64::MAX))
}

/// Output bytes in one chunk's `choices[].delta`.
fn delta_bytes(chunk: &Map<String, Value>) -> u64 {
    let mut n: u64 = 0;
    let Some(choices) = chunk.get("choices").and_then(Value::as_array) else {
        return 0;
    };
    for c in choices {
        let Some(d) = c.get("delta") else { continue };
        for k in ["content", "reasoning", "refusal"] {
            n = n.saturating_add(str_len(d.get(k)));
        }
        for list in ["tool_calls", "reasoning_details"] {
            for item in d.get(list).and_then(Value::as_array).into_iter().flatten() {
                n = n
                    .saturating_add(str_len(item.pointer("/function/arguments")))
                    .saturating_add(str_len(item.get("text")))
                    .saturating_add(str_len(item.get("summary")))
                    .saturating_add(str_len(item.get("data")));
            }
        }
    }
    n
}

impl SseUsage {
    fn feed(&mut self, data: &[u8]) {
        for &b in data {
            if b == b'\n' {
                if !self.skipping {
                    self.parse_line();
                }
                self.line.clear();
                self.skipping = false;
            } else if !self.skipping {
                if self.line.len() >= MAX_SSE_LINE {
                    self.skipping = true;
                    self.line.clear();
                } else {
                    self.line.push(b);
                }
            }
        }
    }

    /// The body ended: a last line with no newline after it (a final
    /// `data: [DONE]`, say) is read as a whole line.
    fn end(&mut self) {
        if !self.skipping && !self.line.is_empty() {
            self.parse_line();
        }
        self.line.clear();
        self.skipping = false;
    }

    fn parse_line(&mut self) {
        let line = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
        let Some(data) = line.strip_prefix(b"data:") else {
            return;
        };
        if data.trim_ascii() == b"[DONE]" {
            self.finished = true;
            return;
        }
        let Ok(Value::Object(chunk)) = serde_json::from_slice::<Value>(data.trim_ascii()) else {
            return;
        };
        if let Some(u) = chunk.get("usage").filter(|u| u.is_object()) {
            self.usage = Some(u.clone());
        }
        if self.id.is_none()
            && let Some(id) = chunk.get("id").and_then(Value::as_str)
        {
            self.id = Some(id.to_owned());
        }
        if self.provider.is_none()
            && let Some(p) = chunk.get("provider").and_then(Value::as_str)
        {
            self.provider = Some(p.to_owned());
        }
        if let Some(p) = chunk.get("error").and_then(error_byok) {
            self.byok_error.get_or_insert_with(Vec::new).extend(p);
        }
        self.output_bytes = self.output_bytes.saturating_add(delta_bytes(&chunk));
    }
}

impl Exchange {
    fn ended_reply(&self) -> Response {
        ended(&self.session, self.session.end_reason())
    }

    async fn run(self, body: Bytes, stream: bool, reply: oneshot::Sender<Response>) {
        let chat_url = match &self.session.base_url {
            Some(b) => format!("{b}/chat/completions"),
            None => self.proxy.chat_url.clone(),
        };
        // Mode 1 to an endpoint without a key: no `Authorization` header.
        let keyless =
            self.session.payer == Payer::Provider && self.admission.key.expose().is_empty();
        let request = if keyless {
            crate::upstream::post_passthrough(&chat_url, None, body, stream)
        } else {
            post_json(&chat_url, &self.admission.key, body, stream)
        };
        let Ok(request) = request else {
            self.session.charge(&self.admission, &Charge::default());
            let _ = reply.send(bad_request(
                "the model key is not a valid header value",
                "invalid_key",
            ));
            return;
        };
        let cancel = self.session.cancel.clone();
        let mut reply = reply;
        let sent = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            () = reply.closed() => None,
            r = self.proxy.client.request(request) => Some(r),
        };
        let Some(sent) = sent else {
            // Aborted before the response: the request may already be
            // running upstream, so charge its maximum.
            self.session
                .charge(&self.admission, &Charge::maximum(&self.admission));
            self.session.note_byok_unknown(&self.admission.model);
            let _ = reply.send(self.ended_reply());
            return;
        };
        let response = match sent {
            Ok(r) => r,
            Err(e) => {
                let never_sent = e.is_connect();
                tracing::warn!(
                    task_id = %self.session.task.task_id,
                    connect = never_sent,
                    "upstream request failed"
                );
                self.session
                    .note_upstream_failure(None, UpstreamErrorClass::Unreachable);
                let charge = if never_sent {
                    Charge::default()
                } else {
                    self.session.note_byok_unknown(&self.admission.model);
                    Charge::maximum(&self.admission)
                };
                self.session.charge(&self.admission, &charge);
                let _ = reply.send(json_response(
                    StatusCode::BAD_GATEWAY,
                    &error_body(
                        "Batonly: the model provider could not be reached",
                        "batonly_upstream",
                        "upstream_unreachable",
                    ),
                ));
                return;
            }
        };
        let status = response.status();
        let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
        if !status.is_success() {
            self.error_response(status, content_type, response.into_body(), &cancel, reply)
                .await;
            return;
        }
        // The owner's key answered a friend's card (C16 part 4): its notice
        // goes, and the card's mark.
        if self.session.payer == Payer::Provider && self.proxy.owner_key_watched() {
            self.session.note_friends_served(&self.proxy.friends_key);
        }
        let is_sse = content_type
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if is_sse {
            self.stream_response(status, content_type, response.into_body(), &cancel, reply)
                .await;
        } else {
            self.full_response(status, content_type, response.into_body(), &cancel, reply)
                .await;
        }
    }

    async fn error_response(
        &self,
        status: StatusCode,
        content_type: Option<HeaderValue>,
        body: Incoming,
        cancel: &CancellationToken,
        reply: oneshot::Sender<Response>,
    ) {
        let bytes = match read_body(body, MAX_ERROR_BYTES, cancel).await {
            Read::Body(b) => b,
            Read::Canceled => {
                self.session.charge(&self.admission, &Charge::default());
                let _ = reply.send(self.ended_reply());
                return;
            }
            Read::TooLarge | Read::Failed => Bytes::new(),
        };
        // For B's log: the status and a class, nothing of the body.
        self.session.note_upstream_failure(
            Some(status.as_u16()),
            UpstreamErrorClass::of(status, &bytes),
        );
        // Spike #6: refused requests are not charged, unless the error
        // reports a cost of its own (usage.md: metered since #524). A BYOK
        // attempt it names, in `error` or in its `usage`, is noted (#524);
        // one it does not name can't be seen.
        let parsed = serde_json::from_slice::<Value>(&bytes).ok();
        let usage = parsed
            .as_ref()
            .and_then(|v| v.get("usage"))
            .filter(|u| u.is_object());
        let usage_byok = usage
            .and_then(|u| u.get("is_byok"))
            .and_then(Value::as_bool)
            == Some(true);
        let charge = Charge::from_error_usage(usage, &self.admission);
        self.session.charge(&self.admission, &charge);
        let mut byok = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(error_byok);
        if charge.byok || usage_byok {
            byok.get_or_insert_with(Vec::new);
        }
        if let Some(providers) = byok {
            self.session
                .note_byok(&self.admission.model, ByokSource::Error, &providers);
        }
        // As for a response: a BYOK cost without the provider's charge
        // can't be metered (after the BYOK note, so a session that ends on
        // BYOK ends for that).
        if charge.byok_unmetered {
            self.session.end_for(EndCause::ByokCostMissing);
        }
        // Mode 1: B's key is not A's, so its errors are no key reasons;
        // they reach the agent as they came (a failed turn).
        let verdict = match self.session.payer {
            Payer::Requester => map_upstream_error(status, &bytes),
            Payer::Provider => {
                // A starter key refused (401, 402, or a 403 whose structured
                // fields name its limit or a budget) is B's to fix: reported
                // to the connector once; the error still reaches the agent
                // as it came. Never `map_upstream_error`: no message text
                // can mark B's key failed (G-c).
                if let Some(reason) = starter_key_failure(status, &bytes) {
                    self.session
                        .note_starter_key_failed(reason, status.as_u16());
                }
                // The owner's key on a friend's card (C16 part 4): the cause
                // OpenRouter names, for the owner's notice.
                // On every friend's card on an OpenRouter key, with or
                // without the friends' route (Tess, 16 Dec: a key set up by
                // hand got no notice).
                if self.proxy.owner_key_watched()
                    && let Some(cause) = crate::friends_key::friends_key_cause(status, &bytes)
                {
                    self.session.note_friends_key_failed(
                        cause,
                        status.as_u16(),
                        &self.proxy.friends_key,
                    );
                }
                UpstreamVerdict::PassThrough
            }
        };
        match verdict {
            UpstreamVerdict::End(reason) => {
                tracing::info!(
                    task_id = %self.session.task.task_id,
                    status = status.as_u16(),
                    reason = reason.code(),
                    "upstream refused the key"
                );
                self.session.trip_holding_lock(reason);
                let _ = reply.send(refusal(&self.session, reason));
            }
            UpstreamVerdict::PassThrough
                if self.proxy.cancel_routing == CancelRouting::Require
                    && no_allowed_providers(status, &bytes) =>
            {
                // Under `require`, OpenRouter's "no allowed providers" 404
                // is the cancelling-provider restriction. Any other 404 is
                // passed through as before.
                tracing::info!(
                    task_id = %self.session.task.task_id,
                    model = %self.admission.model,
                    "no cancelling provider serves the model (cancel_routing = require)"
                );
                let _ = reply.send(json_response(
                    StatusCode::NOT_FOUND,
                    &error_body(
                        &format!(
                            "Batonly: no provider that stops billing when a stream is cut off serves model {:?} at its listed price, and this connector requires one ([mode2] cancel_routing = \"require\"); use another model, or set cancel_routing = \"prefer\"",
                            self.admission.model
                        ),
                        "batonly_proxy",
                        "no_cancelling_provider",
                    ),
                ));
            }
            UpstreamVerdict::PassThrough => {
                let mut resp = Response::new(Body::from(bytes));
                *resp.status_mut() = status;
                if let Some(ct) = content_type {
                    resp.headers_mut().insert(header::CONTENT_TYPE, ct);
                }
                let _ = reply.send(resp);
            }
        }
    }

    async fn full_response(
        &self,
        status: StatusCode,
        content_type: Option<HeaderValue>,
        body: Incoming,
        cancel: &CancellationToken,
        mut reply: oneshot::Sender<Response>,
    ) {
        let read = tokio::select! {
            r = read_body(body, MAX_RESPONSE_BYTES, cancel) => r,
            () = reply.closed() => Read::Canceled,
        };
        let bytes = match read {
            Read::Body(b) => b,
            Read::Canceled | Read::TooLarge | Read::Failed => {
                self.session
                    .charge(&self.admission, &Charge::maximum(&self.admission));
                self.session.note_byok_unknown(&self.admission.model);
                let _ = reply.send(self.ended_reply_or_gateway());
                return;
            }
        };
        let parsed = serde_json::from_slice::<Value>(&bytes).ok();
        let field = |k: &str| parsed.as_ref().and_then(|v| v.get(k));
        let charge = Charge::from_usage(field("usage"), &self.admission);
        self.session.charge(&self.admission, &charge);
        let str_of = |k: &str| field(k).and_then(Value::as_str).map(str::to_owned);
        let byok = charge
            .byok
            .then(|| str_of("provider").into_iter().collect());
        // BYOK first: a session that ends on BYOK ends for that.
        self.after_call(byok, ByokSource::Response, str_of("id"));
        if charge.byok_unmetered {
            self.session.end_for(EndCause::ByokCostMissing);
        }
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            content_type.unwrap_or(HeaderValue::from_static("application/json")),
        );
        let _ = reply.send(resp);
    }

    /// After a call whose usage arrived (#524): note a BYOK call the
    /// response showed (`byok`: the providers named); in a session that
    /// ends on BYOK, otherwise look up its generation record, which also
    /// shows a BYOK attempt that failed before a shared endpoint answered,
    /// or end the session when there is no generation ID to look up.
    fn after_call(&self, byok: Option<Vec<String>>, source: ByokSource, id: Option<String>) {
        let model = &self.admission.model;
        if let Some(providers) = byok {
            self.session.note_byok(model, source, &providers);
            return;
        }
        if !self.session.end_on_byok() {
            return;
        }
        if self.session.byok_cancel.is_cancelled() {
            // The session already ended for BYOK: not looked up.
            self.session.note_byok_check_cancelled(model);
            return;
        }
        match id.filter(|id| valid_generation_id(id)) {
            Some(id) => {
                let guard = self.session.begin_byok_check(model);
                tokio::spawn(byok_check(
                    self.proxy.clone(),
                    guard,
                    model.clone(),
                    self.admission.key.clone(),
                    self.admission.key_use.clone(),
                    id,
                ));
            }
            None => self.session.note_byok_unknown(model),
        }
    }

    fn ended_reply_or_gateway(&self) -> Response {
        if self.session.is_ending() {
            self.ended_reply()
        } else {
            json_response(
                StatusCode::BAD_GATEWAY,
                &error_body(
                    "Batonly: the model provider's response failed",
                    "batonly_upstream",
                    "upstream_failed",
                ),
            )
        }
    }

    async fn stream_response(
        &self,
        status: StatusCode,
        content_type: Option<HeaderValue>,
        mut body: Incoming,
        cancel: &CancellationToken,
        reply: oneshot::Sender<Response>,
    ) {
        let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(32);
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut resp = Response::new(Body::from_stream(stream));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            content_type.unwrap_or(HeaderValue::from_static("text/event-stream")),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        if reply.send(resp).is_err() {
            drop(body);
            self.session
                .charge(&self.admission, &Charge::maximum(&self.admission));
            return;
        }
        let mut usage = SseUsage::default();
        let limit = self.admission.output_byte_limit();
        let mut end = StreamEnd::Done;
        loop {
            let frame = tokio::select! {
                biased;
                () = cancel.cancelled() => { end = StreamEnd::Killed; break; }
                () = tx.closed() => { end = StreamEnd::AgentGone; break; }
                f = body.frame() => f,
            };
            match frame {
                None => {
                    // Only a body that ended by itself: one cut off may
                    // stop part way through its last line.
                    usage.end();
                    break;
                }
                Some(Err(_)) => {
                    end = StreamEnd::UpstreamFailed;
                    break;
                }
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    usage.feed(&data);
                    let sent = tokio::select! {
                        biased;
                        () = cancel.cancelled() => Err(StreamEnd::Killed),
                        r = tx.send(Ok(data)) => r.map_err(|_| StreamEnd::AgentGone),
                    };
                    if let Err(e) = sent {
                        end = e;
                        break;
                    }
                    // Some models do not count reasoning against max_tokens,
                    // and some ignore it: cut the stream off well past it.
                    // A `usage` seen on the way does not switch this off
                    // (it may be an interim figure); only the stream's own
                    // end does.
                    if !usage.finished && limit.is_some_and(|l| usage.output_bytes > l) {
                        end = StreamEnd::Overrun;
                        break;
                    }
                }
            }
        }
        // Kill switch: dropping the body closes the upstream connection
        // (HTTP/1.1) or resets the stream (HTTP/2).
        drop(body);
        self.settle_stream(usage, end, &tx);
    }

    /// Charge a finished or aborted stream and tell the agent why it ended.
    fn settle_stream(
        &self,
        usage: SseUsage,
        end: StreamEnd,
        tx: &mpsc::Sender<Result<Bytes, Infallible>>,
    ) {
        if end != StreamEnd::Done {
            tracing::info!(
                task_id = %self.session.task.task_id,
                cause = ?end,
                "upstream stream aborted"
            );
        }
        // A `usage` is the call's final figure only if the stream's
        // `data: [DONE]` was read. Some providers send running figures in
        // earlier chunks, and one from a stream cut short (a cancel, a cap,
        // the agent hanging up, an upstream failure, or a body that just
        // ends with no `[DONE]`) is below what was billed (audit M2-09).
        // The other way round, a stream cut after its last `usage` and
        // before `[DONE]` is charged as one with no final usage, and
        // reconciled to its bill.
        // A BYOK attempt an error event named, or the usage's flag.
        let mut byok = usage.byok_error.clone();
        if let Some(u) = usage.usage.as_ref().filter(|_| usage.finished) {
            let charge = Charge::from_usage(Some(u), &self.admission);
            self.session.charge(&self.admission, &charge);
            if charge.byok {
                byok.get_or_insert_with(Vec::new)
                    .extend(usage.provider.clone());
            }
            // BYOK first: a session that ends on BYOK ends for that. Seen
            // only in an error event, the sighting is the error's.
            let source = if charge.byok {
                ByokSource::Response
            } else {
                ByokSource::Error
            };
            self.after_call(byok, source, usage.id);
            if charge.byok_unmetered {
                self.session.end_for(EndCause::ByokCostMissing);
            }
        } else {
            // No final usage: charge what the call could have cost (at
            // least what a running `usage` already showed), then fetch the
            // true cost if upstream named the generation.
            let seen = usage
                .usage
                .as_ref()
                .map(|u| Charge::from_usage(Some(u), &self.admission));
            let provisional = self
                .admission
                .received_bound(usage.output_bytes)
                .max(seen.as_ref().map_or(0, |c| c.cost_pico));
            self.session
                .charge(&self.admission, &Charge::computed(provisional));
            // A running `usage` that showed BYOK is a sighting in the
            // response, as a final one would be (audit M2-09 left it a
            // running figure for metering only).
            let seen_byok = seen.as_ref().is_some_and(|c| c.byok);
            if seen_byok {
                byok.get_or_insert_with(Vec::new)
                    .extend(usage.provider.clone());
            }
            let check_byok = match byok {
                Some(p) => {
                    let source = if seen_byok {
                        ByokSource::Response
                    } else {
                        ByokSource::Error
                    };
                    self.session.note_byok(&self.admission.model, source, &p);
                    false
                }
                None => true,
            };
            if seen.as_ref().is_some_and(|c| c.byok_unmetered) {
                self.session.end_for(EndCause::ByokCostMissing);
            }
            // A call with no price (Mode 1 to an endpoint other than
            // OpenRouter's) has no `GET /generation` to ask.
            if let Some(id) = usage
                .id
                .filter(|id| self.admission.priced && valid_generation_id(id))
            {
                let pending = self.session.begin_reconcile();
                tokio::spawn(reconcile(
                    self.proxy.clone(),
                    pending,
                    self.admission.model.clone(),
                    self.admission.key.clone(),
                    self.admission.key_use.clone(),
                    id,
                    provisional,
                    check_byok,
                ));
            } else if check_byok {
                self.session.note_byok_unknown(&self.admission.model);
            }
            // An agent that hangs up after the usage chunk has its answer;
            // one that hangs up before it gave up on the turn.
            if end == StreamEnd::AgentGone && seen.is_none() {
                self.session.end_for(EndCause::AgentDisconnected);
            }
        }
        if end == StreamEnd::Overrun {
            let event = format!(
                "data: {}\n\n",
                error_body(
                    "Batonly: the model wrote far past max_tokens; the stream was cut off",
                    "batonly_proxy",
                    "output_overrun",
                )
            );
            let _ = tx.try_send(Ok(Bytes::from(event)));
        } else if end == StreamEnd::Killed
            && let Some(reason) = self.session.end_reason()
        {
            let event = format!("data: {}\n\n", refusal_body(&self.session, reason));
            let _ = tx.try_send(Ok(Bytes::from(event)));
        }
    }
}

/// How a streamed response ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamEnd {
    Done,
    Killed,
    AgentGone,
    UpstreamFailed,
    Overrun,
}

/// Whether an upstream error is OpenRouter's 404 for a request whose
/// provider routing (`only`) leaves no provider: "No allowed providers are
/// available for the selected model." (seen live 2026-11-16, #226).
fn no_allowed_providers(status: StatusCode, body: &[u8]) -> bool {
    if status != StatusCode::NOT_FOUND {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    v.pointer("/error/message")
        .and_then(Value::as_str)
        .is_some_and(|m| m.to_ascii_lowercase().contains("no allowed providers"))
}

fn valid_generation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// One `GET /generation?id=` call: the record's `data`, or `None` if not
/// available yet.
async fn generation_record(
    proxy: &ProxyInner,
    base: &str,
    key: &Secret,
    id: &str,
) -> Option<Value> {
    let mut auth = HeaderValue::try_from(format!("Bearer {}", key.expose())).ok()?;
    auth.set_sensitive(true);
    let req = http::Request::get(format!("{base}/generation?id={id}"))
        .header(header::AUTHORIZATION, auth)
        .header(header::ACCEPT, "application/json")
        .body(http_body_util::Full::new(Bytes::new()))
        .ok()?;
    let fetch = async {
        let resp = proxy.client.request(req).await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = Limited::new(resp.into_body(), MAX_ERROR_BYTES)
            .collect()
            .await
            .ok()?
            .to_bytes();
        let mut v: Value = serde_json::from_slice(&body).ok()?;
        Some(v.get_mut("data")?.take()).filter(Value::is_object)
    };
    tokio::time::timeout(GENERATION_TIMEOUT, fetch)
        .await
        .ok()
        .flatten()
}

/// The charge in a `GET /generation` response's `data`: `total_cost`
/// (plus `upstream_inference_cost` for a BYOK key), and the token counts,
/// native (the provider's tokenizer) where given. Prompt and completion
/// fall back to OpenRouter's normalized `tokens_*` counts; cached and
/// reasoning tokens come only as `native_tokens_*`.
fn generation_charge(d: &Value) -> Option<Charge> {
    let pico = |k: &str| match d.get(k) {
        Some(Value::Number(n)) => crate::money::parse_pico_ceil(&n.to_string()),
        Some(Value::String(s)) => crate::money::parse_pico_ceil(s),
        _ => None,
    };
    let total = pico("total_cost")?;
    let byok = d.get("is_byok").and_then(Value::as_bool) == Some(true);
    let upstream = if byok {
        pico("upstream_inference_cost")?
    } else {
        0
    };
    let count = |k: &str| d.get(k).and_then(Value::as_u64);
    let tokens = |native: &str, plain: &str| count(native).or_else(|| count(plain)).unwrap_or(0);
    Some(Charge {
        input_tokens: tokens("native_tokens_prompt", "tokens_prompt"),
        output_tokens: tokens("native_tokens_completion", "tokens_completion"),
        cached_input_tokens: count("native_tokens_cached").unwrap_or(0),
        reasoning_tokens: count("native_tokens_reasoning").unwrap_or(0),
        byok,
        ..Charge::computed(total.saturating_add(upstream))
    })
}

/// BYOK shown by an upstream error object: on it or on its `metadata`.
fn error_byok(error: &Value) -> Option<Vec<String>> {
    let mut out: Option<Vec<String>> = None;
    for v in [Some(error), error.get("metadata")].into_iter().flatten() {
        if let Some(p) = byok_in(v) {
            out.get_or_insert_with(Vec::new).extend(p);
        }
    }
    out
}

/// Fetch an aborted stream's true cost after OpenRouter has recorded it
/// (about 15 s; it 404s at first) and put it in place of the provisional
/// charge, up or down. With `check_byok`, the record's BYOK flags are noted
/// too (#524), and in a session that ends on BYOK a record never had ends
/// it.
#[allow(clippy::too_many_arguments)] // one spawned task's inputs
async fn reconcile(
    proxy: Arc<ProxyInner>,
    pending: PendingGuard,
    model: String,
    key: Secret,
    // The key stays in use until its true cost is in (#195).
    _key_use: KeyUse,
    id: String,
    provisional: u128,
    mut check_byok: bool,
) {
    let mut had_record = false;
    for delay in &proxy.reconcile_delays {
        tokio::time::sleep(*delay).await;
        let base = proxy.base_for(pending.session()).to_owned();
        let record = generation_record(&proxy, &base, &key, &id).await;
        // Seen even when the record's cost can't be read (a BYOK record
        // without the provider's charge); once per call.
        if let Some(d) = &record {
            had_record = true;
            if check_byok && let Some(p) = byok_in(d) {
                pending
                    .session()
                    .note_byok(&model, ByokSource::Generation, &p);
                check_byok = false;
            }
        }
        if let Some(generation) = record.as_ref().and_then(generation_charge) {
            let session = pending.session();
            let total = generation.cost_pico;
            session.reconcile_charge(&model, provisional, &generation);
            tracing::debug!(
                task_id = %session.task.task_id,
                total_usd = %crate::money::format_pico(total),
                "reconciled an aborted stream"
            );
            return;
        }
    }
    tracing::warn!(
        task_id = %pending.session().task.task_id,
        "could not reconcile an aborted stream; its provisional charge stands"
    );
    if check_byok && !had_record {
        pending.session().note_byok_unknown(&model);
    }
}

/// In a session that ends on BYOK (#524): look up a call's generation
/// record once OpenRouter has it, and note BYOK on it or on any of its
/// `provider_responses[]`. A record never had, after every delay, ends
/// the session (fail closed). Once the session has ended for BYOK the
/// lookup stops (counted as unknown), so the final record does not wait
/// out its delays.
async fn byok_check(
    proxy: Arc<ProxyInner>,
    guard: ByokCheckGuard,
    model: String,
    key: Secret,
    // The key stays in use until the lookup is done (#195).
    _key_use: KeyUse,
    id: String,
) {
    let session = guard.session().clone();
    let lookup = async {
        for delay in &proxy.reconcile_delays {
            tokio::time::sleep(*delay).await;
            let base = proxy.base_for(&session).to_owned();
            if let Some(d) = generation_record(&proxy, &base, &key, &id).await {
                return Some(byok_in(&d));
            }
        }
        None
    };
    let found = tokio::select! {
        biased;
        () = session.byok_cancel.cancelled() => {
            session.note_byok_check_cancelled(&model);
            return;
        }
        found = lookup => found,
    };
    match found {
        Some(Some(p)) => session.note_byok(&model, ByokSource::Generation, &p),
        Some(None) => {}
        None => {
            tracing::warn!(
                task_id = %session.task.task_id,
                "could not fetch a call's generation record to check for BYOK"
            );
            session.note_byok_unknown(&model);
        }
    }
    drop(guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C62: a profile allowed no tools may offer the lookup tool by its
    /// exact name, and nothing else.
    #[test]
    fn a_tool_rule_lets_through_only_the_named_function_tools() {
        use serde_json::json;
        let lookup = "mcp__batonly_lookup__open_web_page";
        let rule = ToolRule {
            refuse: true,
            allowed: vec![lookup.to_owned()].into(),
        };
        let none = ToolRule {
            refuse: true,
            allowed: Vec::new().into(),
        };
        let open = ToolRule::default();
        let req = |v: serde_json::Value| v.as_object().unwrap().clone();
        let tool = |n: &str| json!({"type": "function", "function": {"name": n, "parameters": {}}});
        let only = req(json!({"model": "m", "tools": [tool(lookup)]}));
        assert!(!rule.refuses(&only));
        assert!(none.refuses(&only), "no exception without the name");
        assert!(!open.refuses(&only));
        assert!(!rule.refuses(&req(json!({"model": "m"}))));
        for (what, r) in [
            (
                "a second tool",
                json!({"tools": [tool(lookup), tool("terminal")]}),
            ),
            (
                "another name",
                json!({"tools": [tool("mcp__batonly_lookup__open_web_page2")]}),
            ),
            (
                "a name in another case",
                json!({"tools": [tool(&lookup.to_uppercase())]}),
            ),
            (
                "not a function tool",
                json!({"tools": [{"type": "web_search", "function": {"name": lookup}}]}),
            ),
            (
                "an entry without a type",
                json!({"tools": [{"function": {"name": lookup}}]}),
            ),
            (
                "a look-alike key in the entry",
                json!({"tools": [{"type": "function", "Type": "web_search", "function": {"name": lookup}}]}),
            ),
            (
                "an extra key in the function",
                json!({"tools": [{"type": "function", "function": {"name": lookup, "server": "x"}}]}),
            ),
            ("tools not a list", json!({"tools": {"0": tool(lookup)}})),
            (
                "legacy functions",
                json!({"tools": [tool(lookup)], "functions": [{"name": lookup}]}),
            ),
            (
                "plugins",
                json!({"tools": [tool(lookup)], "plugins": [{"id": "web"}]}),
            ),
            (
                "web search options",
                json!({"tools": [tool(lookup)], "web_search_options": {}}),
            ),
            (
                "an online model",
                json!({"model": "openai/gpt-4o:online", "tools": [tool(lookup)]}),
            ),
            (
                "a preset",
                json!({"model": "@preset/x", "tools": [tool(lookup)]}),
            ),
        ] {
            assert!(rule.refuses(&req(r)), "{what}");
        }
    }

    #[test]
    fn sse_usage_knows_a_stream_that_reached_its_end() {
        let mut s = SseUsage::default();
        s.feed(b"data: {\"id\":\"gen-1\",\"choices\":[{\"delta\":{\"content\":\"abc\"}}],\"usage\":{\"completion_tokens\":1}}\n\n");
        assert!(s.usage.is_some());
        assert!(!s.finished, "a usage in a chunk is not the end");
        s.feed(b"data: {\"choices\":[],\"usage\":{\"completion_tokens\":2}}\r\n\r\ndata: [DO");
        assert!(!s.finished);
        s.feed(b"NE]\n\n");
        assert!(s.finished);
        assert_eq!(s.usage.unwrap()["completion_tokens"], 2);
        assert_eq!(s.output_bytes, 3);
    }

    /// Audit M2-09: a body whose last line, `data: [DONE]`, has no newline
    /// after it still reached its end.
    #[test]
    fn sse_usage_reads_a_last_line_without_a_newline_at_the_body_end() {
        let mut s = SseUsage::default();
        s.feed(b"data: {\"choices\":[],\"usage\":{\"completion_tokens\":2}}\n\ndata: [DONE]");
        assert!(!s.finished, "a line is not read before it ends");
        s.end();
        assert!(s.finished);
        assert_eq!(s.usage.unwrap()["completion_tokens"], 2);
        // A last line that is a usage chunk is read too.
        let mut s = SseUsage::default();
        s.feed(b"data: {\"choices\":[],\"usage\":{\"completion_tokens\":5}}");
        s.end();
        assert_eq!(s.usage.unwrap()["completion_tokens"], 5);
        assert!(!s.finished);
    }

    #[test]
    fn sse_usage_survives_split_chunks() {
        let mut s = SseUsage::default();
        let text = b": OPENROUTER PROCESSING\n\ndata: {\"choices\":[]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"cost\":0.0001}}\r\n\r\ndata: [DONE]\n\n";
        for chunk in text.chunks(7) {
            s.feed(chunk);
        }
        assert_eq!(s.usage.unwrap()["prompt_tokens"], 3);
    }

    #[test]
    fn generation_tokens_prefer_native_counts() {
        let c = generation_charge(&serde_json::json!({
            "total_cost": 0.0012,
            "tokens_prompt": 10, "native_tokens_prompt": 12,
            "tokens_completion": 20,
            "native_tokens_cached": 3, "native_tokens_reasoning": 4,
        }))
        .unwrap();
        assert_eq!(
            (
                c.input_tokens,
                c.output_tokens,
                c.cached_input_tokens,
                c.reasoning_tokens
            ),
            (12, 20, 3, 4)
        );
        assert_eq!(c.cost_pico, 1_200_000_000);
        // Without native counts: prompt and completion fall back; cached and
        // reasoning have no other name and are 0.
        let c = generation_charge(&serde_json::json!({
            "total_cost": "0", "tokens_prompt": 5, "tokens_completion": 6,
        }))
        .unwrap();
        assert_eq!(
            (
                c.input_tokens,
                c.output_tokens,
                c.cached_input_tokens,
                c.reasoning_tokens
            ),
            (5, 6, 0, 0)
        );
        // BYOK adds the provider's charge, and needs it.
        let byok = serde_json::json!({"total_cost": 0.001, "is_byok": true});
        assert!(generation_charge(&byok).is_none());
        let c = generation_charge(&serde_json::json!({
            "total_cost": 0.001, "is_byok": true, "upstream_inference_cost": 0.002,
        }))
        .unwrap();
        assert_eq!(c.cost_pico, 3_000_000_000);
        assert!(c.byok);
        assert!(generation_charge(&serde_json::json!({"tokens_prompt": 1})).is_none());
    }

    #[test]
    fn only_openrouters_no_allowed_providers_404_is_recognised() {
        let live = br#"{"error":{"message":"No allowed providers are available for the selected model. Providers serving google/gemini-2.5-flash: google-ai-studio, but your request's provider.only preference permits only: openai.","code":404}}"#;
        assert!(no_allowed_providers(StatusCode::NOT_FOUND, live));
        assert!(!no_allowed_providers(StatusCode::BAD_REQUEST, live));
        let other = br#"{"error":{"message":"No endpoints found for test/model.","code":404}}"#;
        assert!(!no_allowed_providers(StatusCode::NOT_FOUND, other));
        assert!(!no_allowed_providers(StatusCode::NOT_FOUND, b"not json"));
    }

    #[test]
    fn bearer_parsing() {
        let mut h = HeaderMap::new();
        assert_eq!(bearer(&h), None);
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer(&h), Some("abc"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer  abc "),
        );
        assert_eq!(bearer(&h), Some("abc"));
        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer(&h), None);
    }
}
