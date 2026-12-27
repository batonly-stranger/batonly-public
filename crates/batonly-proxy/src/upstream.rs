//! The HTTP client to the model provider, and the mapping of its errors to
//! Batonly reasons ([usage.md § Cap
//! enforcement](../../../docs/protocol/usage.md#cap-enforcement), "Upstream
//! errors").

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::RootCertStore;

use bytes::Bytes;
use http::{HeaderValue, Request, StatusCode, Uri, header};
use http_body_util::Full;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use serde_json::Value;

use crate::ProxyError;
use crate::reason::Reason;
use crate::secret::Secret;

/// The HTTPS (or loopback HTTP) client the proxy uses upstream.
pub type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// [`HttpClient`] with its whole connect bounded ([`bounded_client`]).
pub type BoundedHttpClient = Client<ConnectBound<HttpsConnector<HttpConnector>>, Full<Bytes>>;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A connector whose whole connect (DNS lookup, TCP connect, TLS
/// handshake) must be done within a limit; past it the request fails as a
/// connect error (hyper's `is_connect`), like a refused connection.
/// `HttpConnector`'s own timeout covers the TCP connect only: hyper-util
/// resolves the name before it starts, and a stalled lookup or TLS
/// handshake would last as long as the caller waits.
#[derive(Debug, Clone)]
pub struct ConnectBound<C> {
    inner: C,
    limit: Duration,
}

impl<C> ConnectBound<C> {
    /// `inner`, its connects cut at `limit`.
    pub fn new(inner: C, limit: Duration) -> Self {
        Self { inner, limit }
    }
}

impl<C> tower_service::Service<Uri> for ConnectBound<C>
where
    C: tower_service::Service<Uri>,
    C::Response: Send + 'static,
    C::Error: Into<BoxError>,
    C::Future: Send + 'static,
{
    type Response = C::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<C::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let limit = self.limit;
        let connect = self.inner.call(uri);
        Box::pin(async move {
            match tokio::time::timeout(limit, connect).await {
                Ok(r) => r.map_err(Into::into),
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "no connection within {} s (name lookup, connect and TLS handshake)",
                        limit.as_secs_f32()
                    ),
                )
                .into()),
            }
        })
    }
}

/// The platform's root certificates, loaded once per process (loading them
/// is slow, and on macOS concurrent loads can fail).
fn native_roots() -> Result<Arc<RootCertStore>, ProxyError> {
    static ROOTS: OnceLock<Result<Arc<RootCertStore>, String>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let loaded = rustls_native_certs::load_native_certs();
            let mut store = RootCertStore::empty();
            let (added, _ignored) = store.add_parsable_certificates(loaded.certs);
            if added == 0 {
                Err(format!(
                    "no usable native root certificates ({} errors)",
                    loaded.errors.len()
                ))
            } else {
                Ok(Arc::new(store))
            }
        })
        .clone()
        .map_err(ProxyError::Tls)
}

/// Build the upstream client: rustls with the `ring` provider, HTTP/1.1 and
/// HTTP/2. With `tls` false (a plain-HTTP loopback upstream) no root
/// certificates are loaded and HTTPS cannot be used.
///
/// # Errors
///
/// [`ProxyError::Tls`] when TLS cannot be set up.
pub fn client(connect_timeout: Duration, tls: bool) -> Result<HttpClient, ProxyError> {
    Ok(Client::builder(TokioExecutor::new()).build(connector(connect_timeout, tls)?))
}

/// [`client`], with its whole connect (DNS lookup, TCP connect and TLS
/// handshake) cut at `connect_limit` ([`ConnectBound`]), not only the TCP
/// connect.
///
/// # Errors
///
/// [`ProxyError::Tls`] when TLS cannot be set up.
pub fn bounded_client(connect_limit: Duration, tls: bool) -> Result<BoundedHttpClient, ProxyError> {
    let https = ConnectBound::new(connector(connect_limit, tls)?, connect_limit);
    // A pooled connection that died quietly (the laptop slept, a NAT
    // forgot it) must not take a call's whole timeout: HTTP/2 ones are
    // pinged, and none is kept idle long.
    Ok(Client::builder(TokioExecutor::new())
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(POOL_IDLE)
        .http2_keep_alive_interval(Some(H2_PING_EVERY))
        .http2_keep_alive_timeout(H2_PING_TIMEOUT)
        .http2_keep_alive_while_idle(true)
        .build(https))
}

/// [`bounded_client`]: longest a connection is kept unused in the pool.
const POOL_IDLE: Duration = Duration::from_secs(20);
/// [`bounded_client`]: how often an HTTP/2 connection is pinged.
const H2_PING_EVERY: Duration = Duration::from_secs(10);
/// [`bounded_client`]: an HTTP/2 connection whose ping goes unanswered this
/// long is closed, and its calls fail at once.
const H2_PING_TIMEOUT: Duration = Duration::from_secs(5);

fn connector(
    connect_timeout: Duration,
    tls: bool,
) -> Result<HttpsConnector<HttpConnector>, ProxyError> {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(connect_timeout));
    http.set_nodelay(true);
    let roots = if tls {
        native_roots()?
    } else {
        Arc::new(RootCertStore::empty())
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| ProxyError::Tls(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    Ok(https)
}

/// Check the upstream base URL: `https`, or `http` to a loopback host (for
/// tests and local fakes). Returns it without a trailing slash.
///
/// # Errors
///
/// [`ProxyError::BadUpstreamUrl`].
pub fn check_base_url(url: &str) -> Result<String, ProxyError> {
    let trimmed = url.trim_end_matches('/');
    let uri: Uri = trimmed
        .parse()
        .map_err(|_| ProxyError::BadUpstreamUrl(shown(url)))?;
    let host = uri.host().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match uri.scheme_str() {
        Some("https") if !host.is_empty() => Ok(trimmed.to_owned()),
        Some("http") if loopback => Ok(trimmed.to_owned()),
        _ => Err(ProxyError::BadUpstreamUrl(shown(url))),
    }
}

/// `url` as it may appear in an error or log: without user information
/// (`user:password@`) or a query or fragment, which can carry a key.
#[must_use]
pub fn shown(url: &str) -> String {
    let cut = url.find(['?', '#']).map_or(url, |i| &url[..i]);
    match cut.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            format!("{scheme}://{host}{path}")
        }
        None => cut.rsplit_once('@').map_or(cut, |(_, h)| h).to_owned(),
    }
}

/// Check a Mode 1 pass-through upstream ([`crate::Passthrough`]): `http` or
/// `https` to any host, as the connector accepted for B's own endpoint
/// before the pass-through existed (B's key went there already). Returns
/// it without a trailing slash.
///
/// # Errors
///
/// [`ProxyError::BadUpstreamUrl`].
pub fn check_passthrough_base_url(url: &str) -> Result<String, ProxyError> {
    let trimmed = url.trim_end_matches('/');
    let uri: Uri = trimmed
        .parse()
        .map_err(|_| ProxyError::BadUpstreamUrl(shown(url)))?;
    let host = uri.host().unwrap_or_default();
    match uri.scheme_str() {
        Some("https" | "http") if !host.is_empty() => Ok(trimmed.to_owned()),
        _ => Err(ProxyError::BadUpstreamUrl(shown(url))),
    }
}

/// A POST of a JSON body with A's key as the bearer token. The header value
/// is marked sensitive so `http`'s `Debug` output never shows it.
pub(crate) fn post_json(
    url: &str,
    key: &Secret,
    body: Bytes,
    stream: bool,
) -> Result<Request<Full<Bytes>>, ProxyError> {
    let mut auth = HeaderValue::try_from(format!("Bearer {}", key.expose()))
        .map_err(|_| ProxyError::BadKey)?;
    auth.set_sensitive(true);
    Request::post(url)
        .header(header::AUTHORIZATION, auth)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::ACCEPT,
            if stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .header("x-title", "Batonly")
        .body(Full::new(body))
        .map_err(|_| ProxyError::BadUpstreamUrl(shown(url)))
}

/// A POST of a JSON body as it came, with `key` as the bearer token if
/// there is one (Mode 1 pass-through, [`crate::Passthrough`]).
pub(crate) fn post_passthrough(
    url: &str,
    key: Option<&Secret>,
    body: Bytes,
    stream: bool,
) -> Result<Request<Full<Bytes>>, ProxyError> {
    if let Some(k) = key {
        return post_json(url, k, body, stream);
    }
    Request::post(url)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::ACCEPT,
            if stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .body(Full::new(body))
        .map_err(|_| ProxyError::BadUpstreamUrl(shown(url)))
}

/// Why a model call got no answer from upstream, as a fixed word for B's
/// log ([`UpstreamFailure`]). Read from the status and, for a 404, from
/// which of OpenRouter's known sentences `error.message` holds; the
/// message itself is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamErrorClass {
    /// The request never got an answer (connect, TLS, a reset).
    Unreachable,
    /// 400: the request's shape or a parameter was refused.
    BadRequest,
    /// 401: the key was refused.
    Unauthorized,
    /// 402: no credit or budget.
    PaymentRequired,
    /// 403: refused (a key limit, a budget, moderation, a guardrail).
    Forbidden,
    /// 404 "No endpoints found that support tool use": no endpoint the
    /// routing allows (zero retention, price, provider list) takes `tools`.
    NoEndpointForTools,
    /// 404 "No endpoints found matching your data policy".
    NoEndpointForDataPolicy,
    /// 404 "No allowed providers are available for the selected model".
    NoAllowedProviders,
    /// Another 404 "No endpoints found ..." (a parameter, the price).
    NoEndpoint,
    /// Another 404 (the model is not known).
    NotFound,
    /// 408.
    Timeout,
    /// 429.
    RateLimited,
    /// 5xx.
    ServerError,
    /// Anything else, and a class a later build added (so a stored record
    /// of it still reads).
    #[serde(other)]
    Other,
}

impl UpstreamErrorClass {
    /// The word for a log line.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::BadRequest => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::PaymentRequired => "payment_required",
            Self::Forbidden => "forbidden",
            Self::NoEndpointForTools => "no_endpoint_for_tools",
            Self::NoEndpointForDataPolicy => "no_endpoint_for_data_policy",
            Self::NoAllowedProviders => "no_allowed_providers",
            Self::NoEndpoint => "no_endpoint",
            Self::NotFound => "not_found",
            Self::Timeout => "timeout",
            Self::RateLimited => "rate_limited",
            Self::ServerError => "server_error",
            Self::Other => "other",
        }
    }

    /// The class of an upstream error response.
    #[must_use]
    pub fn of(status: StatusCode, body: &[u8]) -> Self {
        match status.as_u16() {
            400 => Self::BadRequest,
            401 => Self::Unauthorized,
            402 => Self::PaymentRequired,
            403 => Self::Forbidden,
            404 => {
                let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let message = json
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if message.contains("no allowed providers") {
                    Self::NoAllowedProviders
                } else if !message.contains("no endpoints found") {
                    Self::NotFound
                } else if message.contains("tool use") {
                    Self::NoEndpointForTools
                } else if message.contains("data policy") {
                    Self::NoEndpointForDataPolicy
                } else {
                    Self::NoEndpoint
                }
            }
            408 => Self::Timeout,
            429 => Self::RateLimited,
            500..=599 => Self::ServerError,
            _ => Self::Other,
        }
    }
}

/// The last model call of a session that upstream did not answer with a
/// result, for B's log: the status and a class, never the body or a
/// header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamFailure {
    /// The HTTP status; `None` when upstream was not reached.
    pub status: Option<u16>,
    /// What kind.
    pub class: UpstreamErrorClass,
    /// How many of the session's calls failed so, this one included.
    pub count: u64,
}

impl std::fmt::Display for UpstreamFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(s) => write!(f, "HTTP {s} ({})", self.class.as_str()),
            None => f.write_str(self.class.as_str()),
        }
    }
}

/// What an upstream error response means for the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamVerdict {
    /// The task's model access is over for this reason: refuse with 403 and
    /// trip the session.
    End(Reason),
    /// Pass the response through unchanged (429, 5xx, other 4xx): transient
    /// or specific to this request.
    PassThrough,
}

/// Map an upstream error status and body to a verdict, for a task paid with
/// the requester's key (Mode 2).
///
/// Decided from structured fields only, by [`starter_key_failure`]'s rule:
/// the status, and for a 403 the exact strings of
/// `error.metadata.limit_source` and `error.metadata.scope`. `error.message`
/// is never read, so no text that A's input could echo (a moderation or
/// provider refusal) can end the task (#790).
///
/// | Upstream | Verdict |
/// | --- | --- |
/// | 403 with `limit_source: "openrouter_key_limit"` or `scope: "key_limit"` | `key_limit` |
/// | 403 with `limit_source: "workspace_budget"` (unverified) | `upstream_budget` |
/// | 401 without `error.metadata.provider_name` | `key_revoked` |
/// | 402 without `error.metadata.provider_name` | `upstream_budget` |
/// | anything else | pass through |
///
/// `key_expired` is no longer read from a 401: OpenRouter's expired and
/// deleted-key 401s differ only in their message, and the session ends a
/// key past its own `expires_at` as `key_expired` before any call.
#[must_use]
pub fn map_upstream_error(status: StatusCode, body: &[u8]) -> UpstreamVerdict {
    starter_key_failure(status, body).map_or(UpstreamVerdict::PassThrough, UpstreamVerdict::End)
}

/// The exact `error.metadata.limit_source` values that mean B's starter key
/// itself failed on a 403, each with the verdict it gives.
///
/// Evidence (12Q-P-09): only `"openrouter_key_limit"` was measured, together
/// with `scope: "key_limit"` (docs/spikes/6-capped-keys.md:19). The
/// workspace-budget value `"workspace_budget"` is UNVERIFIED: no such 403 was
/// ever observed, and the string is a fixture this repo wrote, not a
/// documented OpenRouter value. A miss is safe: the key is not marked failed
/// and the turn alone fails.
const STARTER_LIMIT_SOURCES: [(&str, Reason); 2] = [
    ("openrouter_key_limit", Reason::KeyLimit),
    ("workspace_budget", Reason::UpstreamBudget),
];

/// The exact `error.metadata.scope` value that means the key's limit (measured
/// with `limit_source: "openrouter_key_limit"`, spike #6).
const STARTER_KEY_LIMIT_SCOPE: &str = "key_limit";

/// Whether an upstream error means B's starter key itself failed, read from
/// structured fields only: the status, and for a 403 the exact (case and
/// padding significant) strings of `error.metadata.limit_source` and
/// `error.metadata.scope`. `error.message` is never read, nor is anything
/// else A's input could echo, so no text can mark B's key failed. 401 and 402
/// count on the status alone. Any other status, and any other 403, is the
/// turn's own failure: `None`.
///
/// A 401 or 402 that carries `error.metadata.provider_name` is a downstream
/// provider's own refusal (a BYOK provider, for example), not B's key, and is
/// not a failure. That field is the structured marker for "a provider said
/// this"; it is UNVERIFIED by a live call (nobody measured a 401/402 with or
/// without it). A miss is safe: the key is not marked and the turn fails. The 404 sentences [`UpstreamErrorClass`] reads
/// have no meaning here.
#[must_use]
pub fn starter_key_failure(status: StatusCode, body: &[u8]) -> Option<Reason> {
    match status.as_u16() {
        401 | 402 => {
            let from_provider = serde_json::from_slice::<Value>(body).is_ok_and(|j| {
                j.get("error")
                    .and_then(|e| e.get("metadata"))
                    .and_then(|m| m.get("provider_name"))
                    .is_some()
            });
            if from_provider {
                None
            } else if status.as_u16() == 401 {
                Some(Reason::KeyRevoked)
            } else {
                Some(Reason::UpstreamBudget)
            }
        }
        403 => {
            let json: Value = serde_json::from_slice(body).ok()?;
            let meta = |k: &str| json.get("error")?.get("metadata")?.get(k)?.as_str();
            if let Some(source) = meta("limit_source")
                && let Some((_, reason)) = STARTER_LIMIT_SOURCES.iter().find(|(v, _)| *v == source)
            {
                return Some(*reason);
            }
            (meta("scope") == Some(STARTER_KEY_LIMIT_SCOPE)).then_some(Reason::KeyLimit)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The class is read from the status and OpenRouter's known 404
    /// sentences; the log form holds no part of the body.
    #[test]
    fn upstream_errors_are_classed_without_keeping_the_body() {
        let body = |m: &str| serde_json::json!({"error": {"message": m, "code": 404}}).to_string();
        let of = |s: u16, b: &str| {
            UpstreamErrorClass::of(StatusCode::from_u16(s).unwrap(), b.as_bytes()).as_str()
        };
        let tools = body(
            "No endpoints found that support tool use. To learn more about provider routing, visit: https://openrouter.ai/docs/provider-routing",
        );
        assert_eq!(of(404, &tools), "no_endpoint_for_tools");
        assert_eq!(
            of(
                404,
                &body("No endpoints found matching your data policy (Zero data retention).")
            ),
            "no_endpoint_for_data_policy"
        );
        assert_eq!(
            of(
                404,
                &body("No allowed providers are available for the selected model.")
            ),
            "no_allowed_providers"
        );
        assert_eq!(of(404, &body("No endpoints found for x/y.")), "no_endpoint");
        assert_eq!(of(404, "not json"), "not_found");
        // Only a 404 is read for its sentence.
        assert_eq!(of(400, &tools), "bad_request");
        for (s, want) in [
            (401, "unauthorized"),
            (402, "payment_required"),
            (403, "forbidden"),
            (408, "timeout"),
            (429, "rate_limited"),
            (500, "server_error"),
            (503, "server_error"),
            (418, "other"),
        ] {
            assert_eq!(of(s, ""), want);
        }
        let f = UpstreamFailure {
            status: Some(404),
            class: UpstreamErrorClass::NoEndpointForTools,
            count: 1,
        };
        assert_eq!(f.to_string(), "HTTP 404 (no_endpoint_for_tools)");
        let f = UpstreamFailure {
            status: None,
            class: UpstreamErrorClass::Unreachable,
            count: 2,
        };
        assert_eq!(f.to_string(), "unreachable");
    }

    /// A name lookup that never answers.
    #[derive(Clone)]
    struct StalledDns;

    impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for StalledDns {
        type Response = std::vec::IntoIter<std::net::SocketAddr>;
        type Error = std::io::Error;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
            Box::pin(std::future::pending())
        }
    }

    /// Through the real [`bounded_client`]: a TLS handshake the server
    /// never answers (it accepts and stays silent) fails as a connect error
    /// at the bound, not after the caller's own timeout.
    #[tokio::test]
    async fn a_stalled_tls_handshake_is_a_connect_error_at_the_bound() {
        let client = match bounded_client(Duration::from_millis(500), true) {
            Ok(c) => c,
            // No root certificates on this machine: nothing to test with.
            Err(e) => {
                eprintln!("skipped: {e}");
                return;
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                kept.push(s);
            }
        });
        let started = std::time::Instant::now();
        let req = Request::get(format!("https://127.0.0.1:{port}/api/v1/keys"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let e = tokio::time::timeout(Duration::from_secs(10), client.request(req))
            .await
            .expect("cut at the bound, not left waiting")
            .unwrap_err();
        assert!(e.is_connect(), "{e:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        held.abort();
    }

    /// A stalled name lookup, which `HttpConnector`'s connect timeout
    /// doesn't cover, fails as a connect error at the bound.
    #[tokio::test]
    async fn a_stalled_name_lookup_is_a_connect_error_at_the_bound() {
        let mut http = HttpConnector::new_with_resolver(StalledDns);
        http.set_connect_timeout(Some(Duration::from_millis(200)));
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new())
            .build(ConnectBound::new(http, Duration::from_millis(300)));
        let started = std::time::Instant::now();
        let req = Request::get("http://openrouter.invalid/api/v1/keys")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let e = tokio::time::timeout(Duration::from_secs(10), client.request(req))
            .await
            .expect("cut at the bound, not left waiting")
            .unwrap_err();
        assert!(e.is_connect(), "{e:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    fn map(status: u16, body: &str) -> UpstreamVerdict {
        map_upstream_error(StatusCode::from_u16(status).unwrap(), body.as_bytes())
    }

    #[test]
    fn maps_spike6_errors() {
        use Reason::*;
        use UpstreamVerdict::*;
        // Verbatim shapes from spike #6.
        assert_eq!(
            map(
                403,
                r#"{"error":{"code":403,"message":"Key limit exceeded (total limit). Manage it using https://openrouter.ai/workspaces/default/keys/<hash> $0.01 of $0.01 used; does not reset.","metadata":{"limit_source":"openrouter_key_limit","scope":"key_limit","limit_usd":0.005,"spend_usd":0.0068778,"resets_at":null}}}"#
            ),
            End(KeyLimit)
        );
        // The expired message is text: a 401 is key_revoked whatever it says.
        assert_eq!(
            map(
                401,
                r#"{"error":{"message":"API key expired.","code":401,"metadata":{"headers":{"WWW-Authenticate":"Bearer error=\"invalid_token\""}}}}"#
            ),
            End(KeyRevoked)
        );
        assert_eq!(
            map(401, r#"{"error":{"message":"User not found.","code":401}}"#),
            End(KeyRevoked)
        );
        assert_eq!(map(401, "not json"), End(KeyRevoked));
        assert_eq!(
            map(402, r#"{"error":{"message":"Insufficient credits"}}"#),
            End(UpstreamBudget)
        );
        assert_eq!(
            map(
                403,
                r#"{"error":{"message":"x","metadata":{"limit_source":"workspace_budget"}}}"#
            ),
            End(UpstreamBudget)
        );
        // Moderation and other 403s are specific to the request.
        assert_eq!(
            map(
                403,
                r#"{"error":{"message":"Your input was flagged","metadata":{"reasons":["x"]}}}"#
            ),
            PassThrough
        );
        assert_eq!(map(429, "{}"), PassThrough);
        assert_eq!(map(500, "{}"), PassThrough);
        assert_eq!(map(502, ""), PassThrough);
        assert_eq!(map(400, "{}"), PassThrough);
    }

    /// #790: the verdict is the structured rule's, never the message's.
    #[test]
    fn the_verdict_reads_structured_fields_only() {
        use Reason::*;
        use UpstreamVerdict::*;
        let md = |m: &str| format!(r#"{{"error":{{"message":"x","metadata":{{{m}}}}}}}"#);
        let table: Vec<(u16, String, UpstreamVerdict)> = vec![
            // Free text on a 403 never ends the task.
            (
                403,
                r#"{"error":{"message":"Workspace budget exceeded"}}"#.into(),
                PassThrough,
            ),
            (
                403,
                r#"{"error":{"message":"budget exceeded","code":"workspace_budget"}}"#.into(),
                PassThrough,
            ),
            (
                403,
                md(r#""flagged_input":"workspace budget","reasons":["budget"]"#),
                PassThrough,
            ),
            (403, md(r#""scope":"workspace""#), PassThrough),
            (403, md(r#""limit_source":"budget""#), PassThrough),
            (403, md(r#""limit_source":"WORKSPACE_BUDGET""#), PassThrough),
            (
                403,
                md(r#""limit_source":"workspace_budget ""#),
                PassThrough,
            ),
            // Each structured value classifies, on a 403 only.
            (
                403,
                md(r#""limit_source":"openrouter_key_limit""#),
                End(KeyLimit),
            ),
            (
                403,
                md(r#""limit_source":"workspace_budget""#),
                End(UpstreamBudget),
            ),
            (403, md(r#""scope":"key_limit""#), End(KeyLimit)),
            (
                400,
                md(r#""limit_source":"openrouter_key_limit""#),
                PassThrough,
            ),
            (404, md(r#""scope":"key_limit""#), PassThrough),
            (429, md(r#""limit_source":"workspace_budget""#), PassThrough),
            (200, md(r#""limit_source":"workspace_budget""#), PassThrough),
            // The 401 message is not read: expired text is a plain 401.
            (
                401,
                r#"{"error":{"message":"API key expired."}}"#.into(),
                End(KeyRevoked),
            ),
            (
                401,
                r#"{"error":{"message":"anything"}}"#.into(),
                End(KeyRevoked),
            ),
            // A downstream provider's own 401/402 is not the key's.
            (401, md(r#""provider_name":"SomeBYOK""#), PassThrough),
            (402, md(r#""provider_name":"SomeBYOK""#), PassThrough),
            (402, md(r#""headers":{}"#), End(UpstreamBudget)),
        ];
        for (status, body, want) in table {
            assert_eq!(map(status, &body), want, "{status} {body}");
        }
    }

    fn starter(status: u16, body: &str) -> Option<Reason> {
        starter_key_failure(StatusCode::from_u16(status).unwrap(), body.as_bytes())
    }

    #[test]
    fn starter_key_failure_reads_structured_fields_only() {
        use Reason::*;
        let md = |m: &str| format!(r#"{{"error":{{"message":"x","metadata":{{{m}}}}}}}"#);
        let table: Vec<(u16, String, Option<Reason>)> = vec![
            // Status alone.
            (401, "not json".into(), Some(KeyRevoked)),
            (401, r#"{"error":{"message":"API key expired."}}"#.into(), Some(KeyRevoked)),
            (402, String::new(), Some(UpstreamBudget)),
            // A downstream provider's own 401/402 (provider_name present).
            (401, md(r#""provider_name":"SomeBYOK""#), None),
            (402, md(r#""provider_name":"SomeBYOK""#), None),
            (401, md(r#""provider_name":null"#), None),
            (402, md(r#""headers":{}"#), Some(UpstreamBudget)),
            // Precedence: a known limit_source wins over scope.
            (403, md(r#""limit_source":"mystery","scope":"key_limit""#), Some(KeyLimit)),
            (403, md(r#""limit_source":"workspace_budget","scope":"key_limit""#), Some(UpstreamBudget)),
            // Each structured value marks.
            (403, md(r#""limit_source":"openrouter_key_limit""#), Some(KeyLimit)),
            (403, md(r#""limit_source":"workspace_budget""#), Some(UpstreamBudget)),
            (403, md(r#""scope":"key_limit""#), Some(KeyLimit)),
            (403, md(r#""limit_source":"openrouter_key_limit","scope":"key_limit""#), Some(KeyLimit)),
            // Exact match only: case, padding, substrings.
            (403, md(r#""limit_source":"OPENROUTER_KEY_LIMIT""#), None),
            (403, md(r#""limit_source":" openrouter_key_limit""#), None),
            (403, md(r#""limit_source":"workspace_budget ""#), None),
            (403, md(r#""limit_source":"my_workspace_budget""#), None),
            (403, md(r#""limit_source":"budget""#), None),
            (403, md(r#""scope":"Key_Limit""#), None),
            (403, md(r#""scope":"workspace""#), None),
            (403, md(r#""limit_source":7,"scope":["key_limit"]"#), None),
            // Free text never marks.
            (403, r#"{"error":{"message":"budget exceeded"}}"#.into(), None),
            (403, r#"{"error":{"message":"Workspace budget exceeded"}}"#.into(), None),
            (403, r#"{"error":{"message":"Key limit exceeded","code":"openrouter_key_limit"}}"#.into(), None),
            (
                403,
                r#"{"error":{"message":"flagged","metadata":{"flagged_input":"budget workspace key_limit openrouter_key_limit","reasons":["workspace","budget"]}}}"#.into(),
                None,
            ),
            (403, r#"{"error":"openrouter_key_limit"}"#.into(), None),
            (403, "not json".into(), None),
            (403, String::new(), None),
            // Other statuses, whatever they say.
            (400, md(r#""limit_source":"openrouter_key_limit""#), None),
            (429, md(r#""scope":"key_limit""#), None),
            (500, r#"{"error":{"message":"budget"}}"#.into(), None),
            (200, md(r#""limit_source":"openrouter_key_limit""#), None),
            // 404 sentences (UpstreamErrorClass) carry no key meaning.
            (404, r#"{"error":{"message":"No endpoints found matching your data policy"}}"#.into(), None),
            (404, r#"{"error":{"message":"No allowed providers are available for the selected model. budget workspace"}}"#.into(), None),
            (404, md(r#""limit_source":"openrouter_key_limit","scope":"key_limit""#), None),
        ];
        for (status, body, want) in table {
            assert_eq!(starter(status, &body), want, "{status} {body}");
        }
    }

    #[test]
    fn base_url_rules() {
        assert_eq!(
            check_base_url("https://openrouter.ai/api/v1/").unwrap(),
            "https://openrouter.ai/api/v1"
        );
        assert!(check_base_url("http://127.0.0.1:9000/v1").is_ok());
        assert!(check_base_url("http://[::1]:9000/v1").is_ok());
        assert!(check_base_url("http://localhost:9000").is_ok());
        assert!(check_base_url("http://openrouter.ai/api/v1").is_err());
        assert!(check_base_url("ftp://x").is_err());
        assert!(check_base_url("not a url").is_err());
    }
}

#[cfg(test)]
mod shown_tests {
    #[test]
    fn urls_are_shown_without_credentials_or_query() {
        assert_eq!(
            super::shown("https://user:sk-secret@host.example:8443/v1?key=sk-2#x"),
            "https://host.example:8443/v1"
        );
        assert_eq!(
            super::shown("http://127.0.0.1:9/v1"),
            "http://127.0.0.1:9/v1"
        );
        assert_eq!(super::shown("u:p@weird"), "weird");
        assert_eq!(super::shown("https://h?api_key=1"), "https://h");
    }
}
