//! A's Mode 2 keys (#17, #18): a pluggable [`CredentialProvider`] that
//! mints, revokes and lists per-task capped keys, and the OpenRouter one
//! ([`OpenRouterProvider`]), the only provider the MVP implements.
//!
//! The requester ([`crate::requester`]) keeps a ledger of every key it
//! mints (usage.md § Mode 2 credential), names each key
//! [`KEY_PREFIX`] plus this device's tag plus the ledger ID, and only ever
//! revokes keys whose name has that prefix. Nothing here is specific to
//! OpenRouter except [`OpenRouterProvider`].

use std::time::Duration;

use async_trait::async_trait;
use batonly_core::grant::{Mode2Format, Mode2Provider};
use batonly_core::types::{Timestamp, Usd};
use batonly_proxy::Secret;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Full, Limited};
use serde_json::{Value, json};

/// Every key Batonly mints is named with this prefix; nothing without it
/// is ever created, listed for sweeping, deleted, disabled or read for its
/// spend ([`CredentialProvider::usage`]), by the connector's own check. A
/// key the account owner renamed no longer has the prefix and is left
/// alone, which can hold renewals, a manual resubmission and the first key
/// of an automatic one until it is renamed back or replaced.
pub const KEY_PREFIX: &str = "batonly-";

/// What to mint.
#[derive(Debug, Clone)]
pub struct MintRequest {
    /// The key's name; must start with [`KEY_PREFIX`].
    pub name: String,
    /// Its spend limit (the task's `spend_usd` cap).
    pub limit_usd: Usd,
    /// When it expires.
    pub expires_at: Timestamp,
}

/// A minted key.
#[derive(Debug, Clone)]
pub struct MintedKey {
    /// The key itself (shown once by the provider). Sent to B only.
    pub key: Secret,
    /// The provider's handle for managing it (OpenRouter: its hash). Never
    /// sent to B.
    pub handle: String,
}

/// A key the provider lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The provider's handle.
    pub handle: String,
    /// Its name.
    pub name: String,
}

/// A provider failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    /// The request was refused before it was sent (a name without the
    /// prefix, a key not ours).
    #[error("refused: {0}")]
    Refused(String),
    /// The provider answered with an error (a refusal: a 4xx other than
    /// 408 and 429), or with something unreadable.
    #[error("{0}")]
    Provider(String),
    /// The provider answered with a failure that may pass: HTTP `status`
    /// 408, 429 or a 5xx, or an answer cut off before its end (`status`
    /// is then the one it began with). Answered, so the provider is
    /// reachable; not a refusal, so it is worth asking again
    /// ([`Self::passing`]).
    #[error("{msg}")]
    Passing {
        /// The HTTP status of the answer.
        status: u16,
        /// What failed, for logs.
        msg: String,
    },
    /// The provider could not be reached at all: the connection failed
    /// (refused, connect timeout, DNS, TLS handshake). Key housekeeping
    /// stops at the first one, and waits a while before trying again.
    #[error("{0}")]
    Unreachable(String),
    /// Connected, but no answer came in time. The request may have been
    /// carried out. Key housekeeping stops its pass at the first one.
    #[error("{0}")]
    NoAnswer(String),
    /// Connected, but the connection failed before an answer came: reset
    /// or closed (often at once, a stale pooled connection after sleep;
    /// or late, by the server, within the call timeout), or the HTTP/2
    /// keep-alive went unanswered (about 15 s). Any error after connecting
    /// but the call timeout. The request may have been carried out. Not a
    /// reason to stop a pass.
    #[error("{0}")]
    Dropped(String),
    /// Not sent, or cut off by the caller's own time limit (a
    /// housekeeping pass that had stopped or ran out of time): not a
    /// failure of the provider.
    #[error("{0}")]
    Skipped(String),
}

impl CredentialError {
    /// Whether the provider answered with a failure that may pass
    /// ([`Self::Passing`]): worth asking again, not a refusal.
    #[must_use]
    pub fn passing(&self) -> bool {
        matches!(self, Self::Passing { .. })
    }
}

/// Where A's Mode 2 keys come from.
#[async_trait]
pub trait CredentialProvider: Send + Sync + 'static {
    /// The provider, as the credential names it.
    fn provider(&self) -> Mode2Provider;
    /// The API format its keys speak.
    fn format(&self) -> Mode2Format;
    /// The base URL B's proxy calls with the key.
    fn base_url(&self) -> String;
    /// Mint a capped, expiring key.
    async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError>;
    /// Mint a fresh key for a renewal (`credential.request`). Same as
    /// [`Self::mint`] unless a provider renews differently.
    async fn renew(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        self.mint(req).await
    }
    /// Delete a key. A key that is already gone is not an error.
    async fn revoke(&self, handle: &str) -> Result<(), CredentialError>;
    /// Stop a key from spending while keeping it, so its spend can still
    /// be read ([`Self::usage`]) once the provider has booked it (#159).
    /// `false`: this provider can't, and the key is deleted at once. A
    /// key that is already gone is not an error.
    async fn disable(&self, handle: &str) -> Result<bool, CredentialError> {
        let _ = handle;
        Ok(false)
    }
    /// [`Self::disable`], telling "disabled" (or can't: `Some`) from "the
    /// provider has no such key" (`None`). For a key not yet known to be
    /// this credential's, the second may mean "in an account this one
    /// can't see", which is not "gone" (the requester's
    /// `ForeignKeyGuard`). A provider that can't tell answers as
    /// [`Self::disable`] does.
    async fn disable_if_exists(&self, handle: &str) -> Result<Option<bool>, CredentialError> {
        self.disable(handle).await.map(Some)
    }
    /// Lower key `handle`'s spend limit to `limit` (never used to raise
    /// one) and confirm it: the limit the provider's record of the key
    /// then shows, once that is no higher than `limit` (but for how a
    /// number is written: it may read a micro-dollar above, and the
    /// caller counts the key at the higher of the two); `None` if this
    /// provider can't change a key's limit (the key then keeps the one it
    /// has). A key that already shows a lower limit is not updated (that
    /// would raise it): its limit is the answer. A key the provider no
    /// longer knows is an error.
    async fn set_limit(&self, handle: &str, limit: &Usd) -> Result<Option<Usd>, CredentialError> {
        let _ = (handle, limit);
        Ok(None)
    }
    /// What the provider says a key has spent so far, if it can tell (it
    /// may lag); `None` for a key it no longer knows, and only then: an
    /// answer about a key it knows that it can't read a figure from is an
    /// error, never `None`. A key whose name lacks [`KEY_PREFIX`] is
    /// [`CredentialError::Refused`] and its figures are not returned
    /// (#347); callers read that as no answer yet.
    async fn usage(&self, handle: &str) -> Result<Option<Usd>, CredentialError> {
        let _ = handle;
        Ok(None)
    }
    /// Every key whose name starts with `prefix` (which starts with
    /// [`KEY_PREFIX`]), disabled and expired ones included.
    async fn list(&self, prefix: &str) -> Result<Vec<KeyInfo>, CredentialError>;
    /// A short, stable mark of the credential this provider manages keys
    /// with (OpenRouter: of the management key; not the key, and not
    /// reversible), noted with each key it mints. `None`: the provider has
    /// none, and its keys are never held to be someone else's.
    fn fingerprint(&self) -> Option<String> {
        None
    }
    /// Whether the provider can see key `handle` at all: `false` when it
    /// answers "no such key". For a key minted with another credential,
    /// that is how to tell "gone" from "in an account this one can't
    /// manage" (the requester's `ForeignKeyGuard`).
    async fn knows(&self, handle: &str) -> Result<bool, CredentialError> {
        let _ = handle;
        Ok(true)
    }
}

/// A key's `limit` as OpenRouter takes it: dollars, rounded down to the
/// micro-dollar, so the number sent (JSON writes the shortest form that
/// reads back the same) is never above the limit (#142).
///
/// # Errors
///
/// Less than one micro-dollar: it would be sent as `0`, which OpenRouter
/// may read as "no limit".
fn mint_limit(limit: &Usd) -> Result<f64, CredentialError> {
    let micro = limit.picodollars() / 1_000_000;
    if micro == 0 {
        return Err(CredentialError::Refused(
            "the key's limit is below one micro-dollar".into(),
        ));
    }
    format!("{}.{:06}", micro / 1_000_000, micro % 1_000_000)
        .parse()
        .map_err(|_| CredentialError::Refused("bad limit".into()))
}

/// Whether the key a mint answered with (`data`) is the key that was asked
/// for: `limit` dollars at most, expiring no later than `expires` (whole
/// seconds, `Z`, as sent), and enabled.
///
/// The limit is the bound on what the key can spend, so it must be in the
/// answer: a number above zero and not above what was asked. `null` or no
/// `limit` means no limit was set. The expiry and the state are checked
/// when the answer gives them (the requester also deletes a key at its
/// deadline): an expiry that is `null`, unreadable or later than asked,
/// or `disabled: true`, is not what was asked.
///
/// The expiry is read as any RFC 3339 date-time (an offset other than `Z`,
/// any number of fractional digits) and compared in UTC. OpenRouter answers
/// with milliseconds and `Z` (confirmed live 2026-11-20); any other valid
/// form is still accepted, so a change of form is not taken for a wrong key.
///
/// # Errors
///
/// What differs, as text for the error message.
fn minted_as_asked(data: &Value, limit: f64, expires: &str) -> Result<(), &'static str> {
    if !limit_within(data, limit) {
        return Err("the key's limit is not the limit asked for");
    }
    if data.get("disabled") == Some(&Value::Bool(true)) {
        return Err("the key is disabled");
    }
    if let Some(got) = data.get("expires_at") {
        let in_time = match (got.as_str().and_then(rfc3339_nanos), rfc3339_nanos(expires)) {
            // The answer may carry the fraction of a second the request
            // left out.
            (Some(got), Some(asked)) => got < asked.saturating_add(1_000_000_000),
            _ => false,
        };
        if !in_time {
            return Err("the key's expiry is not the expiry asked for");
        }
    }
    Ok(())
}

/// Whether a key's record (`data`, of a mint's answer or a read) shows a
/// limit of `limit` dollars at most: a number above zero and not above
/// what was sent. `null` or no `limit` means no limit is set, which never
/// passes.
fn limit_within(data: &Value, limit: f64) -> bool {
    shown_limit(data, limit).is_some()
}

/// The limit a key's record (`data`) shows, when it is `limit` dollars at
/// most: a number above zero and not above what was sent. `None` for
/// anything else (`null` or no `limit` means no limit is set).
fn shown_limit(data: &Value, limit: f64) -> Option<f64> {
    // The number comes back as sent, or as the provider stores it: never
    // above, but for how a float is written. The tolerance is absolute,
    // one micro-dollar: the finest step a limit is sent in ([`mint_limit`]).
    let within = |got: &f64| got.is_finite() && *got > 0.0 && *got <= limit + 1e-6;
    data.get("limit").and_then(Value::as_f64).filter(within)
}

/// An RFC 3339 date-time as nanoseconds since the Unix epoch (UTC), or
/// `None` if it isn't one.
fn rfc3339_nanos(text: &str) -> Option<i128> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp_nanos)
}

/// A figure OpenRouter gave as a JSON number of dollars, rounded up to the
/// picodollar: as written when it has at most 12 decimals, so nothing
/// booked reads as `0`, not as one picodollar (#308). `None` if it is
/// negative, not finite, or a billion dollars or more.
fn usd_up(u: f64) -> Option<Usd> {
    if !u.is_finite() || u < 0.0 {
        return None;
    }
    // The shortest decimal that reads back as `u` (never an exponent).
    let text = format!("{u}");
    let (int, frac) = text.split_once('.').unwrap_or((text.as_str(), ""));
    if frac.len() <= 12 {
        return text.parse().ok();
    }
    let below: Usd = format!("{int}.{}", &frac[..12]).parse().ok()?;
    usd_of_pico(below.picodollars() + 1)
}

/// `pico` picodollars as a [`Usd`], without trailing zeros.
fn usd_of_pico(pico: u128) -> Option<Usd> {
    let frac = format!("{:012}", pico % 1_000_000_000_000);
    let frac = frac.trim_end_matches('0');
    let whole = pico / 1_000_000_000_000;
    if frac.is_empty() {
        format!("{whole}")
    } else {
        format!("{whole}.{frac}")
    }
    .parse()
    .ok()
}

fn check_prefix(name: &str) -> Result<(), CredentialError> {
    if name.starts_with(KEY_PREFIX) && name.len() > KEY_PREFIX.len() {
        Ok(())
    } else {
        Err(CredentialError::Refused(format!(
            "key names must start with {KEY_PREFIX}"
        )))
    }
}

/// Refuse the key record in a read answer (`GET /keys/{hash}`) unless its
/// name starts with [`KEY_PREFIX`]: a key this connector did not create is
/// never deleted, disabled or read. The error is a fixed text; no name,
/// handle or figure from the answer is in it. A missing or non-string name
/// is refused too. The rule is a plain prefix match (`check_prefix`, for
/// names this connector chooses, also wants something after the prefix).
/// The prefix is the same for every device on the account, so another
/// device's key passes (an exact-name check against the ledger would be
/// stricter). A key the account owner renamed is foreign by this rule and
/// is left alone, which can hold renewals until it is renamed back or
/// replaced.
fn refuse_foreign(body: &Value) -> Result<(), CredentialError> {
    let name = body
        .pointer("/data/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if name.starts_with(KEY_PREFIX) {
        Ok(())
    } else {
        Err(CredentialError::Refused(
            "not a Batonly key; left alone".into(),
        ))
    }
}

/// OpenRouter's management API (spike #6): `POST /keys` with `name`,
/// `limit` and `expires_at`; `GET /keys` paged by `offset` with
/// `include_disabled` and `include_expired`; `GET` and `DELETE
/// /keys/{hash}`. A delete, a disable, a limit change and a usage read
/// first read the key and refuse any whose name lacks [`KEY_PREFIX`].
pub struct OpenRouterProvider {
    api_base: String,
    mgmt_key: Secret,
    /// [`CredentialProvider::fingerprint`] of `mgmt_key`.
    fingerprint: String,
    client: batonly_proxy::upstream::BoundedHttpClient,
    timeout: Duration,
}

impl std::fmt::Debug for OpenRouterProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenRouterProvider")
            .field("api_base", &self.api_base)
            .finish_non_exhaustive()
    }
}

/// Longest a connection to OpenRouter may take to set up: the name lookup,
/// TCP connect and TLS handshake together. Short: a dead network (DNS
/// included) should fail a call in seconds as unreachable, not after its
/// whole timeout or the housekeeping call limit.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest one OpenRouter call may take, answer included.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Most keys listed in one sweep (100 of OpenRouter's pages of 100).
const MAX_LISTED: usize = 10_000;

impl OpenRouterProvider {
    /// A provider for the management API at `api_base` (`…/api/v1`),
    /// authenticated with `mgmt_key`.
    ///
    /// # Errors
    ///
    /// A bad base URL, or TLS setup failure.
    pub fn new(api_base: &str, mgmt_key: Secret) -> Result<Self, CredentialError> {
        let base = batonly_proxy::upstream::check_base_url(api_base)
            .map_err(|e| CredentialError::Provider(e.to_string()))?;
        let client =
            batonly_proxy::upstream::bounded_client(CONNECT_TIMEOUT, base.starts_with("https:"))
                .map_err(|e| CredentialError::Provider(e.to_string()))?;
        Ok(Self {
            api_base: base,
            fingerprint: management_key::fingerprint(mgmt_key.expose()),
            mgmt_key,
            client,
            timeout: CALL_TIMEOUT,
        })
    }

    /// Read the management key from `path` (its first line, without a
    /// leading byte-order mark, #324). The key is never printed, and the
    /// text read is wiped from memory afterwards.
    ///
    /// The file can mint keys that spend money, so it must be a regular
    /// file (not a symlink, opened without following one) and, on Unix,
    /// owned by this user, readable by nobody else and without a second
    /// name (a hard link), like the device keys. Windows ACLs, and macOS
    /// ACLs beyond the mode bits, are not checked (residual risk R17).
    ///
    /// # Errors
    ///
    /// The file cannot be read, is a symlink or not a regular file, has
    /// another owner, loose permissions or a hard link, is empty or holds
    /// text that can't be a key; or [`Self::new`] fails.
    pub fn from_key_file(api_base: &str, path: &std::path::Path) -> Result<Self, CredentialError> {
        // The rules (the file's and the key's) live with the store that
        // writes the file (`management_key::FileKeyStore`), so the app, the
        // CLI and the backend accept and refuse the same files.
        let key = management_key::read_own_key_file(path)
            .and_then(|text| management_key::ManagementKey::parse(&text))
            .map_err(|e| e.for_file(path))?;
        Self::new(api_base, key.to_secret())
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(StatusCode, Value), CredentialError> {
        // Built in a buffer of the exact size, wiped when this returns.
        // The header value's own copy (and hyper's, on the wire) lives
        // until the request is done, and is freed unwiped: `http` has no
        // wiping header value.
        let key = self.mgmt_key.expose();
        let mut bearer = zeroize::Zeroizing::new(String::with_capacity(7 + key.len()));
        bearer.push_str("Bearer ");
        bearer.push_str(key);
        let mut auth = HeaderValue::from_str(&bearer)
            .map_err(|_| CredentialError::Provider("bad management key".into()))?;
        auth.set_sensitive(true);
        let bytes = body.map(|b| Bytes::from(b.to_string())).unwrap_or_default();
        let req = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.api_base))
            .header(header::AUTHORIZATION, auth)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(Full::new(bytes))
            .map_err(|e| CredentialError::Provider(e.to_string()))?;
        let fut = async {
            // A connect error (refused, a name lookup, connect or TLS
            // handshake that failed or took over CONNECT_TIMEOUT) means
            // the request never reached OpenRouter.
            let resp = self.client.request(req).await.map_err(|e| {
                if e.is_connect() {
                    CredentialError::Unreachable(format!("OpenRouter unreachable: {e}"))
                } else {
                    CredentialError::Dropped(format!("OpenRouter dropped the connection: {e}"))
                }
            })?;
            let status = resp.status();
            // Cut off (the connection failed mid-answer, or it ran past
            // the size bound): an answer, but not one to decide on.
            let body = Limited::new(resp.into_body(), 4 * 1024 * 1024)
                .collect()
                .await
                .map_err(|_| CredentialError::Passing {
                    status: status.as_u16(),
                    msg: format!("OpenRouter: response cut off (HTTP {})", status.as_u16()),
                })?
                .to_bytes();
            Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| CredentialError::NoAnswer("OpenRouter timed out".into()))?
    }
}

/// A non-2xx answer as an error: [`CredentialError::Passing`] for 408,
/// 429 and a 5xx (worth asking again), [`CredentialError::Provider`] for
/// any other (a refusal).
fn failure(what: &str, status: StatusCode, body: &Value) -> CredentialError {
    let msg = body
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("");
    let passing = status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error();
    let status = status.as_u16();
    // OpenRouter's own words: escaped, as they reach logs and terminals.
    let msg = if msg.is_empty() {
        format!("OpenRouter {what}: HTTP {status}")
    } else {
        format!(
            "OpenRouter {what}: HTTP {status} {}",
            batonly_core::log::untrusted(msg)
        )
    };
    if passing {
        CredentialError::Passing { status, msg }
    } else {
        CredentialError::Provider(msg)
    }
}

#[async_trait]
impl CredentialProvider for OpenRouterProvider {
    fn provider(&self) -> Mode2Provider {
        Mode2Provider::OpenRouter
    }

    fn format(&self) -> Mode2Format {
        Mode2Format::OpenAiChatCompletions
    }

    fn base_url(&self) -> String {
        self.api_base.clone()
    }

    async fn mint(&self, req: &MintRequest) -> Result<MintedKey, CredentialError> {
        check_prefix(&req.name)?;
        // `limit` is a JSON number in dollars; `expires_at` whole seconds, Z.
        let limit = mint_limit(&req.limit_usd)?;
        let expires = req.expires_at.to_string();
        let expires = match expires.split_once('.') {
            Some((s, _)) => format!("{s}Z"),
            None => expires,
        };
        // `include_byok_in_limit`: spend billed to the account's own
        // provider keys (BYOK, booked as `byok_usage`) counts against the
        // key's `limit` too. Without it only OpenRouter's fee does, and a B
        // that uses the raw key outside the proxy isn't stopped at the cap.
        let (status, body) = self
            .call(
                Method::POST,
                "/keys",
                Some(json!({
                    "name": req.name,
                    "limit": limit,
                    "expires_at": expires,
                    "include_byok_in_limit": true,
                })),
            )
            .await?;
        if !status.is_success() {
            return Err(failure("mint", status, &body));
        }
        let key = body.get("key").and_then(Value::as_str);
        let hash = body.pointer("/data/hash").and_then(Value::as_str);
        let (Some(k), Some(h)) = (key, hash) else {
            return Err(CredentialError::Provider(
                "OpenRouter mint: no key in the answer".into(),
            ));
        };
        // A key that is not what was asked for is deleted, never handed
        // out: one OpenRouter says doesn't count BYOK spend in its limit,
        // or whose limit, expiry or state differ ([`minted_as_asked`]).
        let data = body.get("data").unwrap_or(&Value::Null);
        let wrong = if data.get("include_byok_in_limit") == Some(&Value::Bool(false)) {
            Some("the key doesn't count BYOK spend in its limit")
        } else {
            minted_as_asked(data, limit, &expires).err()
        };
        if let Some(wrong) = wrong {
            let gone = self.revoke(h).await;
            return Err(CredentialError::Provider(format!(
                "OpenRouter mint: {wrong}; {}",
                match gone {
                    Ok(()) => "deleted".to_owned(),
                    Err(e) => format!(
                        "deleting it failed ({e}); a sweep deletes it once it is an hour old (an orphan)"
                    ),
                }
            )));
        }
        Ok(MintedKey {
            key: Secret::new(k),
            handle: h.to_owned(),
        })
    }

    async fn revoke(&self, handle: &str) -> Result<(), CredentialError> {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CredentialError::Refused("bad key handle".into()));
        }
        let path = format!("/keys/{handle}");
        let (status, body) = self.call(Method::GET, &path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        if !status.is_success() {
            return Err(failure("read key", status, &body));
        }
        refuse_foreign(&body)?;
        let (status, body) = self.call(Method::DELETE, &path, None).await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(failure("delete", status, &body))
        }
    }

    async fn disable(&self, handle: &str) -> Result<bool, CredentialError> {
        // A key that is already gone is not an error.
        Ok(self.disable_if_exists(handle).await?.unwrap_or(true))
    }

    async fn disable_if_exists(&self, handle: &str) -> Result<Option<bool>, CredentialError> {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CredentialError::Refused("bad key handle".into()));
        }
        // As for a delete: only a Batonly key.
        let path = format!("/keys/{handle}");
        let (status, body) = self.call(Method::GET, &path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(failure("read key", status, &body));
        }
        refuse_foreign(&body)?;
        if body.pointer("/data/disabled").and_then(Value::as_bool) == Some(true) {
            return Ok(Some(true));
        }
        let (status, body) = self
            .call(Method::PATCH, &path, Some(json!({"disabled": true})))
            .await?;
        if status == StatusCode::NOT_FOUND {
            Ok(None)
        } else if status.is_success() {
            Ok(Some(true))
        } else {
            Err(failure("disable key", status, &body))
        }
    }

    async fn usage(&self, handle: &str) -> Result<Option<Usd>, CredentialError> {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CredentialError::Refused("bad key handle".into()));
        }
        let (status, body) = self
            .call(Method::GET, &format!("/keys/{handle}"), None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(failure("read key", status, &body));
        }
        // Only a Batonly key's figures are read (#347). An answer with no
        // record at all says nothing about the key: not a name refusal.
        if !body.get("data").is_some_and(Value::is_object) {
            return Err(CredentialError::Provider(
                "OpenRouter read key: no usage figure in the answer".into(),
            ));
        }
        refuse_foreign(&body)?;
        // JSON numbers of dollars: OpenRouter's own charges (`usage`), and
        // under BYOK the provider's charges on the account's own provider
        // key (`byok_usage`), which B's proxy counts too (`usage.cost` plus
        // `upstream_inference_cost`). Without both, A's figure never
        // reaches B's under BYOK (#308).
        // An answer without a readable figure says nothing about what the
        // key spent: an error (a failed read), not "nothing spent" and not
        // "no such key" (which is a 404). The key is there.
        let Some(usage) = body
            .pointer("/data/usage")
            .and_then(Value::as_f64)
            .and_then(usd_up)
        else {
            return Err(CredentialError::Provider(
                "OpenRouter read key: no usage figure in the answer".into(),
            ));
        };
        // No `byok_usage` at all: nothing booked under BYOK. One that is
        // there but not a figure (`null`, text, below zero) is a failed
        // read, as for `usage`: never "nothing spent".
        let byok = match body.pointer("/data/byok_usage") {
            None => 0,
            Some(v) => match v.as_f64().and_then(usd_up) {
                Some(u) => u.picodollars(),
                None => {
                    return Err(CredentialError::Provider(
                        "OpenRouter read key: an unreadable byok_usage figure in the answer".into(),
                    ));
                }
            },
        };
        if byok == 0 {
            return Ok(Some(usage));
        }
        Ok(usd_of_pico(usage.picodollars() + byok))
    }

    async fn set_limit(&self, handle: &str, limit: &Usd) -> Result<Option<Usd>, CredentialError> {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CredentialError::Refused("bad key handle".into()));
        }
        // Sent as a mint's limit is: rounded down, never above `limit`.
        let sent = mint_limit(limit)?;
        // As for a delete: only a Batonly key.
        let path = format!("/keys/{handle}");
        let (status, body) = self.call(Method::GET, &path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Err(CredentialError::Provider(
                "OpenRouter set key limit: no such key".into(),
            ));
        }
        if !status.is_success() {
            return Err(failure("read key", status, &body));
        }
        refuse_foreign(&body)?;
        // Never raised: a key that already shows a lower limit than the
        // one to send (an earlier update landed though its read-back
        // failed) keeps it, and that is the answer. Without a limit
        // (`null`, none, not above zero) it is updated.
        if let Some(now) = body
            .pointer("/data/limit")
            .and_then(Value::as_f64)
            .filter(|l| l.is_finite() && *l > 0.0 && *l < sent)
        {
            return usd_up(now).map(Some).ok_or_else(|| {
                CredentialError::Provider("OpenRouter set key limit: an unreadable limit".into())
            });
        }
        let (status, body) = self
            .call(Method::PATCH, &path, Some(json!({"limit": sent})))
            .await?;
        if !status.is_success() {
            return Err(failure("set key limit", status, &body));
        }
        // Read back: only a limit the provider shows counts as set, and
        // it is checked as a mint's answer is ([`limit_within`]): a
        // number above zero, not above the one sent. A record with no
        // limit, `null` (no limit at all) or a higher one is not it.
        let (status, body) = self.call(Method::GET, &path, None).await?;
        if !status.is_success() {
            return Err(failure("read key", status, &body));
        }
        // The limit shown goes back to the caller, rounded up: within the
        // tolerance it may read above the one sent, and the key is then
        // counted at what it shows.
        shown_limit(body.get("data").unwrap_or(&Value::Null), sent)
            .and_then(usd_up)
            .map(Some)
            .ok_or_else(|| {
                CredentialError::Provider(
                    "OpenRouter set key limit: the key does not show the lower limit".into(),
                )
            })
    }

    fn fingerprint(&self) -> Option<String> {
        Some(self.fingerprint.clone())
    }

    async fn knows(&self, handle: &str) -> Result<bool, CredentialError> {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(CredentialError::Refused("bad key handle".into()));
        }
        let (status, body) = self
            .call(Method::GET, &format!("/keys/{handle}"), None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(failure("read key", status, &body));
        }
        Ok(true)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<KeyInfo>, CredentialError> {
        check_prefix(prefix)?;
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut offset = 0usize;
        loop {
            let (status, body) = self
                .call(
                    Method::GET,
                    &format!("/keys?include_disabled=true&include_expired=true&offset={offset}"),
                    None,
                )
                .await?;
            if !status.is_success() {
                return Err(failure("list", status, &body));
            }
            // A page is a `data` array; an answer without one is not the
            // end of the list, and taking it for the end would leave keys
            // unswept.
            let Some(page) = body.get("data").and_then(Value::as_array).cloned() else {
                return Err(CredentialError::Provider(
                    "OpenRouter list: no `data` array in the answer".into(),
                ));
            };
            // Read until a page is empty, whatever the page size is. A
            // page of keys already seen means the API is not paging as
            // expected: stop rather than loop. The live API answers an
            // offset past the end with 200 and an empty `data` array
            // (confirmed 2026-11-20), taken as the end; anything other
            // than a 200 is an error, so a sweep then fails rather than
            // stopping early.
            let mut new = 0;
            for k in &page {
                let name = k.get("name").and_then(Value::as_str).unwrap_or_default();
                let hash = k.get("hash").and_then(Value::as_str).unwrap_or_default();
                if hash.is_empty() || !seen.insert(hash.to_owned()) {
                    continue;
                }
                new += 1;
                if name.starts_with(prefix) {
                    out.push(KeyInfo {
                        handle: hash.to_owned(),
                        name: name.to_owned(),
                    });
                }
            }
            if page.is_empty() || new == 0 || offset >= MAX_LISTED {
                return Ok(out);
            }
            offset += page.len();
        }
    }
}

pub mod management_key;
#[cfg(feature = "mock-openrouter")]
pub mod mock;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn refused(r: Result<OpenRouterProvider, CredentialError>) -> String {
        match r {
            Err(CredentialError::Refused(m)) => m,
            Err(e) => panic!("not refused: {e}"),
            Ok(_) => panic!("accepted"),
        }
    }

    #[test]
    fn the_management_key_file_must_be_a_private_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("openrouter-mgmt");
        std::fs::write(&file, "sk-or-v1-abc\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            refused(OpenRouterProvider::from_key_file(
                "https://openrouter.ai/api/v1",
                &file
            ))
            .contains("chmod 600")
        );
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(OpenRouterProvider::from_key_file("https://openrouter.ai/api/v1", &file).is_ok());

        // A symlink to it is refused, even though the target is fine.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(
            refused(OpenRouterProvider::from_key_file(
                "https://openrouter.ai/api/v1",
                &link
            ))
            .contains("symbolic link")
        );
        // So is a folder.
        assert!(
            refused(OpenRouterProvider::from_key_file(
                "https://openrouter.ai/api/v1",
                dir.path()
            ))
            .contains("not a regular file")
        );
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn a_read_figure_is_rounded_up_to_the_picodollar() {
        let up = |u: f64| super::usd_up(u).map(|u| u.to_string());
        assert_eq!(up(0.0).as_deref(), Some("0"));
        assert_eq!(up(0.000_194_1).as_deref(), Some("0.0001941"));
        assert_eq!(up(0.000_140_25).as_deref(), Some("0.00014025"));
        assert_eq!(up(1e-12).as_deref(), Some("0.000000000001"));
        assert_eq!(up(2.5).as_deref(), Some("2.5"));
        // Past the picodollar: up, never down.
        assert_eq!(up(1.5e-13).as_deref(), Some("0.000000000001"));
        assert_eq!(up(0.123_456_789_012_3).as_deref(), Some("0.123456789013"));
        assert_eq!(up(-1.0), None);
        assert_eq!(up(f64::NAN), None);
        assert_eq!(up(1e21), None);
    }

    #[test]
    fn a_limit_is_never_sent_above_itself() {
        let sent = |s: &str| mint_limit(&s.parse().unwrap()).map(|f| f.to_string());
        assert_eq!(sent("0.333333333333").unwrap(), "0.333333");
        assert_eq!(sent("12.5").unwrap(), "12.5");
        assert_eq!(sent("0.000001").unwrap(), "0.000001");
        assert_eq!(sent("999999999.999999999999").unwrap(), "999999999.999999");
        // Never 0: that may mean "no limit".
        assert!(sent("0.0000005").is_err());
    }
}
