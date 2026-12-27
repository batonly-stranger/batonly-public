//! A blob store in the relay's own memory, served by the relay under
//! `/v1/blobs/{key}` with HMAC-signed URLs that mimic S3 pre-signing: each
//! URL names its method, object, expiry and (for uploads) exact length, and
//! carries `HMAC-SHA256(secret, …)` of them under a key that never leaves
//! the process. For tests and trying the relay out; nothing survives a
//! restart.
//!
//! Like S3, a URL alone is not enough: the relay's blob index must still
//! hold a live record for the object (not deleted, purged or expired), so a
//! URL replayed after `blob.delete` is refused. Each upload URL is
//! for one object (a second `PUT` of an in-flight object, or of other
//! bytes than the stored ones, gets 409; the same bytes again succeed),
//! and an upload's bytes are reserved against `max_bytes` before its body
//! is read, so concurrent uploads cannot overrun the store.
//!
//! Each URL also signs an opaque tag of the device it was issued to (never
//! the device ID itself). A download URL is reusable until it expires, so
//! one device could open many slow transfers with it; the store bounds the
//! uploads and downloads in flight per tag (`blobs.max_transfers_per_device`,
//! `429` past it), and each transfer has a total deadline
//! ([`crate::config::BlobConfig::transfer_deadline`]) after which the relay
//! drops the connection (#200).
//!
//! Web pages (#1411, N12): a request that carries an `Origin` must come
//! from a page that `[browser] origins` lists, or it gets 403 before its
//! URL is even checked. A listed page's answers carry
//! `Access-Control-Allow-Origin` with its origin, and its preflight
//! (`OPTIONS`) is answered for `GET` and `PUT` only. This is the same rule
//! an S3 bucket's cross-origin setting gives (self-hosting.md § `[browser]`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use async_trait::async_trait;
use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{Method, ObjectStore, Presign, StoreError, hex, hmac_sha256};
use crate::http_conn::HttpConn;
use crate::ip_limits::PreAuth;
use crate::server::{Shared, Stats, browser_origin, close_if_unauthenticated, too_many};

/// Path the memory store is served under.
pub const PATH: &str = "/v1/blobs";

/// The in-process store.
pub struct MemoryObjectStore {
    base: String,
    secret: Zeroizing<[u8; 32]>,
    max_bytes: u64,
    state: Mutex<StoreState>,
}

#[derive(Default)]
struct StoreState {
    objects: HashMap<String, Bytes>,
    /// Uploads whose bodies are being read, and their reserved lengths.
    pending: HashMap<String, u64>,
    /// Bytes in `objects` plus bytes reserved in `pending`.
    held: u64,
    /// Signed transfers in flight, by holder tag (#200).
    transfers: HashMap<String, u32>,
}

impl std::fmt::Debug for MemoryObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryObjectStore")
            .field("objects", &self.lock().objects.len())
            .finish_non_exhaustive()
    }
}

impl MemoryObjectStore {
    /// A store whose URLs start with `base` (`http://127.0.0.1:8443`),
    /// holding at most `max_bytes`.
    ///
    /// # Errors
    ///
    /// The system random number generator failed.
    pub fn new(base: &str, max_bytes: u64) -> std::io::Result<Self> {
        let mut secret = Zeroizing::new([0u8; 32]);
        getrandom::fill(secret.as_mut()).map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            secret,
            max_bytes,
            state: Mutex::new(StoreState::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, StoreState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn mac(
        &self,
        method: Method,
        key: &str,
        exp: i64,
        len: Option<u64>,
        holder: Option<&str>,
    ) -> String {
        let len = len.map(|n| n.to_string()).unwrap_or_default();
        let holder = holder.unwrap_or_default();
        let msg = format!(
            "batonly-blob-url-v2\n{}\n{key}\n{exp}\n{len}\n{holder}",
            method.as_str()
        );
        hex(&hmac_sha256(self.secret.as_slice(), msg.as_bytes()))
    }

    /// The tag a URL carries for `device`: opaque outside this process, so
    /// a URL in a log names no device.
    fn holder_tag(&self, device: &str) -> String {
        let msg = format!("batonly-blob-holder-v1\n{device}");
        hex(&hmac_sha256(self.secret.as_slice(), msg.as_bytes())[..16])
    }

    /// Start a transfer for `holder`, or `None` when it already has `max`
    /// in flight.
    fn begin_transfer(self: &Arc<Self>, holder: &str, max: u32) -> Option<TransferSlot> {
        let mut st = self.lock();
        let n = st.transfers.entry(holder.to_owned()).or_default();
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(TransferSlot {
            store: Arc::clone(self),
            holder: holder.to_owned(),
        })
    }

    /// Signed transfers in flight, all devices together. For tests.
    #[must_use]
    pub fn transfers_in_flight(&self) -> u32 {
        self.lock().transfers.values().sum()
    }

    /// Objects held. For tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().objects.len()
    }

    /// Whether no objects are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().objects.is_empty()
    }

    /// Bytes held or reserved. For tests.
    #[must_use]
    pub fn held_bytes(&self) -> u64 {
        self.lock().held
    }

    /// Reserve `len` bytes for an upload of `key`.
    fn reserve(self: &Arc<Self>, key: &str, len: u64) -> Result<Reservation, StatusCode> {
        let mut st = self.lock();
        if st.objects.contains_key(key) || st.pending.contains_key(key) {
            return Err(StatusCode::CONFLICT);
        }
        if st.held.saturating_add(len) > self.max_bytes {
            return Err(StatusCode::INSUFFICIENT_STORAGE);
        }
        st.held += len;
        st.pending.insert(key.to_owned(), len);
        Ok(Reservation {
            store: Arc::clone(self),
            key: key.to_owned(),
            done: false,
        })
    }

    /// Check a request's query against its signature.
    fn check(
        &self,
        method: Method,
        key: &str,
        query: &str,
        now: i64,
    ) -> Result<Signed, StatusCode> {
        let mut got_method = None;
        let mut got_exp = None;
        let mut got_len = None;
        let mut got_holder = None;
        let mut got_sig = None;
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let slot = match name {
                "m" => &mut got_method,
                "e" => &mut got_exp,
                "n" => &mut got_len,
                "h" => &mut got_holder,
                "s" => &mut got_sig,
                _ => return Err(StatusCode::FORBIDDEN),
            };
            if slot.replace(value).is_some() {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        let (Some(got_method), Some(got_exp), Some(got_sig)) = (got_method, got_exp, got_sig)
        else {
            return Err(StatusCode::FORBIDDEN);
        };
        if got_method != method.as_str() {
            return Err(StatusCode::FORBIDDEN);
        }
        let exp: i64 = got_exp.parse().map_err(|_| StatusCode::FORBIDDEN)?;
        let len: Option<u64> = match got_len {
            Some(v) => Some(v.parse().map_err(|_| StatusCode::FORBIDDEN)?),
            None => None,
        };
        let want = self.mac(method, key, exp, len, got_holder);
        if !bool::from(want.as_bytes().ct_eq(got_sig.as_bytes())) {
            return Err(StatusCode::FORBIDDEN);
        }
        if now >= exp {
            return Err(StatusCode::FORBIDDEN);
        }
        // Every URL the relay hands a device names its holder.
        let Some(holder) = got_holder.filter(|h| !h.is_empty()) else {
            return Err(StatusCode::FORBIDDEN);
        };
        Ok(Signed {
            len,
            holder: holder.to_owned(),
        })
    }
}

/// What a valid URL signs besides its method, object and expiry.
#[derive(Debug, PartialEq, Eq)]
struct Signed {
    /// For uploads, the exact length.
    len: Option<u64>,
    /// The tag of the device the URL was issued to.
    holder: String,
}

#[async_trait]
impl ObjectStore for MemoryObjectStore {
    fn presign(&self, p: &Presign<'_>) -> Result<String, StoreError> {
        let secs = i64::try_from(p.expires_secs.max(1)).unwrap_or(i64::MAX / 2000);
        let exp = p.now_ms.saturating_add(secs.saturating_mul(1000));
        let holder = p.holder.map(|d| self.holder_tag(d));
        let sig = self.mac(p.method, p.key, exp, p.content_length, holder.as_deref());
        let len = p
            .content_length
            .map(|n| format!("&n={n}"))
            .unwrap_or_default();
        let holder = holder.map(|h| format!("&h={h}")).unwrap_or_default();
        Ok(format!(
            "{}{PATH}/{}?m={}&e={exp}{len}{holder}&s={sig}",
            self.base,
            p.key,
            p.method.as_str()
        ))
    }

    async fn delete(&self, key: &str, _now_ms: i64) -> Result<(), StoreError> {
        let mut st = self.lock();
        if let Some(b) = st.objects.remove(key) {
            st.held = st.held.saturating_sub(b.len() as u64);
        }
        Ok(())
    }
}

/// Bytes reserved for one upload; released on drop unless committed.
struct Reservation {
    store: Arc<MemoryObjectStore>,
    key: String,
    done: bool,
}

impl Reservation {
    fn commit(mut self, bytes: Bytes) {
        let mut st = self.store.lock();
        st.pending.remove(&self.key);
        st.objects.insert(std::mem::take(&mut self.key), bytes);
        self.done = true;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.done {
            let mut st = self.store.lock();
            if let Some(n) = st.pending.remove(&self.key) {
                st.held = st.held.saturating_sub(n);
            }
        }
    }
}

/// One signed transfer in flight for a device; given back on drop.
struct TransferSlot {
    store: Arc<MemoryObjectStore>,
    holder: String,
}

impl Drop for TransferSlot {
    fn drop(&mut self) {
        let mut st = self.store.lock();
        if let Some(n) = st.transfers.get_mut(&self.holder) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.transfers.remove(&self.holder);
            }
        }
    }
}

/// Most bytes in one frame of a download body, so hyper takes the body a
/// piece at a time as the client reads, rather than all at once.
const CHUNK: usize = 64 * 1024;

/// A download's body: the object, a chunk at a time. The transfer slot
/// stays with the connection (see [`get_inner`]); the body holds it only
/// when there is no connection to hold it.
struct Download {
    rest: Bytes,
    _slot: Option<TransferSlot>,
}

impl HttpBody for Download {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let me = self.get_mut();
        if me.rest.is_empty() {
            return Poll::Ready(None);
        }
        let n = me.rest.len().min(CHUNK);
        Poll::Ready(Some(Ok(Frame::data(me.rest.split_to(n)))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.rest.len() as u64)
    }
}

/// The ciphertext size of `key`'s live record: known to the index, not
/// deleted, purged or expired.
async fn live_size(shared: &Shared, key: &str) -> Option<u64> {
    let id = key.to_owned();
    let now = shared.now();
    match shared.bi(move |ix| ix.get(&id)).await? {
        Ok(Some(r)) if !r.doomed && r.expires_at > now => Some(r.size),
        _ => None,
    }
}

fn store_of(shared: &Shared) -> Option<Arc<MemoryObjectStore>> {
    shared.blobs.as_ref()?.memory.clone()
}

/// Store `bytes` through the upload URL `path_and_query`
/// (`/v1/blobs/{key}?…`) as a completed `PUT` would, with its checks (the
/// signature, the signed length, a live record, room in the store) but no
/// HTTP transfer, so no transfer slot and no deadline. For tests: see
/// [`crate::server::Running::memory_blob_store`].
pub(crate) async fn store_signed(
    shared: &Shared,
    path_and_query: &str,
    bytes: Bytes,
) -> Result<(), StatusCode> {
    let store = store_of(shared).ok_or(StatusCode::NOT_FOUND)?;
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let key = path
        .strip_prefix(PATH)
        .and_then(|k| k.strip_prefix('/'))
        .filter(|k| key_ok(k))
        .ok_or(StatusCode::NOT_FOUND)?;
    let len = match store.check(Method::Put, key, query, shared.now())? {
        Signed { len: Some(n), .. } => n,
        Signed { len: None, .. } => return Err(StatusCode::FORBIDDEN),
    };
    if len != bytes.len() as u64 || live_size(shared, key).await != Some(len) {
        return Err(StatusCode::FORBIDDEN);
    }
    store.reserve(key, len)?.commit(bytes);
    Ok(())
}

fn key_ok(key: &str) -> bool {
    key.parse::<batonly_core::types::Uuid7>().is_ok()
}

/// How long a page's browser may keep a preflight answer, seconds.
const PREFLIGHT_MAX_AGE: &str = "600";

/// The web page a request comes from (#1411, N12): `Ok(None)` with no
/// `Origin` (the apps and the connector), `Ok(Some(origin))` for a page
/// `[browser] origins` lists, and the 403 for any other page (another
/// site, `null`, more than one `Origin`).
#[allow(clippy::result_large_err)] // the refusal is returned at once
fn page_origin(shared: &Shared, headers: &HeaderMap) -> Result<Option<HeaderValue>, Response> {
    match browser_origin(&shared.config.browser, headers) {
        Some(false) => Ok(None),
        Some(true) => Ok(headers.get(header::ORIGIN).cloned()),
        None => Err((
            StatusCode::FORBIDDEN,
            "this web page may not use the relay's file store",
        )
            .into_response()),
    }
}

/// Let a listed page read `r`, whatever its status, so the page can tell a
/// refusal from a network failure.
fn allow_page(mut r: Response, origin: Option<HeaderValue>) -> Response {
    if let Some(o) = origin {
        let h = r.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    r
}

/// `OPTIONS /v1/blobs/{key}`: a listed page's preflight, for `GET` or
/// `PUT` with at most a `Content-Type` header (#1411). Nothing is stored
/// or counted; the URL is checked by the request that follows.
pub(crate) async fn serve_preflight(
    State(shared): State<Arc<Shared>>,
    preauth: Option<Extension<PreAuth>>,
    headers: HeaderMap,
) -> Response {
    let preauth = preauth.map(|e| e.0);
    let r = match page_origin(&shared, &headers) {
        Err(r) => r,
        Ok(None) => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        Ok(Some(origin)) => allow_page(preflight(&headers), Some(origin)),
    };
    close_if_unauthenticated(r, preauth.as_ref())
}

fn preflight(headers: &HeaderMap) -> Response {
    let method = headers
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|v| v.to_str().ok());
    if !matches!(method, Some("GET" | "PUT")) {
        return (StatusCode::FORBIDDEN, "only GET and PUT are allowed").into_response();
    }
    let extra = headers
        .get_all(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .iter()
        .flat_map(|v| v.to_str().unwrap_or("?").split(','))
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .any(|h| !h.eq_ignore_ascii_case("content-type"));
    if extra {
        return (
            StatusCode::FORBIDDEN,
            "only the Content-Type header is allowed",
        )
            .into_response();
    }
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, PUT"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "content-type"),
            (header::ACCESS_CONTROL_MAX_AGE, PREFLIGHT_MAX_AGE),
        ],
    )
        .into_response()
}

/// `PUT /v1/blobs/{key}`: store exactly the signed number of bytes.
pub(crate) async fn serve_put(
    State(shared): State<Arc<Shared>>,
    Path(key): Path<String>,
    preauth: Option<Extension<PreAuth>>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let preauth = preauth.map(|e| e.0);
    let r = match page_origin(&shared, &headers) {
        Err(r) => r,
        Ok(origin) => allow_page(
            put_inner(&shared, &key, preauth.as_ref(), &uri, &headers, body).await,
            origin,
        ),
    };
    close_if_unauthenticated(r, preauth.as_ref())
}

async fn put_inner(
    shared: &Arc<Shared>,
    key: &str,
    preauth: Option<&PreAuth>,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let (shared, key) = (Arc::clone(shared), key.to_owned());
    let Some(store) = store_of(&shared) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !key_ok(&key) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (len, holder) =
        match store.check(Method::Put, &key, uri.query().unwrap_or(""), shared.now()) {
            Ok(Signed {
                len: Some(n),
                holder,
            }) => (n, holder),
            Ok(_) => return StatusCode::FORBIDDEN.into_response(),
            Err(code) => return code.into_response(),
        };
    // A validly signed URL: a transfer, not a connection waiting to
    // authenticate, so its per-IP pre-auth slot goes back (#145).
    if let Some(p) = preauth {
        p.release();
    }
    // The URL signs the exact length, so the upload must declare it: a
    // chunked body (no Content-Length) is refused before it is read, as S3
    // refuses one (relay.md § Blobs). Clients send Content-Length (BlobHttp
    // does); so must anything in front of the relay (Cloudflare keeps it).
    let declared = match headers.get(header::CONTENT_LENGTH) {
        None => {
            return (
                StatusCode::LENGTH_REQUIRED,
                "Content-Length is required: send the signed size, not a chunked body",
            )
                .into_response();
        }
        Some(v) => v.to_str().ok().and_then(|v| v.parse::<u64>().ok()),
    };
    if declared != Some(len) {
        return (
            StatusCode::FORBIDDEN,
            "Content-Length does not match the size this URL signs",
        )
            .into_response();
    }
    if live_size(&shared, &key).await != Some(len) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(limit) = usize::try_from(len) else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let cfg = &shared.config.blobs;
    // Uploads and downloads in flight for this device (#200), held until
    // this upload ends.
    let Some(_slot) = store.begin_transfer(&holder, cfg.max_transfers_per_device) else {
        return too_many(&shared, 1000, "too many blob transfers for this device");
    };
    // A body that stops arriving must not hold its reservation and its
    // connection for ever (#145 L7): 60 s plus its size at the slowest
    // rate waited for, never past the upload grace, after which the
    // sweeper may delete the object.
    let deadline = cfg.transfer_deadline(len);
    // The same upload again, after it landed but its answer was lost (a
    // client retrying a reset connection, #200): success if the bytes are
    // the same, so the retry is idempotent as on S3, where a PUT
    // overwrites. Bounded like an upload: the signed length, the slot
    // and the deadline.
    let stored = store.lock().objects.get(&key).cloned();
    if let Some(stored) = stored {
        return match tokio::time::timeout(deadline, same_bytes(body, &stored)).await {
            Ok(true) => StatusCode::OK.into_response(),
            Ok(false) => (
                StatusCode::CONFLICT,
                "another object is already stored at this URL",
            )
                .into_response(),
            Err(_) => {
                Stats::bump(&shared.stats.blob_transfer_timeouts);
                StatusCode::REQUEST_TIMEOUT.into_response()
            }
        };
    }
    // Reserve before reading, so concurrent uploads cannot overrun the store.
    let reservation = match store.reserve(&key, len) {
        Ok(r) => r,
        Err(code) => return code.into_response(),
    };
    let bytes = match tokio::time::timeout(deadline, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return StatusCode::BAD_REQUEST.into_response(),
        Err(_) => {
            Stats::bump(&shared.stats.blob_transfer_timeouts);
            return StatusCode::REQUEST_TIMEOUT.into_response();
        }
    };
    if bytes.len() as u64 != len {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Deleted or purged while the body was arriving: keep nothing.
    if live_size(&shared, &key).await != Some(len) {
        return StatusCode::FORBIDDEN.into_response();
    }
    reservation.commit(bytes);
    StatusCode::OK.into_response()
}

/// Whether `body` is exactly `stored`. The whole body is read (hyper
/// stops it at the signed `Content-Length`) and hashed a frame at a time,
/// nothing buffered, and the hashes compared in constant time: neither an
/// early answer nor its timing says where the bytes first differ.
async fn same_bytes(mut body: Body, stored: &Bytes) -> bool {
    use http_body_util::BodyExt as _;
    use sha2::{Digest as _, Sha256};
    let mut got = Sha256::new();
    let mut len = 0usize;
    let mut ok = true;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            ok = false;
            break;
        };
        if let Ok(data) = frame.into_data() {
            len += data.len();
            got.update(&data);
        }
    }
    let want = Sha256::digest(stored);
    let same: bool = got.finalize().as_slice().ct_eq(want.as_slice()).into();
    ok && len == stored.len() && same
}

/// `GET /v1/blobs/{key}`.
pub(crate) async fn serve_get(
    State(shared): State<Arc<Shared>>,
    Path(key): Path<String>,
    preauth: Option<Extension<PreAuth>>,
    http: Option<Extension<HttpConn>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let preauth = preauth.map(|e| e.0);
    let http = http.map(|e| e.0);
    let r = match page_origin(&shared, &headers) {
        Err(r) => r,
        Ok(origin) => allow_page(
            get_inner(&shared, &key, preauth.as_ref(), http.as_ref(), &uri).await,
            origin,
        ),
    };
    close_if_unauthenticated(r, preauth.as_ref())
}

async fn get_inner(
    shared: &Arc<Shared>,
    key: &str,
    preauth: Option<&PreAuth>,
    http: Option<&HttpConn>,
    uri: &Uri,
) -> Response {
    let (shared, key) = (Arc::clone(shared), key.to_owned());
    let Some(store) = store_of(&shared) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !key_ok(&key) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let holder = match store.check(Method::Get, &key, uri.query().unwrap_or(""), shared.now()) {
        Ok(Signed { len: None, holder }) => holder,
        Ok(_) => return StatusCode::FORBIDDEN.into_response(),
        Err(code) => return code.into_response(),
    };
    // A validly signed URL: its per-IP pre-auth slot goes back (#145).
    if let Some(p) = preauth {
        p.release();
    }
    if live_size(&shared, &key).await.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(bytes) = store.lock().objects.get(&key).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // The URL is reusable until it expires: bound the transfers this device
    // has in flight, and how long each may take (#200).
    let cfg = &shared.config.blobs;
    let Some(slot) = store.begin_transfer(&holder, cfg.max_transfers_per_device) else {
        return too_many(&shared, 1000, "too many blob transfers for this device");
    };
    // A download's connection serves only it (`Connection: close`, behind a
    // proxy too) and keeps the slot and the deadline until it closes: the
    // end of the body is not the end of the transfer, since hyper and the
    // kernel still hold its last bytes when the body has handed them over,
    // and a client that leaves those unread must not get its slot back or
    // escape the deadline. One connection per download costs a proxy
    // little; a download is large.
    let at = tokio::time::Instant::now() + cfg.transfer_deadline(bytes.len() as u64);
    let body = Download {
        rest: bytes,
        _slot: None,
    };
    let body = match http {
        Some(c) => {
            c.close_at(at);
            c.hold(Box::new(slot));
            body
        }
        // Not served by the relay's own listener (no connection to hold
        // things): the body keeps the slot.
        None => Download {
            _slot: Some(slot),
            ..body
        },
    };
    // Ciphertext behind a bearer URL: no CDN in front (Cloudflare, #38) or
    // shared cache may keep a copy.
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store, private"),
            (header::CONNECTION, "close"),
        ],
        Body::new(body),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "019a7a3e-6000-7000-8000-0000000000b1";

    fn query(url: &str) -> &str {
        url.split_once('?').unwrap().1
    }

    #[test]
    fn signed_urls_check_method_expiry_length_and_signature() {
        let s = MemoryObjectStore::new("http://127.0.0.1:1/", 10).unwrap();
        let put = s
            .presign(&Presign {
                method: Method::Put,
                key: KEY,
                content_length: Some(5),
                now_ms: 1000,
                expires_secs: 2,
                holder: Some("device-a"),
            })
            .unwrap();
        assert!(put.starts_with("http://127.0.0.1:1/v1/blobs/019a7a3e-"));
        let tag = s.holder_tag("device-a");
        assert!(!put.contains("device-a"), "the URL names no device: {put}");
        assert_eq!(
            s.check(Method::Put, KEY, query(&put), 2999),
            Ok(Signed {
                len: Some(5),
                holder: tag.clone()
            })
        );
        // #200: the holder tag is signed, and required.
        let other_tag = s.holder_tag("device-b");
        assert_ne!(tag, other_tag);
        let swapped = query(&put).replace(&tag, &other_tag);
        assert!(s.check(Method::Put, KEY, &swapped, 1000).is_err(), "holder");
        let untagged = s
            .presign(&Presign {
                method: Method::Get,
                key: KEY,
                content_length: None,
                now_ms: 1000,
                expires_secs: 2,
                holder: None,
            })
            .unwrap();
        assert!(
            s.check(Method::Get, KEY, query(&untagged), 1000).is_err(),
            "no holder"
        );
        assert!(
            s.check(Method::Put, KEY, query(&put), 3000).is_err(),
            "expired"
        );
        assert!(
            s.check(Method::Get, KEY, query(&put), 1000).is_err(),
            "method"
        );
        assert!(
            s.check(
                Method::Put,
                "019a7a3e-6000-7000-8000-0000000000b2",
                query(&put),
                1000
            )
            .is_err(),
            "key"
        );
        let longer = query(&put).replace("&n=5", "&n=6");
        assert!(s.check(Method::Put, KEY, &longer, 1000).is_err(), "length");
        let extra = format!("{}&x=1", query(&put));
        assert!(
            s.check(Method::Put, KEY, &extra, 1000).is_err(),
            "unknown param"
        );
        let other = MemoryObjectStore::new("http://127.0.0.1:1", 10).unwrap();
        assert!(
            other.check(Method::Put, KEY, query(&put), 1000).is_err(),
            "other secret"
        );
    }
}
