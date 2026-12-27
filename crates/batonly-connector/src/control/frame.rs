//! The control socket's framing (ui-contract.md § 5.2): one JSON object per
//! line, a bounded line reader, the request and `hello` shapes, and the
//! refusal line.

use std::io;

use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _};

/// The API versions this connector speaks.
pub(crate) const API_VERSIONS: &[u64] = &[1];

/// The longest request line, without its `\n` (256 KiB).
pub(crate) const REQUEST_MAX_BYTES: usize = 262_144;

/// The most unsent output one connection may hold (64 MiB), and so the
/// longest line a client reads (ui-contract.md § 5.1, *Limits*).
pub(crate) const OUTPUT_MAX_BYTES: usize = 64 * 1024 * 1024;

/// The codes the socket sends about the connection itself (errors.md
/// § Control socket codes).
pub(crate) mod code {
    /// The connecting process runs as another user.
    pub(crate) const PEER_NOT_SAME_USER: &str = "peer_not_same_user";
    /// The first request is not `hello`.
    pub(crate) const HELLO_REQUIRED: &str = "hello_required";
    /// No API version in common.
    pub(crate) const API_VERSION_UNSUPPORTED: &str = "api_version_unsupported";
    /// Not one JSON object with `id` and `op`, or another top-level member.
    pub(crate) const BAD_FRAME: &str = "bad_frame";
    /// A request line over [`super::REQUEST_MAX_BYTES`].
    pub(crate) const REQUEST_TOO_LARGE: &str = "request_too_large";
    /// The `id` is already open on this connection.
    pub(crate) const DUPLICATE_REQUEST_ID: &str = "duplicate_request_id";
    /// The connection limit is reached and no idle connection could go.
    pub(crate) const TOO_MANY_CONNECTIONS: &str = "too_many_connections";
    /// Over the in-flight or per-minute limit.
    pub(crate) const TOO_MANY_REQUESTS: &str = "too_many_requests";
    /// The connector is stopping.
    pub(crate) const CONNECTOR_STOPPING: &str = "connector_stopping";
    /// The connection already holds a subscription (`events.subscribe`).
    pub(crate) const SUBSCRIPTION_EXISTS: &str = "subscription_exists";
    /// `command.status` names a row number no queued command has (#387 PR
    /// G1).
    pub(crate) const UNKNOWN_COMMAND_ROW: &str = "unknown_command_row";
    /// B's stores could not be read (errors.md § B command results; not a
    /// socket code, so not in [`ALL`]).
    pub(crate) const STORE_ERROR: &str = "store_error";
    /// Every socket code (errors.md § Control socket codes).
    #[cfg(all(test, unix))]
    pub(crate) const ALL: &[&str] = &[
        PEER_NOT_SAME_USER,
        HELLO_REQUIRED,
        API_VERSION_UNSUPPORTED,
        BAD_FRAME,
        REQUEST_TOO_LARGE,
        DUPLICATE_REQUEST_ID,
        TOO_MANY_CONNECTIONS,
        TOO_MANY_REQUESTS,
        CONNECTOR_STOPPING,
        SUBSCRIPTION_EXISTS,
        UNKNOWN_COMMAND_ROW,
    ];
}

/// A refusal line: exactly what `command_refusal` builds, with the
/// request's `id` when there is one (ui-contract.md § 5.2).
pub(crate) fn refusal(id: Option<&str>, code: &str, error: &str, params: Value) -> Value {
    let mut v = crate::daemon::command_refusal(code, error, params);
    if let Some(id) = id {
        v["id"] = Value::from(id);
    }
    v
}

/// One request: `{"id", "op", "params"}`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Request {
    /// Chosen by the client.
    pub id: String,
    /// The operation.
    pub op: String,
    /// `{}` when absent.
    pub params: Map<String, Value>,
}

/// Whether `id` is 1 to 64 bytes of `[A-Za-z0-9_-]`.
pub(crate) fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parse one request line. `Err` is `bad_frame`, with the request's `id`
/// when it was readable and valid.
pub(crate) fn parse_request(line: &[u8]) -> Result<Request, Option<String>> {
    let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(line) else {
        return Err(None);
    };
    let id = match obj.remove("id") {
        Some(Value::String(s)) if valid_id(&s) => s,
        _ => return Err(None),
    };
    let op = match obj.remove("op") {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => return Err(Some(id)),
    };
    let params = match obj.remove("params") {
        None => Map::new(),
        Some(Value::Object(p)) => p,
        Some(_) => return Err(Some(id)),
    };
    if !obj.is_empty() {
        return Err(Some(id));
    }
    Ok(Request { id, op, params })
}

/// What `hello` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hello {
    /// The versions the client speaks.
    pub versions: Vec<u64>,
}

/// The longest `client` and `client_version` a `hello` may carry.
const HELLO_TEXT_MAX: usize = 64;

/// Parse `hello`'s params: `versions` (non-negative integers, at least one),
/// and, when present, `client` and `client_version` as short strings.
/// `None` is `bad_frame`.
pub(crate) fn parse_hello(params: &Map<String, Value>) -> Option<Hello> {
    let versions = params.get("versions")?.as_array()?;
    if versions.is_empty() || versions.len() > 64 {
        return None;
    }
    let versions = versions
        .iter()
        .map(Value::as_u64)
        .collect::<Option<Vec<_>>>()?;
    for key in ["client", "client_version"] {
        match params.get(key) {
            None => {}
            Some(Value::String(s)) if s.len() <= HELLO_TEXT_MAX => {}
            Some(_) => return None,
        }
    }
    Some(Hello { versions })
}

/// The highest version both sides speak.
pub(crate) fn choose_version(client: &[u64]) -> Option<u64> {
    API_VERSIONS
        .iter()
        .copied()
        .filter(|v| client.contains(v))
        .max()
}

/// The refusal of a `hello` with no version in common.
pub(crate) fn version_refusal(id: &str) -> Value {
    refusal(
        Some(id),
        code::API_VERSION_UNSUPPORTED,
        "this connector speaks none of the client's API versions; update `batonly` or the app",
        json!({"supported": API_VERSIONS}),
    )
}

/// A request line over the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooLarge;

/// Reads lines of at most `limit` bytes (plus `\n`). It holds at most
/// `limit` + one read's bytes, so memory stays bounded whatever the peer
/// sends. [`Self::read_some`] is cancel-safe: bytes read are kept.
pub(crate) struct LineReader<R> {
    inner: R,
    buf: Vec<u8>,
    limit: usize,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    pub(crate) fn new(inner: R, limit: usize) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            limit,
        }
    }

    /// Read what is there; `Ok(0)` at the end of the stream.
    pub(crate) async fn read_some(&mut self) -> io::Result<usize> {
        let mut chunk = [0u8; 8192];
        let n = self.inner.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// The next whole line, without its `\n`, if one is buffered.
    pub(crate) fn take_line(&mut self) -> Result<Option<Vec<u8>>, TooLarge> {
        match self.buf.iter().position(|&b| b == b'\n') {
            Some(i) if i > self.limit => Err(TooLarge),
            Some(i) => {
                let mut line: Vec<u8> = self.buf.drain(..=i).collect();
                line.pop();
                Ok(Some(line))
            }
            None if self.buf.len() > self.limit => Err(TooLarge),
            None => Ok(None),
        }
    }

    /// Whether part of a line is buffered.
    pub(crate) fn has_partial(&self) -> bool {
        !self.buf.is_empty()
    }
}
