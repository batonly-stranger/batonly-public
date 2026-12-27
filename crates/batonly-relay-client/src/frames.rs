//! Relay frames ([relay.md](../../../docs/protocol/relay.md)), as Rust types.
//!
//! Schemas: `docs/protocol/schemas/relay-client-frame.schema.json` (client to
//! relay) and `relay-server-frame.schema.json` (relay to client).
//!
//! Every frame is one JSON object in a WebSocket text frame with an `op`
//! field. Requests carry a client-chosen `rid`; the relay answers each with
//! `ok` or `err` carrying the same `rid`, in arrival order. Unknown fields are
//! ignored ([README.md § Versioning policy](../../../docs/protocol/README.md#versioning-policy)).
//!
//! Envelopes inside `push` and `deliver` are carried as [`RawValue`], so the
//! relay stores and forwards the bytes it received and never re-serialises
//! them.

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::limits::Limits;

/// The WebSocket subprotocol.
pub const SUBPROTOCOL: &str = "batonly.relay.v1";
/// The path of the WebSocket endpoint.
pub const WS_PATH: &str = "/v1/ws";
/// The path of the stream endpoint (Mode 3, [mode3.md § 3](../../../docs/protocol/mode3.md#3-the-stream-relay-feature)).
pub const STREAM_PATH: &str = "/v1/stream";
/// The relay's answer to who is asking (C74, #1622): `GET` only,
/// `{"seen_from": "<IPv4>"}`, or `{"seen_from": null}` for a client the
/// relay sees on IPv6 (relay.md § Who is asking).
pub const WHOAMI_PATH: &str = "/v1/whoami";
/// The `hello` feature a relay that serves [`STREAM_PATH`] advertises.
pub const FEATURE_STREAM: &str = "stream";
/// The `hello` feature a relay with a blob backend (not `off`) advertises.
/// Without it, every `blob.put`, `blob.get` and `blob.delete` fails with
/// "not enabled".
pub const FEATURE_BLOBS: &str = "blobs";
/// The wire versions this relay speaks.
pub const VERSIONS: &[u32] = &[1];
/// Context string of the device auth signature.
pub const AUTH_CONTEXT: &[u8] = b"batonly-relay-auth-v1";

/// Close codes ([relay.md § Close codes](../../../docs/protocol/relay.md#close-codes)).
pub mod close {
    /// Normal close.
    pub const NORMAL: u16 = 1000;
    /// Relay storage error; reconnect with backoff.
    pub const INTERNAL: u16 = 1011;
    /// Relay restarting; reconnect with backoff.
    pub const RESTARTING: u16 = 1012;
    /// Malformed frame.
    pub const MALFORMED: u16 = 4000;
    /// Auth failed or timed out.
    pub const AUTH_FAILED: u16 = 4001;
    /// No common version.
    pub const NO_COMMON_VERSION: u16 = 4002;
    /// Closed for repeated rate-limit violations.
    pub const RATE_LIMITED: u16 = 4008;
    /// Replaced by a newer connection of the same device.
    pub const REPLACED: u16 = 4009;
}

/// Relay error codes ([errors.md § Relay layer](../../../docs/protocol/errors.md#relay-layer)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
#[allow(missing_docs)] // each variant is its wire name; errors.md gives the meaning
pub enum ErrorCode {
    #[serde(rename = "relay.bad_request")]
    BadRequest,
    #[serde(rename = "relay.unauthenticated")]
    Unauthenticated,
    #[serde(rename = "relay.auth_failed")]
    AuthFailed,
    #[serde(rename = "relay.unsupported_version")]
    UnsupportedVersion,
    #[serde(rename = "relay.forbidden")]
    Forbidden,
    #[serde(rename = "relay.bad_signature")]
    BadSignature,
    #[serde(rename = "relay.clock_skew")]
    ClockSkew,
    #[serde(rename = "relay.not_allowed")]
    NotAllowed,
    #[serde(rename = "relay.too_large")]
    TooLarge,
    #[serde(rename = "relay.rate_limited")]
    RateLimited,
    #[serde(rename = "relay.mailbox_full")]
    MailboxFull,
    #[serde(rename = "relay.quota_exceeded")]
    QuotaExceeded,
    #[serde(rename = "relay.not_found")]
    NotFound,
    #[serde(rename = "relay.internal")]
    Internal,
    #[serde(rename = "relay.unavailable")]
    Unavailable,
    #[serde(rename = "relay.stream_timeout")]
    StreamTimeout,
}

impl ErrorCode {
    /// Every code, in declaration order (errors.md § Relay layer lists
    /// the same set; a test compares them).
    pub const ALL: [Self; 16] = [
        Self::BadRequest,
        Self::Unauthenticated,
        Self::AuthFailed,
        Self::UnsupportedVersion,
        Self::Forbidden,
        Self::BadSignature,
        Self::ClockSkew,
        Self::NotAllowed,
        Self::TooLarge,
        Self::RateLimited,
        Self::MailboxFull,
        Self::QuotaExceeded,
        Self::NotFound,
        Self::Internal,
        Self::Unavailable,
        Self::StreamTimeout,
    ];

    /// The code as it appears on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "relay.bad_request",
            Self::Unauthenticated => "relay.unauthenticated",
            Self::AuthFailed => "relay.auth_failed",
            Self::UnsupportedVersion => "relay.unsupported_version",
            Self::Forbidden => "relay.forbidden",
            Self::BadSignature => "relay.bad_signature",
            Self::ClockSkew => "relay.clock_skew",
            Self::NotAllowed => "relay.not_allowed",
            Self::TooLarge => "relay.too_large",
            Self::RateLimited => "relay.rate_limited",
            Self::MailboxFull => "relay.mailbox_full",
            Self::QuotaExceeded => "relay.quota_exceeded",
            Self::NotFound => "relay.not_found",
            Self::Internal => "relay.internal",
            Self::Unavailable => "relay.unavailable",
            Self::StreamTimeout => "relay.stream_timeout",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------- client to relay ----------

/// The `op` and `rid` every client frame has, read before the rest.
#[derive(Debug, Clone, Deserialize)]
pub struct Head {
    /// Operation.
    pub op: String,
    /// Request ID, unique on the connection.
    #[serde(default)]
    pub rid: Option<String>,
}

/// Delivery mode chosen in `auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The relay sends `deliver` frames.
    #[default]
    Push,
    /// The client calls `fetch`.
    Pull,
}

/// `auth`: the device answers the `hello` challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Auth {
    /// Device ID (the Ed25519 public key).
    pub device_id: String,
    /// Client clock, ms.
    pub ts: i64,
    /// Wire versions the client speaks.
    pub versions: Vec<u32>,
    /// Client software, for diagnostics. Never logged by the relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Delivery mode.
    #[serde(default)]
    pub mode: Mode,
    /// Unacked items the relay may have delivered on this connection (1–128).
    #[serde(default = "default_window")]
    pub window: u32,
    /// `Ed25519(sk, "batonly-relay-auth-v1" 0x0A JCS({device_id, nonce, relay_id, ts}))`.
    pub sig: String,
}

fn default_window() -> u32 {
    32
}

/// `push`: store an envelope in the recipient's mailbox.
#[derive(Debug, Serialize, Deserialize)]
pub struct Push {
    /// The envelope, exactly as the sender built it.
    pub env: Box<RawValue>,
    /// An open pairing token of the recipient, for a sender it has not allowed yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_token: Option<String>,
}

/// `fetch` (pull mode).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Fetch {
    /// Return items with a cursor above this.
    pub after: u64,
    /// At most this many items (1–100).
    pub limit: u32,
}

/// `ack`: delete items from the mailbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ack {
    /// Cursors to delete. Unknown or already-acked cursors are not an error.
    pub cursors: Vec<u64>,
}

/// `peers.allow` and `peers.remove`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Peer {
    /// The peer's device ID.
    pub device_id: String,
}

/// `pair.open`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairOpen {
    /// base64url of the 32-byte relay token derived from the pairing secret.
    pub token: String,
    /// Ms since the epoch; at most 15 minutes ahead (24 hours and 5 minutes
    /// for an invite token).
    pub expires_at: i64,
    /// Pushes the token allows (1–5; 1–10 for an invite token).
    pub max_uses: u32,
    /// `"invite"` for an invite token (24 hours, up to 10 uses; relay.md §
    /// pair.open and pair.close). Absent means a six-word token, so a frame
    /// from a client that predates invites keeps today's limits. A relay
    /// that predates invites ignores it and refuses an invite token's
    /// `expires_at` (`relay.bad_request`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// `pair.close`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairClose {
    /// The token.
    pub token: String,
}

/// `blob.put`: ask for an upload slot ([relay.md § Blobs](../../../docs/protocol/relay.md#blobs)).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobPut {
    /// Ciphertext bytes the upload will have, exactly.
    pub size: u64,
    /// Devices that may download it, besides the uploader. Each must be on
    /// the uploader's allowlist.
    pub readers: Vec<String>,
    /// When the relay should delete it, ms. Clamped to `limits.blob_max_ttl`.
    pub expires_at: i64,
}

/// `blob.get` and `blob.delete`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobId {
    /// The blob ID from `blob.put`.
    pub blob_id: String,
}

/// Body of the `ok` answer to `blob.put`. `Debug` never shows the URL.
#[derive(Clone, Serialize, Deserialize)]
pub struct BlobPutOk {
    /// The new blob's ID (`UUIDv7`).
    pub blob_id: String,
    /// Pre-signed upload URL: a bearer credential while it lives. Never log it.
    pub url: String,
    /// `"PUT"`.
    pub method: String,
    /// When the URL stops working, ms.
    pub url_expires_at: i64,
    /// When the relay will delete the blob, ms (after clamping).
    pub expires_at: i64,
}

impl std::fmt::Debug for BlobPutOk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobPutOk")
            .field("blob_id", &self.blob_id)
            .field("url", &"<redacted>")
            .field("url_expires_at", &self.url_expires_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Body of the `ok` answer to `blob.get`. `Debug` never shows the URL.
#[derive(Clone, Serialize, Deserialize)]
pub struct BlobGetOk {
    /// Pre-signed download URL: a bearer credential while it lives. Never log it.
    pub url: String,
    /// When the URL stops working, ms.
    pub url_expires_at: i64,
    /// Ciphertext bytes, as given to `blob.put`.
    pub size: u64,
    /// When the relay will delete the blob, ms.
    pub expires_at: i64,
}

impl std::fmt::Debug for BlobGetOk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobGetOk")
            .field("url", &"<redacted>")
            .field("url_expires_at", &self.url_expires_at)
            .field("size", &self.size)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `stream.open`: the one request on a `/v1/stream` connection after
/// `auth` ([mode3.md § 3.1](../../../docs/protocol/mode3.md#31-connections-and-rendezvous)).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamOpen {
    /// Stream ID: base64url of 32 bytes.
    pub sid: String,
    /// The peer device's ID.
    pub peer: String,
}

/// A request with no body (`peers.list`, `device.purge`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Empty {}

/// Ops a client may send, by name.
pub mod op {
    #![allow(missing_docs)]
    pub const AUTH: &str = "auth";
    pub const PUSH: &str = "push";
    pub const FETCH: &str = "fetch";
    pub const ACK: &str = "ack";
    pub const PEERS_ALLOW: &str = "peers.allow";
    pub const PEERS_REMOVE: &str = "peers.remove";
    pub const PEERS_LIST: &str = "peers.list";
    pub const PAIR_OPEN: &str = "pair.open";
    pub const PAIR_CLOSE: &str = "pair.close";
    pub const DEVICE_PURGE: &str = "device.purge";
    pub const BLOB_PUT: &str = "blob.put";
    pub const BLOB_GET: &str = "blob.get";
    pub const BLOB_DELETE: &str = "blob.delete";
    pub const STREAM_OPEN: &str = "stream.open";
}

/// Frames the relay sends on a stream connection, by name.
pub mod stream_op {
    /// The two ends are paired; binary frames now flow.
    pub const ATTACHED: &str = "stream.attached";
    /// The peer's connection closed; wait for it to come back.
    pub const DETACHED: &str = "stream.detached";
}

/// A client frame: `op`, `rid` and the op's fields.
#[derive(Debug, Serialize)]
pub struct Request<'a, T> {
    /// Operation.
    pub op: &'a str,
    /// Request ID.
    pub rid: &'a str,
    /// The op's fields.
    #[serde(flatten)]
    pub body: &'a T,
}

// ---------- relay to client ----------

/// `hello`, sent by the relay on connect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    /// `"hello"`.
    pub op: String,
    /// `1`.
    pub v: u32,
    /// Wire versions the relay speaks.
    pub versions: Vec<u32>,
    /// The relay's host name.
    pub relay_id: String,
    /// Fresh 32-byte challenge, base64url.
    pub nonce: String,
    /// Relay clock, ms.
    pub time: i64,
    /// Limits.
    pub limits: Limits,
    /// Optional relay features, such as `"stream"` (Mode 3). Absent from an
    /// older relay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Where the stream endpoint is (`wss://…/v1/stream`), when the relay
    /// has the `"stream"` feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_url: Option<String>,
}

/// Body of the `ok` answer to `auth`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthOk {
    /// Opaque session ID.
    pub session: String,
    /// Items waiting in the mailbox.
    pub queued: u64,
    /// The client's address as the relay sees it (C74, #1622), when the
    /// relay can believe it; absent from older relays and on a stream
    /// connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_from: Option<String>,
}

/// Body of the `ok` answer to `push`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushOk {
    /// The envelope ID (`h.id`).
    pub id: String,
    /// When the relay will drop the envelope if unacked, ms.
    pub expires_at: i64,
    /// The relay already held (or held) this `(from, id)`; nothing changed.
    pub duplicate: bool,
}

/// Body of the `ok` answer to `peers.list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeersOk {
    /// Device IDs on the allowlist.
    pub peers: Vec<String>,
}

/// A durable notice the relay leaves in a sender's mailbox.
///
/// Notices are stored as this JSON and read back on delivery, possibly by a
/// newer relay. A stored notice that no longer parses is deleted (#242), so
/// a field added here must be `Option` or `#[serde(default)]`, or an upgrade
/// would drop every notice already stored. Never rename or retype a field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// `"expired"`: an envelope this device sent expired unacked.
    #[serde(rename = "type")]
    pub kind: String,
    /// The envelope ID.
    pub id: String,
    /// Its recipient.
    pub to: String,
    /// When it expired, ms.
    pub expired_at: i64,
}

/// One mailbox item as the relay sends it: an envelope or a notice.
#[derive(Debug, Serialize)]
pub struct Item<'a> {
    /// Per-mailbox position.
    pub cursor: u64,
    /// The envelope, as pushed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<&'a RawValue>,
    /// Or a notice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<&'a Notice>,
}

/// Body of the `ok` answer to `fetch`.
#[derive(Debug, Serialize)]
pub struct FetchOk<'a> {
    /// Items, in cursor order.
    pub items: Vec<Item<'a>>,
    /// More items are waiting.
    pub more: bool,
}

/// Receipt states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReceiptState {
    /// The recipient's device was sent the envelope.
    Delivered,
    /// The recipient's device acked it.
    Acked,
}

/// A best-effort receipt to an online sender.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    /// The envelope ID.
    pub id: String,
    /// The recipient.
    pub to: String,
    /// What happened.
    pub state: ReceiptState,
}

/// An `err` answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Err {
    /// The code.
    pub code: ErrorCode,
    /// Human text, never parsed.
    #[serde(default)]
    pub message: String,
    /// When to retry, for `relay.rate_limited` and `relay.mailbox_full`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

/// A relay frame: `op`, optional `rid`, and a body.
#[derive(Debug, Serialize)]
pub struct Frame<'a, T> {
    /// Operation.
    pub op: &'a str,
    /// Request ID this answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rid: Option<&'a str>,
    /// Fields.
    #[serde(flatten)]
    pub body: T,
}

/// Serialise a frame to JSON text.
///
/// # Panics
///
/// Never: every frame type serialises.
#[must_use]
pub fn to_text<T: Serialize>(op: &str, rid: Option<&str>, body: T) -> String {
    serde_json::to_string(&Frame { op, rid, body }).expect("frames serialise")
}

/// The bytes a device signs in `auth`:
/// `"batonly-relay-auth-v1" 0x0A JCS({"device_id", "nonce", "relay_id", "ts"})`
/// ([relay.md § Device auth](../../../docs/protocol/relay.md#device-auth)).
///
/// # Panics
///
/// Never: the object holds only strings and one integer in the safe range
/// (`ts` beyond ±2^53 − 1 is clamped, and then fails the clock check).
#[must_use]
pub fn auth_signing_input(device_id: &str, nonce: &str, relay_id: &str, ts: i64) -> Vec<u8> {
    let ts = ts.clamp(-9_007_199_254_740_991, 9_007_199_254_740_991);
    let body = serde_json::json!({
        "device_id": device_id,
        "nonce": nonce,
        "relay_id": relay_id,
        "ts": ts,
    });
    let mut m = AUTH_CONTEXT.to_vec();
    m.push(b'\n');
    m.extend(batonly_core::jcs::to_vec(&body).expect("strings and a safe integer"));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The codes in the first column of errors.md's table under `## {heading}`.
    fn documented(heading: &str) -> Vec<String> {
        const DOC: &str = include_str!("../../../docs/protocol/errors.md");
        let section = DOC
            .split(&format!("\n## {heading}\n"))
            .nth(1)
            .unwrap_or_else(|| panic!("errors.md has § {heading}"));
        let section = section.split("\n## ").next().unwrap_or(section);
        section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split_once("` |").map(|(c, _)| c.to_owned()))
            .collect()
    }

    /// errors.md § Relay layer lists exactly the codes of [`ErrorCode`],
    /// and `ALL` holds every variant (a new one stops `index` compiling).
    #[test]
    fn the_documented_relay_codes_are_the_error_codes() {
        fn index(c: ErrorCode) -> usize {
            match c {
                ErrorCode::BadRequest => 0,
                ErrorCode::Unauthenticated => 1,
                ErrorCode::AuthFailed => 2,
                ErrorCode::UnsupportedVersion => 3,
                ErrorCode::Forbidden => 4,
                ErrorCode::BadSignature => 5,
                ErrorCode::ClockSkew => 6,
                ErrorCode::NotAllowed => 7,
                ErrorCode::TooLarge => 8,
                ErrorCode::RateLimited => 9,
                ErrorCode::MailboxFull => 10,
                ErrorCode::QuotaExceeded => 11,
                ErrorCode::NotFound => 12,
                ErrorCode::Internal => 13,
                ErrorCode::Unavailable => 14,
                ErrorCode::StreamTimeout => 15,
            }
        }
        for (i, c) in ErrorCode::ALL.into_iter().enumerate() {
            assert_eq!(index(c), i, "{c}");
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
        let mut documented = documented("Relay layer");
        documented.sort_unstable();
        let mut codes: Vec<String> = ErrorCode::ALL
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect();
        codes.sort_unstable();
        assert_eq!(documented, codes);
    }

    #[test]
    fn spec_auth_example_verifies() {
        // validate.py signs these with test device A; check the Rust side agrees.
        let hello: Hello = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.valid.json"
        ))
        .unwrap();
        let auth: Auth = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.valid.json"
        ))
        .unwrap();
        assert_eq!(hello.limits, Limits::default());
        let device: batonly_core::types::DeviceId = auth.device_id.parse().unwrap();
        let sig: [u8; 64] = batonly_core::types::b64u_decode(&auth.sig)
            .unwrap()
            .try_into()
            .unwrap();
        let msg = auth_signing_input(&auth.device_id, &hello.nonce, &hello.relay_id, auth.ts);
        device
            .verifying_key()
            .unwrap()
            .verify_strict(&msg, &ed25519_dalek::Signature::from_bytes(&sig))
            .unwrap();
    }

    #[test]
    fn spec_client_examples_parse() {
        let push: Push = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.push.valid.json"
        ))
        .unwrap();
        assert!(push.pair_token.is_some());
        let fetch: Fetch = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.fetch.valid.json"
        ))
        .unwrap();
        assert_eq!((fetch.after, fetch.limit), (1080, 50));
        let ack: Ack = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.ack.valid.json"
        ))
        .unwrap();
        assert_eq!(ack.cursors, vec![1081, 1082]);
        let open: PairOpen = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.pair-open.valid.json"
        ))
        .unwrap();
        assert_eq!(open.max_uses, 5);
        let item: Item2 = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.notice.valid.json"
        ))
        .unwrap();
        assert_eq!(item.notice.kind, "expired");
        let err: Err = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.err.valid.json"
        ))
        .unwrap();
        assert_eq!(err.code, ErrorCode::MailboxFull);
    }

    #[test]
    fn spec_blob_examples_parse() {
        let put: BlobPut = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.blob-put.valid.json"
        ))
        .unwrap();
        assert_eq!(put.readers.len(), 1);
        let get: BlobId = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.blob-get.valid.json"
        ))
        .unwrap();
        let ok: BlobPutOk = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.blob-put-ok.valid.json"
        ))
        .unwrap();
        assert_eq!(ok.blob_id, get.blob_id);
        assert!(!format!("{ok:?}").contains("X-Amz"));
        let ok: BlobGetOk = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.blob-get-ok.valid.json"
        ))
        .unwrap();
        assert_eq!(ok.size, put.size);
        assert!(!format!("{ok:?}").contains("X-Amz"));
    }

    #[test]
    fn spec_stream_examples_parse() {
        let hello: Hello = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.valid.json"
        ))
        .unwrap();
        assert_eq!(hello.features, vec![FEATURE_STREAM.to_owned()]);
        assert!(
            hello
                .stream_url
                .as_deref()
                .is_some_and(|u| u.starts_with("wss://") && u.ends_with(STREAM_PATH))
        );
        let open: StreamOpen = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-client-frame.stream-open.valid.json"
        ))
        .unwrap();
        assert_eq!(
            batonly_core::types::b64u_decode(&open.sid).unwrap().len(),
            32
        );
        open.peer.parse::<batonly_core::types::DeviceId>().unwrap();
        let err: Err = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/relay-server-frame.stream-timeout.valid.json"
        ))
        .unwrap();
        assert_eq!(err.code, ErrorCode::StreamTimeout);
        assert_eq!(
            to_text(stream_op::ATTACHED, None, Empty {}),
            r#"{"op":"stream.attached"}"#
        );
        // A hello from a relay without streams still parses.
        let old: Hello = serde_json::from_str(
            r#"{"op":"hello","v":1,"versions":[1],"relay_id":"r","nonce":"n","time":1,"limits":{}}"#,
        )
        .unwrap();
        assert!(old.features.is_empty() && old.stream_url.is_none());
        assert_eq!(old.limits.stream_max_open, 8);
    }

    #[derive(Deserialize)]
    struct Item2 {
        notice: Notice,
    }

    #[test]
    fn auth_input_is_context_then_jcs() {
        let m = auth_signing_input("D", "N", "relay.batonly.ai", 1_762_956_120_400);
        assert_eq!(
            String::from_utf8(m).unwrap(),
            "batonly-relay-auth-v1\n{\"device_id\":\"D\",\"nonce\":\"N\",\"relay_id\":\"relay.batonly.ai\",\"ts\":1762956120400}"
        );
    }

    #[test]
    fn error_code_names() {
        for c in [
            ErrorCode::BadRequest,
            ErrorCode::MailboxFull,
            ErrorCode::NotAllowed,
            ErrorCode::StreamTimeout,
        ] {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
    }

    #[test]
    fn frames_flatten_and_keep_raw_envelopes() {
        let env = RawValue::from_string(r#"{"h":{"v":1},"ct":"x","sig":"y"}"#.to_owned()).unwrap();
        let item = Item {
            cursor: 3,
            env: Some(&env),
            notice: None,
        };
        let text = to_text("deliver", None, &item);
        assert_eq!(
            text,
            r#"{"op":"deliver","cursor":3,"env":{"h":{"v":1},"ct":"x","sig":"y"}}"#
        );
        let text = to_text(
            "err",
            Some("7"),
            Err {
                code: ErrorCode::RateLimited,
                message: String::new(),
                retry_after_ms: Some(1000),
            },
        );
        assert_eq!(
            text,
            r#"{"op":"err","rid":"7","code":"relay.rate_limited","message":"","retry_after_ms":1000}"#
        );
    }

    #[test]
    fn auth_defaults() {
        let a: Auth =
            serde_json::from_str(r#"{"device_id":"x","ts":1,"versions":[1],"sig":"s"}"#).unwrap();
        assert_eq!(a.mode, Mode::Push);
        assert_eq!(a.window, 32);
    }
}
