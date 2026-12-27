//! A minimal relay client, for the connector, A's app, the CLI and tests.
//!
//! One task owns the socket. [`Client::request`] sends a request and reads
//! frames until the answer with the same `rid` arrives, keeping any
//! `deliver` and `receipt` frames that come first for [`Client::next_event`].
//! The relay answers in arrival order, so this needs no background task.
//!
//! The client does not build or open envelopes; that is `batonly-core`'s job
//! (#11). It takes and returns them as JSON.

use std::collections::VecDeque;

use batonly_core::types::{DeviceId, b64u_encode};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::frames::{
    self, Ack, Auth, AuthOk, BlobGetOk, BlobId, BlobPut, BlobPutOk, Empty, ErrorCode, Fetch, Hello,
    Mode, Notice, PairClose, PairOpen, Peer, PeersOk, PushOk, Receipt, Request, SUBPROTOCOL,
    VERSIONS, auth_signing_input, op,
};

/// A client failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// WebSocket or network failure.
    #[error("websocket: {0}")]
    Ws(#[from] tungstenite::Error),
    /// The relay answered `err`. The relay's `message` is shown through
    /// [`batonly_core::log::untrusted`] (quoted, on one line, without
    /// control characters), so this error can go into a log line or onto a
    /// terminal as it is.
    #[error("relay error {code}: {}", batonly_core::log::untrusted(message))]
    Relay {
        /// The code.
        code: ErrorCode,
        /// Human text, as the relay sent it: never parsed, and escaped
        /// before it is shown.
        message: String,
        /// When to retry, if the relay said.
        retry_after_ms: Option<u64>,
    },
    /// The relay closed the connection, with this close code if it gave one.
    #[error("connection closed ({0:?})")]
    Closed(Option<u16>),
    /// The relay sent something this client does not understand.
    #[error("protocol: {0}")]
    Protocol(String),
    /// A call gave up after this long: [`within`] (no byte went either way
    /// for its limit, or the call ran past [`WITHIN_CAP`] times it; the
    /// connection must be dropped) or a bounded cleanup call in pairing
    /// (the connection stays usable: a late answer is skipped by its `rid`).
    #[error("no answer: gave up after {0:?}")]
    Timeout(std::time::Duration),
    /// The URL is not `wss://` and its host (named here) is not this
    /// computer, as a name or by the addresses it resolves to: refused
    /// before anything is sent, since the device's `auth` and who it
    /// talks to would cross the network in cleartext. The same on every
    /// attempt: not a failure to retry.
    #[error(
        "refusing a connection without TLS to {0}: use wss:// (ws:// is allowed only to a loopback address)"
    )]
    Cleartext(String),
}

impl ClientError {
    /// The relay error code, if this is a relay `err`.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Relay { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// The relay's `retry_after_ms`, if this is a relay `err` that has one,
    /// at most [`MAX_RETRY_AFTER`].
    #[must_use]
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::Relay {
                retry_after_ms: Some(ms),
                ..
            } => Some(std::time::Duration::from_millis(*ms).min(MAX_RETRY_AFTER)),
            _ => None,
        }
    }
}

/// The longest `retry_after_ms` a client honours. The relay's longest
/// legitimate one is about an hour (the per-device auth bucket refills over
/// an hour); a larger one is a relay bug (say, microseconds sent as
/// milliseconds), and must not park a client until it is restarted.
pub const MAX_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

#[cfg(test)]
mod protocol_error_tests {
    #[test]
    fn retry_after_is_capped_at_an_hour() {
        let e = |ms| super::ClientError::Relay {
            code: super::ErrorCode::RateLimited,
            message: String::new(),
            retry_after_ms: ms,
        };
        let ms = std::time::Duration::from_millis;
        assert_eq!(e(Some(1_500)).retry_after(), Some(ms(1_500)));
        assert_eq!(e(Some(3_600_000)).retry_after(), Some(ms(3_600_000)));
        assert_eq!(
            e(Some(3_600_000_000)).retry_after(),
            Some(super::MAX_RETRY_AFTER)
        );
        assert_eq!(
            e(Some(u64::MAX)).retry_after(),
            Some(super::MAX_RETRY_AFTER)
        );
        assert_eq!(e(None).retry_after(), None);
    }

    #[test]
    fn the_relays_message_is_shown_escaped() {
        let e = super::ClientError::Relay {
            code: super::ErrorCode::Internal,
            message: "oops\nerror: forged line\u{1b}]0;title\u{7}\u{1b}[2J".into(),
            retry_after_ms: None,
        };
        let text = e.to_string();
        assert!(!text.chars().any(char::is_control), "{text}");
        assert_eq!(
            text,
            r#"relay error relay.internal: "oops\nerror: forged line\u{1b}]0;title\u{7}\u{1b}[2J""#
        );
    }

    #[test]
    fn json_errors_never_quote_the_frame() {
        let e = serde_json::from_str::<u64>(r#""https://blobs.example/x?X-Amz-Signature=abc""#)
            .unwrap_err();
        let text = super::protocol_error(&e).to_string();
        assert!(!text.contains("blobs.example"), "{text}");
        assert!(!text.contains("Signature"), "{text}");
    }
}

/// A [`ClientError::Protocol`] for a JSON error that never quotes the
/// input: frames carry pre-signed URLs, which must not reach a log.
fn protocol_error(e: &serde_json::Error) -> ClientError {
    ClientError::Protocol(format!(
        "malformed frame ({:?} error at line {}, column {})",
        e.classify(),
        e.line(),
        e.column()
    ))
}

/// Result of a client call.
pub type Result<T> = std::result::Result<T, ClientError>;

/// Connection options.
#[derive(Debug, Clone)]
pub struct Options {
    /// The relay host name to sign in `auth`. Defaults to the host of the URL
    /// dialled: never copied from `hello` (relay.md § Device auth, step 3).
    pub relay_id: Option<String>,
    /// Delivery mode.
    pub mode: Mode,
    /// Delivery window (1–128).
    pub window: u32,
    /// Timestamp to sign, ms; `None` uses the system clock. For tests with a
    /// manual relay clock.
    pub ts: Option<i64>,
    /// The TLS client configuration for `wss://`; `None` trusts the
    /// platform's root certificates. For tests against a relay with a
    /// self-signed certificate.
    pub tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    /// The socket's send buffer (`SO_SNDBUF`), bytes; `None` leaves the
    /// system's. Kept small by default ([`SEND_BUFFER`]) so that on a slow
    /// uplink the bytes of a large frame leave this process steadily,
    /// which [`within`] counts as progress, instead of vanishing into a
    /// large kernel buffer while nothing seems to happen.
    pub send_buffer: Option<u32>,
}

/// The default [`Options::send_buffer`]: 128 KiB. That drains in 30 s
/// (the connector's request limit) down to about 35 kbit/s, or about
/// 70 kbit/s on Linux, which doubles `SO_SNDBUF`; and it still allows
/// about 5 Mbit/s at 200 ms round trip. Setting it turns off the kernel's
/// send-buffer autotuning for this socket, which is harmless here:
/// envelopes are at most 384 KiB, and blobs go over HTTPS, not this
/// socket.
pub const SEND_BUFFER: u32 = 128 * 1024;

impl Default for Options {
    fn default() -> Self {
        Self {
            relay_id: None,
            mode: Mode::Push,
            window: 32,
            ts: None,
            tls: None,
            send_buffer: Some(SEND_BUFFER),
        }
    }
}

/// Something the relay sent unasked.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// A mailbox item.
    Deliver(Delivered),
    /// A receipt for an envelope this device sent.
    Receipt {
        /// Envelope ID.
        id: String,
        /// Its recipient.
        to: String,
        /// `"delivered"` or `"acked"`.
        state: frames::ReceiptState,
    },
}

/// A mailbox item as the client sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivered {
    /// Cursor, for `ack`.
    pub cursor: u64,
    /// The envelope, if this is one.
    pub env: Option<Value>,
    /// The notice, if this is one.
    pub notice: Option<Notice>,
}

#[derive(serde::Deserialize)]
struct ItemIn {
    cursor: u64,
    #[serde(default)]
    env: Option<Value>,
    #[serde(default)]
    notice: Option<Notice>,
}

impl From<ItemIn> for Delivered {
    fn from(i: ItemIn) -> Self {
        Self {
            cursor: i.cursor,
            env: i.env,
            notice: i.notice,
        }
    }
}

#[derive(serde::Deserialize)]
struct FetchIn {
    items: Vec<ItemIn>,
    more: bool,
}

pub(crate) type Socket = WebSocketStream<MaybeTlsStream<Metered>>;

/// Raw bytes each way on one TCP connection (TLS included), updated as the
/// socket reads and writes, and readable while a call holds the
/// [`Client`]: the progress [`within`] looks for.
#[derive(Debug)]
struct Meter {
    base: std::time::Instant,
    /// Bytes read plus bytes written.
    bytes: std::sync::atomic::AtomicU64,
    /// When a byte was last read, ms after `base`.
    read_at_ms: std::sync::atomic::AtomicU64,
}

impl Meter {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            base: std::time::Instant::now(),
            bytes: std::sync::atomic::AtomicU64::new(0),
            read_at_ms: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn add(&self, n: usize, read: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        if n == 0 {
            return;
        }
        self.bytes.fetch_add(n as u64, Relaxed);
        if read {
            let ms = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.read_at_ms.store(ms, Relaxed);
        }
    }

    fn bytes(&self) -> u64 {
        self.bytes.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn read_at(&self) -> std::time::Instant {
        let ms = self.read_at_ms.load(std::sync::atomic::Ordering::Relaxed);
        self.base + std::time::Duration::from_millis(ms)
    }
}

/// A TCP stream that counts its bytes into a [`Meter`].
#[derive(Debug)]
pub(crate) struct Metered {
    tcp: TcpStream,
    meter: std::sync::Arc<Meter>,
}

impl tokio::io::AsyncRead for Metered {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut this.tcp).poll_read(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(()))) {
            this.meter.add(buf.filled().len() - before, true);
        }
        r
    }
}

impl tokio::io::AsyncWrite for Metered {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let r = std::pin::Pin::new(&mut this.tcp).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = r {
            this.meter.add(n, false);
        }
        r
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let r = std::pin::Pin::new(&mut this.tcp).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = r {
            this.meter.add(n, false);
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().tcp).poll_shutdown(cx)
    }
}

/// Whether `uri` gets TLS: only `wss://` does.
fn with_tls(uri: &tungstenite::http::Uri) -> bool {
    uri.scheme_str() == Some("wss")
}

/// The rule every connection of this client is held to, whatever its
/// caller checked: TLS (`wss://`), or a host that is this computer
/// (`localhost` or a loopback address, as local tests and a relay on the
/// same machine use). `ws://` to anything else would send the device's
/// `auth` and its traffic's metadata in cleartext; envelopes stay sealed
/// end to end either way. [`dial_addrs`] holds the addresses the host
/// resolves to to the same rule.
///
/// # Errors
///
/// [`ClientError::Cleartext`] naming the host.
fn check_cleartext(uri: &tungstenite::http::Uri) -> Result<()> {
    if with_tls(uri) {
        return Ok(());
    }
    let host = uri.host().unwrap_or_default();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let local = bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if local {
        Ok(())
    } else {
        Err(ClientError::Cleartext(host.to_owned()))
    }
}

/// Whether [`dial_addrs`] may connect to `ip`: any address with TLS, without it
/// only a loopback one ([`check_cleartext`]'s rule, applied to what the
/// host resolved to: a `localhost` that resolves elsewhere is not this
/// computer).
fn may_dial(tls: bool, ip: std::net::IpAddr) -> bool {
    tls || ip.is_loopback()
}

/// Dial the URL's host and port (each resolved address in turn), with
/// `send_buffer` as the socket's send buffer.
///
/// # Errors
///
/// As [`dial_addrs`], or the host does not resolve.
async fn dial(
    req: &tokio_tungstenite::tungstenite::handshake::client::Request,
    send_buffer: Option<u32>,
) -> Result<TcpStream> {
    use std::io::{Error, ErrorKind};
    let uri = req.uri();
    let host = uri.host().ok_or_else(|| {
        tungstenite::Error::Io(Error::new(ErrorKind::InvalidInput, "the URL has no host"))
    })?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let tls = with_tls(uri);
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let addrs = tokio::net::lookup_host((bare, port))
        .await
        .map_err(tungstenite::Error::Io)?;
    dial_addrs(host, tls, addrs, send_buffer).await
}

/// Connect to the first of `addrs` (what `host` resolved to) that answers.
/// Without TLS, only loopback addresses are tried ([`may_dial`]).
///
/// # Errors
///
/// The last connection failure; [`ClientError::Cleartext`] when nothing
/// was tried because no address is this computer (the same every time,
/// so not a failure to retry); or the host has no address.
async fn dial_addrs(
    host: &str,
    tls: bool,
    addrs: impl Iterator<Item = std::net::SocketAddr>,
    send_buffer: Option<u32>,
) -> Result<TcpStream> {
    let io = |e: std::io::Error| ClientError::Ws(tungstenite::Error::Io(e));
    let mut last = None;
    let mut skipped = false;
    for addr in addrs {
        if !may_dial(tls, addr.ip()) {
            skipped = true;
            continue;
        }
        let socket = if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()
        } else {
            tokio::net::TcpSocket::new_v6()
        }
        .map_err(io)?;
        if let Some(n) = send_buffer {
            socket.set_send_buffer_size(n).map_err(io)?;
        }
        match socket.connect(addr).await {
            Ok(tcp) => {
                tcp.set_nodelay(true).map_err(io)?;
                return Ok(tcp);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => io(e),
        None if skipped => ClientError::Cleartext(host.to_owned()),
        None => io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the host has no address",
        )),
    })
}

/// How many times its limit a [`within`] call may take in all, progress or
/// not: 20, so 10 minutes for the connector's 30 s.
pub const WITHIN_CAP: u32 = 20;

/// Run `call` on `client`, giving up when the connection makes no progress
/// (no byte read or written, TLS included) for `limit`: a large frame on a
/// slow link that keeps moving is not cut off, a half-open connection is.
/// With [`Options::send_buffer`] small, a slow upload shows as steady
/// writes. Whatever the progress, the call is given up after
/// [`WITHIN_CAP`] times `limit`, so a relay that never answers but keeps
/// sending other frames (receipts, pongs) cannot hold the caller forever.
///
/// # Errors
///
/// [`ClientError::Timeout`] with `limit` when no progress was made for it,
/// or with the cap when the call ran past it; the connection must then be
/// dropped (a write may have been cut short). Otherwise whatever `call`
/// returned.
pub async fn within<T, E: From<ClientError>>(
    client: &mut Client,
    limit: std::time::Duration,
    call: impl AsyncFnOnce(&mut Client) -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    let meter = std::sync::Arc::clone(&client.meter);
    let cap = limit.saturating_mul(WITHIN_CAP);
    let started = tokio::time::Instant::now();
    let fut = call(client);
    tokio::pin!(fut);
    let mut seen = meter.bytes();
    loop {
        let wait = limit.min(cap.saturating_sub(started.elapsed()));
        if let Ok(r) = tokio::time::timeout(wait, &mut fut).await {
            return r;
        }
        if started.elapsed() >= cap {
            return Err(ClientError::Timeout(cap).into());
        }
        let now = meter.bytes();
        if now == seen {
            return Err(ClientError::Timeout(limit).into());
        }
        seen = now;
    }
}

/// Deliveries that may wait unread beyond the window before the connection
/// is given up: room for a relay that counts its window a little
/// differently, nothing more.
pub const DELIVERY_SLACK: usize = 8;

/// Receipts kept unread at once. Receipts are best effort (relay.md
/// § Receipts and notices), so one that arrives past this is dropped.
pub const RECEIPT_BACKLOG: usize = 1024;

/// The longest envelope or device ID a kept receipt may carry, in bytes.
/// Real IDs are far shorter (an envelope ID is a 36-character UUID); a
/// receipt with a longer `id` or `to` is dropped, so that the receipts kept
/// are bounded in bytes as well as in count.
pub const RECEIPT_ID_MAX: usize = 128;

/// The bound on the events kept while a request waits for its answer, so
/// what a connection can make this process hold does not grow with what
/// the relay sends. The relay keeps at most `window` items unacked
/// (relay.md § deliver), and an item is acked only after it was read
/// from the queue, so more than that waiting is a protocol error.
#[derive(Debug)]
struct Backlog {
    max_deliveries: usize,
    deliveries: usize,
    receipts: usize,
}

impl Backlog {
    fn new(window: u32) -> Self {
        Self {
            max_deliveries: (window as usize).saturating_add(DELIVERY_SLACK),
            deliveries: 0,
            receipts: 0,
        }
    }

    /// Count `e` in. `Ok(false)` when it is to be dropped instead of kept.
    fn take(&mut self, e: &Event) -> Result<bool> {
        match e {
            Event::Deliver(_) if self.deliveries >= self.max_deliveries => {
                Err(ClientError::Protocol(format!(
                    "more than {} deliveries waiting: the relay sent past the window",
                    self.max_deliveries
                )))
            }
            Event::Deliver(_) => {
                self.deliveries += 1;
                Ok(true)
            }
            Event::Receipt { id, to, .. }
                if id.len() > RECEIPT_ID_MAX || to.len() > RECEIPT_ID_MAX =>
            {
                Ok(false)
            }
            Event::Receipt { .. } if self.receipts >= RECEIPT_BACKLOG => Ok(false),
            Event::Receipt { .. } => {
                self.receipts += 1;
                Ok(true)
            }
        }
    }

    /// Count `e` out, once it was handed to the caller.
    fn release(&mut self, e: &Event) {
        match e {
            Event::Deliver(_) => self.deliveries = self.deliveries.saturating_sub(1),
            Event::Receipt { .. } => self.receipts = self.receipts.saturating_sub(1),
        }
    }
}

/// An authenticated relay connection.
pub struct Client {
    ws: Socket,
    next_rid: u64,
    events: VecDeque<Event>,
    /// How many deliveries and receipts may wait in `events`.
    backlog: Backlog,
    hello: Hello,
    hello_at: std::time::Instant,
    /// When a frame of any kind (a pong too) last arrived.
    heard_at: std::time::Instant,
    device: DeviceId,
    /// The URL this connection was made to, as the caller gave it.
    url: String,
    /// Frames and payload bytes each way, for the disconnect log (#181).
    traffic: Traffic,
    /// The relay's close frame, once one arrived: its reason.
    close_reason: Option<String>,
    /// Raw bytes each way, for [`within`] and [`Client::last_received`].
    meter: std::sync::Arc<Meter>,
}

/// WebSocket frames and their payload bytes, each way, on one connection.
/// Payload only: no WebSocket or TLS framing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Frames received (pongs and close frames too).
    pub frames_in: u64,
    /// Their payload bytes.
    pub bytes_in: u64,
    /// Frames sent (pings too).
    pub frames_out: u64,
    /// Their payload bytes.
    pub bytes_out: u64,
}

/// Why a relay connection ended, classified for the log so that a
/// disconnect can be matched against the relay's journald and Cloudflare
/// (#181).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectCause {
    /// rustls could not decrypt a TLS record from the peer (rustls'
    /// "cannot decrypt peer's message"; it answers with a `bad_record_mac`
    /// alert): the bytes that arrived were not what the peer's TLS layer
    /// encrypted.
    TlsDecrypt,
    /// The peer sent a fatal TLS alert (its description).
    TlsAlert(String),
    /// Any other TLS failure.
    Tls(String),
    /// The TCP connection was reset.
    TcpReset,
    /// TCP closed with no TLS `close_notify` first.
    EofWithoutCloseNotify,
    /// The stream ended cleanly (TLS `close_notify`, or TCP EOF on `ws://`)
    /// with no WebSocket close frame.
    EndedWithoutClose,
    /// Another I/O error: its kind and text.
    Io(String),
    /// The relay sent a WebSocket close frame.
    WsClose {
        /// Its code, if it had one.
        code: Option<u16>,
        /// Its reason, possibly empty.
        reason: String,
    },
    /// Nothing heard from the relay, not even a pong, for this long.
    PingTimeout(std::time::Duration),
    /// A request (or a step of several) was given up after this long: no
    /// progress (no byte either way) for its limit, or it ran past its
    /// absolute cap.
    StepTimeout(std::time::Duration),
    /// The relay answered `err` where the caller needed `ok`.
    Relay(ErrorCode),
    /// A frame this client does not understand, or another WebSocket error.
    Protocol(String),
    /// This side ended the connection: the reason.
    Local(String),
}

impl DisconnectCause {
    /// Classify a client error. A close frame's reason is not in the error;
    /// [`Client::disconnect_cause`] adds it.
    #[must_use]
    pub fn of(e: &ClientError) -> Self {
        use tungstenite::error::ProtocolError;
        match e {
            ClientError::Ws(tungstenite::Error::Io(io)) => Self::of_io(io),
            ClientError::Ws(tungstenite::Error::Tls(t)) => Self::Tls(t.to_string()),
            ClientError::Ws(
                tungstenite::Error::ConnectionClosed
                | tungstenite::Error::AlreadyClosed
                | tungstenite::Error::Protocol(ProtocolError::ResetWithoutClosingHandshake),
            )
            | ClientError::Closed(None) => Self::EndedWithoutClose,
            ClientError::Ws(other) => Self::Protocol(other.to_string()),
            ClientError::Closed(Some(code)) => Self::WsClose {
                code: Some(*code),
                reason: String::new(),
            },
            ClientError::Relay { code, .. } => Self::Relay(*code),
            ClientError::Protocol(p) => Self::Protocol(p.clone()),
            ClientError::Timeout(d) => Self::StepTimeout(*d),
            ClientError::Cleartext(_) => Self::Local(e.to_string()),
        }
    }

    fn of_io(io: &std::io::Error) -> Self {
        // tokio-rustls reports a TLS failure as `InvalidData` around the
        // `rustls::Error`.
        if let Some(t) = io.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
            return match t {
                rustls::Error::DecryptError => Self::TlsDecrypt,
                rustls::Error::AlertReceived(a) => Self::TlsAlert(format!("{a:?}")),
                other => Self::Tls(other.to_string()),
            };
        }
        match io.kind() {
            std::io::ErrorKind::ConnectionReset => Self::TcpReset,
            // rustls: "peer closed connection without sending TLS close_notify".
            std::io::ErrorKind::UnexpectedEof => Self::EofWithoutCloseNotify,
            kind => Self::Io(format!("{kind:?}: {io}")),
        }
    }
}

impl std::fmt::Display for DisconnectCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TlsDecrypt => f.write_str("tls-decrypt-error (cannot decrypt peer's message)"),
            Self::TlsAlert(a) => write!(f, "tls-alert-received ({a})"),
            Self::Tls(t) => write!(f, "tls-error ({t})"),
            Self::TcpReset => f.write_str("tcp-reset"),
            Self::EofWithoutCloseNotify => f.write_str("eof-without-tls-close-notify"),
            Self::EndedWithoutClose => f.write_str("ended-without-ws-close"),
            Self::Io(t) => write!(f, "io-error ({t})"),
            Self::WsClose { code, reason } => {
                f.write_str("ws-close")?;
                if let Some(c) = code {
                    write!(f, " code={c}")?;
                }
                if !reason.is_empty() {
                    write!(f, " reason={reason:?}")?;
                }
                Ok(())
            }
            Self::PingTimeout(d) => write!(f, "ping-timeout (silent {:.1}s)", d.as_secs_f64()),
            Self::StepTimeout(d) => {
                write!(f, "step-timeout (gave up after {:.1}s)", d.as_secs_f64())
            }
            Self::Relay(code) => write!(f, "relay-error ({code})"),
            Self::Protocol(p) => write!(f, "protocol ({p})"),
            Self::Local(why) => write!(f, "local ({why})"),
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

/// Open the WebSocket and read `hello`, without authenticating. For tests of
/// the auth step itself.
///
/// # Errors
///
/// Connection failure, or no `hello`.
pub async fn connect_raw(url: &str) -> Result<(RawConn, Hello)> {
    connect_raw_with(url, &Options::default()).await
}

/// [`connect_raw`] with `opts`' TLS configuration and send buffer. Every
/// connection this crate makes to a relay starts here, so the cleartext
/// rule is applied here: `wss://`, or `ws://` to this computer only.
///
/// # Errors
///
/// [`ClientError::Cleartext`] before anything is dialled (or once the
/// host resolved to no loopback address), a connection failure, or no
/// `hello`.
pub async fn connect_raw_with(url: &str, opts: &Options) -> Result<(RawConn, Hello)> {
    let mut req = url.into_client_request()?;
    check_cleartext(req.uri())?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(1 << 20))
        .max_frame_size(Some(1 << 20));
    let tcp = dial(&req, opts.send_buffer).await?;
    let meter = Meter::new();
    let stream = Metered {
        tcp,
        meter: std::sync::Arc::clone(&meter),
    };
    let connector = opts.tls.clone().map(tokio_tungstenite::Connector::Rustls);
    let (ws, _) =
        tokio_tungstenite::client_async_tls_with_config(req, stream, Some(config), connector)
            .await?;
    let mut raw = RawConn { ws, meter };
    let hello: Hello = serde_json::from_value(raw.recv_json().await?).map_err(|e| {
        // serde quotes the relay's values in its errors.
        ClientError::Protocol(format!(
            "expected hello: {}",
            batonly_core::log::untrusted(&e.to_string())
        ))
    })?;
    if hello.op != "hello" {
        return Err(ClientError::Protocol("expected hello".to_owned()));
    }
    Ok((raw, hello))
}

/// A frame read by [`RawConn::recv_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawFrame {
    /// A text frame, parsed.
    Json(Value),
    /// A binary frame (streams).
    Binary(Vec<u8>),
}

/// A WebSocket to the relay with no request bookkeeping: send any text, read
/// any frame. For protocol tests.
pub struct RawConn {
    ws: Socket,
    meter: std::sync::Arc<Meter>,
}

impl std::fmt::Debug for RawConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawConn").finish_non_exhaustive()
    }
}

impl RawConn {
    /// The WebSocket itself, for the stream driver.
    pub(crate) fn into_socket(self) -> Socket {
        self.ws
    }

    /// Send a text frame.
    ///
    /// # Errors
    ///
    /// Socket failure.
    pub async fn send_text(&mut self, text: String) -> Result<()> {
        self.ws.send(Message::Text(text.into())).await?;
        Ok(())
    }

    /// Send a binary frame.
    ///
    /// # Errors
    ///
    /// Socket failure.
    pub async fn send_binary(&mut self, bytes: Vec<u8>) -> Result<()> {
        self.ws.send(Message::Binary(bytes.into())).await?;
        Ok(())
    }

    /// The next JSON frame. A close frame is [`ClientError::Closed`] with its code.
    ///
    /// # Errors
    ///
    /// Socket failure, close, or a frame that is not JSON.
    pub async fn recv_json(&mut self) -> Result<Value> {
        loop {
            match self.ws.next().await {
                None => return Err(ClientError::Closed(None)),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(Message::Text(t))) => {
                    return serde_json::from_str(t.as_str())
                        .map_err(|e| ClientError::Protocol(format!("frame is not JSON: {e}")));
                }
                Some(Ok(Message::Close(c))) => {
                    return Err(ClientError::Closed(c.map(|c| u16::from(c.code))));
                }
                Some(Ok(_)) => {}
            }
        }
    }

    /// The next text (as JSON) or binary frame. A close frame is
    /// [`ClientError::Closed`] with its code. For stream tests.
    ///
    /// # Errors
    ///
    /// Socket failure, close, or a text frame that is not JSON.
    pub async fn recv_frame(&mut self) -> Result<RawFrame> {
        loop {
            match self.ws.next().await {
                None => return Err(ClientError::Closed(None)),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(Message::Text(t))) => {
                    return serde_json::from_str(t.as_str())
                        .map(RawFrame::Json)
                        .map_err(|e| ClientError::Protocol(format!("frame is not JSON: {e}")));
                }
                Some(Ok(Message::Binary(b))) => return Ok(RawFrame::Binary(b.to_vec())),
                Some(Ok(Message::Close(c))) => {
                    return Err(ClientError::Closed(c.map(|c| u16::from(c.code))));
                }
                Some(Ok(_)) => {}
            }
        }
    }

    /// Read until the relay closes; return its close code.
    pub async fn closed(&mut self) -> Option<u16> {
        loop {
            match self.recv_json().await {
                Err(ClientError::Closed(c)) => return c,
                Err(_) => return None,
                Ok(_) => {}
            }
        }
    }
}

/// The `client` string every device sends in `auth`: the same for A's app,
/// A's CLI and B's connector, and for every version, so the relay is not
/// told which role a device plays or which build it runs (RL-02).
pub const CLIENT_NAME: &str = "batonly";

/// The `auth` frame for `hello`, signed with `key`.
#[must_use]
pub fn auth_frame(key: &SigningKey, nonce: &str, relay_id: &str, opts: &Options) -> Auth {
    let device = DeviceId::from_verifying_key(&key.verifying_key());
    let ts = opts
        .ts
        .unwrap_or_else(|| batonly_core::types::Timestamp::now().unix_millis());
    let sig = key.sign(&auth_signing_input(device.as_str(), nonce, relay_id, ts));
    Auth {
        device_id: device.as_str().to_owned(),
        ts,
        versions: VERSIONS.to_vec(),
        client: Some(CLIENT_NAME.to_owned()),
        mode: opts.mode,
        window: opts.window,
        sig: b64u_encode(sig.to_bytes()),
    }
}

pub(crate) fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

impl Client {
    /// Connect, authenticate with the device key, and return the client and
    /// the relay's `ok` to `auth`.
    ///
    /// # Errors
    ///
    /// Connection failure, or the relay refused `auth`.
    pub async fn connect(url: &str, key: &SigningKey, opts: &Options) -> Result<(Self, AuthOk)> {
        Self::connect_with_time(url, key, opts, &mut None).await
    }

    /// [`Self::connect`], also writing the relay's clock (the `time` of
    /// its `hello`, ms) to `relay_time` once `hello` has arrived, whether
    /// `auth` then succeeds or not. The relay refuses an `auth` whose `ts`
    /// is more than 5 minutes from its clock with the same answer as any
    /// other failed `auth` (relay.md § Device auth); with this, a caller
    /// can tell that its own clock is the reason. The relay's word, not
    /// authenticated: for telling the user, never for deciding anything.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`].
    pub async fn connect_with_time(
        url: &str,
        key: &SigningKey,
        opts: &Options,
        relay_time: &mut Option<i64>,
    ) -> Result<(Self, AuthOk)> {
        let relay_id = match &opts.relay_id {
            Some(r) => r.clone(),
            None => host_of(url).ok_or_else(|| ClientError::Protocol("URL has no host".into()))?,
        };
        let (raw, hello) = connect_raw_with(url, opts).await?;
        *relay_time = Some(hello.time);
        let mut c = Self {
            ws: raw.ws,
            meter: raw.meter,
            next_rid: 1,
            events: VecDeque::new(),
            backlog: Backlog::new(opts.window),
            device: DeviceId::from_verifying_key(&key.verifying_key()),
            url: url.to_owned(),
            hello,
            hello_at: std::time::Instant::now(),
            heard_at: std::time::Instant::now(),
            traffic: Traffic::default(),
            close_reason: None,
        };
        let auth = auth_frame(key, &c.hello.nonce.clone(), &relay_id, opts);
        let ok: AuthOk = c.call(op::AUTH, &auth).await?;
        Ok((c, ok))
    }

    /// The relay's `hello` (limits, clock).
    #[must_use]
    pub fn hello(&self) -> &Hello {
        &self.hello
    }

    /// The relay's clock now, estimated from `hello.time` plus the time
    /// elapsed since `hello` arrived (ms). For values the relay checks
    /// against its own clock, such as a pairing token's expiry.
    #[must_use]
    pub fn relay_now_ms(&self) -> i64 {
        let elapsed = i64::try_from(self.hello_at.elapsed().as_millis()).unwrap_or(i64::MAX);
        self.hello.time.saturating_add(elapsed)
    }

    /// When the relay was last heard from: any frame, a pong too. With
    /// [`Self::ping`] every 30 s, a connection silent for much longer has
    /// died without a close reaching this side (sleep, a network change).
    #[must_use]
    pub fn last_heard(&self) -> std::time::Instant {
        self.heard_at
    }

    /// When a byte last arrived from the relay (TLS included), even in the
    /// middle of a frame: a large delivery on a slow link counts as heard
    /// while it is still arriving, unlike [`Self::last_heard`].
    #[must_use]
    pub fn last_received(&self) -> std::time::Instant {
        self.meter.read_at().max(self.hello_at)
    }

    /// This device.
    #[must_use]
    pub fn device(&self) -> &DeviceId {
        &self.device
    }

    /// The URL this connection was made to, exactly as the caller gave it
    /// (for checking that a connection is to the relay a caller expects).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    async fn read(&mut self) -> Result<Value> {
        loop {
            let m = self.ws.next().await;
            if let Some(Ok(m)) = &m {
                self.heard_at = std::time::Instant::now();
                self.traffic.frames_in += 1;
                self.traffic.bytes_in += m.len() as u64;
            }
            match m {
                None => return Err(ClientError::Closed(None)),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(Message::Text(t))) => {
                    return serde_json::from_str(t.as_str())
                        .map_err(|e| ClientError::Protocol(format!("frame is not JSON: {e}")));
                }
                Some(Ok(Message::Close(c))) => {
                    self.close_reason = c.as_ref().map(|c| c.reason.to_string());
                    return Err(ClientError::Closed(c.map(|c| u16::from(c.code))));
                }
                Some(Ok(_)) => {}
            }
        }
    }

    fn event(v: Value) -> Result<Option<Event>> {
        let bad = |e: serde_json::Error| protocol_error(&e);
        match v.get("op").and_then(Value::as_str) {
            Some("deliver") => Ok(Some(Event::Deliver(
                serde_json::from_value::<ItemIn>(v).map_err(bad)?.into(),
            ))),
            Some("receipt") => {
                let r: Receipt = serde_json::from_value(v).map_err(bad)?;
                Ok(Some(Event::Receipt {
                    id: r.id,
                    to: r.to,
                    state: r.state,
                }))
            }
            _ => Ok(None),
        }
    }

    /// Send a request and wait for its answer: the `ok` frame as JSON.
    ///
    /// `deliver` and `receipt` frames that arrive first are kept for
    /// [`Client::next_event`], within bounds: deliveries up to the window
    /// plus [`DELIVERY_SLACK`], receipts up to [`RECEIPT_BACKLOG`] (later
    /// ones are dropped, as is one whose `id` or `to` is longer than
    /// [`RECEIPT_ID_MAX`]).
    ///
    /// # Errors
    ///
    /// [`ClientError::Relay`] for an `err` answer; socket failures;
    /// [`ClientError::Protocol`] when more deliveries are waiting than the
    /// window allows (the connection must then be dropped).
    pub async fn request<T: Serialize>(&mut self, op_name: &str, body: &T) -> Result<Value> {
        let rid = self.next_rid.to_string();
        self.next_rid += 1;
        let text = serde_json::to_string(&Request {
            op: op_name,
            rid: &rid,
            body,
        })
        .map_err(|e| protocol_error(&e))?;
        self.send(Message::Text(text.into())).await?;
        loop {
            let v = self.read().await?;
            if let Some(e) = Self::event(v.clone())? {
                if self.backlog.take(&e)? {
                    self.events.push_back(e);
                }
                continue;
            }
            if v.get("rid").and_then(Value::as_str) != Some(rid.as_str()) {
                continue;
            }
            return match v.get("op").and_then(Value::as_str) {
                Some("ok") => Ok(v),
                Some("err") => {
                    let e: frames::Err =
                        serde_json::from_value(v).map_err(|e| protocol_error(&e))?;
                    Err(ClientError::Relay {
                        code: e.code,
                        message: e.message,
                        retry_after_ms: e.retry_after_ms,
                    })
                }
                _ => Err(ClientError::Protocol("answer is neither ok nor err".into())),
            };
        }
    }

    async fn call<T: Serialize, R: DeserializeOwned>(
        &mut self,
        op_name: &str,
        body: &T,
    ) -> Result<R> {
        let v = self.request(op_name, body).await?;
        serde_json::from_value(v).map_err(|e| protocol_error(&e))
    }

    /// Push an envelope.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn push(&mut self, env: &Value, pair_token: Option<&str>) -> Result<PushOk> {
        let env = serde_json::value::to_raw_value(env).map_err(|e| protocol_error(&e))?;
        self.call(
            op::PUSH,
            &frames::Push {
                env,
                pair_token: pair_token.map(str::to_owned),
            },
        )
        .await
    }

    /// Fetch items with a cursor above `after` (pull mode). Returns the items
    /// and whether more are waiting.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn fetch(&mut self, after: u64, limit: u32) -> Result<(Vec<Delivered>, bool)> {
        let r: FetchIn = self.call(op::FETCH, &Fetch { after, limit }).await?;
        Ok((r.items.into_iter().map(Into::into).collect(), r.more))
    }

    /// Ack items.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn ack(&mut self, cursors: &[u64]) -> Result<()> {
        self.request(
            op::ACK,
            &Ack {
                cursors: cursors.to_vec(),
            },
        )
        .await
        .map(drop)
    }

    /// Allow a peer to push to this device.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn peers_allow(&mut self, peer: &DeviceId) -> Result<()> {
        let body = Peer {
            device_id: peer.as_str().to_owned(),
        };
        self.request(op::PEERS_ALLOW, &body).await.map(drop)
    }

    /// Remove a peer from the allowlist.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn peers_remove(&mut self, peer: &DeviceId) -> Result<()> {
        let body = Peer {
            device_id: peer.as_str().to_owned(),
        };
        self.request(op::PEERS_REMOVE, &body).await.map(drop)
    }

    /// The allowlist.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn peers_list(&mut self) -> Result<Vec<String>> {
        let r: PeersOk = self.call(op::PEERS_LIST, &Empty {}).await?;
        Ok(r.peers)
    }

    /// Open a pairing token.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn pair_open(&mut self, token: &str, expires_at: i64, max_uses: u32) -> Result<()> {
        let body = PairOpen {
            token: token.to_owned(),
            expires_at,
            max_uses,
            kind: None,
        };
        self.request(op::PAIR_OPEN, &body).await.map(drop)
    }

    /// Open an invite token (`pair.open` with `kind: "invite"`, invite.md §
    /// Steps, 1). A relay that predates invites answers
    /// `relay.bad_request`; one whose device holds its limit of live invite
    /// tokens, `relay.quota_exceeded`.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn pair_open_invite(
        &mut self,
        token: &str,
        expires_at: i64,
        max_uses: u32,
    ) -> Result<()> {
        let body = PairOpen {
            token: token.to_owned(),
            expires_at,
            max_uses,
            kind: Some(batonly_core::pairing::invite::PAIR_OPEN_KIND.to_owned()),
        };
        self.request(op::PAIR_OPEN, &body).await.map(drop)
    }

    /// Close a pairing token.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn pair_close(&mut self, token: &str) -> Result<()> {
        let body = PairClose {
            token: token.to_owned(),
        };
        self.request(op::PAIR_CLOSE, &body).await.map(drop)
    }

    /// `blob.put`: an upload slot for `size` ciphertext bytes, readable by
    /// `readers` (each on this device's allowlist) until `expires_at` ms.
    ///
    /// # Errors
    ///
    /// `relay.too_large`, `relay.quota_exceeded`, `relay.not_allowed` (a
    /// reader is not on the allowlist), `relay.bad_request` (blobs off).
    pub async fn blob_put(
        &mut self,
        size: u64,
        readers: &[DeviceId],
        expires_at: i64,
    ) -> Result<BlobPutOk> {
        let body = BlobPut {
            size,
            readers: readers.iter().map(|d| d.as_str().to_owned()).collect(),
            expires_at,
        };
        self.call(op::BLOB_PUT, &body).await
    }

    /// `blob.get`: a pre-signed download URL for a blob this device
    /// uploaded or is a reader of.
    ///
    /// # Errors
    ///
    /// `relay.not_found` once expired or deleted, `relay.forbidden` for a
    /// device that is neither uploader nor reader.
    pub async fn blob_get(&mut self, blob_id: &str) -> Result<BlobGetOk> {
        self.call(
            op::BLOB_GET,
            &BlobId {
                blob_id: blob_id.to_owned(),
            },
        )
        .await
    }

    /// `blob.delete`: delete a blob this device uploaded.
    ///
    /// # Errors
    ///
    /// `relay.not_found`, `relay.forbidden` for another device's blob.
    pub async fn blob_delete(&mut self, blob_id: &str) -> Result<()> {
        self.request(
            op::BLOB_DELETE,
            &BlobId {
                blob_id: blob_id.to_owned(),
            },
        )
        .await
        .map(drop)
    }

    /// Delete this device's mailbox, allowlist, tokens and uploaded blobs.
    /// The relay then closes the connection.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn purge(mut self) -> Result<()> {
        self.purge_in_place().await
    }

    /// [`Self::purge`] on a connection someone else owns (the connector's
    /// relay loop). The relay closes the connection after it answers.
    ///
    /// # Errors
    ///
    /// As [`Client::request`].
    pub async fn purge_in_place(&mut self) -> Result<()> {
        self.request(op::DEVICE_PURGE, &Empty {}).await.map(drop)
    }

    /// The next `deliver` or `receipt`, waiting for one if none is buffered.
    ///
    /// # Errors
    ///
    /// Socket failure or close.
    pub async fn next_event(&mut self) -> Result<Event> {
        if let Some(e) = self.events.pop_front() {
            self.backlog.release(&e);
            return Ok(e);
        }
        loop {
            let v = self.read().await?;
            if let Some(e) = Self::event(v)? {
                return Ok(e);
            }
        }
    }

    /// Send a WebSocket ping. relay.md § Connection: the client pings every
    /// 30 s, and the relay closes a connection with no traffic for 90 s. The
    /// pong is read (and dropped) by the next read.
    ///
    /// # Errors
    ///
    /// Socket failure.
    pub async fn ping(&mut self) -> Result<()> {
        self.send(Message::Ping(Vec::new().into())).await
    }

    /// Send one frame, counting it once tungstenite has taken it.
    ///
    /// Cancelling this (a timeout around a request) cannot leave a partial
    /// TLS record on the wire (`tests/tls_cancel.rs`): a frame tungstenite
    /// has taken stays in its write buffer, and its TLS records in rustls',
    /// until the next write on this connection (a request or a ping)
    /// flushes them. A read does not: tungstenite's read flushes only its
    /// own pong and close replies, and tokio-rustls' only TLS alerts. So
    /// after a timed-out request, its unsent rest waits for the next send,
    /// up to one ping interval (25 s in the connector and `task follow`).
    async fn send(&mut self, m: Message) -> Result<()> {
        let len = m.len() as u64;
        self.ws.feed(m).await?;
        self.traffic.frames_out += 1;
        self.traffic.bytes_out += len;
        self.ws.flush().await?;
        Ok(())
    }

    /// Frames and bytes each way on this connection so far.
    #[must_use]
    pub fn traffic(&self) -> Traffic {
        self.traffic
    }

    /// How long this connection has been open (since `hello`).
    #[must_use]
    pub fn age(&self) -> std::time::Duration {
        self.hello_at.elapsed()
    }

    /// The negotiated TLS version and cipher suite, `None` on `ws://`.
    #[must_use]
    pub fn tls_summary(&self) -> Option<String> {
        match self.ws.get_ref() {
            MaybeTlsStream::Rustls(s) => {
                let conn = s.get_ref().1;
                let version = conn
                    .protocol_version()
                    .map_or_else(|| "?".to_owned(), |v| format!("{v:?}"));
                let suite = conn
                    .negotiated_cipher_suite()
                    .map_or_else(|| "?".to_owned(), |c| format!("{:?}", c.suite()));
                Some(format!("{version}/{suite}"))
            }
            _ => None,
        }
    }

    /// [`DisconnectCause::of`], with the close frame's reason when the
    /// relay sent one.
    #[must_use]
    pub fn disconnect_cause(&self, e: &ClientError) -> DisconnectCause {
        match (DisconnectCause::of(e), &self.close_reason) {
            (DisconnectCause::WsClose { code, .. }, Some(reason)) => DisconnectCause::WsClose {
                code,
                reason: reason.clone(),
            },
            (cause, _) => cause,
        }
    }

    /// One line for the log about this connection ending with `cause`: the
    /// cause, the connection's age, the traffic each way (frames/payload
    /// bytes), how long since the relay was last heard, and the TLS
    /// parameters. No device IDs, frame contents or addresses.
    #[must_use]
    pub fn disconnect_report(&self, cause: &DisconnectCause) -> String {
        let t = self.traffic;
        let mut line = format!(
            "cause={cause} age={:.1}s in={}f/{}B out={}f/{}B last_heard={:.1}s",
            self.age().as_secs_f64(),
            t.frames_in,
            t.bytes_in,
            t.frames_out,
            t.bytes_out,
            self.heard_at.elapsed().as_secs_f64(),
        );
        if let Some(tls) = self.tls_summary() {
            line.push_str(" tls=");
            line.push_str(&tls);
        }
        line
    }

    /// Read until the relay closes the connection; return its close code.
    pub async fn closed(&mut self) -> Option<u16> {
        loop {
            match self.read().await {
                Err(ClientError::Closed(c)) => return c,
                Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    /// Close the connection normally.
    pub async fn close(mut self) {
        let _ = self
            .ws
            .close(Some(tungstenite::protocol::CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            }))
            .await;
    }
}

/// `d`, scaled to a random point in [d/2, d), so that clients reconnecting
/// after the same event (a relay restart) don't all arrive at once
/// (relay.md: back off "exponentially with jitter").
#[must_use]
pub fn jittered(d: std::time::Duration) -> std::time::Duration {
    use std::hash::{BuildHasher, Hasher};
    // RandomState is seeded from the OS's random source per instance.
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    #[allow(clippy::cast_precision_loss)] // a fraction is all that's needed
    let frac = (r % 1_000_000) as f64 / 1_000_000.0;
    d.mul_f64(0.5 + frac / 2.0)
}

/// Reconnect backoff for a long-lived relay connection (#245).
///
/// Waits double from `min` to `max`, each jittered into [w/2, w). They
/// start over only after a connection has stayed up for `stable_for`, not
/// merely after a successful connect. If the relay accepts `auth` and then
/// closes at once (a storage error, a misbehaving proxy), the waits still
/// grow, rather than the client reconnecting every few hundred milliseconds
/// and using up the device's auth budget. A connection that stayed up at
/// least as long as the next wait does not double it: it was not part of
/// a storm.
#[derive(Debug, Clone)]
pub struct Backoff {
    min: std::time::Duration,
    max: std::time::Duration,
    stable_for: std::time::Duration,
    /// The next wait, before jitter.
    next: std::time::Duration,
    /// The last connection stayed up at least `next`: don't double after
    /// the next wait.
    hold: bool,
}

impl Backoff {
    /// Waits from `min` doubling to `max`, reset by a connection that lasted
    /// `stable_for`.
    #[must_use]
    pub fn new(
        min: std::time::Duration,
        max: std::time::Duration,
        stable_for: std::time::Duration,
    ) -> Self {
        Self {
            min,
            max: max.max(min),
            stable_for,
            next: min,
            hold: false,
        }
    }

    /// The wait before the next attempt, jittered; the one after is about
    /// twice as long, up to `max`.
    pub fn wait(&mut self) -> std::time::Duration {
        self.wait_at_least(std::time::Duration::ZERO)
    }

    /// As [`Backoff::wait`], but at least `floor`, such as the relay's
    /// `retry_after_ms`. The waits after it grow from `floor`.
    pub fn wait_at_least(&mut self, floor: std::time::Duration) -> std::time::Duration {
        let base = self.next.max(floor);
        let grown = if std::mem::take(&mut self.hold) {
            base
        } else {
            base.saturating_mul(2)
        };
        self.next = grown.clamp(self.min, self.max);
        jittered(base).max(floor)
    }

    /// A connection ended after being up for `up`: start over if it was up
    /// for `stable_for` or more, and don't double the next wait if it was
    /// up at least that long.
    pub fn connection_ended(&mut self, up: std::time::Duration) {
        if up >= self.stable_for {
            self.next = self.min;
            self.hold = false;
        } else {
            self.hold = up >= self.next;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Backoff, ClientError, DisconnectCause, host_of, jittered};
    use tokio_tungstenite::tungstenite;

    /// `w` is `base` jittered: in [base/2, base).
    fn jitter_of(w: Duration, base: Duration) -> bool {
        w >= base / 2 && w < base
    }

    /// RL-02: `auth` names no role and no version: the same string from
    /// every device, whatever options it connects with.
    #[test]
    fn auth_names_no_role_or_version() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        for opts in [
            super::Options::default(),
            super::Options {
                mode: super::Mode::Pull,
                window: 1,
                ..super::Options::default()
            },
        ] {
            let auth = super::auth_frame(&key, "n", "relay.example", &opts);
            assert_eq!(auth.client.as_deref(), Some("batonly"));
            let json = serde_json::to_string(&auth).unwrap();
            assert!(!json.contains(batonly_core::VERSION), "{json}");
        }
    }

    #[test]
    fn jitter_stays_in_range_and_varies() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let j = jittered(Duration::from_secs(4));
            assert!(jitter_of(j, Duration::from_secs(4)), "{j:?}");
            seen.insert(j);
        }
        assert!(seen.len() > 10, "jitter varies: {seen:?}");
    }

    #[test]
    fn backoff_resets_only_after_a_connection_that_stayed_up() {
        let ms = Duration::from_millis;
        let mut b = Backoff::new(ms(250), ms(2_000), Duration::from_secs(30));
        // Connections the relay closes at once: the waits keep doubling,
        // up to the cap (#245: they used to start over on every connect).
        for base in [250, 500, 1_000, 2_000, 2_000, 2_000] {
            b.connection_ended(ms(50));
            let w = b.wait();
            assert!(jitter_of(w, ms(base)), "{w:?} for {base} ms");
        }
        // Failed connects (no connection at all) also keep doubling.
        assert!(jitter_of(b.wait(), ms(2_000)));
        // One that stayed up starts over.
        b.connection_ended(Duration::from_secs(30));
        assert!(jitter_of(b.wait(), ms(250)));
        assert!(jitter_of(b.wait(), ms(500)));
        // A floor raises this wait exactly, and the ones after grow from it.
        assert_eq!(b.wait_at_least(ms(1_500)), ms(1_500));
        assert!(jitter_of(b.wait(), ms(2_000)));
        // A floor above the cap is still honoured.
        assert_eq!(b.wait_at_least(ms(5_000)), ms(5_000));
        assert!(jitter_of(b.wait(), ms(2_000)));
    }

    #[test]
    fn a_connection_up_as_long_as_the_next_wait_does_not_double_it() {
        let ms = Duration::from_millis;
        let mut b = Backoff::new(ms(250), Duration::from_secs(60), Duration::from_secs(30));
        // An outage: failed connects grow the wait to 4 s (next is 8 s).
        for _ in 0..5 {
            b.wait();
        }
        // Up for 10 s (>= 8 s): the next wait stays at 8 s, not 16.
        b.connection_ended(Duration::from_secs(10));
        assert!(jitter_of(b.wait(), Duration::from_secs(8)));
        b.connection_ended(Duration::from_secs(10));
        assert!(jitter_of(b.wait(), Duration::from_secs(8)));
        // Up for less than the next wait: doubling again.
        b.connection_ended(Duration::from_secs(1));
        assert!(jitter_of(b.wait(), Duration::from_secs(8)));
        assert!(jitter_of(b.wait(), Duration::from_secs(16)));
    }

    fn io(kind: std::io::ErrorKind, inner: Option<rustls::Error>) -> ClientError {
        let e = match inner {
            Some(t) => std::io::Error::new(kind, t),
            None => std::io::Error::from(kind),
        };
        ClientError::Ws(tungstenite::Error::Io(e))
    }

    #[test]
    fn disconnects_are_classified() {
        use std::io::ErrorKind;
        // What tokio-rustls returns for the #181 error.
        let decrypt = io(ErrorKind::InvalidData, Some(rustls::Error::DecryptError));
        assert!(
            decrypt
                .to_string()
                .contains("cannot decrypt peer's message")
        );
        assert_eq!(DisconnectCause::of(&decrypt), DisconnectCause::TlsDecrypt);
        assert_eq!(
            DisconnectCause::of(&io(
                ErrorKind::InvalidData,
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::BadRecordMac
                ))
            )),
            DisconnectCause::TlsAlert("BadRecordMac".into())
        );
        assert_eq!(
            DisconnectCause::of(&io(ErrorKind::ConnectionReset, None)),
            DisconnectCause::TcpReset
        );
        assert_eq!(
            DisconnectCause::of(&io(ErrorKind::UnexpectedEof, None)),
            DisconnectCause::EofWithoutCloseNotify
        );
        assert_eq!(
            DisconnectCause::of(&ClientError::Ws(tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
            ))),
            DisconnectCause::EndedWithoutClose
        );
        let close = DisconnectCause::of(&ClientError::Closed(Some(4001)));
        assert_eq!(close.to_string(), "ws-close code=4001");
        assert_eq!(
            DisconnectCause::PingTimeout(std::time::Duration::from_millis(61_250)).to_string(),
            "ping-timeout (silent 61.2s)"
        );
    }

    #[test]
    fn host_from_url() {
        assert_eq!(
            host_of("wss://relay.batonly.ai/v1/ws").as_deref(),
            Some("relay.batonly.ai")
        );
        assert_eq!(
            host_of("ws://127.0.0.1:8443/v1/ws").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(host_of("ws://[::1]:8443/v1/ws").as_deref(), Some("::1"));
        assert_eq!(host_of("relay"), None);
        assert_eq!(
            host_of("wss://user:pw@Relay.Example:443/v1/ws").as_deref(),
            Some("relay.example")
        );
    }

    /// A port on this computer nothing listens on (bound, then closed).
    fn closed_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// Without TLS the client talks to this computer only: the device's
    /// `auth` and its traffic's metadata never cross a network in
    /// cleartext, whatever URL a caller passes. Refused before any dial
    /// (these hosts would not resolve, or not answer, otherwise).
    #[tokio::test]
    async fn cleartext_is_refused_to_any_host_but_this_computer() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        for (url, host) in [
            ("ws://relay.example/v1/ws", "relay.example"),
            ("ws://relay.example:8787/v1/ws", "relay.example"),
            ("ws://10.0.0.1:8787/v1/ws", "10.0.0.1"),
            ("ws://127.0.0.1.example/v1/ws", "127.0.0.1.example"),
            ("ws://localhost.example/v1/ws", "localhost.example"),
            ("ws://[2001:db8::1]:8787/v1/ws", "[2001:db8::1]"),
            // Not this computer's loopback as an address reads it.
            ("ws://[::ffff:127.0.0.1]:8787/v1/ws", "[::ffff:127.0.0.1]"),
            ("ws://0.0.0.0:8787/v1/ws", "0.0.0.0"),
            // The host connected to, not the user part.
            ("ws://localhost@relay.example/v1/ws", "relay.example"),
            // Only `wss` gets TLS: any other scheme is held to the rule.
            ("http://relay.example/v1/ws", "relay.example"),
            ("WSS://relay.example/v1/ws", "relay.example"),
        ] {
            let e = super::connect_raw(url).await.unwrap_err();
            assert!(
                matches!(&e, ClientError::Cleartext(h) if h == host),
                "{url}: {e:?}"
            );
            let e = super::Client::connect(url, &key, &super::Options::default())
                .await
                .unwrap_err();
            assert!(matches!(e, ClientError::Cleartext(_)), "{url}: {e:?}");
            // Said plainly, and not worth a retry.
            assert!(e.to_string().contains("use wss://"), "{e}");
            assert!(
                matches!(DisconnectCause::of(&e), DisconnectCause::Local(_)),
                "{e:?}"
            );
        }
    }

    /// A name that passes the rule but resolves elsewhere (a `localhost`
    /// the hosts file or a resolver points at another machine) is refused
    /// the same way once resolved, without connecting: a refusal callers
    /// do not retry, not a connection failure. An address that is this
    /// computer is still tried, and its failure is the one reported.
    #[tokio::test]
    async fn a_name_resolving_off_this_computer_is_refused_as_cleartext() {
        let addr = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        let elsewhere = [addr("10.0.0.1:8787"), addr("[2001:db8::1]:8787")];
        let e = super::dial_addrs("localhost", false, elsewhere.into_iter(), None)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, ClientError::Cleartext(h) if h == "localhost"),
            "{e:?}"
        );
        assert!(
            matches!(DisconnectCause::of(&e), DisconnectCause::Local(_)),
            "{e:?}"
        );
        // One address is this computer (nothing listens): that is tried.
        let here = addr(&format!("127.0.0.1:{}", closed_port()));
        let mixed = [elsewhere[0], here];
        let e = super::dial_addrs("localhost", false, mixed.into_iter(), None)
            .await
            .unwrap_err();
        assert!(matches!(e, ClientError::Ws(_)), "{e:?}");
        // With TLS any address is dialled.
        let e = super::dial_addrs("localhost", true, [here].into_iter(), None)
            .await
            .unwrap_err();
        assert!(matches!(e, ClientError::Ws(_)), "{e:?}");
        // No address at all is not a cleartext refusal.
        let e = super::dial_addrs("localhost", false, std::iter::empty(), None)
            .await
            .unwrap_err();
        assert!(matches!(e, ClientError::Ws(_)), "{e:?}");
    }

    /// This computer stays reachable without TLS (local tests, a relay on
    /// the same machine), and `wss://` to anywhere: both get as far as the
    /// dial, which fails here because nothing listens.
    #[tokio::test]
    async fn loopback_and_tls_urls_pass_the_cleartext_rule() {
        let port = closed_port();
        for url in [
            format!("ws://127.0.0.1:{port}/v1/ws"),
            format!("ws://localhost:{port}/v1/ws"),
            format!("ws://LOCALHOST:{port}/v1/ws"),
            format!("ws://[::1]:{port}/v1/ws"),
            format!("wss://127.0.0.1:{port}/v1/ws"),
        ] {
            let e = super::connect_raw(&url).await.unwrap_err();
            assert!(matches!(e, ClientError::Ws(_)), "{url}: {e:?}");
        }
        // What a name resolves to is held to the rule too.
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        for (tls, addr, ok) in [
            (false, "127.0.0.1", true),
            (false, "::1", true),
            (false, "10.0.0.1", false),
            (false, "2001:db8::1", false),
            (true, "10.0.0.1", true),
        ] {
            assert_eq!(super::may_dial(tls, ip(addr)), ok, "{tls} {addr}");
        }
        // Checked without dialling.
        for url in [
            "wss://relay.example/v1/ws",
            "wss://10.0.0.1:8787/v1/ws",
            "ws://127.0.0.2:8787/v1/ws",
        ] {
            let uri: tungstenite::http::Uri = url.parse().unwrap();
            assert!(super::check_cleartext(&uri).is_ok(), "{url}");
        }
    }

    /// A relay on loopback that answers `auth`, then answers the next
    /// request only after sending `frames` first.
    async fn relay_sending(frames: Vec<String>) -> String {
        use futures_util::{SinkExt, StreamExt};
        use tungstenite::Message;
        use tungstenite::handshake::server::{Request, Response};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v1/ws", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            // The callback's type is tungstenite's.
            #[allow(clippy::result_large_err)]
            let subprotocol = |_: &Request, mut r: Response| {
                r.headers_mut().insert(
                    "Sec-WebSocket-Protocol",
                    tungstenite::http::HeaderValue::from_static(super::SUBPROTOCOL),
                );
                Ok(r)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(tcp, subprotocol)
                .await
                .unwrap();
            let hello = serde_json::json!({
                "op": "hello", "v": 1, "versions": [1], "relay_id": "127.0.0.1",
                "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "time": 0, "limits": {},
            });
            ws.send(Message::Text(hello.to_string().into()))
                .await
                .unwrap();
            let rid_of = |m: Message| {
                let v: serde_json::Value = serde_json::from_str(m.to_text().unwrap()).unwrap();
                v["rid"].as_str().unwrap().to_owned()
            };
            let rid = rid_of(ws.next().await.unwrap().unwrap());
            let ok = serde_json::json!({"op": "ok", "rid": rid, "session": "s", "queued": 0});
            ws.send(Message::Text(ok.to_string().into())).await.unwrap();
            let rid = rid_of(ws.next().await.unwrap().unwrap());
            for f in frames {
                // The client may hang up part-way: that is the point.
                if ws.send(Message::Text(f.into())).await.is_err() {
                    return;
                }
            }
            let ok = serde_json::json!({"op": "ok", "rid": rid});
            let _ = ws.send(Message::Text(ok.to_string().into())).await;
            // Stay open until the client goes.
            while let Some(Ok(_)) = ws.next().await {}
        });
        url
    }

    fn delivery(cursor: usize) -> String {
        let notice = serde_json::json!({
            "type": "expired", "id": "e", "to": "d", "expired_at": 0,
        });
        serde_json::json!({"op": "deliver", "cursor": cursor, "notice": notice}).to_string()
    }

    fn receipt(n: usize) -> String {
        serde_json::json!({
            "op": "receipt", "id": format!("e{n}"), "to": "d", "state": "acked",
        })
        .to_string()
    }

    async fn connected(url: &str, window: u32) -> super::Client {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let opts = super::Options {
            window,
            ..super::Options::default()
        };
        super::Client::connect(url, &key, &opts).await.unwrap().0
    }

    /// What waits while a request is unanswered is bounded: a full window
    /// of deliveries is kept and handed out in order, one delivery more
    /// than the window and its slack ends the request with a protocol
    /// error.
    #[tokio::test]
    async fn deliveries_waiting_for_an_answer_are_bounded_by_the_window() {
        let window = 4;
        let most = window as usize + super::DELIVERY_SLACK;

        let url = relay_sending((1..=most).map(delivery).collect()).await;
        let mut c = connected(&url, window).await;
        c.ack(&[]).await.unwrap();
        for cursor in 1..=most {
            let super::Event::Deliver(d) = c.next_event().await.unwrap() else {
                panic!("a delivery was expected");
            };
            assert_eq!(d.cursor, cursor as u64);
        }

        let url = relay_sending((1..=most + 1).map(delivery).collect()).await;
        let mut c = connected(&url, window).await;
        let e = c.ack(&[]).await.unwrap_err();
        assert!(
            matches!(&e, ClientError::Protocol(m) if m.contains("past the window")),
            "{e:?}"
        );
    }

    /// Reading the queue makes room again: the bound is on what waits at
    /// one time, not on what a connection carries in all.
    #[test]
    fn the_backlog_counts_what_waits_not_what_passed() {
        let d = super::Event::Deliver(super::Delivered {
            cursor: 1,
            env: None,
            notice: None,
        });
        let mut b = super::Backlog::new(1);
        for _ in 0..1000 {
            for _ in 0..=super::DELIVERY_SLACK {
                assert!(b.take(&d).unwrap());
            }
            assert!(b.take(&d).is_err());
            for _ in 0..=super::DELIVERY_SLACK {
                b.release(&d);
            }
        }
    }

    /// Receipts are best effort: past the bound they are dropped, and the
    /// request still gets its answer.
    #[tokio::test]
    async fn receipts_past_the_bound_are_dropped_not_kept() {
        let extra = 50;
        let url = relay_sending((0..super::RECEIPT_BACKLOG + extra).map(receipt).collect()).await;
        let mut c = connected(&url, 4).await;
        c.ack(&[]).await.unwrap();
        assert_eq!(c.events.len(), super::RECEIPT_BACKLOG);
        // The first ones are the ones kept.
        let super::Event::Receipt { id, .. } = c.next_event().await.unwrap() else {
            panic!("a receipt was expected");
        };
        assert_eq!(id, "e0");
    }

    /// A receipt whose `id` or `to` is longer than any real ID is dropped,
    /// so the kept receipts are bounded in bytes, not only in count; one at
    /// the limit is kept.
    #[test]
    fn receipts_with_overlong_ids_are_dropped() {
        let r = |id: usize, to: usize| super::Event::Receipt {
            id: "e".repeat(id),
            to: "d".repeat(to),
            state: super::frames::ReceiptState::Acked,
        };
        let max = super::RECEIPT_ID_MAX;
        let mut b = super::Backlog::new(1);
        assert!(!b.take(&r(max + 1, 8)).unwrap());
        assert!(!b.take(&r(8, max + 1)).unwrap());
        assert!(!b.take(&r(1 << 20, 8)).unwrap());
        assert_eq!(b.receipts, 0);
        assert!(b.take(&r(max, max)).unwrap());
        assert_eq!(b.receipts, 1);
    }
}
