//! The Mode 3 stream, end to end ([mode3.md § 3], #22): an encrypted,
//! resumable byte stream between two devices through the relay's
//! `/v1/stream`.
//!
//! - [`frame`]: the byte layouts (stream ID and key derivation, frame
//!   sealing, inner frames), pure and checked against
//!   `docs/protocol/examples/stream.vector.json`.
//! - [`machine`]: one connection's protocol state without I/O (buffers,
//!   offsets and acks, RESUME, FIN, RST, keepalive and dead-link timing).
//! - [`url`]: which `stream_url` an end accepts.
//! - [`StreamConn`]: the driver. It dials the relay's stream endpoint,
//!   authenticates, sends `stream.open`, waits for `stream.attached`,
//!   reconnects with backoff after a drop and re-opens the same `sid`, and
//!   exposes the plaintext as [`AsyncRead`] + [`AsyncWrite`]: EOF is the
//!   peer's FIN, an error is RST or a dead connection, shutting down
//!   writes sends FIN, and dropping it ends the connection (RST).
//!
//! **Back-pressure.** A write takes bytes only while the send buffer of
//! unacknowledged bytes (8 MiB) has room, so a slow peer or a throttled
//! relay stops the writer. Towards the relay, the driver hands sealed
//! frames to a writer task through a small queue and produces more only as
//! the WebSocket takes them, while it keeps reading the WebSocket, so ACKs
//! and control frames flow even when this end's sends are held back
//! (§ 3.2). The receive buffer is bounded by the peer's send buffer,
//! because this end acknowledges only what the application has read.
//!
//! **Reconnects.** A relay connection that closes, fails, goes silent for
//! 45 s while attached (§ 3.3), or carries a frame that does not decrypt
//! is dropped, and the driver dials again after a jittered backoff, with the
//! same `sid`, and resumes. While waiting for its peer (before
//! `stream.attached`, or after `stream.detached`) it pings the relay every
//! 15 s and redials after 45 s without an answer. A `relay.stream_timeout`
//! (rendezvous or hold over) re-opens at once if the relay connection was up
//! for [`Timing::stable_for`], otherwise after the backoff like a failure.
//! Every redial a peer can cause (an undecryptable frame, a silent link,
//! a revocation) waits for the backoff, and a `relay.rate_limited` for its
//! `retry_after_ms`, so the relay's per-peer budget for stream opens
//! (`stream_opens_per_peer_per_hour`) is not spent in a tight loop. On
//! `stream.attached` it
//! first handles every relay message already waiting, so after a long
//! stall it sends one RESUME for the last attach only. After
//! [`Timing::give_up_after`] without an open link (counted from the last
//! frame received while open), the connection fails. Dropping the handle
//! while detached keeps redialling for [`Timing::rst_delivery`] to send
//! the RST. [`StreamConn::link_state`] reports attach and detach times.
//!
//! [mode3.md § 3]: ../../../docs/protocol/mode3.md

pub mod frame;
pub mod machine;
pub mod url;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, b64u_encode};
use ed25519_dalek::SigningKey;
use futures_util::{FutureExt as _, SinkExt as _, StreamExt as _};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

use crate::client::{Backoff, ClientError, Options, Socket, auth_frame, connect_raw_with, host_of};
use crate::frames::{self, ErrorCode, FEATURE_STREAM, StreamOpen, op, stream_op};
use frame::{FrameError, Opener, Sealer, TunnelId};
use machine::{Dead, Link, Machine, Params, Read, Write};

/// Timing of the driver. [`Timing::default`] is the spec's and production's;
/// tests shorten it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timing {
    /// The protocol machine's parameters (buffer, ACK, keepalive, dead link).
    pub machine: Params,
    /// First reconnect wait.
    pub reconnect_min: Duration,
    /// Longest reconnect wait.
    pub reconnect_max: Duration,
    /// A relay connection up this long resets the backoff.
    pub stable_for: Duration,
    /// Dialling, `hello` and `auth`, at most.
    pub dial_timeout: Duration,
    /// Fail the connection after this long without an open link, counted
    /// from the last frame received while it was open (or from the start).
    /// "Open" means the peer's RESUME arrived, not merely `stream.attached`.
    /// `None`: never.
    pub give_up_after: Option<Duration>,
    /// After a clean end (both FINs, everything acknowledged), keep the relay
    /// connection this long so the peer gets its last ACK, then close.
    pub linger: Duration,
    /// How long the last frames (an RST) get to leave, and the relay to
    /// close its side, before the socket is dropped.
    pub close_grace: Duration,
    /// When the application drops a connection whose two FINs are through
    /// (it shut down writes and read to EOF), how long the driver keeps
    /// going to get its last bytes acknowledged before it sends RST.
    pub drain: Duration,
    /// When the application drops a connection while it is detached, how
    /// long the driver keeps redialling to deliver its RST (never past
    /// [`Timing::give_up_after`]).
    pub rst_delivery: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            machine: Params::default(),
            reconnect_min: Duration::from_millis(250),
            reconnect_max: Duration::from_secs(30),
            stable_for: Duration::from_secs(60),
            dial_timeout: Duration::from_secs(30),
            give_up_after: Some(Duration::from_secs(600)),
            linger: Duration::from_secs(2),
            close_grace: Duration::from_secs(5),
            drain: Duration::from_secs(30),
            rst_delivery: Duration::from_secs(10),
        }
    }
}

/// Everything one end needs for one connection (`conn`) of a tunnel's
/// stream.
#[derive(Clone)]
pub struct StreamConfig {
    /// The paired relay's URL (its main `wss://…/v1/ws`): the host signed
    /// in `auth` and the domain `stream_url` must be in.
    pub relay_url: String,
    /// `stream_url` from the relay's `hello`.
    pub stream_url: String,
    /// This device's key.
    pub key: SigningKey,
    /// The other end's device ID.
    pub peer: DeviceId,
    /// The tunnel's `stream_secret`.
    pub secret: StreamSecret,
    /// The tunnel's `tunnel_id`.
    pub tunnel_id: TunnelId,
    /// The connection number.
    pub conn: u32,
    /// Connection options (TLS roots; `relay_id`, `ts` for tests). The
    /// `mode` and `window` are ignored by the stream endpoint.
    pub options: Options,
    /// Timing.
    pub timing: Timing,
}

impl std::fmt::Debug for StreamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamConfig")
            .field("relay_url", &self.relay_url)
            .field("stream_url", &self.stream_url)
            .field("peer", &self.peer)
            .field("tunnel_id", &self.tunnel_id)
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

/// Asked before every sign-in of a stream, the first dial and each redial:
/// `Err(why)` ends the stream (nothing is dialled), so a device that must no
/// longer sign in under its key never does, however long a stream lived.
pub type SignInGuard = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// The two ciphers of a connection.
struct Codec {
    sid: [u8; 32],
    sealer: Sealer,
    opener: Opener,
}

impl Codec {
    fn new(cfg: &StreamConfig) -> Self {
        let me = DeviceId::from_verifying_key(&cfg.key.verifying_key());
        let sid = frame::sid(&cfg.secret, &cfg.tunnel_id, cfg.conn);
        let mine = frame::stream_key(&cfg.secret, &cfg.tunnel_id, cfg.conn, &me);
        let theirs = frame::stream_key(&cfg.secret, &cfg.tunnel_id, cfg.conn, &cfg.peer);
        Self {
            sid,
            sealer: Sealer::new(&mine, &sid),
            opener: Opener::new(&theirs, &sid),
        }
    }
}

/// State shared by the application side and the driver.
struct State {
    m: Machine,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    /// The application dropped its handle.
    dropped: bool,
    /// Dropped while finishing cleanly: RST if not done by then.
    drain_until: Option<Instant>,
    /// An RST is waiting for an attach until then; past it, give up on it.
    rst_until: Option<Instant>,
    /// The peer's RESUME arrived at least once.
    ever_open: bool,
    /// The driver has exited.
    exited: bool,
}

struct Shared {
    state: Mutex<State>,
    /// Wakes the driver: the application wrote, read or dropped; the writer
    /// task sent a frame.
    driver: Notify,
    /// The connection opened or ended (for [`StreamConn::connect`]).
    status: Notify,
    /// The link as the application sees it.
    link: watch::Sender<LinkState>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Apply the driver's own deadlines: the drain after a drop, how long an
    /// RST may wait for an attach, and the give-up time (counted from the
    /// last frame heard while the link was open, § 3.3).
    fn tick(g: &mut State, at: Instant, t: &Timing) {
        if g.drain_until.is_some_and(|d| at >= d) {
            g.drain_until = None;
            g.m.close();
        }
        if g.dropped && g.m.rst_pending() && g.rst_until.is_none() {
            g.rst_until = Some(at + t.rst_delivery);
        }
        if g.rst_until.is_some_and(|d| at >= d) {
            g.rst_until = None;
            g.m.fail("could not deliver RST");
        }
        if let Some(limit) = t.give_up_after
            && g.m.link() != Link::Open
            && at >= g.m.last_good() + limit
        {
            g.m.fail(format!("not attached for {}s", limit.as_secs()));
        }
    }

    /// The earliest of [`Shared::tick`]'s deadlines.
    fn tick_deadline(g: &State, t: &Timing) -> Option<Instant> {
        let give_up = t
            .give_up_after
            .filter(|_| g.m.link() != Link::Open && (g.m.dead().is_none() || g.m.rst_pending()))
            .map(|l| g.m.last_good() + l);
        [g.drain_until, g.rst_until, give_up]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether the driver has nothing left to do.
    fn finished(g: &State) -> bool {
        (g.m.dead().is_some() && !g.m.rst_pending()) || (g.dropped && g.m.is_done())
    }

    fn wake_app(&self, g: &mut State) {
        if let Some(w) = g.read_waker.take() {
            w.wake();
        }
        if let Some(w) = g.write_waker.take() {
            w.wake();
        }
        self.status.notify_waiters();
        let next = if g.exited || g.m.dead().is_some() || g.m.is_done() {
            LinkState::Dead
        } else if g.m.link() == Link::Open {
            LinkState::Attached
        } else {
            // The last real traffic, so a silent link counts from then.
            LinkState::Detached {
                since: tokio::time::Instant::from_std(g.m.last_good()),
            }
        };
        self.link.send_if_modified(|cur| match (&*cur, &next) {
            // Dead is final; `since` doesn't move while the link stays down.
            (LinkState::Dead, _) | (LinkState::Detached { .. }, LinkState::Detached { .. }) => {
                false
            }
            (a, b) if a == b => false,
            _ => {
                *cur = next;
                true
            }
        });
    }
}

/// Whether a connection's relay link is up, for rules that time a detach
/// (mode3.md § 5 and § 7.5: B stops a turn when the stream has been
/// detached for 60 s). Read it through [`StreamConn::link_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Attached, and the peer's RESUME arrived: bytes flow.
    Attached,
    /// Not open: before the first attach, after a drop or
    /// `stream.detached`, or attached but still waiting for the peer's
    /// RESUME. Stays the same value across reconnects that don't get as far
    /// as the peer's RESUME.
    Detached {
        /// The last frame received from the peer while the link was open
        /// (or its last RESUME, or the connection's start). When silence
        /// revealed the detach, that is up to 45 s before the detach was
        /// noticed: B's 60 s rule (mode3.md § 7.5) counts from real
        /// traffic.
        since: tokio::time::Instant,
    },
    /// The connection is over: RST either way, a protocol error, given up,
    /// dropped by the application, or ended cleanly. Final.
    Dead,
}

fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

fn dead_error(d: &Dead) -> io::Error {
    io::Error::new(d.io_kind(), d.to_string())
}

/// One connection of a tunnel's stream, as a byte stream.
///
/// Reading gives the peer's bytes, in order, exactly once, across relay
/// reconnects; EOF is the peer's FIN; an error means the connection is dead
/// (the peer's RST, a protocol error, or no attach for
/// [`Timing::give_up_after`]). Writing buffers up to 8 MiB of
/// unacknowledged bytes and then waits. Shutting down writes sends FIN.
/// Dropping the handle ends the connection: RST if it did not end cleanly.
pub struct StreamConn {
    shared: Arc<Shared>,
    drain: Duration,
}

impl std::fmt::Debug for StreamConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamConn").finish_non_exhaustive()
    }
}

impl StreamConn {
    /// Open connection `cfg.conn` and wait until it is usable: attached,
    /// and the peer's RESUME received. The caller bounds how long it waits
    /// (dropping the future ends the attempt).
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a `stream_url` that [`url::check_stream_url`]
    /// refuses; otherwise the connection died before it opened (the peer
    /// sent RST, the relay refused auth, or [`Timing::give_up_after`]).
    pub async fn connect(cfg: StreamConfig) -> io::Result<Self> {
        Self::connect_guarded(cfg, None).await
    }

    /// [`Self::connect`], asking `guard` before every sign-in, redials
    /// included ([`SignInGuard`]).
    ///
    /// # Errors
    ///
    /// As [`StreamConn::connect`].
    pub async fn connect_guarded(
        cfg: StreamConfig,
        guard: Option<SignInGuard>,
    ) -> io::Result<Self> {
        let me = Self::start(cfg, false, guard)?;
        loop {
            let notified = me.shared.status.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let g = me.shared.lock();
                if g.ever_open {
                    break;
                }
                if let Some(d) = g.m.dead() {
                    return Err(dead_error(d));
                }
                if g.exited {
                    return Err(io::Error::other("stream driver ended"));
                }
            }
            notified.await;
        }
        Ok(me)
    }

    /// For an end that restarted and lost connection `cfg.conn`: attach and
    /// send RST as the first frame (§ 3.3), so the peer learns at once that
    /// the connection is gone. Returns once the RST is handed to the
    /// relay and the relay has closed the connection (at most
    /// `close_grace` later). The caller bounds how long it waits.
    ///
    /// # Errors
    ///
    /// As [`StreamConn::connect`], when the RST could not be sent.
    pub async fn reset(cfg: StreamConfig) -> io::Result<()> {
        let me = Self::start(cfg, true, None)?;
        loop {
            let notified = me.shared.status.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let g = me.shared.lock();
                if g.exited {
                    return if g.m.rst_sent() {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the stream did not attach to send RST",
                        ))
                    };
                }
            }
            notified.await;
        }
    }

    fn start(cfg: StreamConfig, restarted: bool, guard: Option<SignInGuard>) -> io::Result<Self> {
        url::check_stream_url(&cfg.stream_url, &cfg.relay_url)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if cfg.peer == DeviceId::from_verifying_key(&cfg.key.verifying_key()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the stream's peer is this device",
            ));
        }
        let t = now();
        let p = cfg.timing.machine.clone();
        let m = if restarted {
            Machine::restarted(p, t)
        } else {
            Machine::new(p, t)
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                m,
                read_waker: None,
                write_waker: None,
                dropped: false,
                drain_until: None,
                rst_until: None,
                ever_open: false,
                exited: false,
            }),
            driver: Notify::new(),
            status: Notify::new(),
            link: watch::Sender::new(LinkState::Detached {
                since: tokio::time::Instant::now(),
            }),
        });
        let codec = Codec::new(&cfg);
        let drain = cfg.timing.drain;
        tokio::spawn(drive(Arc::clone(&shared), Arc::new(cfg), codec, guard));
        Ok(Self { shared, drain })
    }
}

impl StreamConn {
    /// The connection's link state, updated as it attaches, detaches and
    /// ends. The receiver stays valid after the connection is dropped (its
    /// last value is then [`LinkState::Dead`]).
    #[must_use]
    pub fn link_state(&self) -> watch::Receiver<LinkState> {
        self.shared.link.subscribe()
    }
}

impl Drop for StreamConn {
    fn drop(&mut self) {
        let mut g = self.shared.lock();
        g.dropped = true;
        if g.m.finishing() {
            g.drain_until = Some(now() + self.drain);
        } else if !g.m.is_done() {
            g.m.close();
        }
        self.shared.wake_app(&mut g);
        drop(g);
        self.shared.driver.notify_one();
    }
}

impl AsyncRead for StreamConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut g = self.shared.lock();
        match g.m.read(buf.initialize_unfilled(), now()) {
            Read::Data(n) => {
                buf.advance(n);
                drop(g);
                self.shared.driver.notify_one();
                Poll::Ready(Ok(()))
            }
            Read::Eof => Poll::Ready(Ok(())),
            Read::Dead(d) => Poll::Ready(Err(dead_error(&d))),
            Read::Pending => {
                g.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for StreamConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut g = self.shared.lock();
        match g.m.write(data) {
            Write::Took(n) => {
                drop(g);
                self.shared.driver.notify_one();
                Poll::Ready(Ok(n))
            }
            Write::Full => {
                g.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Write::Closed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream writes were shut down",
            ))),
            Write::Dead(d) => Poll::Ready(Err(dead_error(&d))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Written bytes are in the send buffer, which the driver drains on
        // its own; there is nothing to wait for.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.shared.lock();
        if let Some(d) = g.m.dead() {
            return Poll::Ready(Err(dead_error(d)));
        }
        g.m.shutdown();
        drop(g);
        self.shared.driver.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Why a dial failed.
enum DialError {
    /// Try again after at least this long.
    Retry(Duration),
    /// No point retrying.
    Fatal(String),
}

impl From<ClientError> for DialError {
    fn from(e: ClientError) -> Self {
        // The URL itself is refused: the same every time.
        if matches!(e, ClientError::Cleartext(_)) {
            return Self::Fatal(e.to_string());
        }
        match e.code() {
            Some(
                ErrorCode::AuthFailed
                | ErrorCode::BadSignature
                | ErrorCode::UnsupportedVersion
                | ErrorCode::BadRequest
                | ErrorCode::Forbidden
                | ErrorCode::NotAllowed,
            ) => Self::Fatal(format!("the relay refused the stream: {e}")),
            _ => Self::Retry(e.retry_after().unwrap_or(Duration::ZERO)),
        }
    }
}

fn relay_err(v: &Value) -> ClientError {
    match serde_json::from_value::<frames::Err>(v.clone()) {
        Ok(e) => ClientError::Relay {
            code: e.code,
            message: e.message,
            retry_after_ms: e.retry_after_ms,
        },
        Err(_) => ClientError::Protocol("unexpected frame".to_owned()),
    }
}

/// Dial the stream endpoint, authenticate and send `stream.open`.
async fn dial(
    cfg: &StreamConfig,
    sid: &[u8; 32],
    guard: Option<&SignInGuard>,
) -> Result<Socket, DialError> {
    if let Some(g) = guard {
        g().map_err(DialError::Fatal)?;
    }
    let (mut raw, hello) = connect_raw_with(&cfg.stream_url, &cfg.options).await?;
    if !hello.features.iter().any(|f| f == FEATURE_STREAM) {
        return Err(DialError::Fatal("the relay does not serve streams".into()));
    }
    let relay_id = match &cfg.options.relay_id {
        Some(r) => r.clone(),
        None => host_of(&cfg.relay_url)
            .ok_or_else(|| DialError::Fatal("the relay URL has no host".into()))?,
    };
    let auth = auth_frame(&cfg.key, &hello.nonce, &relay_id, &cfg.options);
    raw.send_text(frames::to_text(op::AUTH, Some("1"), &auth))
        .await?;
    let v = raw.recv_json().await?;
    if v["op"] != "ok" {
        return Err(relay_err(&v).into());
    }
    let open = StreamOpen {
        sid: b64u_encode(sid),
        peer: cfg.peer.as_str().to_owned(),
    };
    raw.send_text(frames::to_text(op::STREAM_OPEN, Some("2"), &open))
        .await?;
    Ok(raw.into_socket())
}

/// How a relay connection ended.
enum End {
    /// The driver is done.
    Exit,
    /// Dial again after at least this long (backoff applies).
    Retry(Duration),
    /// Dial again now (a normal re-open, not a failure) if the connection
    /// was up for `stable_for`; sooner, after the backoff.
    Now,
}

/// Frames waiting for the WebSocket. Small: the driver produces frames only
/// as the relay takes them, so back-pressure reaches the send buffer.
const OUT_FRAMES: usize = 4;

/// The driver: dial, run a session, repeat until the connection ends.
async fn drive(
    shared: Arc<Shared>,
    cfg: Arc<StreamConfig>,
    codec: Codec,
    guard: Option<SignInGuard>,
) {
    let t = &cfg.timing;
    let mut backoff = Backoff::new(t.reconnect_min, t.reconnect_max, t.stable_for);
    loop {
        let deadline = {
            let mut g = shared.lock();
            Shared::tick(&mut g, now(), t);
            if Shared::finished(&g) {
                break;
            }
            Shared::tick_deadline(&g, t)
        };
        let dialled = tokio::select! {
            r = tokio::time::timeout(t.dial_timeout, dial(&cfg, &codec.sid, guard.as_ref())) => r,
            () = until_finished(&shared) => break,
            () = sleep_until(deadline) => continue,
        };
        let floor = match dialled {
            Ok(Ok(ws)) => {
                let up = now();
                let end = session(&shared, &cfg, &codec, ws).await;
                {
                    let mut g = shared.lock();
                    g.m.on_detached();
                    shared.wake_app(&mut g);
                }
                let lived = now().saturating_duration_since(up);
                backoff.connection_ended(lived);
                match end {
                    End::Exit => break,
                    // A rendezvous or hold that ran its course; one that
                    // came sooner is treated as a failure.
                    End::Now if lived >= t.stable_for => continue,
                    End::Now => Duration::ZERO,
                    End::Retry(floor) => floor,
                }
            }
            Ok(Err(DialError::Fatal(why))) => {
                let mut g = shared.lock();
                g.m.fail(why);
                break;
            }
            Ok(Err(DialError::Retry(floor))) => {
                tracing::debug!(conn = cfg.conn, "stream dial failed; retrying");
                floor
            }
            Err(_) => {
                tracing::debug!(conn = cfg.conn, "stream dial timed out; retrying");
                Duration::ZERO
            }
        };
        let wait = backoff.wait_at_least(floor);
        let deadline = Shared::tick_deadline(&shared.lock(), t);
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = until_finished(&shared) => break,
            () = sleep_until(deadline) => {}
        }
    }
    let mut g = shared.lock();
    tracing::debug!(conn = cfg.conn, dead = ?g.m.dead(), "stream driver exits");
    g.exited = true;
    g.m.on_detached();
    shared.wake_app(&mut g);
}

/// Sleep until `at`, or forever without one.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

/// Resolve once the driver has nothing left to do.
async fn until_finished(shared: &Shared) {
    loop {
        let notified = shared.driver.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if Shared::finished(&shared.lock()) {
            return;
        }
        notified.await;
    }
}

/// What a session tracks about its relay connection.
struct Session {
    /// `stream.attached` was the last relay notice.
    attached: bool,
    /// When anything last arrived on the WebSocket.
    last_heard: Instant,
    /// When to ping the relay next while not attached.
    next_ping: Instant,
}

/// Handle one WebSocket message. `Some` ends the session.
fn on_message(
    shared: &Shared,
    cfg: &StreamConfig,
    codec: &Codec,
    sess: &mut Session,
    msg: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> Option<End> {
    let t = &cfg.timing;
    let at = now();
    sess.last_heard = at;
    let mut g = shared.lock();
    match msg {
        Some(Ok(Message::Binary(b))) => {
            if !sess.attached {
                // The relay never forwards before stream.attached.
                return Some(End::Retry(Duration::ZERO));
            }
            match codec.opener.open(&b) {
                Ok(inner) => {
                    tracing::trace!(conn = cfg.conn, kind = ?inner.kind, offset = inner.offset, ack = inner.ack, len = inner.payload.len(), link = ?g.m.link(), "recv");
                    g.m.on_frame(&inner, at);
                    if g.m.link() == Link::Open && !g.ever_open {
                        g.ever_open = true;
                    }
                }
                Err(FrameError::Undecryptable) => {
                    if !g.m.on_undecryptable() {
                        // Anyone on the relay path can inject such a frame,
                        // so the redial waits for the backoff.
                        tracing::debug!("stream frame did not decrypt; reconnecting");
                        return Some(End::Retry(Duration::ZERO));
                    }
                }
                Err(e) => {
                    tracing::debug!("malformed stream frame: {e}");
                    g.m.on_malformed("a malformed inner frame");
                }
            }
            shared.wake_app(&mut g);
        }
        Some(Ok(Message::Text(text))) => {
            let v: Value = serde_json::from_str(text.as_str()).unwrap_or(Value::Null);
            match v["op"].as_str() {
                Some(stream_op::ATTACHED) => {
                    tracing::debug!(conn = cfg.conn, "stream attached");
                    sess.attached = true;
                    g.m.on_attached(at);
                }
                Some(stream_op::DETACHED) => {
                    tracing::debug!(conn = cfg.conn, "stream detached");
                    sess.attached = false;
                    g.m.on_detached();
                    sess.next_ping = at + t.machine.keepalive;
                }
                Some("err") => {
                    let e = relay_err(&v);
                    return Some(if e.code() == Some(ErrorCode::StreamTimeout) {
                        // The rendezvous or hold ran out: open again.
                        End::Now
                    } else {
                        match DialError::from(e) {
                            DialError::Retry(floor) => End::Retry(floor),
                            DialError::Fatal(why) => {
                                g.m.fail(why);
                                End::Exit
                            }
                        }
                    });
                }
                _ => return Some(End::Retry(Duration::ZERO)),
            }
            shared.wake_app(&mut g);
        }
        Some(Ok(Message::Close(_)) | Err(_)) | None => {
            tracing::debug!("stream relay connection closed");
            return Some(End::Retry(Duration::ZERO));
        }
        Some(Ok(_)) => {}
    }
    None
}

/// One relay connection, from `stream.open` until it ends.
#[allow(clippy::too_many_lines)] // one select loop reads best whole
async fn session(shared: &Arc<Shared>, cfg: &StreamConfig, codec: &Codec, ws: Socket) -> End {
    let t = &cfg.timing;
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::channel::<Message>(OUT_FRAMES);
    let wake = Arc::clone(shared);
    let mut writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if sink.send(m).await.is_err() {
                return;
            }
            wake.driver.notify_one();
        }
        let _ = sink.close().await;
    });
    let start = now();
    let mut sess = Session {
        attached: false,
        last_heard: start,
        next_ping: start + t.machine.keepalive,
    };
    let mut linger: Option<Instant> = None;
    let mut writer_done = false;
    let end = loop {
        let at = now();
        let deadline = {
            let mut g = shared.lock();
            Shared::tick(&mut g, at, t);
            if sess.attached {
                while tx.capacity() > 0 {
                    let Some(f) = g.m.poll_frame(at) else { break };
                    tracing::trace!(conn = cfg.conn, kind = ?f.kind, offset = f.offset, ack = f.ack, len = f.payload.len(), "send");
                    if let Ok(b) = codec.sealer.seal(&f) {
                        if tx.try_send(Message::Binary(b.into())).is_err() {
                            break;
                        }
                    } else {
                        g.m.fail("no randomness for a nonce");
                        break;
                    }
                }
                if g.m.link_dead(at) {
                    tracing::debug!("stream link silent; reconnecting");
                    break End::Retry(Duration::ZERO);
                }
            } else {
                if at >= sess.last_heard + t.machine.dead_after {
                    tracing::debug!("stream relay connection silent; reconnecting");
                    break End::Retry(Duration::ZERO);
                }
                if at >= sess.next_ping {
                    let _ = tx.try_send(Message::Ping(Vec::new().into()));
                    sess.next_ping = at + t.machine.keepalive;
                }
            }
            if g.m.dead().is_some() && !g.m.rst_pending() {
                shared.wake_app(&mut g);
                break End::Exit;
            }
            if g.m.is_done() {
                let until = *linger.get_or_insert(at + t.linger);
                if at >= until || g.dropped {
                    break End::Exit;
                }
            }
            let mut d = if sess.attached {
                // With the queue full, sending waits for the writer (which
                // wakes this loop); only the dead-link deadline remains.
                let next = if tx.capacity() > 0 {
                    g.m.next_deadline()
                } else {
                    g.m.dead_link_at()
                };
                next.unwrap_or(at + t.machine.keepalive)
            } else {
                sess.next_ping.min(sess.last_heard + t.machine.dead_after)
            };
            for l in [linger, Shared::tick_deadline(&g, t)].into_iter().flatten() {
                d = d.min(l);
            }
            d
        };
        let msg = tokio::select! {
            m = stream.next() => m,
            _ = &mut writer => {
                writer_done = true;
                break End::Retry(Duration::ZERO);
            }
            () = shared.driver.notified() => continue,
            () = sleep_until(Some(deadline)) => continue,
        };
        // Handle this message and every one already waiting before sending
        // anything (§ 3.3): after a long stall the socket can hold several
        // detach/attach rounds, and only the last attach gets a RESUME.
        let mut next = Some(msg);
        let mut ended = None;
        while let Some(msg) = next.take() {
            ended = on_message(shared, cfg, codec, &mut sess, msg);
            if ended.is_some() {
                break;
            }
            next = stream.next().now_or_never();
        }
        if let Some(e) = ended {
            break e;
        }
    };
    if matches!(end, End::Exit) && !writer_done {
        // Let the last frames (an RST) and the close frame out, then read
        // until the relay closes, which it does once it has read the close
        // frame. A socket closed with bytes unread (the peer's frames keep
        // coming), or that receives more after, is reset (TCP RST), and on
        // a reset the relay's side can drop what it has not read yet
        // (Windows does): the RST frame too, so the peer never hears of it.
        drop(tx);
        let grace = tokio::time::Instant::now() + t.close_grace;
        if tokio::time::timeout_at(grace, &mut writer).await.is_ok() {
            let _ =
                tokio::time::timeout_at(grace, async { while stream.next().await.is_some() {} })
                    .await;
        } else {
            writer.abort();
        }
    } else if !writer_done {
        writer.abort();
    }
    end
}

#[cfg(test)]
mod tests;
