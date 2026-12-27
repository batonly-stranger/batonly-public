//! One WebSocket connection: `hello`, device auth, then requests, deliveries
//! and receipts ([relay.md](../../../docs/protocol/relay.md)).
//!
//! Requests are handled one at a time, so answers go out in arrival order.
//! Delivery state (`delivered` versus `queued`) lives in the connection: an
//! item sent on this connection and not acked is simply sent again on the
//! next one, which is what relay.md asks for when a connection closes.
//!
//! Logging: nothing from a frame is logged; not even device IDs or IP
//! addresses go to the process log. Device ID, IP and connection times go
//! only to the connection log in the mailbox, which the sweeper prunes after
//! `conn_log_days` (at most 7).

mod blob_ops;
mod stream;

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use batonly_core::types::{DeviceId, b64u_decode, b64u_encode};
use ed25519_dalek::Signature;
use serde::Serialize;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::{Instant, sleep_until};

use crate::config::pair_tokens;
use crate::envelope;
use crate::ip_limits::PreAuth;
use crate::mailbox::{
    AllowOutcome, Body, MailboxError, NewEnvelope, OpenOutcome, Quota, StoreOutcome, TokenKind,
    TokenOpen,
};
use crate::server::{ActiveGuard, Control, Online, Shared, Stats, stopped};
use batonly_relay_client::frames::{
    self, Ack, Auth, AuthOk, BlobId, BlobPut, Empty, ErrorCode, Fetch, FetchOk, Hello, Item, Mode,
    PairClose, PairOpen, Peer, PeersOk, Push, PushOk, Receipt, ReceiptState, VERSIONS,
    auth_signing_input, close, op,
};

/// Largest `|h.ts − now|` the relay accepts on push, ms.
const PUSH_SKEW_MS: i64 = 15 * 60 * 1000;
// A sender re-pushes an envelope whose `ok` it lost with the same bytes.
// Rule 5 (clock), which `push` checks before the de-dup lookup, accepts those
// only while `h.ts` is within the skew of now, and `h.ts` was within the skew
// of the first store: so for at most twice the skew after it. A de-dup entry
// shortened by an ack, a purge or an expiry still runs `ACKED_DEDUP_KEEP_MS`
// past that event, which is never before the first store (a push that has
// already expired is refused), so such a retry is never stored a second time
// (pairing-NEW-3). For an ack or a purge this assumes the relay's clock does
// not step back by more than `ACKED_DEDUP_KEEP_MS - 2 * PUSH_SKEW_MS` between
// the first store and that event, as a de-dup entry records no store time to
// check it by.
const _: () = assert!(crate::mailbox::ACKED_DEDUP_KEEP_MS > 2 * PUSH_SKEW_MS);
/// Largest `|ts − time|` the relay accepts in auth, ms.
const AUTH_SKEW_MS: i64 = 5 * 60 * 1000;
/// Most cursors in one `ack`.
const MAX_ACK: usize = 1000;
/// `retry_after_ms` on `relay.mailbox_full`.
const MAILBOX_FULL_RETRY_MS: u64 = 30_000;
/// `err` answers within a minute after which the relay closes with 4008.
const MAX_VIOLATIONS_PER_MIN: u32 = 30;
/// Longest `rid` the relay accepts, bytes.
pub(crate) const MAX_RID: usize = 128;
/// Room kept below `max_frame` for an envelope inside a `deliver` or `fetch`
/// answer, so a stored envelope always fits in one frame.
const ENVELOPE_HEADROOM: usize = 1024;
/// Room kept below `max_frame` for per-item framing in a `fetch` answer.
const FETCH_HEADROOM: usize = 8192;
/// Longest wait to send a close frame.
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for the disconnect-time write before the close frame; past
/// it the write is left to `Session`'s Drop, so a stuck storage lock never
/// delays the close (#319).
const DISCONNECT_LOG_TIMEOUT: Duration = Duration::from_secs(1);
/// How long to read and discard what a peer still sends after our close
/// frame. Closing a socket that has unread inbound data makes Windows (and
/// sometimes Linux) send a TCP reset, which discards the close frame the peer
/// has not read yet (#319).
const CLOSE_LINGER: Duration = Duration::from_secs(1);
/// First and longest wait before the push pump retries a failed mailbox
/// read (#242).
const PUMP_RETRY_MIN: Duration = Duration::from_secs(1);
const PUMP_RETRY_MAX: Duration = Duration::from_secs(60);

enum Step {
    Continue,
    Authed,
    Close(u16, &'static str),
    Gone,
}

struct Session {
    shared: Arc<Shared>,
    device: DeviceId,
    conn_id: u64,
    log_id: Option<i64>,
    mode: Mode,
    window: usize,
    rx: mpsc::Receiver<Control>,
    wake: Arc<Notify>,
    // Kept so the close watch never reports "closed" just because the
    // registry dropped its copy of the sender.
    _close_tx: watch::Sender<Option<u16>>,
    close_rx: watch::Receiver<Option<u16>>,
    last_sent: u64,
    inflight: BTreeSet<u64>,
    receipted: HashSet<u64>,
    need_pump: bool,
    /// When the push pump next retries after a failed mailbox read.
    pump_retry_at: Option<Instant>,
    /// The wait before that retry; doubles while reads keep failing and is
    /// cleared by a read that succeeds.
    pump_backoff: Option<Duration>,
}

impl Drop for Session {
    /// Runs on every exit, including a panic in the connection task, so a
    /// dead connection never stays in the registry or keeps an open
    /// connection-log row.
    fn drop(&mut self) {
        {
            let mut online = self.shared.online();
            if online
                .get(&self.device)
                .is_some_and(|o| o.conn_id == self.conn_id)
            {
                online.remove(&self.device);
            }
        }
        if let Some(log_id) = self.log_id.take() {
            let shared = Arc::clone(&self.shared);
            let mb = Arc::clone(&self.shared.mailbox);
            let now = self.shared.now();
            let write = move || {
                if let Err(e) = mb.log_disconnect(log_id, now) {
                    storage_error(&shared, &e);
                }
            };
            match tokio::runtime::Handle::try_current() {
                Ok(h) => drop(h.spawn_blocking(write)),
                Err(_) => write(),
            }
        }
    }
}

struct Conn {
    shared: Arc<Shared>,
    ws: WebSocket,
    ip: IpAddr,
    nonce: String,
    hello: HelloInfo,
    /// Which endpoint this connection came in on.
    kind: Kind,
    session: Option<Session>,
    /// The device a stream connection authenticated as.
    stream_device: Option<DeviceId>,
    /// The upgrade carried an `Origin` that `[browser] origins` lists (N12):
    /// the relay pings it, and a new device on it counts against the
    /// browser limits.
    browser: bool,
    violations: u32,
    violations_since: i64,
}

/// The endpoint a connection came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `/v1/ws`: the mailbox.
    Mailbox,
    /// `/v1/stream`: one Mode 3 stream (#22).
    Stream,
}

/// The parts of `hello` that depend on the relay's configuration and the
/// request: its features and where its stream endpoint is.
#[derive(Debug, Clone)]
pub(crate) struct HelloInfo {
    features: Vec<String>,
    stream_url: Option<String>,
    /// The client's address for `auth`'s `ok` (C74), when the relay can
    /// believe it ([`crate::server`]'s `believed_client`).
    seen_from: Option<String>,
}

impl HelloInfo {
    /// For a request with `headers`. `stream_url` is `[stream] url` when
    /// set, otherwise the host the client dialled (its `Host` header,
    /// falling back to `relay_id`) with the path `/v1/stream`, over `wss`
    /// unless the relay serves plain `ws` itself (loopback, no proxy).
    pub fn new(shared: &Shared, headers: &axum::http::HeaderMap) -> Self {
        let c = &shared.config;
        let mut features = Vec::new();
        if c.stream.enabled {
            features.push(frames::FEATURE_STREAM.to_owned());
        }
        if shared.blobs.is_some() {
            features.push(frames::FEATURE_BLOBS.to_owned());
        }
        if !c.stream.enabled {
            return Self {
                features,
                stream_url: None,
                seen_from: None,
            };
        }
        let url = c.stream.url.clone().unwrap_or_else(|| {
            let host = headers
                .get(axum::http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .filter(|h| h.parse::<axum::http::uri::Authority>().is_ok())
                .unwrap_or(&c.relay_id);
            let plain = c.tls.is_none()
                && !c.behind_proxy
                && c.proxy.trusted == crate::config::TrustedProxy::None;
            let scheme = if plain { "ws" } else { "wss" };
            format!("{scheme}://{host}{}", frames::STREAM_PATH)
        });
        Self {
            features,
            stream_url: Some(url),
            seen_from: None,
        }
    }

    /// The same, with the client's address for `auth`'s `ok` (C74).
    #[must_use]
    pub fn seen_from(mut self, ip: Option<IpAddr>) -> Self {
        self.seen_from = ip.map(|ip| ip.to_canonical().to_string());
        self
    }
}

fn random_b64u<const N: usize>() -> String {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("system randomness");
    b64u_encode(b)
}

/// Serve one upgraded `/v1/ws` WebSocket until it closes. `preauth` is its
/// per-IP pre-auth slot, given back when `auth` succeeds (#145 M1);
/// `browser` marks a browser connection (N12).
pub(crate) async fn run(
    shared: Arc<Shared>,
    ws: WebSocket,
    ip: IpAddr,
    preauth: PreAuth,
    hello: HelloInfo,
    browser: bool,
) {
    serve(shared, ws, ip, preauth, hello, Kind::Mailbox, browser).await;
}

/// Serve one upgraded `/v1/stream` WebSocket until it closes (#22): the
/// same `hello` and device auth, then one stream.
pub(crate) async fn run_stream(
    shared: Arc<Shared>,
    ws: WebSocket,
    ip: IpAddr,
    preauth: PreAuth,
    hello: HelloInfo,
    browser: bool,
) {
    serve(shared, ws, ip, preauth, hello, Kind::Stream, browser).await;
}

async fn serve(
    shared: Arc<Shared>,
    ws: WebSocket,
    ip: IpAddr,
    preauth: PreAuth,
    hello: HelloInfo,
    kind: Kind,
    browser: bool,
) {
    let _guard = ActiveGuard::new(&shared);
    let mut c = Conn {
        shared,
        ws,
        ip,
        nonce: random_b64u::<32>(),
        hello,
        kind,
        session: None,
        stream_device: None,
        browser,
        violations: 0,
        violations_since: 0,
    };
    let step = c.unauthenticated().await;
    let step = match step {
        Step::Authed => {
            preauth.release();
            match c.kind {
                Kind::Mailbox => c.authenticated().await,
                Kind::Stream => c.stream().await,
            }
        }
        Step::Close(close::AUTH_FAILED, reason) => {
            // A failed or timed-out auth costs its address one more upgrade.
            c.shared.take_upgrade(c.ip, 1, true).ok();
            Step::Close(close::AUTH_FAILED, reason)
        }
        other => other,
    };
    drop(preauth);
    // Write the disconnect time now, before the close frame and awaited, so
    // it is recorded however the connection ends; `Session`'s Drop only
    // backs this up for a panic or an aborted task (#319).
    if let Some(log_id) = c.session.as_ref().and_then(|s| s.log_id) {
        let now = c.now();
        let write = c.shared.mb(move |m| m.log_disconnect(log_id, now));
        match tokio::time::timeout(DISCONNECT_LOG_TIMEOUT, write).await {
            Ok(Ok(())) => {
                if let Some(s) = c.session.as_mut() {
                    s.log_id = None;
                }
            }
            Ok(Err(e)) => storage_error(&c.shared, &e),
            // Stuck: leave `log_id` set so Drop writes it in the background.
            Err(_) => tracing::warn!("disconnect-time write timed out; left to Drop"),
        }
    }
    if let Step::Close(code, reason) = step {
        c.close(code, reason).await;
        // Release the session first, so the linger never holds a device slot.
        drop(c.session.take());
        c.linger().await;
    }
    // Dropping `c` drops the session, whose Drop does the cleanup.
}

impl Conn {
    fn now(&self) -> i64 {
        self.shared.now()
    }

    async fn send_text(&mut self, text: String) -> bool {
        self.ws.send(Message::Text(text.into())).await.is_ok()
    }

    async fn ok<T: Serialize>(&mut self, rid: &str, body: T) -> Step {
        if self.send_text(frames::to_text("ok", Some(rid), body)).await {
            Step::Continue
        } else {
            Step::Gone
        }
    }

    async fn err(
        &mut self,
        rid: &str,
        code: ErrorCode,
        message: &str,
        retry_after_ms: Option<u64>,
    ) -> Step {
        let frame = frames::to_text(
            "err",
            Some(rid),
            frames::Err {
                code,
                message: message.to_owned(),
                retry_after_ms,
            },
        );
        Stats::bump(&self.shared.stats.refused);
        match code {
            ErrorCode::RateLimited => self.shared.stats.count_rate_limited(message),
            ErrorCode::AuthFailed => Stats::bump(&self.shared.stats.auth_failures),
            _ => {}
        }
        if !self.send_text(frame).await {
            return Step::Gone;
        }
        // Errors the client causes on its own count toward 4008: malformed or
        // oversized frames, bad signatures, forbidden requests and going over
        // its own rate limits. Answers that depend on the recipient
        // (not_allowed, mailbox_full) or on the client's clock or on the
        // relay do not.
        if !counts_as_violation(code) {
            return Step::Continue;
        }
        let now = self.now();
        if now.saturating_sub(self.violations_since) > 60_000 {
            self.violations = 0;
            self.violations_since = now;
        }
        self.violations += 1;
        if self.violations > MAX_VIOLATIONS_PER_MIN {
            return Step::Close(close::RATE_LIMITED, "repeated refused requests");
        }
        Step::Continue
    }

    async fn internal(&mut self, rid: &str, e: &MailboxError) -> Step {
        storage_error(&self.shared, e);
        self.err(rid, ErrorCode::Internal, "relay storage error", None)
            .await
    }

    /// Send a close frame, giving up after [`CLOSE_SEND_TIMEOUT`]: a client
    /// that stopped reading must not keep the connection (and its memory)
    /// alive.
    async fn close(&mut self, code: u16, reason: &'static str) {
        let send = self.ws.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })));
        let _ = tokio::time::timeout(CLOSE_SEND_TIMEOUT, send).await;
    }

    /// After our close frame: read and drop what the peer already sent, until
    /// it answers with its own close or `CLOSE_LINGER` passes, so the socket
    /// is not closed with unread data (which resets the connection).
    async fn linger(&mut self) {
        let drain = async { while let Some(Ok(_)) = self.ws.recv().await {} };
        let _ = tokio::time::timeout(CLOSE_LINGER, drain).await;
    }

    // ---------- before auth ----------

    async fn unauthenticated(&mut self) -> Step {
        let hello = Hello {
            op: "hello".to_owned(),
            v: 1,
            versions: VERSIONS.to_vec(),
            relay_id: self.shared.config.relay_id.clone(),
            nonce: self.nonce.clone(),
            time: self.now(),
            limits: self.shared.config.limits.clone(),
            features: self.hello.features.clone(),
            stream_url: self.hello.stream_url.clone(),
        };
        if !self
            .send_text(serde_json::to_string(&hello).expect("hello serialises"))
            .await
        {
            return Step::Gone;
        }
        let deadline = Instant::now() + self.shared.config.timeouts.auth();
        let mut shutdown = self.shared.shutdown.clone();
        loop {
            let msg = tokio::select! {
                m = self.ws.recv() => m,
                () = sleep_until(deadline) => return Step::Close(close::AUTH_FAILED, "auth timed out"),
                () = stopped(&mut shutdown) => return Step::Close(close::RESTARTING, "relay restarting"),
            };
            let text = match msg {
                None | Some(Err(_) | Ok(Message::Close(_))) => return Step::Gone,
                Some(Ok(Message::Binary(_))) => {
                    return Step::Close(close::MALFORMED, "binary frames are not used");
                }
                Some(Ok(Message::Text(t))) => t,
                Some(Ok(_)) => continue,
            };
            let Some((op_name, rid)) = head(text.as_str()) else {
                return Step::Close(close::MALFORMED, "malformed frame");
            };
            let step = if text.len() > self.shared.config.limits.max_frame {
                self.err(&rid, ErrorCode::TooLarge, "frame above max_frame", None)
                    .await
            } else if op_name == op::AUTH {
                match self.kind {
                    Kind::Mailbox => self.auth(&rid, text.as_str()).await,
                    Kind::Stream => self.stream_auth(&rid, text.as_str()).await,
                }
            } else {
                self.err(&rid, ErrorCode::Unauthenticated, "authenticate first", None)
                    .await
            };
            match step {
                Step::Continue => {}
                other => return other,
            }
        }
    }

    /// The checks every `auth` passes, on either endpoint: the frame
    /// parses, a common version, then (after `pre`, the endpoint's own
    /// checks on the frame) the device ID, `ts` within 5 minutes and a
    /// strict signature over [`auth_signing_input`] with this connection's
    /// nonce. `Err` is the step to take (the `err` answer is sent).
    async fn verify_auth(
        &mut self,
        rid: &str,
        text: &str,
        pre: fn(&Auth) -> Option<(&'static str, &'static str)>,
    ) -> Result<(Auth, DeviceId), Step> {
        let Ok(a) = serde_json::from_str::<Auth>(text) else {
            self.err(rid, ErrorCode::BadRequest, "malformed auth", None)
                .await;
            return Err(Step::Close(close::AUTH_FAILED, "malformed auth"));
        };
        if !a.versions.iter().any(|v| VERSIONS.contains(v)) {
            self.err(
                rid,
                ErrorCode::UnsupportedVersion,
                "no common version",
                None,
            )
            .await;
            return Err(Step::Close(close::NO_COMMON_VERSION, "no common version"));
        }
        if let Some((message, reason)) = pre(&a) {
            self.err(rid, ErrorCode::BadRequest, message, None).await;
            return Err(Step::Close(close::AUTH_FAILED, reason));
        }
        let now = self.now();
        let verified = (|| {
            let device: DeviceId = a.device_id.parse().ok()?;
            if a.ts.abs_diff(now) > AUTH_SKEW_MS.unsigned_abs() {
                return None;
            }
            let sig: [u8; 64] = b64u_decode(&a.sig).ok()?.try_into().ok()?;
            let key = device.verifying_key().ok()?;
            let msg = auth_signing_input(
                device.as_str(),
                &self.nonce,
                &self.shared.config.relay_id,
                a.ts,
            );
            key.verify_strict(&msg, &Signature::from_bytes(&sig)).ok()?;
            Some(device)
        })();
        let Some(device) = verified else {
            self.err(rid, ErrorCode::AuthFailed, "auth failed", None)
                .await;
            return Err(Step::Close(close::AUTH_FAILED, "auth failed"));
        };
        Ok((a, device))
    }

    /// Take a token from `device`'s per-device `auth` bucket: every mailbox
    /// connection costs one (stream connections are counted per peer on
    /// `stream.open` instead). With `peek`, only checks that a token is
    /// there. `Err` is the step to take.
    async fn take_auth(
        &mut self,
        rid: &str,
        device: &DeviceId,
        now: i64,
        peek: bool,
    ) -> Result<(), Step> {
        let r = if peek {
            self.shared.auth_available(device, now)
        } else {
            self.shared.take(device, now, |r| &mut r.auths)
        };
        if let Err(wait) = r {
            self.err(
                rid,
                ErrorCode::RateLimited,
                "too many connections for this device",
                Some(wait),
            )
            .await;
            return Err(Step::Close(close::RATE_LIMITED, "too many connections"));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn auth(&mut self, rid: &str, text: &str) -> Step {
        let window_ok = |a: &Auth| {
            (!(1..=128).contains(&a.window)).then_some(("window must be 1 to 128", "bad window"))
        };
        let (a, device) = match self.verify_auth(rid, text, window_ok).await {
            Ok(x) => x,
            Err(step) => return step,
        };
        let now = self.now();

        // A device already over its auth budget is refused before the
        // lookup, so it cannot make the relay hit storage (#319). Only a
        // peek: the token is taken below, after the per-IP limit, so refused
        // new devices still leave no rate state behind.
        if let Err(step) = self.take_auth(rid, &device, now, true).await {
            return step;
        }

        // The first successful auth creates the mailbox, within the per-IP limit.
        let d = device.clone();
        let exists = match self.shared.mb(move |m| m.device_exists(&d)).await {
            Ok(e) => e,
            Err(e) => {
                self.internal(rid, &e).await;
                return Step::Close(close::INTERNAL, "relay storage error");
            }
        };
        if !exists {
            // A device first seen on a browser connection counts against the
            // browser limits, apart from the apps' (N12).
            let wait = self
                .shared
                .take_new_device(self.ip, self.browser, now)
                .err();
            if let Some(wait) = wait {
                if self.browser {
                    self.err(
                        rid,
                        ErrorCode::RateLimited,
                        "too many new browser devices from this address",
                        Some(wait),
                    )
                    .await;
                } else {
                    self.err(
                        rid,
                        ErrorCode::RateLimited,
                        "too many new devices from this address",
                        Some(wait),
                    )
                    .await;
                }
                return Step::Close(close::RATE_LIMITED, "too many new devices");
            }
            // A key that had a device before (removed by the browser
            // cleanup, the apps' 12-month rule or `device.purge`) comes
            // back with nothing: files
            // still held under it are doomed first, so a failure here
            // creates no device and the next `auth` tries again.
            let d = device.clone();
            if let Some(Err(e)) = self.shared.bi(move |ix| ix.doom_uploader(&d)).await {
                self.internal(rid, &e).await;
                return Step::Close(close::INTERNAL, "relay storage error");
            }
            // N12 (C11): the relay keeps that a device first seen on a
            // browser connection is a browser device, for the cleanup.
            let (d, browser) = (device.clone(), self.browser);
            let registered = self
                .shared
                .mb(move |m| {
                    if browser {
                        m.register_browser_device(&d, now)
                    } else {
                        m.register_device(&d, now)
                    }
                })
                .await;
            if let Err(e) = registered {
                self.internal(rid, &e).await;
                return Step::Close(close::INTERNAL, "relay storage error");
            }
        }

        // Reconnects cost a connection-log row each: limit them per device.
        // Checked after the per-IP limit, so refused new devices leave no
        // rate state behind.
        if let Err(step) = self.take_auth(rid, &device, now, false).await {
            return step;
        }

        let (tx, rx) = mpsc::channel(256);
        let wake = Arc::new(Notify::new());
        let (close_tx, close_rx) = watch::channel(None);
        let conn_id = self.shared.next_conn.fetch_add(1, Ordering::Relaxed);
        let old = self.shared.online().insert(
            device.clone(),
            Online {
                conn_id,
                tx,
                wake: Arc::clone(&wake),
                close: close_tx.clone(),
            },
        );
        if let Some(old) = old {
            let _ = old.close.send(Some(close::REPLACED));
        }
        let (d, ip) = (device.clone(), self.ip.to_string());
        let logged = self
            .shared
            .mb(move |m| {
                // Recorded once this connection is online, so the browser
                // cleanup and the apps' 12-month rule (C77) either see the
                // sign-in (and keep the device) or removed it first (and
                // this connection stops here).
                if !m.sign_in(&d, now)? {
                    return Ok(None);
                }
                let log_id = m.log_connect(&d, &ip, now)?;
                let queued = m.count(&d, now)?;
                Ok(Some((log_id, queued)))
            })
            .await;
        let (log_id, queued) = match logged {
            Ok(Some((l, q))) => (Some(l), q),
            Ok(None) => {
                // Removed by the browser cleanup or the apps' 12-month
                // rule between the lookup above and now. Signing in again
                // makes it a new device (the same key, an empty mailbox).
                {
                    let mut online = self.shared.online();
                    if online.get(&device).is_some_and(|o| o.conn_id == conn_id) {
                        online.remove(&device);
                    }
                }
                self.err(
                    rid,
                    ErrorCode::Unavailable,
                    "this device was removed from the relay; authenticate again",
                    None,
                )
                .await;
                return Step::Close(close::NORMAL, "device removed");
            }
            Err(e) => {
                storage_error(&self.shared, &e);
                (None, 0)
            }
        };
        self.session = Some(Session {
            shared: Arc::clone(&self.shared),
            device,
            conn_id,
            log_id,
            mode: a.mode,
            window: a.window as usize,
            rx,
            wake,
            _close_tx: close_tx,
            close_rx,
            last_sent: 0,
            inflight: BTreeSet::new(),
            receipted: HashSet::new(),
            need_pump: true,
            pump_retry_at: None,
            pump_backoff: None,
        });
        let session = random_b64u::<16>();
        Stats::bump(&self.shared.stats.auths);
        let seen_from = self.hello.seen_from.clone();
        match self
            .ok(
                rid,
                AuthOk {
                    session,
                    queued,
                    seen_from,
                },
            )
            .await
        {
            Step::Continue => Step::Authed,
            other => other,
        }
    }

    // ---------- after auth ----------

    fn s(&mut self) -> &mut Session {
        self.session.as_mut().expect("authenticated")
    }

    async fn authenticated(&mut self) -> Step {
        let idle = self.shared.config.timeouts.idle();
        let mut last_traffic = Instant::now();
        // N12: a page's script cannot ping, so the relay pings a browser
        // connection; the browser's pong is traffic like any frame, and is
        // no request, so it uses none of the device's limits.
        let ping_every = self.shared.config.browser.ping();
        let mut next_ping = self.browser.then(|| Instant::now() + ping_every);
        let mut shutdown = self.shared.shutdown.clone();
        loop {
            if self.s().mode == Mode::Push && self.s().need_pump {
                self.s().need_pump = false;
                match self.pump().await {
                    Step::Continue => {}
                    other => return other,
                }
            }
            let wake = Arc::clone(&self.s().wake);
            let mut close_rx = self.s().close_rx.clone();
            let retry_at = self.s().pump_retry_at;
            let event = {
                let s = self.session.as_mut().expect("authenticated");
                tokio::select! {
                    biased;
                    () = stopped(&mut shutdown) => return Step::Close(close::RESTARTING, "relay restarting"),
                    code = close_code(&mut close_rx) => {
                        return Step::Close(code, "replaced by a newer connection");
                    }
                    m = self.ws.recv() => Event::Msg(m),
                    Some(c) = s.rx.recv() => Event::Control(c),
                    () = wake.notified() => Event::Wake,
                    () = sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => {
                        Event::PumpRetry
                    }
                    () = sleep_until(next_ping.unwrap_or_else(Instant::now)), if next_ping.is_some() => {
                        Event::Ping
                    }
                    () = sleep_until(last_traffic + idle) => return Step::Close(close::NORMAL, "idle"),
                }
            };
            let step = match event {
                Event::Ping => {
                    next_ping = Some(Instant::now() + ping_every);
                    if self.ws.send(Message::Ping(Vec::new().into())).await.is_ok() {
                        Step::Continue
                    } else {
                        Step::Gone
                    }
                }
                Event::Wake => {
                    self.s().need_pump = true;
                    Step::Continue
                }
                Event::PumpRetry => {
                    let s = self.s();
                    s.pump_retry_at = None;
                    s.need_pump = true;
                    Step::Continue
                }
                Event::Control(Control::Receipt(r)) => {
                    if self.send_text(frames::to_text("receipt", None, &r)).await {
                        Step::Continue
                    } else {
                        Step::Gone
                    }
                }
                Event::Msg(m) => {
                    last_traffic = Instant::now();
                    match m {
                        None | Some(Err(_) | Ok(Message::Close(_))) => Step::Gone,
                        Some(Ok(Message::Binary(_))) => {
                            Step::Close(close::MALFORMED, "binary frames are not used")
                        }
                        Some(Ok(Message::Text(t))) => self.request(t.as_str()).await,
                        Some(Ok(_)) => Step::Continue,
                    }
                }
            };
            match step {
                Step::Continue => {}
                other => return other,
            }
        }
    }

    /// Take a token from the device's control-op bucket (#145 M2): `peers.*`,
    /// `pair.close` and `device.purge` share it. `Some` is the answer to send.
    async fn control_gate(&mut self, rid: &str) -> Option<Step> {
        let (device, now) = (self.s().device.clone(), self.now());
        match self.shared.take(&device, now, |r| &mut r.control_ops) {
            Ok(()) => None,
            Err(wait) => Some(
                self.err(
                    rid,
                    ErrorCode::RateLimited,
                    "control operation rate limit",
                    Some(wait),
                )
                .await,
            ),
        }
    }

    async fn request(&mut self, text: &str) -> Step {
        let Some((op_name, rid)) = head(text) else {
            return Step::Close(close::MALFORMED, "malformed frame");
        };
        if text.len() > self.shared.config.limits.max_frame {
            return self
                .err(&rid, ErrorCode::TooLarge, "frame above max_frame", None)
                .await;
        }
        macro_rules! body {
            ($t:ty) => {
                match serde_json::from_str::<$t>(text) {
                    Ok(b) => b,
                    Err(_) => {
                        return self
                            .err(
                                &rid,
                                ErrorCode::BadRequest,
                                "missing or malformed field",
                                None,
                            )
                            .await;
                    }
                }
            };
        }
        match op_name.as_str() {
            op::AUTH => {
                self.err(&rid, ErrorCode::BadRequest, "already authenticated", None)
                    .await
            }
            op::PUSH => {
                let b = body!(Push);
                self.push(&rid, b).await
            }
            op::FETCH => {
                let b = body!(Fetch);
                self.fetch(&rid, b).await
            }
            op::ACK => {
                let b = body!(Ack);
                self.ack(&rid, b).await
            }
            op::PEERS_ALLOW | op::PEERS_REMOVE => {
                let b = body!(Peer);
                if let Some(step) = self.control_gate(&rid).await {
                    return step;
                }
                self.peers_change(&rid, op_name == op::PEERS_ALLOW, b).await
            }
            op::PEERS_LIST => {
                let _ = body!(Empty);
                if let Some(step) = self.control_gate(&rid).await {
                    return step;
                }
                self.peers_list(&rid).await
            }
            op::PAIR_OPEN => {
                let b = body!(PairOpen);
                self.pair_open(&rid, b).await
            }
            op::PAIR_CLOSE => {
                let b = body!(PairClose);
                if let Some(step) = self.control_gate(&rid).await {
                    return step;
                }
                self.pair_close(&rid, b).await
            }
            op::DEVICE_PURGE => {
                let _ = body!(Empty);
                if let Some(step) = self.control_gate(&rid).await {
                    return step;
                }
                self.purge(&rid).await
            }
            op::BLOB_PUT => {
                let b = body!(BlobPut);
                self.blob_put(&rid, b).await
            }
            op::BLOB_GET => {
                let b = body!(BlobId);
                self.blob_get(&rid, b).await
            }
            op::BLOB_DELETE => {
                let b = body!(BlobId);
                self.blob_delete(&rid, b).await
            }
            _ => {
                self.err(&rid, ErrorCode::BadRequest, "unknown op", None)
                    .await
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn push(&mut self, rid: &str, push: Push) -> Step {
        // Rule 1: shape and sizes.
        let parsed = match envelope::parse(push.env.get()) {
            Ok(p) => p,
            Err(r) => return self.err(rid, r.code, &r.message, None).await,
        };
        // Rule 2: version.
        if parsed.version != 1 {
            return self
                .err(
                    rid,
                    ErrorCode::UnsupportedVersion,
                    "h.v is not supported",
                    None,
                )
                .await;
        }
        // Rule 3: the sender is this session's device.
        if parsed.header.from != self.s().device {
            return self
                .err(rid, ErrorCode::Forbidden, "h.from is not this device", None)
                .await;
        }
        if parsed.header.to == parsed.header.from {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "a device cannot push to itself",
                    None,
                )
                .await;
        }
        let size = push.env.get().len() as u64;
        if push.env.get().len()
            > self
                .shared
                .config
                .limits
                .max_frame
                .saturating_sub(ENVELOPE_HEADROOM)
        {
            return self
                .err(
                    rid,
                    ErrorCode::TooLarge,
                    "envelope too large to deliver in one frame",
                    None,
                )
                .await;
        }
        // Rule 7 (rate part), charged before the signature check so that
        // pushes with bad signatures or clocks use up the sender's budget.
        let now = self.now();
        let limited = {
            let me = self.s().device.clone();
            let fresh = self.shared.device_rates(now);
            let mut rates = self.shared.rates();
            let r = rates.entry(me).or_insert(fresh);
            r.pushes
                .take(1, now)
                .and_then(|()| r.push_bytes.check(size, now))
                .err()
        };
        if let Some(wait) = limited {
            return self
                .err(rid, ErrorCode::RateLimited, "push rate limit", Some(wait))
                .await;
        }
        // Rule 4: the signature.
        if !parsed.signature_verifies() {
            return self
                .err(
                    rid,
                    ErrorCode::BadSignature,
                    "envelope signature does not verify",
                    None,
                )
                .await;
        }
        // Rule 5: clock.
        if parsed.header.ts.abs_diff(now) > PUSH_SKEW_MS.unsigned_abs() {
            return self
                .err(
                    rid,
                    ErrorCode::ClockSkew,
                    "h.ts is more than 15 minutes from relay time",
                    None,
                )
                .await;
        }
        if let Some(t) = &push.pair_token
            && b64u_decode(t).map(|b| b.len()) != Ok(32)
        {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "pair_token must be base64url of 32 bytes",
                    None,
                )
                .await;
        }

        // Rules 6 and 7 (room), de-dup and the store itself: one transaction.
        let limits = &self.shared.config.limits;
        let max_ttl_ms = i64::try_from(limits.max_ttl).unwrap_or(i64::MAX) * 1000;
        let lifetime_end = parsed.header.ts + parsed.header.ttl * 1000;
        let expires_at = lifetime_end.min(now + max_ttl_ms);
        if expires_at <= now {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "the envelope has already expired",
                    None,
                )
                .await;
        }
        let quota = Quota {
            items: limits.mailbox_items,
            bytes: limits.mailbox_bytes,
            sender_items: limits.mailbox_items_per_sender,
            sender_bytes: limits.mailbox_bytes_per_sender,
            dedup_per_sender: limits.dedup_per_sender,
        };
        let header = parsed.header.clone();
        let raw = push.env.get().to_owned();
        let token = push.pair_token.clone();
        let outcome = self
            .shared
            .mb(move |m| {
                m.store(
                    &NewEnvelope {
                        to: &header.to,
                        from: &header.from,
                        id: header.id.as_str(),
                        raw: &raw,
                        expires_at,
                        dedup_until: expires_at.max(lifetime_end),
                    },
                    token.as_deref(),
                    &quota,
                    now,
                )
            })
            .await;
        let id = parsed.header.id.as_str().to_owned();
        match outcome {
            Err(e) => self.internal(rid, &e).await,
            Ok(StoreOutcome::Stored { expires_at, .. }) => {
                Stats::bump(&self.shared.stats.envelopes_stored);
                let me = self.s().device.clone();
                if let Some(r) = self.shared.rates().get_mut(&me) {
                    r.push_bytes.take_saturating(size, now);
                }
                self.shared.wake(&parsed.header.to);
                self.ok(
                    rid,
                    PushOk {
                        id,
                        expires_at,
                        duplicate: false,
                    },
                )
                .await
            }
            Ok(StoreOutcome::Duplicate { expires_at }) => {
                self.ok(
                    rid,
                    PushOk {
                        id,
                        expires_at,
                        duplicate: true,
                    },
                )
                .await
            }
            Ok(StoreOutcome::NotAllowed) => {
                self.err(
                    rid,
                    ErrorCode::NotAllowed,
                    "the recipient has not allowed this sender",
                    None,
                )
                .await
            }
            Ok(StoreOutcome::MailboxFull) => {
                self.err(
                    rid,
                    ErrorCode::MailboxFull,
                    "the recipient's mailbox is full",
                    Some(MAILBOX_FULL_RETRY_MS),
                )
                .await
            }
            Ok(StoreOutcome::SenderBusy) => {
                self.err(
                    rid,
                    ErrorCode::RateLimited,
                    "too many recent envelopes from this device",
                    Some(MAILBOX_FULL_RETRY_MS),
                )
                .await
            }
        }
    }

    /// Send `delivered` receipts for items, once per item per connection.
    async fn delivered(&mut self, items: &[crate::mailbox::Item]) {
        let mut todo = Vec::new();
        for it in items {
            if let Some((from, id)) = &it.origin
                && self.s().receipted.insert(it.cursor)
            {
                todo.push((from.clone(), id.clone()));
            }
        }
        self.receipts(todo, ReceiptState::Delivered).await;
    }

    /// Send receipts to the senders that are online and on this device's
    /// allowlist, with one allowlist read for the batch.
    async fn receipts(&mut self, items: Vec<(DeviceId, String)>, state: ReceiptState) {
        let items: Vec<_> = {
            let online = self.shared.online();
            items
                .into_iter()
                .filter(|(from, _)| online.contains_key(from))
                .collect()
        };
        if items.is_empty() {
            return;
        }
        let me = self.s().device.clone();
        // Receipts are best effort: a storage error drops them, but is not
        // silent.
        let peers = match self.shared.mb(move |m| m.peers(&me)).await {
            Ok(p) => p,
            Err(e) => {
                storage_error(&self.shared, &e);
                return;
            }
        };
        let peers: HashSet<DeviceId> = peers.into_iter().collect();
        let to = self.s().device.as_str().to_owned();
        for (from, id) in items {
            if peers.contains(&from) {
                self.shared.receipt(
                    &from,
                    Receipt {
                        id,
                        to: to.clone(),
                        state,
                    },
                );
            }
        }
    }

    async fn pump(&mut self) -> Step {
        loop {
            let s = self.s();
            let room = s.window.saturating_sub(s.inflight.len());
            if room == 0 {
                return Step::Continue;
            }
            let (device, after, now) = (s.device.clone(), s.last_sent, self.now());
            let limit = u32::try_from(room).unwrap_or(128);
            // One frame's worth of bodies per round, so a connection never
            // holds more than that in memory however large the window.
            let budget = self.shared.config.limits.max_frame;
            let items = match self
                .shared
                .mb(move |m| m.fetch(&device, after, limit, budget, now))
                .await
            {
                Ok(i) => i,
                // Nothing else re-runs the pump while the device is quiet, so
                // schedule a retry with backoff (#242). The connection stays
                // open: closing would have the client reconnect again and
                // again while the error lasts, using up its auth budget.
                Err(e) => {
                    storage_error(&self.shared, &e);
                    let s = self.s();
                    let wait = s
                        .pump_backoff
                        .map_or(PUMP_RETRY_MIN, |d| (d * 2).min(PUMP_RETRY_MAX));
                    s.pump_backoff = Some(wait);
                    s.pump_retry_at = Some(Instant::now() + wait);
                    return Step::Continue;
                }
            };
            // A timer left from an earlier failure would only fetch again.
            let s = self.s();
            s.pump_backoff = None;
            s.pump_retry_at = None;
            if items.is_empty() {
                return Step::Continue;
            }
            for it in &items {
                let frame = match &it.body {
                    Body::Envelope(raw) => {
                        let Ok(env) = serde_json::value::RawValue::from_string(raw.clone()) else {
                            // Not JSON, so it cannot be delivered. Step past
                            // it, or the next round would read it again and
                            // again.
                            tracing::warn!("skipped a stored envelope that is not JSON");
                            self.s().last_sent = it.cursor;
                            continue;
                        };
                        frames::to_text(
                            "deliver",
                            None,
                            Item {
                                cursor: it.cursor,
                                env: Some(&env),
                                notice: None,
                            },
                        )
                    }
                    Body::Notice(n) => frames::to_text(
                        "deliver",
                        None,
                        Item {
                            cursor: it.cursor,
                            env: None,
                            notice: Some(n),
                        },
                    ),
                };
                if !self.send_text(frame).await {
                    return Step::Gone;
                }
                Stats::bump(&self.shared.stats.items_delivered);
                let s = self.s();
                s.inflight.insert(it.cursor);
                s.last_sent = it.cursor;
            }
            // Receipts only for what went out, not for skipped items.
            let inflight = &self.s().inflight;
            let sent: Vec<_> = items
                .into_iter()
                .filter(|it| inflight.contains(&it.cursor))
                .collect();
            self.delivered(&sent).await;
        }
    }

    async fn fetch(&mut self, rid: &str, f: Fetch) -> Step {
        if !(1..=100).contains(&f.limit) {
            return self
                .err(rid, ErrorCode::BadRequest, "limit must be 1 to 100", None)
                .await;
        }
        let (device, now) = (self.s().device.clone(), self.now());
        if let Err(wait) = self.shared.take(&device, now, |r| &mut r.fetches) {
            return self
                .err(rid, ErrorCode::RateLimited, "fetch rate limit", Some(wait))
                .await;
        }
        // Bodies up to max_frame less room for framing, so the answer fits
        // in one frame. A lone item always fits: push keeps envelopes
        // ENVELOPE_HEADROOM below max_frame.
        let budget = self
            .shared
            .config
            .limits
            .max_frame
            .saturating_sub(FETCH_HEADROOM);
        let limit = f.limit as usize;
        let mut items = match self
            .shared
            .mb(move |m| m.fetch(&device, f.after, f.limit + 1, budget, now))
            .await
        {
            Ok(i) => i,
            Err(e) => return self.internal(rid, &e).await,
        };
        let mut more = items.len() > limit;
        items.truncate(limit);
        if !more {
            // The byte budget may have stopped the read early. A storage
            // error here must not read as "nothing more" (#242): the client
            // would stop fetching with items still queued.
            let last = items.last().map_or(f.after, |i| i.cursor);
            let device = self.s().device.clone();
            more = match self
                .shared
                .mb(move |m| m.count_after(&device, last, now))
                .await
            {
                Ok(n) => n > 0,
                Err(e) => return self.internal(rid, &e).await,
            };
        }
        let mut n = items.len();
        let frame = loop {
            let frame = fetch_answer(rid, &items[..n], more);
            if frame.len() <= self.shared.config.limits.max_frame || n <= 1 {
                break frame;
            }
            n -= 1;
            more = true;
        };
        if !self.send_text(frame).await {
            return Step::Gone;
        }
        Stats::add(&self.shared.stats.items_delivered, n as u64);
        self.delivered(&items[..n]).await;
        Step::Continue
    }

    async fn ack(&mut self, rid: &str, a: Ack) -> Step {
        if a.cursors.len() > MAX_ACK {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "at most 1000 cursors per ack",
                    None,
                )
                .await;
        }
        let device = self.s().device.clone();
        if let Err(wait) = self.shared.take(&device, self.now(), |r| &mut r.acks) {
            return self
                .err(rid, ErrorCode::RateLimited, "ack rate limit", Some(wait))
                .await;
        }
        // Repeats and cursor 0 cost nothing.
        let mut cursors: Vec<u64> = a.cursors.iter().copied().filter(|&c| c > 0).collect();
        cursors.sort_unstable();
        cursors.dedup();
        let cursors_done = cursors.clone();
        let now = self.now();
        let acked = match self.shared.mb(move |m| m.ack(&device, &cursors, now)).await {
            Ok(x) => x,
            Err(e) => return self.internal(rid, &e).await,
        };
        let s = self.s();
        for c in &cursors_done {
            s.inflight.remove(c);
            s.receipted.remove(c);
        }
        s.need_pump = true;
        let step = self.ok(rid, Empty {}).await;
        self.receipts(
            acked.into_iter().map(|x| (x.from, x.id)).collect(),
            ReceiptState::Acked,
        )
        .await;
        step
    }

    async fn peers_change(&mut self, rid: &str, allow: bool, p: Peer) -> Step {
        let Ok(peer) = p.device_id.parse::<DeviceId>() else {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "device_id is not a device ID",
                    None,
                )
                .await;
        };
        let device = self.s().device.clone();
        if allow && peer == device {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "a device cannot allow itself",
                    None,
                )
                .await;
        }
        let max = self.shared.config.limits.peers;
        let revoked = peer.clone();
        let r = self
            .shared
            .mb(move |m| {
                if allow {
                    m.allow_peer(&device, &peer, max)
                } else {
                    m.remove_peer(&device, &peer)
                        .map(|()| AllowOutcome::Allowed)
                }
            })
            .await;
        match r {
            Ok(AllowOutcome::Allowed) => {
                if !allow {
                    // Revocation closes the pair's streams at once (#22).
                    let me = self.s().device.clone();
                    self.shared.streams().revoke(&me, &revoked);
                }
                self.ok(rid, Empty {}).await
            }
            Ok(AllowOutcome::Full) => {
                self.err(rid, ErrorCode::BadRequest, "peer limit reached", None)
                    .await
            }
            Err(e) => self.internal(rid, &e).await,
        }
    }

    async fn peers_list(&mut self, rid: &str) -> Step {
        let device = self.s().device.clone();
        match self.shared.mb(move |m| m.peers(&device)).await {
            Ok(p) => {
                let peers = p.iter().map(|d| d.as_str().to_owned()).collect();
                self.ok(rid, PeersOk { peers }).await
            }
            Err(e) => self.internal(rid, &e).await,
        }
    }

    async fn pair_open(&mut self, rid: &str, p: PairOpen) -> Step {
        let now = self.now();
        if b64u_decode(&p.token).map(|b| b.len()) != Ok(32) {
            return self
                .err(
                    rid,
                    ErrorCode::BadRequest,
                    "token must be base64url of 32 bytes",
                    None,
                )
                .await;
        }
        // relay.md § pair.open and pair.close: one row of limits per kind.
        // A frame with no kind (every client before Phase 2D) keeps exactly
        // the six-word limits.
        let (kind, max_ahead, max_uses) = match p.kind.as_deref() {
            None | Some(pair_tokens::PAIR_KIND) => (
                TokenKind::Pair,
                pair_tokens::PAIR_MAX_AHEAD_MS,
                pair_tokens::PAIR_MAX_USES,
            ),
            Some(pair_tokens::INVITE_KIND) => (
                TokenKind::Invite,
                pair_tokens::INVITE_MAX_AHEAD_MS,
                pair_tokens::INVITE_MAX_USES,
            ),
            Some(_) => {
                return self
                    .err(
                        rid,
                        ErrorCode::BadRequest,
                        "kind must be pair or invite",
                        None,
                    )
                    .await;
            }
        };
        if p.expires_at <= now || p.expires_at > now.saturating_add(max_ahead) {
            let m = format!(
                "expires_at must be after now and within {}",
                pair_tokens::ahead_text(max_ahead)
            );
            return self.err(rid, ErrorCode::BadRequest, &m, None).await;
        }
        if !(1..=max_uses).contains(&p.max_uses) {
            let m = format!("max_uses must be 1 to {max_uses}");
            return self.err(rid, ErrorCode::BadRequest, &m, None).await;
        }
        let limited = {
            let me = self.s().device.clone();
            let fresh = self.shared.device_rates(now);
            let mut rates = self.shared.rates();
            rates
                .entry(me)
                .or_insert(fresh)
                .pair_opens
                .take(1, now)
                .err()
        };
        if let Some(wait) = limited {
            return self
                .err(
                    rid,
                    ErrorCode::RateLimited,
                    "pair.open rate limit",
                    Some(wait),
                )
                .await;
        }
        let device = self.s().device.clone();
        match self
            .shared
            .mb(move |m| {
                m.open_pair_token(
                    &device,
                    &p.token,
                    &TokenOpen {
                        kind,
                        expires_at: p.expires_at,
                        max_uses: p.max_uses,
                        max_live_invites: pair_tokens::INVITES_PER_DEVICE,
                        now,
                    },
                )
            })
            .await
        {
            Ok(OpenOutcome::Opened) => self.ok(rid, Empty {}).await,
            Ok(OpenOutcome::TooMany) => {
                self.err(
                    rid,
                    ErrorCode::QuotaExceeded,
                    "too many live invite tokens",
                    None,
                )
                .await
            }
            Err(e) => self.internal(rid, &e).await,
        }
    }

    async fn pair_close(&mut self, rid: &str, p: PairClose) -> Step {
        let device = self.s().device.clone();
        match self
            .shared
            .mb(move |m| m.close_pair_token(&device, &p.token))
            .await
        {
            Ok(()) => self.ok(rid, Empty {}).await,
            Err(e) => self.internal(rid, &e).await,
        }
    }

    async fn purge(&mut self, rid: &str) -> Step {
        let device = self.s().device.clone();
        let d = device.clone();
        let now = self.now();
        if let Err(e) = self.shared.mb(move |m| m.purge_device(&d, now)).await {
            return self.internal(rid, &e).await;
        }
        self.shared.streams().purge(&device);
        if let Err(e) = self.purge_blobs().await {
            return self.internal(rid, &e).await;
        }
        // Rate buckets stay: purging must not reset a device's limits.
        let s = self.s();
        s.inflight.clear();
        s.receipted.clear();
        match self.ok(rid, Empty {}).await {
            Step::Continue => Step::Close(close::NORMAL, "device purged"),
            other => other,
        }
    }
}

/// `op` and `rid` of a frame; `None` if it has no usable `op` or `rid`.
fn head(text: &str) -> Option<(String, String)> {
    let head: frames::Head = serde_json::from_str(text).ok()?;
    let rid = head.rid.filter(|r| !r.is_empty() && r.len() <= MAX_RID)?;
    Some((head.op, rid))
}

/// Whether an error answer counts toward the 4008 budget (review N2).
fn counts_as_violation(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::BadRequest
            | ErrorCode::Unauthenticated
            | ErrorCode::AuthFailed
            | ErrorCode::UnsupportedVersion
            | ErrorCode::Forbidden
            | ErrorCode::BadSignature
            | ErrorCode::TooLarge
            | ErrorCode::RateLimited
    )
}

/// The `ok` answer to `fetch` for these items.
fn fetch_answer(rid: &str, items: &[crate::mailbox::Item], more: bool) -> String {
    let raws: Vec<Option<Box<serde_json::value::RawValue>>> = items
        .iter()
        .map(|it| match &it.body {
            Body::Envelope(raw) => serde_json::value::RawValue::from_string(raw.clone()).ok(),
            Body::Notice(_) => None,
        })
        .collect();
    let out: Vec<Item<'_>> = items
        .iter()
        .zip(&raws)
        .map(|(it, raw)| Item {
            cursor: it.cursor,
            env: raw.as_deref(),
            notice: match &it.body {
                Body::Notice(n) => Some(n),
                Body::Envelope(_) => None,
            },
        })
        .collect();
    frames::to_text("ok", Some(rid), FetchOk { items: out, more })
}

async fn close_code(rx: &mut watch::Receiver<Option<u16>>) -> u16 {
    match rx.wait_for(Option::is_some).await {
        Ok(c) => c.unwrap_or(close::REPLACED),
        Err(_) => close::REPLACED,
    }
}

enum Event {
    Msg(Option<Result<Message, axum::Error>>),
    Control(Control),
    Wake,
    PumpRetry,
    /// Time to ping a browser connection (N12).
    Ping,
}

/// Log a storage error and count it.
fn storage_error(shared: &Shared, e: &MailboxError) {
    Stats::bump(&shared.stats.internal_errors);
    tracing::error!("mailbox error: {e}");
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    use super::*;
    use crate::config::Config;
    use crate::mailbox::{Mailbox, MemoryMailbox};
    use batonly_relay_client::clock::ManualClock;

    #[test]
    fn a_panicking_connection_still_cleans_up() {
        // Review N1: cleanup lives in Session's Drop, so it runs on unwind.
        let (_stop, stop_rx) = watch::channel(false);
        let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::new());
        let shared = Arc::new(Shared {
            config: Config::default(),
            mailbox: Arc::clone(&mailbox),
            clock: Arc::new(ManualClock::new(1_000)),
            online: Mutex::new(HashMap::new()),
            rates: Mutex::new(HashMap::new()),
            new_device_rates: Mutex::new(HashMap::new()),
            browser_new_device_rates: Mutex::new(HashMap::new()),
            preauth: crate::ip_limits::IpSlots::new(1),
            upgrade_rates: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
            active: AtomicUsize::new(0),
            drained: Notify::new(),
            shutdown: stop_rx,
            healthy: AtomicBool::new(true),
            xff_warned: AtomicBool::new(false),
            blobs: None,
            trusted: None,
            vitals: None,
            stats: crate::server::Stats::default(),
            streams: Mutex::new(crate::stream::Streams::default()),
            stream_pair_rates: Mutex::new(HashMap::new()),
            stream_open_rates: Mutex::new(HashMap::new()),
        });
        let device: DeviceId = b64u_encode([7u8; 32]).parse().unwrap();
        let log_id = mailbox.log_connect(&device, "192.0.2.1", 1_000).unwrap();
        let (tx, rx) = mpsc::channel(1);
        let (close_tx, close_rx) = watch::channel(None);
        let wake = Arc::new(Notify::new());
        shared.online().insert(
            device.clone(),
            Online {
                conn_id: 9,
                tx,
                wake: Arc::clone(&wake),
                close: close_tx.clone(),
            },
        );
        let session = Session {
            shared: Arc::clone(&shared),
            device: device.clone(),
            conn_id: 9,
            log_id: Some(log_id),
            mode: Mode::Push,
            window: 1,
            rx,
            wake,
            _close_tx: close_tx,
            close_rx,
            last_sent: 0,
            inflight: BTreeSet::new(),
            receipted: HashSet::new(),
            need_pump: false,
            pump_retry_at: None,
            pump_backoff: None,
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = session;
            panic!("connection task failed");
        }));
        assert!(r.is_err());
        assert!(shared.online().is_empty(), "registry entry removed");
        let logs = mailbox.connection_logs(&device).unwrap();
        assert_eq!(logs[0].2, Some(1_000), "disconnect time written");
    }
}
