//! A `/v1/stream` connection (Mode 3,
//! [mode3.md § 3](../../../../docs/protocol/mode3.md#3-the-stream-relay-feature), #22).
//!
//! After `hello` and the same device auth as `/v1/ws`, the client sends one
//! `stream.open`. The connection then waits for its peer (rendezvous), and
//! once paired forwards binary frames both ways, unchanged. When the peer's
//! connection ends it sends `stream.detached` and waits again (hold) for the
//! peer to come back with the same `sid`.
//!
//! A stream connection registers no mailbox session, writes no
//! connection-log row and never touches the one-live-connection registry, so
//! it neither closes nor is closed by the device's mailbox connection
//! (4009). It takes no `auth` token: its `stream.open` costs one token from
//! the device's bucket for that peer (`stream_opens_per_peer_per_hour`), so
//! however often a peer makes this device's streams reconnect, it uses up
//! only the budget for streams with itself, never the device's mailbox
//! connection or its streams with other peers.
//!
//! Back-pressure: a frame read from this end's WebSocket is held until the
//! byte limits (both devices' hourly buckets, the pair's and the stream's
//! rate) have room and the peer's link has space; meanwhile nothing more is
//! read from this end, so its TCP window fills. The other direction and
//! control signals keep flowing.
//!
//! Bounded memory against an end that stops reading: a write to a client
//! that does not finish within `min(30 s, stream_idle_s / 2)` drops that
//! connection, and a frame that waits for room on the peer's link for
//! `stream_idle_s` with nothing moving closes the sender's end. A frame held
//! back by the byte limits is never closed for (it is throttled, not
//! stalled).
//!
//! Nothing from a stream is logged: not the `sid`, not the device IDs.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::ws::Message;
use batonly_core::types::{DeviceId, b64u_decode};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep_until};

use super::{Conn, Step, head};
use crate::rate::Bucket;
use crate::server::{Shared, Stats, stopped};
use crate::stream::{CloseWhy, Ctl, Link, Opened, Sid, Slot};
use batonly_relay_client::frames::{
    self, Auth, AuthOk, ErrorCode, StreamOpen, close, op, stream_op,
};

/// Longest single wait before a throttled frame checks the byte limits
/// again (they refill continuously; a test clock may also move).
const THROTTLE_RECHECK: Duration = Duration::from_secs(1);
/// How often an `allowed` check is repeated when a revocation ran while it
/// was in flight, before the open is treated as not allowed.
const ALLOW_TRIES: u32 = 3;
/// `retry_after_ms` on a `stream.open` over `stream_max_open`.
const OPEN_RETRY_MS: u64 = 1000;
/// Close code for a binary frame above `stream_frame_max` (RFC 6455: message
/// too big).
const TOO_BIG: u16 = 1009;
/// Longest a write to a stream client may take (and never more than half
/// `stream_idle_s`) before its connection is dropped.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a WebSocket read failed because the message was above the
/// configured maximum (`stream_frame_max` plus a margin).
fn too_big(e: &axum::Error) -> bool {
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = src {
        if let Some(tungstenite::Error::Capacity(
            tungstenite::error::CapacityError::MessageTooLong { .. },
        )) = err.downcast_ref::<tungstenite::Error>()
        {
            return true;
        }
        src = err.source();
    }
    false
}

/// Ends an allowlist check in the registry however the open ends.
struct CheckGuard {
    shared: Arc<Shared>,
    id: Option<u64>,
}

impl CheckGuard {
    /// End the check: `true` if no revocation of the pair ran meanwhile.
    fn finish(mut self, st: &mut crate::stream::Streams) -> bool {
        self.id.take().is_some_and(|id| st.end_check(id))
    }
}

impl Drop for CheckGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.shared.streams().end_check(id);
        }
    }
}

/// Removes the connection's slot from the registry however it ends.
struct SlotGuard {
    shared: Arc<Shared>,
    device: DeviceId,
    sid: Sid,
    conn_id: u64,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.shared
            .streams()
            .leave(&self.device, &self.sid, self.conn_id);
    }
}

/// Counts an authenticated stream connection for the metrics.
struct AuthedGuard(Arc<Shared>);

impl Drop for AuthedGuard {
    fn drop(&mut self) {
        self.0.stats.streams_authed.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One stream connection's state after `stream.open`.
struct Open {
    device: DeviceId,
    peer: DeviceId,
    sid: Sid,
    conn_id: u64,
    rid: String,
    ctl: mpsc::UnboundedReceiver<Ctl>,
    close: watch::Receiver<Option<CloseWhy>>,
}

enum Phase {
    /// Not paired: until `until`, then `relay.stream_timeout`.
    Waiting {
        until: Instant,
    },
    Attached(Link),
}

enum Ev {
    Stop(Step),
    Attach(Link),
    Expired,
    /// A frame from this end, or the end of it.
    Mine(Option<Result<Message, axum::Error>>),
    /// A frame from the peer, or `None`: the peer's connection ended.
    Theirs(Option<axum::body::Bytes>),
    /// The held frame's limits may have room now.
    Recheck,
    /// Room on the peer's link for the held frame; `Err`: the peer is gone.
    Room(Result<(), ()>),
    /// A detached end over its hourly budget may be read again.
    Resume,
    /// The held frame found no room on the peer's link for `stream_idle_s`.
    Stalled,
    Idle,
}

impl Conn {
    /// `auth` on a stream connection: the same checks and signing input as
    /// on `/v1/ws` (so a client reuses its `auth` frame). No `auth` token is
    /// taken: the `stream.open` that follows is counted per peer instead
    /// (see [`Conn::stream`]). A device whose own bucket (opens off its
    /// allowlist, missing and refused opens) is empty is refused here, so it
    /// cannot keep authenticating stream connections it never opens; only
    /// the device itself drains that bucket. `mode` and `window` are mailbox settings
    /// and are ignored. No mailbox is created and nothing is registered:
    /// the stream is exempt from the one-live-connection rule (4009).
    ///
    /// The device must already have a mailbox (its first `auth` on `/v1/ws`
    /// created it, within the per-IP new-device limit), so fresh keys cannot
    /// hold stream connections past that limit; a purged device has none.
    pub(super) async fn stream_auth(&mut self, rid: &str, text: &str) -> Step {
        let (_, device) = match self.verify_auth(rid, text, |_: &Auth| None).await {
            Ok(x) => x,
            Err(step) => return step,
        };
        let d = device.clone();
        match self.shared.mb(move |m| m.device_exists(&d)).await {
            Ok(true) => {}
            Ok(false) => {
                self.err(
                    rid,
                    ErrorCode::AuthFailed,
                    "unknown device: authenticate on /v1/ws first",
                    None,
                )
                .await;
                return Step::Close(close::AUTH_FAILED, "unknown device");
            }
            Err(e) => {
                self.internal(rid, &e).await;
                return Step::Close(close::INTERNAL, "relay storage error");
            }
        }
        if let Err(wait) = self.shared.check_stream_open(&device, &device) {
            self.err(
                rid,
                ErrorCode::RateLimited,
                "too many stream opens",
                Some(wait),
            )
            .await;
            return Step::Close(close::RATE_LIMITED, "too many stream opens");
        }
        Stats::bump(&self.shared.stats.auths);
        self.stream_device = Some(device);
        let session = super::random_b64u::<16>();
        let ok = AuthOk {
            session,
            queued: 0,
            seen_from: None,
        };
        match self.ok(rid, ok).await {
            Step::Continue => Step::Authed,
            other => other,
        }
    }

    /// After `auth`: `stream.open`, then the stream until it ends.
    ///
    /// Each open costs one token: from the device's bucket for `peer` when
    /// `peer` is on the device's own allowlist, otherwise (and for a missing
    /// or refused open) from the device's one bucket for everything else.
    /// Only the device's own allowlist picks the bucket, so nothing the peer
    /// does moves the charge onto another bucket.
    #[allow(clippy::too_many_lines)] // the open's steps read best in order
    pub(super) async fn stream(&mut self) -> Step {
        let device = self.stream_device.clone().expect("authenticated");
        self.shared
            .stats
            .streams_authed
            .fetch_add(1, Ordering::Relaxed);
        let _authed = AuthedGuard(Arc::clone(&self.shared));
        // An open that never comes or is refused costs the device's own
        // bucket (it can't fail for anything the peer does).
        let fault = |shared: &Shared| {
            let _ = shared.take_stream_open(&device, &device, true);
        };
        let (rid, req) = match self.read_open().await {
            Ok(x) => x,
            Err(step) => {
                fault(&self.shared);
                return step;
            }
        };
        let Some(sid) = b64u_decode(&req.sid)
            .ok()
            .and_then(|b| <Sid>::try_from(b).ok())
        else {
            fault(&self.shared);
            return self
                .open_refused(&rid, "sid must be base64url of 32 bytes")
                .await;
        };
        let Ok(peer) = req.peer.parse::<DeviceId>() else {
            fault(&self.shared);
            return self.open_refused(&rid, "peer is not a device ID").await;
        };
        if peer == device {
            fault(&self.shared);
            return self
                .open_refused(&rid, "a device cannot open a stream to itself")
                .await;
        }
        let (ctl_tx, ctl) = mpsc::unbounded_channel();
        let (close_tx, close_rx) = watch::channel(None);
        let conn_id = self.shared.next_conn.fetch_add(1, Ordering::Relaxed);
        let mut slot = Some(Slot {
            conn_id,
            peer: peer.clone(),
            allowed: false,
            paired: None,
            ctl: ctl_tx,
            close: close_tx,
        });
        // Both allowlists in one storage hop. A revocation between these two
        // devices (or a purge of either) while the check was in flight marks
        // it, and the check runs again.
        let max_open = usize::try_from(self.shared.config.limits.stream_max_open).unwrap_or(1);
        let mut tries = 0;
        let mut counted = false;
        let opened = loop {
            let check = CheckGuard {
                shared: Arc::clone(&self.shared),
                id: Some(self.shared.streams().begin_check(&device, &peer)),
            };
            let (d, p) = (device.clone(), peer.clone());
            let (mine, allowed) = match self
                .shared
                .mb(move |m| {
                    let mine = m.is_peer(&d, &p)?;
                    Ok((mine, mine && m.is_peer(&p, &d)?))
                })
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.internal(&rid, &e).await;
                    return Step::Close(close::INTERNAL, "relay storage error");
                }
            };
            if !counted {
                counted = true;
                let toward = if mine { &peer } else { &device };
                if let Err(wait) = self.shared.take_stream_open(&device, toward, false) {
                    self.err(
                        &rid,
                        ErrorCode::RateLimited,
                        "too many stream opens",
                        Some(wait),
                    )
                    .await;
                    return Step::Close(close::RATE_LIMITED, "too many stream opens");
                }
            }
            tries += 1;
            let mut st = self.shared.streams();
            let clean = check.finish(&mut st);
            if !clean && tries < ALLOW_TRIES {
                continue;
            }
            let mut s = slot.take().expect("one registration");
            s.allowed = allowed && clean;
            let rate = self.shared.config.limits.stream_rate;
            let now = self.shared.now();
            break st.open(&device, sid, s, max_open, || {
                Bucket::new(rate, rate, 1000, now)
            });
        };
        if opened == Opened::Full {
            self.err(
                &rid,
                ErrorCode::RateLimited,
                "too many open streams for this device",
                Some(OPEN_RETRY_MS),
            )
            .await;
            return Step::Close(close::NORMAL, "too many open streams");
        }
        let _slot = SlotGuard {
            shared: Arc::clone(&self.shared),
            device: device.clone(),
            sid,
            conn_id,
        };
        Stats::bump(&self.shared.stats.stream_opens);
        let mut o = Open {
            device,
            peer,
            sid,
            conn_id,
            rid,
            ctl,
            close: close_rx,
        };
        self.stream_loop(&mut o).await
    }

    /// Wait for the one `stream.open`, within the auth timeout.
    async fn read_open(&mut self) -> Result<(String, StreamOpen), Step> {
        let deadline = Instant::now() + self.shared.config.timeouts.auth();
        let mut shutdown = self.shared.shutdown.clone();
        let text = loop {
            let msg = tokio::select! {
                m = self.ws.recv() => m,
                () = sleep_until(deadline) => {
                    return Err(Step::Close(close::NORMAL, "no stream.open"));
                }
                () = stopped(&mut shutdown) => {
                    return Err(Step::Close(close::RESTARTING, "relay restarting"));
                }
            };
            match msg {
                Some(Err(e)) if too_big(&e) => {
                    return Err(Step::Close(TOO_BIG, "frame above stream_frame_max"));
                }
                None | Some(Err(_) | Ok(Message::Close(_))) => return Err(Step::Gone),
                Some(Ok(Message::Binary(_))) => {
                    return Err(Step::Close(close::MALFORMED, "stream.open first"));
                }
                Some(Ok(Message::Text(t))) => break t,
                Some(Ok(_)) => {}
            }
        };
        let Some((op_name, rid)) = head(text.as_str()) else {
            return Err(Step::Close(close::MALFORMED, "malformed frame"));
        };
        if op_name != op::STREAM_OPEN {
            self.err(&rid, ErrorCode::BadRequest, "expected stream.open", None)
                .await;
            return Err(Step::Close(close::MALFORMED, "expected stream.open"));
        }
        match serde_json::from_str::<StreamOpen>(text.as_str()) {
            Ok(o) => Ok((rid, o)),
            Err(_) => Err(self.open_refused(&rid, "missing or malformed field").await),
        }
    }

    async fn open_refused(&mut self, rid: &str, message: &str) -> Step {
        match self.err(rid, ErrorCode::BadRequest, message, None).await {
            Step::Gone => Step::Gone,
            _ => Step::Close(close::MALFORMED, "bad stream.open"),
        }
    }

    /// Send `msg`, unless the connection is told to close first (a client
    /// that stops reading must not keep a revoked stream open). A write
    /// that takes longer than [`SEND_TIMEOUT`] (at most half
    /// `stream_idle_s`) drops the connection without a close frame, which
    /// could not be sent either.
    async fn stream_send(&mut self, msg: Message, o: &mut Open) -> Result<(), Step> {
        let mut shutdown = self.shared.shutdown.clone();
        let limit = self.send_limit();
        tokio::select! {
            r = tokio::time::timeout(limit, self.ws.send(msg)) => match r {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) | Err(_) => Err(Step::Gone),
            },
            why = closed(&mut o.close) => Err(Step::Close(why.0, why.1)),
            () = stopped(&mut shutdown) => Err(Step::Close(close::RESTARTING, "relay restarting")),
        }
    }

    /// How long one write to a stream client may take: [`SEND_TIMEOUT`], at
    /// most half `stream_idle_s` (so it stays below the no-progress cap).
    fn send_limit(&self) -> Duration {
        let idle = Duration::from_secs(self.shared.config.limits.stream_idle_s);
        SEND_TIMEOUT.min(idle / 2)
    }

    async fn stream_note(&mut self, name: &str, o: &mut Open) -> Result<(), Step> {
        let text = frames::to_text(name, None, frames::Empty {});
        self.stream_send(Message::Text(text.into()), o).await
    }

    #[allow(clippy::too_many_lines)]
    async fn stream_loop(&mut self, o: &mut Open) -> Step {
        let l = &self.shared.config.limits;
        let rendezvous = Duration::from_secs(l.stream_rendezvous_s);
        let hold_for = Duration::from_secs(l.stream_hold_s);
        let idle = Duration::from_secs(l.stream_idle_s);
        let frame_max = l.stream_frame_max;
        // A throttled side notes activity at least this often, well within
        // the idle limit, so the other side never sees an idle stream.
        let recheck_max = THROTTLE_RECHECK.min(idle / 4);
        let mut shutdown = self.shared.shutdown.clone();
        let mut phase = Phase::Waiting {
            until: Instant::now() + rendezvous,
        };
        // A frame read from this end, not yet forwarded; while it is held
        // nothing more is read (back-pressure).
        let mut held: Option<axum::body::Bytes> = None;
        // Its limits are charged; it waits only for room on the link.
        let mut charged = false;
        let mut recheck_at: Option<Instant> = None;
        // Since when the charged held frame waits for room on the link.
        let mut room_since: Option<Instant> = None;
        // Reading from this end is paused (a detached end over its hourly
        // budget) until then.
        let mut paused_until: Option<Instant> = None;
        // Binary frames are a protocol error until the first attach.
        let mut ever_attached = false;
        let mut last_frame = Instant::now();
        loop {
            let ev = match &mut phase {
                Phase::Waiting { until } => {
                    let until = *until;
                    let resume = paused_until.unwrap_or_else(Instant::now);
                    tokio::select! {
                        biased;
                        () = stopped(&mut shutdown) => Ev::Stop(Step::Close(close::RESTARTING, "relay restarting")),
                        why = closed(&mut o.close) => Ev::Stop(Step::Close(why.0, why.1)),
                        Some(Ctl::Attach(link)) = o.ctl.recv() => Ev::Attach(link),
                        () = sleep_until(until) => Ev::Expired,
                        () = sleep_until(resume), if paused_until.is_some() => Ev::Resume,
                        m = self.ws.recv(), if paused_until.is_none() => Ev::Mine(m),
                    }
                }
                Phase::Attached(link) => {
                    let can_send = held.is_some() && charged;
                    let can_recheck = held.is_some() && !charged;
                    let recheck = recheck_at.unwrap_or_else(Instant::now);
                    let stall = room_since.unwrap_or_else(Instant::now) + idle;
                    tokio::select! {
                        biased;
                        () = stopped(&mut shutdown) => Ev::Stop(Step::Close(close::RESTARTING, "relay restarting")),
                        why = closed(&mut o.close) => Ev::Stop(Step::Close(why.0, why.1)),
                        Some(Ctl::Attach(new)) = o.ctl.recv() => Ev::Attach(new),
                        // This end's own frames first: its RST or close must
                        // not wait behind the peer's buffered data (an end
                        // that reads slowly would give up its close grace
                        // first). Bounded: once a frame of this end's is held
                        // for room, its reading stops until the peer takes it.
                        m = self.ws.recv(), if held.is_none() => Ev::Mine(m),
                        b = link.from_peer.recv() => Ev::Theirs(b),
                        r = link.to_peer.reserve(), if can_send => Ev::Room(r.map(|p| {
                            p.send(held.take().expect("held"));
                        }).map_err(drop)),
                        () = sleep_until(recheck), if can_recheck => Ev::Recheck,
                        // The peer has not taken a frame for stream_idle_s.
                        () = sleep_until(stall), if can_send => Ev::Stalled,
                        // A held frame is traffic waiting for room, not idleness.
                        () = sleep_until(last_frame + idle), if held.is_none() => Ev::Idle,
                    }
                }
            };
            let mut detach = false;
            match ev {
                Ev::Stop(step) => return step,
                Ev::Attach(link) => {
                    if matches!(phase, Phase::Attached(_))
                        && let Err(step) = self.stream_note(stream_op::DETACHED, o).await
                    {
                        return step;
                    }
                    // The other end counts each pairing once.
                    if o.device < o.peer {
                        Stats::bump(&self.shared.stats.stream_attaches);
                    }
                    held = None;
                    charged = false;
                    recheck_at = None;
                    room_since = None;
                    paused_until = None;
                    ever_attached = true;
                    last_frame = link.touch();
                    phase = Phase::Attached(link);
                    if let Err(step) = self.stream_note(stream_op::ATTACHED, o).await {
                        return step;
                    }
                }
                Ev::Expired => {
                    let expired = self.shared.streams().expire(&o.device, &o.sid, o.conn_id);
                    if expired {
                        Stats::bump(&self.shared.stats.stream_timeouts);
                        let rid = o.rid.clone();
                        // Not a violation: re-opens that time out are normal.
                        // Time-limited like every write once data may have
                        // flowed: an end that stopped reading must not pin
                        // this connection after its slot is gone.
                        let limit = self.send_limit();
                        return match tokio::time::timeout(
                            limit,
                            self.err(&rid, ErrorCode::StreamTimeout, "no peer attached", None),
                        )
                        .await
                        {
                            Ok(Step::Gone) | Err(_) => Step::Gone,
                            Ok(_) => Step::Close(close::NORMAL, "stream timeout"),
                        };
                    }
                    // Paired just now: its link is on the way.
                    phase = Phase::Waiting {
                        until: Instant::now() + Duration::from_secs(1),
                    };
                }
                Ev::Mine(m) => match m {
                    Some(Err(e)) if too_big(&e) => {
                        return Step::Close(TOO_BIG, "frame above stream_frame_max");
                    }
                    None | Some(Err(_) | Ok(Message::Close(_))) => return Step::Gone,
                    Some(Ok(Message::Text(_))) => {
                        return Step::Close(close::MALFORMED, "text frames after stream.open");
                    }
                    Some(Ok(Message::Binary(b))) => {
                        if b.len() > frame_max {
                            return Step::Close(TOO_BIG, "frame above stream_frame_max");
                        }
                        if !ever_attached {
                            // A client waits for stream.attached.
                            return Step::Close(
                                close::MALFORMED,
                                "binary frame before stream.attached",
                            );
                        }
                        if !matches!(phase, Phase::Attached(_)) {
                            // Detached: nowhere to go (the ends resend after
                            // RESUME), but the bytes still count, so a
                            // waiting stream is no free upload.
                            if let Err(wait) = self.shared.charge_device(&o.device, b.len() as u64)
                            {
                                paused_until = Some(
                                    Instant::now()
                                        + Duration::from_millis(wait).min(THROTTLE_RECHECK),
                                );
                            }
                        }
                        if let Phase::Attached(link) = &phase {
                            last_frame = link.touch();
                            match self.shared.charge_stream(
                                &o.device,
                                &o.peer,
                                b.len() as u64,
                                &link.rate,
                            ) {
                                Ok(()) => {
                                    charged = true;
                                    room_since = Some(Instant::now());
                                }
                                Err(wait) => {
                                    charged = false;
                                    recheck_at = Some(
                                        Instant::now()
                                            + Duration::from_millis(wait).min(recheck_max),
                                    );
                                }
                            }
                            held = Some(b);
                        }
                    }
                    Some(Ok(_)) => {}
                },
                Ev::Recheck => {
                    if let (Phase::Attached(link), Some(b)) = (&phase, &held) {
                        // Throttled, not idle: the peer's side must not
                        // close the stream for want of frames either.
                        last_frame = link.touch();
                        match self.shared.charge_stream(
                            &o.device,
                            &o.peer,
                            b.len() as u64,
                            &link.rate,
                        ) {
                            Ok(()) => {
                                charged = true;
                                recheck_at = None;
                                room_since = Some(Instant::now());
                            }
                            Err(wait) => {
                                recheck_at = Some(
                                    Instant::now() + Duration::from_millis(wait).min(recheck_max),
                                );
                            }
                        }
                    }
                }
                Ev::Room(Ok(())) => {
                    charged = false;
                    room_since = None;
                }
                Ev::Resume => paused_until = None,
                Ev::Stalled => return Step::Close(close::NORMAL, "peer not reading"),
                Ev::Room(Err(())) | Ev::Theirs(None) => detach = true,
                Ev::Theirs(Some(b)) => {
                    if let Phase::Attached(link) = &phase {
                        last_frame = link.touch();
                    }
                    if let Err(step) = self.stream_send(Message::Binary(b), o).await {
                        return step;
                    }
                }
                Ev::Idle => {
                    // Idle only if the other side has seen nothing either.
                    if let Phase::Attached(link) = &phase {
                        let last = link.last_activity();
                        if Instant::now() < last + idle {
                            last_frame = last;
                            continue;
                        }
                    }
                    return Step::Close(close::NORMAL, "idle");
                }
            }
            if detach {
                held = None;
                charged = false;
                recheck_at = None;
                room_since = None;
                phase = Phase::Waiting {
                    until: Instant::now() + hold_for,
                };
                if let Err(step) = self.stream_note(stream_op::DETACHED, o).await {
                    return step;
                }
            }
        }
    }
}

/// Resolve once the registry asks this connection to close.
async fn closed(rx: &mut watch::Receiver<Option<CloseWhy>>) -> CloseWhy {
    match rx.wait_for(Option::is_some).await {
        Ok(c) => c.unwrap_or((close::NORMAL, "closed")),
        // The sender lives in the registry slot; gone means the slot is gone.
        Err(_) => (close::NORMAL, "closed"),
    }
}
