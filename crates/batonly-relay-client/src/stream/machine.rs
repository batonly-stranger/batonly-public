//! The state of one stream connection (`conn`), without I/O
//! ([mode3.md § 3.2–3.3]).
//!
//! The driver feeds it what happens on the relay connection (attached,
//! detached, an opened inner frame, a frame that did not decrypt) and the
//! application's reads and writes, and asks it for the next inner frame to
//! seal and send and for the next deadline. Time is passed in.
//!
//! **Send side.** Bytes the application writes go into a buffer of sent but
//! unacknowledged bytes, at most [`Params::buffer`] (`stream_buffer`,
//! 8 MiB); when it is full, [`Machine::write`] takes nothing, which
//! back-pressures the writer. The peer's `ack` (carried in every frame)
//! frees the buffer's front.
//!
//! **Receive side.** DATA is trimmed to its new bytes; DATA that starts past
//! the next expected byte is a gap (RST). Received bytes wait in a buffer
//! until the application reads them; `ack` counts only bytes the
//! application has read ("delivered to the local socket", § 3.2), so the
//! peer's send buffer bounds this one.
//!
//! **Link.** After every attach the end sends RESUME first and no DATA
//! until the peer's RESUME, then retransmits from the larger of the peer's
//! last ACK and its RESUME `ack`. Frames other than RESUME and RST that
//! arrive before the peer's RESUME are dropped: they are from the previous
//! attach (a frame the peer sent before it saw `stream.attached`, which the
//! relay forwarded to the new connection) and are sent again after RESUME.
//! The RESUME the link opens on can itself be such a frame (the peer's
//! RESUME for its previous attach); the peer's RESUME for this attach then
//! arrives while open, and a RESUME while open counts only for its `ack`,
//! like an ACK. It never resets anything, so a replayed one is harmless.
//!
//! [mode3.md § 3.2–3.3]: ../../../../docs/protocol/mode3.md

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::frame::{Inner, Kind, MAX_PAYLOAD};

/// `stream_buffer`: sent but unacknowledged bytes an end keeps (§ 3.3).
pub const STREAM_BUFFER: usize = 8 * 1024 * 1024;
/// An ACK is due once this many delivered bytes are unacknowledged.
pub const ACK_BYTES: u64 = 256 * 1024;
/// An ACK is due once delivered bytes have been unacknowledged this long.
pub const ACK_DELAY: Duration = Duration::from_secs(1);
/// Keepalive: a frame at least this often in each direction.
pub const KEEPALIVE: Duration = Duration::from_secs(15);
/// No frame for this long while attached: the link is dead (§ 3.3).
pub const DEAD_AFTER: Duration = Duration::from_secs(45);
/// Frames that do not decrypt within one connection before it is RST.
pub const MAX_BAD_FRAMES: u32 = 3;

/// The machine's tunables. [`Params::default`] is the spec's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// `stream_buffer`, bytes.
    pub buffer: usize,
    /// ACK after this many unacknowledged delivered bytes.
    pub ack_bytes: u64,
    /// ACK after delivered bytes waited this long.
    pub ack_delay: Duration,
    /// Send a keepalive ACK when nothing was sent for this long.
    pub keepalive: Duration,
    /// Treat the link as dead after receiving nothing for this long.
    pub dead_after: Duration,
    /// Undecryptable frames that end the connection.
    pub max_bad_frames: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            buffer: STREAM_BUFFER,
            ack_bytes: ACK_BYTES,
            ack_delay: ACK_DELAY,
            keepalive: KEEPALIVE,
            dead_after: DEAD_AFTER,
            max_bad_frames: MAX_BAD_FRAMES,
        }
    }
}

/// Why a connection is dead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dead {
    /// The peer sent RST.
    PeerReset,
    /// The peer broke a § 3.2 rule; this end sends RST.
    Protocol(&'static str),
    /// [`Params::max_bad_frames`] frames did not decrypt; this end sends RST.
    BadFrames,
    /// This end ended the connection (the application dropped it); it
    /// sends RST if attached.
    Local,
    /// This end restarted and lost the connection's state; it sends RST as
    /// its first frame on the next attach (§ 3.3).
    Restarted,
    /// The driver gave up (no attach for too long, a fatal relay answer).
    Failed(String),
}

impl std::fmt::Display for Dead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerReset => f.write_str("the peer reset the stream connection"),
            Self::Protocol(why) => write!(f, "stream protocol error: {why}"),
            Self::BadFrames => f.write_str("too many stream frames failed to decrypt"),
            Self::Local => f.write_str("the stream connection was closed"),
            Self::Restarted => f.write_str("the stream connection was reset after a restart"),
            Self::Failed(why) => write!(f, "stream connection failed: {why}"),
        }
    }
}

impl Dead {
    /// The `io::ErrorKind` an application sees for it.
    #[must_use]
    pub fn io_kind(&self) -> std::io::ErrorKind {
        use std::io::ErrorKind;
        match self {
            Self::PeerReset | Self::Restarted => ErrorKind::ConnectionReset,
            Self::Protocol(_) | Self::BadFrames => ErrorKind::InvalidData,
            Self::Local => ErrorKind::NotConnected,
            Self::Failed(_) => ErrorKind::TimedOut,
        }
    }
}

/// The relay link, as far as the machine is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// No attached relay connection.
    Down,
    /// Attached; waiting for the peer's RESUME.
    Resuming,
    /// The peer's RESUME arrived: data flows.
    Open,
}

/// What [`Machine::read`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// This many bytes were copied.
    Data(usize),
    /// The peer's FIN, and every byte before it read: end of stream.
    Eof,
    /// Nothing yet.
    Pending,
    /// The connection is dead.
    Dead(Dead),
}

/// What [`Machine::write`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    /// This many bytes were taken.
    Took(usize),
    /// The send buffer is full: wait for an ACK.
    Full,
    /// Writes were shut down (FIN).
    Closed,
    /// The connection is dead.
    Dead(Dead),
}

/// One stream connection's state.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent protocol facts, not a state
pub struct Machine {
    p: Params,
    // ---- send side ----
    /// Bytes from `send_base` on: sent but unacknowledged, then unsent.
    send_buf: VecDeque<u8>,
    /// The peer's highest `ack`: the offset of `send_buf[0]`.
    send_base: u64,
    /// The next offset to send on this attach.
    next_send: u64,
    /// One past the highest offset ever sent.
    sent_max: u64,
    /// Where this end's FIN is, once writes are shut down.
    fin: Option<u64>,
    /// FIN was sent on this attach.
    fin_sent: bool,
    /// FIN was sent at least once.
    fin_ever_sent: bool,
    // ---- receive side ----
    /// Received bytes the application has not read.
    recv_buf: VecDeque<u8>,
    /// The next offset expected from the peer.
    recv_next: u64,
    /// The peer's FIN offset.
    peer_fin: Option<u64>,
    /// The `ack` last sent.
    ack_sent: u64,
    /// Since when delivered bytes have waited for an ACK.
    unacked_since: Option<Instant>,
    // ---- link ----
    link: Link,
    last_recv: Instant,
    /// The last frame from the peer while the link was open (or when it
    /// opened, or the start): the reference for give-up and detach time.
    last_good: Instant,
    last_sent: Instant,
    bad_frames: u32,
    dead: Option<Dead>,
    /// RST still to be sent (on the current or the next attach).
    rst_pending: bool,
    /// This end's RESUME for the current attach is not out yet. It goes
    /// first, even when the peer's RESUME has already arrived.
    resume_owed: bool,
    /// An RST was produced.
    rst_sent: bool,
}

impl Machine {
    /// A new connection, not yet attached.
    #[must_use]
    pub fn new(p: Params, now: Instant) -> Self {
        Self {
            p,
            send_buf: VecDeque::new(),
            send_base: 0,
            next_send: 0,
            sent_max: 0,
            fin: None,
            fin_sent: false,
            fin_ever_sent: false,
            recv_buf: VecDeque::new(),
            recv_next: 0,
            peer_fin: None,
            ack_sent: 0,
            unacked_since: None,
            link: Link::Down,
            last_recv: now,
            last_good: now,
            last_sent: now,
            bad_frames: 0,
            dead: None,
            rst_pending: false,
            resume_owed: false,
            rst_sent: false,
        }
    }

    /// A machine for an end that restarted and lost connection `conn`'s
    /// state: on the next attach its first frame is RST instead of RESUME
    /// (§ 3.3), and the connection is dead.
    #[must_use]
    pub fn restarted(p: Params, now: Instant) -> Self {
        let mut m = Self::new(p, now);
        m.dead = Some(Dead::Restarted);
        m.rst_pending = true;
        m
    }

    /// The parameters.
    #[must_use]
    pub fn params(&self) -> &Params {
        &self.p
    }

    /// The link state.
    #[must_use]
    pub fn link(&self) -> Link {
        self.link
    }

    /// Why the connection is dead, if it is.
    #[must_use]
    pub fn dead(&self) -> Option<&Dead> {
        self.dead.as_ref()
    }

    /// An RST is waiting to be sent.
    #[must_use]
    pub fn rst_pending(&self) -> bool {
        self.rst_pending
    }

    /// Bytes delivered to the application: the `ack` this end sends.
    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.recv_next - self.recv_buf.len() as u64
    }

    /// Bytes the peer has acknowledged.
    #[must_use]
    pub fn acked(&self) -> u64 {
        self.send_base
    }

    /// Bytes written by the application (sent or not).
    #[must_use]
    pub fn written(&self) -> u64 {
        self.send_base + self.send_buf.len() as u64
    }

    /// Received bytes waiting for the application.
    #[must_use]
    pub fn readable(&self) -> usize {
        self.recv_buf.len()
    }

    /// Room in the send buffer.
    #[must_use]
    pub fn writable(&self) -> usize {
        self.p.buffer.saturating_sub(self.send_buf.len())
    }

    /// Both directions finished cleanly: this end's FIN was sent and all
    /// its bytes acknowledged, and the peer's FIN arrived and all its bytes
    /// were read and acknowledged.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.dead.is_none()
            && self.fin_ever_sent
            && self.fin == Some(self.send_base)
            && self
                .peer_fin
                .is_some_and(|f| self.delivered() == f && self.ack_sent == f)
    }

    /// Both FINs are through and every received byte was read: only this
    /// end's last bytes may still wait for the peer's ACK. Dropping the
    /// connection now should finish it cleanly rather than reset it.
    #[must_use]
    pub fn finishing(&self) -> bool {
        self.dead.is_none()
            && self.fin.is_some()
            && self.peer_fin.is_some_and(|f| self.delivered() == f)
    }

    fn die(&mut self, why: Dead, send_rst: bool) {
        if self.dead.is_none() {
            self.dead = Some(why);
            self.rst_pending = send_rst;
        }
    }

    /// The application ends the connection (drop): RST, now if the link is
    /// up, else on the next attach (the driver bounds how long it tries,
    /// then calls [`Machine::fail`]).
    pub fn close(&mut self) {
        self.die(Dead::Local, true);
    }

    /// The driver gives up on the connection, including on an RST it
    /// could not send.
    pub fn fail(&mut self, why: impl Into<String>) {
        self.die(Dead::Failed(why.into()), false);
        self.rst_pending = false;
    }

    /// An RST was produced for sending.
    #[must_use]
    pub fn rst_sent(&self) -> bool {
        self.rst_sent
    }

    /// `stream.attached`: send RESUME (or a pending RST) first.
    pub fn on_attached(&mut self, now: Instant) {
        self.link = Link::Resuming;
        self.resume_owed = true;
        self.last_recv = now;
        self.last_sent = now;
        self.fin_sent = false;
        self.next_send = self.send_base;
    }

    /// `stream.detached`, or the relay connection ended.
    pub fn on_detached(&mut self) {
        self.link = Link::Down;
    }

    /// A frame did not decrypt. Returns `true` when that ends the connection
    /// (RST pending); otherwise the driver drops its relay connection and
    /// resumes (§ 3.2).
    pub fn on_undecryptable(&mut self) -> bool {
        if self.dead.is_some() {
            return true;
        }
        self.bad_frames += 1;
        if self.bad_frames >= self.p.max_bad_frames {
            self.die(Dead::BadFrames, self.link != Link::Down);
            true
        } else {
            false
        }
    }

    /// An authenticated frame that is not a valid inner frame: the peer
    /// broke the protocol.
    pub fn on_malformed(&mut self, why: &'static str) {
        self.die(Dead::Protocol(why), self.link != Link::Down);
    }

    /// An opened inner frame.
    pub fn on_frame(&mut self, f: &Inner, now: Instant) {
        if self.dead.is_some() {
            return;
        }
        if f.kind == Kind::Rst {
            self.last_recv = now;
            self.die(Dead::PeerReset, false);
            return;
        }
        match self.link {
            Link::Down => {}
            Link::Resuming => {
                // Only the peer's RESUME counts as hearing from it: stale
                // frames (or a peer that keeps sending ACKs but never
                // resumes) must not hold off the dead-link rule.
                if f.kind == Kind::Resume && self.take_ack(f.ack) {
                    self.last_recv = now;
                    self.last_good = now;
                    self.link = Link::Open;
                    self.next_send = self.send_base;
                }
            }
            Link::Open => {
                self.last_recv = now;
                self.last_good = now;
                if !self.take_ack(f.ack) {
                    return;
                }
                // A RESUME while open is the peer's RESUME for a later attach
                // than the one the link opened on (which was then the peer's
                // RESUME for an earlier attach, forwarded to this end's new
                // relay connection), a stale one from an earlier attach, or a
                // replay: in every case only its `ack` counts, as in an ACK.
                // The peer's DATA after it restarts at or below this end's
                // next byte and is trimmed.
                match f.kind {
                    Kind::Data => self.take_data(f.offset, &f.payload),
                    Kind::Fin => self.take_fin(f.offset),
                    _ => {}
                }
            }
        }
    }

    fn protocol(&mut self, why: &'static str) {
        self.die(Dead::Protocol(why), true);
    }

    /// Apply a peer `ack`: a lower one is ignored, one beyond what this end
    /// has sent is RST.
    fn take_ack(&mut self, ack: u64) -> bool {
        if ack > self.sent_max {
            self.protocol("ack beyond the bytes sent");
            return false;
        }
        if ack > self.send_base {
            let n = usize::try_from(ack - self.send_base).expect("within the buffer");
            self.send_buf.drain(..n);
            self.send_base = ack;
            self.next_send = self.next_send.max(ack);
        }
        true
    }

    fn take_data(&mut self, offset: u64, payload: &[u8]) {
        let Some(end) = offset.checked_add(payload.len() as u64) else {
            self.protocol("DATA past 2^64");
            return;
        };
        if offset > self.recv_next {
            self.protocol("DATA beyond the next expected byte");
            return;
        }
        if self.peer_fin.is_some_and(|f| end > f) {
            self.protocol("DATA after FIN");
            return;
        }
        if end <= self.recv_next {
            return; // a duplicate
        }
        let skip = usize::try_from(self.recv_next - offset).expect("within one frame");
        self.recv_buf.extend(&payload[skip..]);
        self.recv_next = end;
        if self.recv_buf.len() > self.p.buffer {
            self.protocol("more than stream_buffer unacknowledged bytes");
        }
    }

    fn take_fin(&mut self, offset: u64) {
        match self.peer_fin {
            Some(f) if f == offset => {}
            Some(_) => self.protocol("FIN moved"),
            None if offset == self.recv_next => self.peer_fin = Some(offset),
            None => self.protocol("FIN not at the end of the received bytes"),
        }
    }

    /// The next frame to seal and send, if any.
    ///
    /// # Panics
    ///
    /// Never: offsets within the send buffer fit in `usize`.
    pub fn poll_frame(&mut self, now: Instant) -> Option<Inner> {
        if self.link == Link::Down {
            return None;
        }
        if self.dead.is_some() {
            if self.rst_pending {
                self.rst_pending = false;
                self.rst_sent = true;
                return Some(self.stamp(Inner::control(Kind::Rst, 0, 0), now));
            }
            return None;
        }
        if self.resume_owed {
            self.resume_owed = false;
            return Some(self.stamp(Inner::control(Kind::Resume, 0, 0), now));
        }
        if self.link == Link::Open {
            let written = self.written();
            if self.next_send < written {
                let start = usize::try_from(self.next_send - self.send_base).expect("in buffer");
                let n = usize::try_from(written - self.next_send)
                    .unwrap_or(usize::MAX)
                    .min(MAX_PAYLOAD);
                let payload: Vec<u8> = self.send_buf.range(start..start + n).copied().collect();
                let f = Inner {
                    kind: Kind::Data,
                    offset: self.next_send,
                    ack: 0,
                    payload,
                };
                self.next_send += n as u64;
                self.sent_max = self.sent_max.max(self.next_send);
                return Some(self.stamp(f, now));
            }
            if let Some(fin) = self.fin
                && !self.fin_sent
                && self.next_send == fin
            {
                self.fin_sent = true;
                self.fin_ever_sent = true;
                return Some(self.stamp(Inner::control(Kind::Fin, fin, 0), now));
            }
        }
        if self.ack_due(now) || now >= self.last_sent + self.p.keepalive {
            return Some(self.stamp(Inner::control(Kind::Ack, 0, 0), now));
        }
        None
    }

    /// Fill in `ack` and note the send.
    fn stamp(&mut self, mut f: Inner, now: Instant) -> Inner {
        f.ack = self.delivered();
        self.ack_sent = f.ack;
        self.unacked_since = None;
        self.last_sent = now;
        f
    }

    fn ack_due(&self, now: Instant) -> bool {
        let unacked = self.delivered() - self.ack_sent;
        unacked >= self.p.ack_bytes
            || (unacked > 0
                && self
                    .unacked_since
                    .is_some_and(|t| now >= t + self.p.ack_delay))
    }

    /// The last frame received from the peer while the link was open, or
    /// when it last opened (the peer's RESUME), or when the machine was
    /// created. While the link is not open, this is when the peer was last
    /// heard properly.
    #[must_use]
    pub fn last_good(&self) -> Instant {
        self.last_good
    }

    /// The link has been silent past [`Params::dead_after`] (§ 3.3).
    #[must_use]
    pub fn link_dead(&self, now: Instant) -> bool {
        self.link != Link::Down && now >= self.last_recv + self.p.dead_after
    }

    /// When the link counts as dead if nothing arrives before then.
    #[must_use]
    pub fn dead_link_at(&self) -> Option<Instant> {
        (self.link != Link::Down).then(|| self.last_recv + self.p.dead_after)
    }

    /// When the driver must next call [`Machine::poll_frame`] or
    /// [`Machine::link_dead`] if nothing else happens.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.link == Link::Down || self.dead.is_some() {
            return None;
        }
        let mut d = (self.last_recv + self.p.dead_after).min(self.last_sent + self.p.keepalive);
        if let Some(t) = self.unacked_since {
            d = d.min(t + self.p.ack_delay);
        }
        Some(d)
    }

    /// Copy received bytes into `buf`.
    pub fn read(&mut self, buf: &mut [u8], now: Instant) -> Read {
        if let Some(d) = &self.dead {
            return Read::Dead(d.clone());
        }
        if self.recv_buf.is_empty() {
            return if self.peer_fin == Some(self.recv_next) {
                Read::Eof
            } else {
                Read::Pending
            };
        }
        if buf.is_empty() {
            return Read::Data(0);
        }
        let n = buf.len().min(self.recv_buf.len());
        for (dst, src) in buf.iter_mut().zip(self.recv_buf.drain(..n)) {
            *dst = src;
        }
        if self.unacked_since.is_none() {
            self.unacked_since = Some(now);
        }
        Read::Data(n)
    }

    /// Take bytes to send, as many as fit in the send buffer.
    pub fn write(&mut self, data: &[u8]) -> Write {
        if let Some(d) = &self.dead {
            return Write::Dead(d.clone());
        }
        if self.fin.is_some() {
            return Write::Closed;
        }
        let n = self.writable().min(data.len());
        if n == 0 && !data.is_empty() {
            return Write::Full;
        }
        self.send_buf.extend(&data[..n]);
        Write::Took(n)
    }

    /// Shut down writes: FIN after the bytes written so far.
    pub fn shutdown(&mut self) {
        if self.fin.is_none() {
            self.fin = Some(self.written());
        }
    }

    /// An ACK should go out now (so the driver wakes up for it).
    #[must_use]
    pub fn wants_ack(&self, now: Instant) -> bool {
        self.link != Link::Down && self.ack_due(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    fn small() -> Params {
        Params {
            buffer: 16,
            ack_bytes: 8,
            ..Params::default()
        }
    }

    fn data(offset: u64, ack: u64, payload: &[u8]) -> Inner {
        Inner {
            kind: Kind::Data,
            offset,
            ack,
            payload: payload.to_vec(),
        }
    }

    fn ctl(kind: Kind, offset: u64, ack: u64) -> Inner {
        Inner::control(kind, offset, ack)
    }

    /// Attach, send our RESUME, take the peer's RESUME with `ack`.
    fn open(m: &mut Machine, now: Instant, peer_ack: u64) {
        m.on_attached(now);
        let r = m.poll_frame(now).unwrap();
        assert_eq!(r.kind, Kind::Resume);
        assert_eq!(r.ack, m.delivered());
        m.on_frame(&ctl(Kind::Resume, 0, peer_ack), now);
        assert_eq!(m.link(), Link::Open);
    }

    fn drain(m: &mut Machine, now: Instant) -> Vec<Inner> {
        std::iter::from_fn(|| m.poll_frame(now)).collect()
    }

    fn read_all(m: &mut Machine, now: Instant) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 7];
        while let Read::Data(n) = m.read(&mut buf, now) {
            out.extend_from_slice(&buf[..n]);
        }
        out
    }

    /// Two machines connected by a lossless link: deliver everything.
    fn pump(a: &mut Machine, b: &mut Machine, now: Instant) {
        loop {
            let fa = drain(a, now);
            let fb = drain(b, now);
            if fa.is_empty() && fb.is_empty() {
                return;
            }
            for f in fa {
                b.on_frame(&f, now);
            }
            for f in fb {
                a.on_frame(&f, now);
            }
        }
    }

    #[test]
    fn resume_first_and_no_data_before_the_peers_resume() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        assert_eq!(m.write(b"abc"), Write::Took(3));
        assert!(m.poll_frame(now).is_none(), "nothing while down");
        m.on_attached(now);
        let f = m.poll_frame(now).unwrap();
        assert_eq!((f.kind, f.ack), (Kind::Resume, 0));
        assert!(
            m.poll_frame(now).is_none(),
            "no DATA before the peer's RESUME"
        );
        m.on_frame(&ctl(Kind::Resume, 0, 0), now);
        let f = m.poll_frame(now).unwrap();
        assert_eq!(
            (f.kind, f.offset, f.payload.as_slice()),
            (Kind::Data, 0, &b"abc"[..])
        );
        assert!(m.poll_frame(now).is_none());
    }

    #[test]
    fn our_resume_goes_first_even_when_the_peers_arrived_before_it() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        assert_eq!(m.write(b"abc"), Write::Took(3));
        m.on_attached(now);
        // The peer's RESUME is read before this end produced its own.
        m.on_frame(&ctl(Kind::Resume, 0, 0), now);
        assert_eq!(m.link(), Link::Open);
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Resume);
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Data);
    }

    #[test]
    fn a_later_resume_counts_only_as_an_ack() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        assert_eq!(m.write(b"0123456789"), Write::Took(10));
        assert_eq!(drain(&mut m, now).len(), 1);
        m.on_frame(&data(0, 0, b"abc"), now);
        // A later RESUME with a higher ack frees the buffer like an ACK...
        m.on_frame(&ctl(Kind::Resume, 0, 4), now);
        assert_eq!(m.acked(), 4);
        // ...and a stale or replayed one changes nothing: no retransmission,
        // no reset of the receive side.
        m.on_frame(&ctl(Kind::Resume, 0, 0), now);
        assert!(m.dead().is_none());
        assert_eq!(m.link(), Link::Open);
        assert_eq!(m.acked(), 4);
        assert!(m.poll_frame(now).is_none(), "nothing is resent");
        assert_eq!(read_all(&mut m, now), b"abc");
        // Its ack is checked like any other.
        m.on_frame(&ctl(Kind::Resume, 0, 11), now);
        assert_eq!(m.dead(), Some(&Dead::Protocol("ack beyond the bytes sent")));
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
    }

    #[test]
    fn frames_before_the_peers_resume_are_stale_and_dropped() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        m.on_attached(now);
        let _ = m.poll_frame(now);
        // DATA past our next byte, an ACK and a FIN from the previous attach.
        m.on_frame(&data(100, 0, b"x"), now);
        m.on_frame(&ctl(Kind::Ack, 0, 0), now);
        m.on_frame(&ctl(Kind::Fin, 5, 0), now);
        assert!(m.dead().is_none());
        assert_eq!(m.readable(), 0);
        m.on_frame(&ctl(Kind::Resume, 0, 0), now);
        assert_eq!(m.link(), Link::Open);
        // An RST is honoured even before RESUME (a restarted peer).
        let mut r = Machine::new(Params::default(), now);
        r.on_attached(now);
        r.on_frame(&ctl(Kind::Rst, 0, 0), now);
        assert_eq!(r.dead(), Some(&Dead::PeerReset));
        assert!(!r.rst_pending());
    }

    #[test]
    fn data_is_trimmed_duplicates_dropped_and_gaps_reset() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        m.on_frame(&data(0, 0, b"hello"), now);
        m.on_frame(&data(0, 0, b"hello"), now); // duplicate
        m.on_frame(&data(3, 0, b"lo wor"), now); // overlaps: trimmed to " wor"
        m.on_frame(&data(9, 0, b"ld"), now); // exactly next
        m.on_frame(&data(2, 0, b"l"), now); // old
        assert_eq!(read_all(&mut m, now), b"hello world");
        assert!(m.dead().is_none());
        m.on_frame(&data(12, 0, b"!"), now); // one past next: a gap
        assert_eq!(
            m.dead(),
            Some(&Dead::Protocol("DATA beyond the next expected byte"))
        );
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
        let mut buf = [0u8; 4];
        assert!(matches!(m.read(&mut buf, now), Read::Dead(_)));
        assert!(matches!(m.write(b"x"), Write::Dead(_)));
    }

    #[test]
    fn data_overflowing_u64_is_rst() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        // offset 0 would be fine; at u64::MAX the end overflows.
        m.on_frame(&data(u64::MAX, 0, b"ab"), now);
        assert!(matches!(m.dead(), Some(Dead::Protocol(_))));
    }

    #[test]
    fn ack_is_monotonic_and_never_beyond_what_was_sent() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        assert_eq!(m.write(b"0123456789"), Write::Took(10));
        let sent = drain(&mut m, now);
        assert_eq!(sent.len(), 1);
        m.on_frame(&ctl(Kind::Ack, 0, 6), now);
        assert_eq!(m.acked(), 6);
        m.on_frame(&ctl(Kind::Ack, 0, 2), now); // lower: ignored
        assert_eq!(m.acked(), 6);
        assert!(m.dead().is_none());
        m.on_frame(&ctl(Kind::Ack, 0, 10), now);
        assert_eq!(m.acked(), 10);
        // Written but never sent: still beyond.
        assert_eq!(m.write(b"abc"), Write::Took(3));
        m.on_frame(&ctl(Kind::Ack, 0, 11), now);
        assert_eq!(m.dead(), Some(&Dead::Protocol("ack beyond the bytes sent")));
    }

    #[test]
    fn a_resume_ack_beyond_what_was_sent_is_rst() {
        // A fresh end (restarted without knowing it) meets a peer that had
        // received bytes from its predecessor.
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        m.on_attached(now);
        let _ = m.poll_frame(now);
        m.on_frame(&ctl(Kind::Resume, 0, 4096), now);
        assert!(matches!(m.dead(), Some(Dead::Protocol(_))));
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
    }

    #[test]
    fn send_buffer_back_pressures_and_acks_free_it() {
        let now = t0();
        let mut m = Machine::new(small(), now);
        open(&mut m, now, 0);
        assert_eq!(m.write(&[1; 20]), Write::Took(16));
        assert_eq!(m.write(&[1; 1]), Write::Full);
        assert_eq!(m.write(&[]), Write::Took(0));
        let f = drain(&mut m, now);
        assert_eq!(f[0].payload.len(), 16);
        assert_eq!(m.write(&[1]), Write::Full, "sent is not acknowledged");
        m.on_frame(&ctl(Kind::Ack, 0, 5), now);
        assert_eq!(m.writable(), 5);
        assert_eq!(m.write(&[2; 9]), Write::Took(5));
    }

    #[test]
    fn data_frames_are_at_most_64_kib() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        let n = 2 * MAX_PAYLOAD + 10;
        assert_eq!(m.write(&vec![3; n]), Write::Took(n));
        let f = drain(&mut m, now);
        let sizes: Vec<_> = f.iter().map(|f| f.payload.len()).collect();
        assert_eq!(sizes, vec![MAX_PAYLOAD, MAX_PAYLOAD, 10]);
        let offsets: Vec<_> = f.iter().map(|f| f.offset).collect();
        assert_eq!(offsets, vec![0, MAX_PAYLOAD as u64, 2 * MAX_PAYLOAD as u64]);
    }

    #[test]
    fn acks_go_out_after_256_kib_or_1_s_and_keepalives_every_15_s() {
        let now = t0();
        let p = Params::default();
        let mut m = Machine::new(p.clone(), now);
        open(&mut m, now, 0);
        // Deliver 400 KiB in frames.
        let mut off = 0u64;
        while off < 400 * 1024 {
            m.on_frame(&data(off, 0, &[0; 1024]), now);
            off += 1024;
        }
        assert!(m.poll_frame(now).is_none(), "nothing read: no ack due");
        let mut buf = vec![0u8; 100 * 1024];
        assert_eq!(m.read(&mut buf, now), Read::Data(100 * 1024));
        assert!(m.poll_frame(now).is_none(), "100 KiB: not yet");
        assert_eq!(m.next_deadline(), Some(now + ACK_DELAY));
        let later = now + ACK_DELAY;
        let f = m.poll_frame(later).unwrap();
        assert_eq!((f.kind, f.ack), (Kind::Ack, 100 * 1024));
        // 256 KiB more delivered: due at once.
        let mut buf = vec![0u8; 256 * 1024];
        let _ = m.read(&mut buf[..200 * 1024], later);
        assert!(m.poll_frame(later).is_none());
        let _ = m.read(&mut buf[..56 * 1024], later);
        let f = m.poll_frame(later).unwrap();
        assert_eq!((f.kind, f.ack), (Kind::Ack, 356 * 1024));
        // Keepalive.
        assert!(m.poll_frame(later + Duration::from_secs(14)).is_none());
        let f = m.poll_frame(later + KEEPALIVE).unwrap();
        assert_eq!(f.kind, Kind::Ack);
        // Data piggybacks the ack.
        let _ = m.read(&mut buf[..10], later + KEEPALIVE);
        assert_eq!(m.write(b"x"), Write::Took(1));
        let f = m.poll_frame(later + KEEPALIVE).unwrap();
        assert_eq!(f.kind, Kind::Data);
        assert_eq!(f.ack, m.delivered());
        assert!(m.poll_frame(later + KEEPALIVE).is_none());
    }

    #[test]
    fn silence_for_45_s_is_a_dead_link_only_while_attached() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        assert!(!m.link_dead(now + DEAD_AFTER * 2), "down: not attached");
        open(&mut m, now, 0);
        assert!(!m.link_dead(now + Duration::from_secs(44)));
        m.on_frame(&ctl(Kind::Ack, 0, 0), now + Duration::from_secs(30));
        assert!(!m.link_dead(now + Duration::from_secs(74)));
        assert!(m.link_dead(now + Duration::from_secs(75)));
        m.on_detached();
        assert!(!m.link_dead(now + Duration::from_secs(100)));
    }

    #[test]
    fn only_the_peers_resume_counts_while_resuming() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        m.on_attached(now);
        let _ = m.poll_frame(now);
        // A peer that keeps sending ACKs but never resumes.
        for s in 1..=50 {
            m.on_frame(&ctl(Kind::Ack, 0, 0), now + Duration::from_secs(s));
        }
        assert!(m.link_dead(now + DEAD_AFTER));
        assert_eq!(m.last_good(), now);
        let later = now + Duration::from_secs(60);
        m.on_frame(&ctl(Kind::Resume, 0, 0), later);
        assert!(!m.link_dead(later + Duration::from_secs(44)));
        assert_eq!(m.last_good(), later);
        m.on_frame(&ctl(Kind::Ack, 0, 0), later + Duration::from_secs(5));
        assert_eq!(m.last_good(), later + Duration::from_secs(5));
    }

    #[test]
    fn undecryptable_frames_reconnect_and_the_third_is_rst() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        assert!(!m.on_undecryptable());
        m.on_detached();
        open(&mut m, now, 0);
        assert!(!m.on_undecryptable());
        m.on_detached();
        open(&mut m, now, 0);
        assert!(m.on_undecryptable());
        assert_eq!(m.dead(), Some(&Dead::BadFrames));
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
    }

    #[test]
    fn fin_ends_the_stream_after_the_bytes_and_is_checked() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        m.on_frame(&data(0, 0, b"abc"), now);
        m.on_frame(&ctl(Kind::Fin, 3, 0), now);
        m.on_frame(&ctl(Kind::Fin, 3, 0), now); // the same again: fine
        assert!(m.dead().is_none());
        let mut buf = [0u8; 8];
        assert_eq!(m.read(&mut buf, now), Read::Data(3));
        assert_eq!(m.read(&mut buf, now), Read::Eof);
        m.on_frame(&data(3, 0, b"d"), now);
        assert_eq!(m.dead(), Some(&Dead::Protocol("DATA after FIN")));

        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        m.on_frame(&data(0, 0, b"abc"), now);
        m.on_frame(&ctl(Kind::Fin, 5, 0), now);
        assert!(
            matches!(m.dead(), Some(Dead::Protocol(_))),
            "FIN past a gap"
        );

        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        m.on_frame(&data(0, 0, b"abc"), now);
        m.on_frame(&ctl(Kind::Fin, 3, 0), now);
        m.on_frame(&ctl(Kind::Fin, 2, 0), now);
        assert_eq!(m.dead(), Some(&Dead::Protocol("FIN moved")));
    }

    #[test]
    fn shutdown_sends_fin_after_the_data_and_refuses_writes() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        assert_eq!(m.write(b"abc"), Write::Took(3));
        m.shutdown();
        assert_eq!(m.write(b"d"), Write::Closed);
        let f = drain(&mut m, now);
        assert_eq!(f.len(), 2);
        assert_eq!((f[1].kind, f[1].offset), (Kind::Fin, 3));
    }

    #[test]
    fn both_fins_and_all_acks_make_a_clean_end() {
        let now = t0();
        let mut a = Machine::new(Params::default(), now);
        let mut b = Machine::new(Params::default(), now);
        a.on_attached(now);
        b.on_attached(now);
        pump(&mut a, &mut b, now);
        assert_eq!(a.write(b"ping"), Write::Took(4));
        a.shutdown();
        pump(&mut a, &mut b, now);
        assert_eq!(read_all(&mut b, now), b"ping");
        let mut buf = [0u8; 1];
        assert_eq!(b.read(&mut buf, now), Read::Eof);
        assert_eq!(b.write(b"pong"), Write::Took(4));
        b.shutdown();
        pump(&mut a, &mut b, now);
        assert_eq!(read_all(&mut a, now), b"pong");
        assert_eq!(a.read(&mut buf, now), Read::Eof);
        // The acks of what was just read go out after the delay.
        let later = now + ACK_DELAY;
        pump(&mut a, &mut b, later);
        let f = a.poll_frame(later);
        assert!(f.is_none());
        assert!(a.is_done(), "{a:?}");
        assert!(b.is_done(), "{b:?}");
    }

    #[test]
    fn close_sends_rst_now_or_on_the_next_attach() {
        let now = t0();
        let mut m = Machine::new(Params::default(), now);
        m.close();
        assert_eq!(m.dead(), Some(&Dead::Local));
        assert!(m.rst_pending());
        assert!(m.poll_frame(now).is_none(), "down: nothing yet");
        m.on_attached(now);
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
        assert!(m.poll_frame(now).is_none());
        // Giving up drops it.
        let mut m = Machine::new(Params::default(), now);
        m.close();
        m.fail("gave up");
        assert!(!m.rst_pending());
        assert_eq!(m.dead(), Some(&Dead::Local));
        let mut m = Machine::new(Params::default(), now);
        open(&mut m, now, 0);
        m.close();
        assert!(m.rst_pending());
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
    }

    #[test]
    fn a_restarted_end_sends_rst_as_its_first_frame() {
        let now = t0();
        let mut m = Machine::restarted(Params::default(), now);
        assert!(m.poll_frame(now).is_none());
        m.on_attached(now);
        assert_eq!(m.poll_frame(now).unwrap().kind, Kind::Rst);
        assert!(m.poll_frame(now).is_none());
        assert_eq!(m.dead(), Some(&Dead::Restarted));
        assert!(m.rst_sent());
        // Giving up before an attach drops the pending RST.
        let mut m = Machine::restarted(Params::default(), now);
        m.fail("gave up");
        assert!(!m.rst_pending() && !m.rst_sent());
        assert_eq!(m.dead(), Some(&Dead::Restarted));
    }

    /// A scripted link: frames in flight in each direction, dropped when
    /// the link drops, as the relay drops frames for a detached end.
    struct Wire {
        a: Machine,
        b: Machine,
        to_b: VecDeque<Inner>,
        to_a: VecDeque<Inner>,
    }

    impl Wire {
        fn new(p: Params, now: Instant) -> Self {
            Self {
                a: Machine::new(p.clone(), now),
                b: Machine::new(p, now),
                to_b: VecDeque::new(),
                to_a: VecDeque::new(),
            }
        }

        fn attach(&mut self, now: Instant) {
            self.a.on_attached(now);
            self.b.on_attached(now);
        }

        fn drop_link(&mut self) {
            self.a.on_detached();
            self.b.on_detached();
            self.to_a.clear();
            self.to_b.clear();
        }

        /// Move up to `n` frames each way (after letting both send).
        fn step(&mut self, n: usize, now: Instant) {
            self.to_b.extend(drain(&mut self.a, now));
            self.to_a.extend(drain(&mut self.b, now));
            for _ in 0..n {
                if let Some(f) = self.to_b.pop_front() {
                    self.b.on_frame(&f, now);
                }
                if let Some(f) = self.to_a.pop_front() {
                    self.a.on_frame(&f, now);
                }
            }
        }
    }

    fn pattern(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from(i % 251).unwrap() ^ seed)
            .collect()
    }

    #[test]
    fn drops_and_reattaches_deliver_every_byte_exactly_once() {
        let now = t0();
        let p = Params {
            buffer: 256 * 1024,
            ack_bytes: 16 * 1024,
            ..Params::default()
        };
        let mut w = Wire::new(p, now);
        let a_data = pattern(1_000_000, 1);
        let b_data = pattern(700_000, 2);
        let (mut a_in, mut b_in) = (0usize, 0usize);
        let (mut a_got, mut b_got) = (Vec::new(), Vec::new());
        w.attach(now);
        let mut buf = vec![0u8; 50_000];
        for round in 0..2000 {
            if let Write::Took(n) = w.a.write(&a_data[a_in..]) {
                a_in += n;
            }
            if let Write::Took(n) = w.b.write(&b_data[b_in..]) {
                b_in += n;
            }
            if a_in == a_data.len() {
                w.a.shutdown();
            }
            if b_in == b_data.len() {
                w.b.shutdown();
            }
            w.step(3, now);
            // Slow, uneven readers.
            if let Read::Data(n) = w.b.read(&mut buf[..(round % 7 + 1) * 5000], now) {
                b_got.extend_from_slice(&buf[..n]);
            }
            if let Read::Data(n) = w.a.read(&mut buf[..(round % 5 + 1) * 4000], now) {
                a_got.extend_from_slice(&buf[..n]);
            }
            // Acks go out on bytes; force the time-based ones now and then.
            if round % 13 == 0 {
                let later = now + ACK_DELAY;
                w.to_b.extend(drain(&mut w.a, later));
                w.to_a.extend(drain(&mut w.b, later));
            }
            // Drop the link every so often, with frames in flight.
            if round % 37 == 36 {
                w.drop_link();
                w.attach(now);
            }
            assert!(w.a.dead().is_none(), "a died: {:?}", w.a.dead());
            assert!(w.b.dead().is_none(), "b died: {:?}", w.b.dead());
        }
        assert_eq!(b_got.len(), a_data.len());
        assert!(b_got == a_data, "a to b differs");
        assert!(a_got == b_data, "b to a differs");
    }

    /// The interleaving the stress run hit (#22): A's relay connection drops
    /// right after an attach and A reconnects before B has read the
    /// notices. B answers its first `stream.attached` with a RESUME after the
    /// relay has already paired B with A's new connection, so that RESUME
    /// (and B's frames after it) reach A's new attach ahead of B's RESUME for
    /// that attach. A opens on the stale one; B's real RESUME arrives later.
    #[test]
    fn a_resume_for_the_peers_previous_attach_crossing_a_reconnect_is_not_rst() {
        let now = t0();
        let mut a = Machine::new(Params::default(), now);
        let mut b = Machine::new(Params::default(), now);
        let (a_data, b_data) = (pattern(300_000, 3), pattern(200_000, 4));
        assert_eq!(a.write(&a_data), Write::Took(a_data.len()));
        assert_eq!(b.write(&b_data), Write::Took(b_data.len()));
        a.shutdown();
        b.shutdown();

        // Attach 1. A sends RESUME on its first relay connection, which dies.
        a.on_attached(now);
        let ra1 = a.poll_frame(now).unwrap();
        assert_eq!(ra1.kind, Kind::Resume);
        a.on_detached();
        // A redials; the relay pairs A's new connection with B and queues
        // detached + attached for B. B has only read the first attached.
        b.on_attached(now);
        a.on_attached(now);
        let ra2 = a.poll_frame(now).unwrap();
        assert_eq!(ra2.kind, Kind::Resume);
        // B's RESUME for attach 1, and B's first frames after it (it opened
        // on A's RESUME for attach 1, forwarded before A's first connection
        // closed), all go to A's new connection.
        let rb1 = b.poll_frame(now).unwrap();
        assert_eq!(rb1.kind, Kind::Resume);
        b.on_frame(&ra1, now);
        assert_eq!(b.link(), Link::Open);
        let b_stale = drain(&mut b, now);
        assert!(b_stale.iter().any(|f| f.kind == Kind::Data));
        // Now B reads detached + attached (attach 2) and sends its RESUME.
        b.on_detached();
        b.on_attached(now);
        let rb2 = b.poll_frame(now).unwrap();
        assert_eq!(rb2.kind, Kind::Resume);

        // A's new connection gets: the stale RESUME, B's stale frames, then
        // B's RESUME for attach 2.
        a.on_frame(&rb1, now);
        assert_eq!(a.link(), Link::Open);
        for f in &b_stale {
            a.on_frame(f, now);
        }
        a.on_frame(&rb2, now);
        assert!(a.dead().is_none(), "A died: {:?}", a.dead());
        // B gets A's RESUME for attach 2 and opens.
        b.on_frame(&ra2, now);
        assert_eq!(b.link(), Link::Open);

        // Everything arrives exactly once both ways.
        let (mut a_got, mut b_got) = (read_all(&mut a, now), read_all(&mut b, now));
        for _ in 0..200 {
            let later = now + ACK_DELAY;
            pump(&mut a, &mut b, later);
            a_got.extend(read_all(&mut a, later));
            b_got.extend(read_all(&mut b, later));
        }
        assert!(a.dead().is_none() && b.dead().is_none());
        assert!(b_got == a_data, "A to B differs");
        assert!(a_got == b_data, "B to A differs");
        pump(&mut a, &mut b, now + ACK_DELAY * 2);
        assert!(a.is_done() && b.is_done());
    }

    /// What a relay connection carries to its end: forwarded frames and the
    /// relay's own notices, in one ordered socket.
    enum Msg {
        Frame(Inner),
        /// `stream.detached` then `stream.attached` (the peer redialled).
        Reattached,
    }

    /// The relay as it is (`conn/stream.rs`): when one end's connection
    /// drops and it redials, frames in flight to the dropped connection are
    /// lost, and the relay writes `stream.detached` and `stream.attached`
    /// into the other end's socket before anything from the new connection.
    /// Until the other end reads them, what it sends still goes to the new
    /// connection, ahead of its RESUME for the new attach.
    struct Relay {
        a: Machine,
        b: Machine,
        to_a: VecDeque<Msg>,
        to_b: VecDeque<Msg>,
    }

    impl Relay {
        fn deliver(m: &mut Machine, q: &mut VecDeque<Msg>, n: usize, now: Instant) {
            for _ in 0..n {
                match q.pop_front() {
                    Some(Msg::Frame(f)) => m.on_frame(&f, now),
                    Some(Msg::Reattached) => {
                        m.on_detached();
                        m.on_attached(now);
                    }
                    None => return,
                }
            }
        }

        /// Both send what they have, then up to `n` messages move each way.
        fn step(&mut self, n: usize, now: Instant) {
            self.to_b
                .extend(drain(&mut self.a, now).into_iter().map(Msg::Frame));
            self.to_a
                .extend(drain(&mut self.b, now).into_iter().map(Msg::Frame));
            Self::deliver(&mut self.b, &mut self.to_b, n, now);
            Self::deliver(&mut self.a, &mut self.to_a, n, now);
        }

        /// One end's relay connection drops and it redials at once.
        fn redial(&mut self, a_drops: bool, now: Instant) {
            let (m, lost, other) = if a_drops {
                (&mut self.a, &mut self.to_a, &mut self.to_b)
            } else {
                (&mut self.b, &mut self.to_b, &mut self.to_a)
            };
            m.on_detached();
            lost.clear();
            m.on_attached(now);
            other.push_back(Msg::Reattached);
        }
    }

    #[test]
    fn one_sided_reconnects_with_late_notices_deliver_every_byte_exactly_once() {
        const CYCLE: usize = 60;
        let now = t0();
        let p = Params {
            buffer: 128 * 1024,
            ack_bytes: 16 * 1024,
            ..Params::default()
        };
        let mut w = Relay {
            a: Machine::new(p.clone(), now),
            b: Machine::new(p, now),
            to_a: VecDeque::new(),
            to_b: VecDeque::new(),
        };
        let a_data = pattern(900_000, 5);
        let b_data = pattern(600_000, 6);
        let (mut a_in, mut b_in) = (0usize, 0usize);
        let (mut a_got, mut b_got) = (Vec::new(), Vec::new());
        w.a.on_attached(now);
        w.b.on_attached(now);
        let mut buf = vec![0u8; 4000];
        // Bytes each receiver has taken (read or buffered) at the quiet
        // window's start; all of them once the sender's bytes are in.
        let mut mark = (0u64, 0u64);
        for round in 0..3000usize {
            if let Write::Took(n) = w.a.write(&a_data[a_in..]) {
                a_in += n;
            }
            if let Write::Took(n) = w.b.write(&b_data[b_in..]) {
                b_in += n;
            }
            if a_in == a_data.len() {
                w.a.shutdown();
            }
            if b_in == b_data.len() {
                w.b.shutdown();
            }
            w.step(1 + round % 3, now);
            // Slow readers, so the transfer spans many cycles.
            if let Read::Data(n) = w.b.read(&mut buf[..(round % 7 + 1) * 100], now) {
                b_got.extend_from_slice(&buf[..n]);
            }
            if let Read::Data(n) = w.a.read(&mut buf[..(round % 5 + 1) * 100], now) {
                a_got.extend_from_slice(&buf[..n]);
            }
            if round % 11 == 0 {
                let later = now + ACK_DELAY;
                w.to_b
                    .extend(drain(&mut w.a, later).into_iter().map(Msg::Frame));
                w.to_a
                    .extend(drain(&mut w.b, later).into_iter().map(Msg::Frame));
            }
            // Each cycle: a burst of two redials a few rounds apart, then a
            // quiet window. When the same end redials again just after the
            // other end read the first notices, the other end's RESUME for
            // that attach reaches the newest connection ahead of its next
            // one (the stress-run race).
            let (cycle, at) = (round / CYCLE, round % CYCLE);
            let second = 1 + cycle % 3;
            let first_end = cycle % 2 == 0;
            if at == 0 {
                w.redial(first_end, now);
            } else if at == second {
                w.redial(first_end != (cycle % 5 == 4), now);
            }
            let taken = (
                w.b.delivered() + w.b.readable() as u64,
                w.a.delivered() + w.a.readable() as u64,
            );
            if at == second + 1 {
                mark = taken;
            }
            // In the quiet window both directions move: no stall that only
            // the next redial would clear.
            if at == CYCLE - 1 {
                assert!(
                    taken.0 > mark.0 || taken.0 == a_data.len() as u64,
                    "a to b stalled in cycle {cycle}"
                );
                assert!(
                    taken.1 > mark.1 || taken.1 == b_data.len() as u64,
                    "b to a stalled in cycle {cycle}"
                );
            }
            assert!(
                w.a.dead().is_none(),
                "a died in round {round}: {:?}",
                w.a.dead()
            );
            assert!(
                w.b.dead().is_none(),
                "b died in round {round}: {:?}",
                w.b.dead()
            );
        }
        assert_eq!(b_got.len(), a_data.len());
        assert!(b_got == a_data, "a to b differs");
        assert_eq!(a_got.len(), b_data.len());
        assert!(a_got == b_data, "b to a differs");
    }

    #[test]
    fn retransmission_starts_at_the_larger_of_the_last_ack_and_the_resume_ack() {
        let now = t0();
        let mut w = Wire::new(Params::default(), now);
        w.attach(now);
        w.step(10, now);
        assert_eq!(w.a.write(&pattern(100, 0)), Write::Took(100));
        // a sends; b receives and reads 60, then the link drops before
        // b's ACK reaches a.
        w.step(10, now);
        let mut buf = [0u8; 60];
        assert_eq!(w.b.read(&mut buf, now), Read::Data(60));
        w.drop_link();
        assert_eq!(w.a.acked(), 0);
        w.attach(now);
        let ra = w.a.poll_frame(now).unwrap();
        let rb = w.b.poll_frame(now).unwrap();
        assert_eq!((rb.kind, rb.ack), (Kind::Resume, 60));
        w.b.on_frame(&ra, now);
        w.a.on_frame(&rb, now);
        let f = w.a.poll_frame(now).unwrap();
        assert_eq!((f.kind, f.offset, f.payload.len()), (Kind::Data, 60, 40));
        w.b.on_frame(&f, now);
        let mut rest = [0u8; 100];
        assert_eq!(w.b.read(&mut rest, now), Read::Data(40));
        assert_eq!(&rest[..40], &pattern(100, 0)[60..]);
    }

    #[test]
    fn a_peer_with_fresh_state_on_the_same_conn_gets_rst() {
        // a and b exchanged data; b loses its state (restart without
        // knowing it) and attaches again with a new machine.
        let now = t0();
        let mut w = Wire::new(Params::default(), now);
        w.attach(now);
        assert_eq!(w.a.write(b"hello"), Write::Took(5));
        assert_eq!(w.b.write(b"world"), Write::Took(5));
        for _ in 0..3 {
            w.step(10, now);
        }
        let mut buf = [0u8; 5];
        let _ = w.a.read(&mut buf, now);
        let _ = w.b.read(&mut buf, now);
        w.step(10, now + ACK_DELAY);
        w.step(10, now + ACK_DELAY);
        assert_eq!((w.a.acked(), w.b.acked()), (5, 5));
        w.drop_link();
        w.b = Machine::new(Params::default(), now);
        w.attach(now);
        for _ in 0..3 {
            w.step(10, now);
        }
        // a's RESUME says it has 5 of b's bytes; the new b sent none.
        assert!(matches!(w.b.dead(), Some(Dead::Protocol(_))));
        assert_eq!(w.a.dead(), Some(&Dead::PeerReset));
    }
}
