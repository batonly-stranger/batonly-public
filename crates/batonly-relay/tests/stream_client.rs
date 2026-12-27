//! The Mode 3 stream client (`batonly_relay_client::stream`, mode3.md § 3,
//! #22) against a real in-process relay: data both ways, resume after a
//! dropped relay connection, a restarted peer, dead-link detection and
//! back-pressure. A small TCP proxy in front of the relay cuts or stalls
//! one end's connections.

#![allow(clippy::many_single_char_names)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use batonly_core::mode3::StreamSecret;
use batonly_core::types::b64u_encode;
use batonly_relay::config::Config;
use batonly_relay_client::client::{Options, RawFrame, auth_frame, connect_raw};
use batonly_relay_client::frames::{self, Mode};
use batonly_relay_client::stream::frame::{Inner, Kind, Opener, Sealer, TunnelId, sid, stream_key};
use batonly_relay_client::stream::machine::Params;
use batonly_relay_client::stream::{LinkState, StreamConfig, StreamConn, Timing};
use common::{Relay, id_of, key, test_config};
use ed25519_dalek::SigningKey;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const WAIT: Duration = Duration::from_secs(30);
/// For a transfer that crosses cuts, stalls and redials: generous, because
/// CI runs these beside the whole workspace's tests on a loaded machine
/// (they took 4-8 s alone and overran 30 s there).
const TRANSFER_WAIT: Duration = Duration::from_secs(120);
/// A small send buffer for tests that cut or stall a link: the writer can't
/// get far ahead, so the cut or stall always has data in flight, without
/// moving many megabytes.
const SMALL_BUFFER: usize = 512 * 1024;

/// A TCP proxy to the relay that can cut its connections or stall them
/// (stop forwarding, keep the sockets open).
struct Proxy {
    addr: SocketAddr,
    /// Bumped to cut every connection open now.
    cut: watch::Sender<u64>,
    /// While set, connections open now stop forwarding; new ones work.
    stalled: Arc<AtomicBool>,
    stall_epoch: watch::Sender<u64>,
    accepted: Arc<AtomicUsize>,
    /// Refuse new connections (close them at once).
    refuse: Arc<AtomicBool>,
    /// While true, every connection holds its bytes (unread, in the
    /// sockets) instead of forwarding them; they flow again when false.
    paused: watch::Sender<bool>,
    /// What the relay-to-client direction holds while paused.
    held: Arc<Held>,
    /// Which side of a connection stopped sending, in order.
    ends: watch::Sender<Vec<End>>,
}

/// Off by default (a pause leaves the relay's bytes in the sockets). When
/// `reading`, a paused connection reads the relay's bytes into the proxy
/// instead and forwards them on release, so a test can see what it holds.
#[derive(Default)]
struct Held {
    reading: AtomicBool,
    /// `stream.attached` notices read and held (the relay's frames to a
    /// client are unmasked, so the JSON is plain in the bytes).
    attached: AtomicUsize,
}

impl Held {
    const ATTACHED: &[u8] = b"\"stream.attached\"";

    fn count(buf: &[u8]) -> usize {
        buf.windows(Self::ATTACHED.len())
            .filter(|w| *w == Self::ATTACHED)
            .count()
    }
}

impl Proxy {
    async fn start(to: SocketAddr) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (cut, _) = watch::channel(0u64);
        let (stall_epoch, _) = watch::channel(0u64);
        let (paused, _) = watch::channel(false);
        let paused2 = paused.clone();
        let stalled = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let refuse = Arc::new(AtomicBool::new(false));
        let held = Arc::new(Held::default());
        let (ends, _) = watch::channel(Vec::new());
        let (cut2, stall2, acc2, refuse2, held2, ends2) = (
            cut.clone(),
            stall_epoch.clone(),
            Arc::clone(&accepted),
            Arc::clone(&refuse),
            Arc::clone(&held),
            ends.clone(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = l.accept().await else {
                    return;
                };
                if refuse2.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                acc2.fetch_add(1, Ordering::SeqCst);
                let Ok(server) = TcpStream::connect(to).await else {
                    continue;
                };
                let mut cut_rx = cut2.subscribe();
                cut_rx.mark_unchanged();
                // A connection stalls when the stall epoch moves past the
                // one it started in.
                let born = *stall2.borrow();
                let stall_rx = stall2.subscribe();
                let pause_rx = paused2.subscribe();
                let held = Arc::clone(&held2);
                let ends = ends2.clone();
                tokio::spawn(async move {
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    let up = pipe(
                        cr,
                        sw,
                        stall_rx.clone(),
                        born,
                        pause_rx.clone(),
                        None,
                        (ends.clone(), true),
                    );
                    let down = pipe(sr, cw, stall_rx, born, pause_rx, Some(held), (ends, false));
                    tokio::select! {
                        _ = cut_rx.changed() => {}
                        () = async { tokio::join!(up, down); } => {}
                    }
                });
            }
        });
        Self {
            addr,
            cut,
            stalled,
            stall_epoch,
            accepted,
            refuse,
            paused,
            held,
            ends,
        }
    }

    /// The first `n` connection sides to stop sending, once `n` have.
    async fn ends(&self, n: usize) -> Vec<End> {
        let mut rx = self.ends.subscribe();
        let ends = tokio::time::timeout(WAIT, rx.wait_for(|e| e.len() >= n))
            .await
            .expect("connections end in time")
            .expect("the proxy lives");
        ends[..n].to_vec()
    }

    /// Hold every connection's bytes (both ways) until [`Proxy::release`].
    fn pause(&self) {
        self.paused.send_replace(true);
    }

    /// [`Proxy::pause`], but the relay's bytes to the clients are read into
    /// the proxy (still forwarded only on release), so
    /// [`Proxy::held_attaches`] can count them.
    fn pause_reading(&self) {
        self.held.reading.store(true, Ordering::SeqCst);
        self.pause();
    }

    /// `stream.attached` notices held towards the clients so far.
    fn held_attaches(&self) -> usize {
        self.held.attached.load(Ordering::SeqCst)
    }

    fn release(&self) {
        self.paused.send_replace(false);
    }

    fn cut(&self) {
        self.cut.send_modify(|n| *n += 1);
    }

    /// Stall every connection open now.
    fn stall(&self) {
        self.stalled.store(true, Ordering::SeqCst);
        self.stall_epoch.send_modify(|n| *n += 1);
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn relay_url(&self) -> String {
        format!("ws://{}/v1/ws", self.addr)
    }

    fn stream_url(&self) -> String {
        format!("ws://{}/v1/stream", self.addr)
    }
}

/// One side of a proxied connection stopped sending: `client` or the
/// relay, with a FIN (`None`) or a read error (an RST is
/// `ConnectionReset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct End {
    client: bool,
    error: Option<std::io::ErrorKind>,
}

async fn pipe(
    mut r: impl AsyncRead + Unpin,
    mut w: impl AsyncWrite + Unpin,
    mut stall: watch::Receiver<u64>,
    born: u64,
    mut paused: watch::Receiver<bool>,
    held: Option<Arc<Held>>,
    (ends, client): (watch::Sender<Vec<End>>, bool),
) {
    let mut buf = vec![0u8; 64 * 1024];
    // Bytes read while paused (only with `Held::reading`), not yet forwarded.
    let mut holding = Vec::new();
    let mut eof = false;
    loop {
        if *stall.borrow() > born {
            // Stalled for good: hold the socket open, forward nothing.
            std::future::pending::<()>().await;
        }
        let reading = held.as_ref().filter(|h| h.reading.load(Ordering::SeqCst));
        while *paused.borrow_and_update() {
            match reading {
                Some(h) if !eof => {
                    let n = tokio::select! {
                        c = paused.changed() => {
                            if c.is_err() {
                                return;
                            }
                            continue;
                        }
                        r = r.read(&mut buf) => match r {
                            Ok(0) | Err(_) => {
                                let error = r.err().map(|e| e.kind());
                                ends.send_modify(|v| v.push(End { client, error }));
                                eof = true;
                                continue;
                            }
                            Ok(n) => n,
                        },
                    };
                    let before = Held::count(&holding);
                    holding.extend_from_slice(&buf[..n]);
                    h.attached
                        .fetch_add(Held::count(&holding) - before, Ordering::SeqCst);
                }
                _ => {
                    if paused.changed().await.is_err() {
                        return;
                    }
                }
            }
        }
        if !holding.is_empty() {
            if w.write_all(&holding).await.is_err() {
                break;
            }
            holding.clear();
        }
        if eof {
            break;
        }
        let n = tokio::select! {
            _ = paused.changed() => continue,
            r = r.read(&mut buf) => match r {
                Ok(0) | Err(_) => {
                    let error = r.err().map(|e| e.kind());
                    ends.send_modify(|v| v.push(End { client, error }));
                    break;
                }
                Ok(n) => n,
            },
            _ = stall.changed() => continue,
        };
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = w.shutdown().await;
}

/// The relay for these tests. Its 10 s limits before auth are raised: on a
/// CI Mac at load ~80 a mailbox connection was reset before it could
/// authenticate.
fn relay_config() -> Config {
    let mut c = test_config();
    c.timeouts.auth_ms = 60_000;
    c.timeouts.header_ms = 60_000;
    c
}

/// A relay fast enough for multi-MiB tests.
fn fast_config() -> Config {
    let mut c = relay_config();
    c.limits.stream_rate = 256 * 1024 * 1024;
    c
}

fn timing() -> Timing {
    Timing {
        reconnect_min: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(200),
        stable_for: Duration::from_secs(5),
        // Generous for CI load: on a CI Mac at load ~80 a redial took longer
        // than 20 s, so both ends gave up mid-transfer ("not attached for
        // 20s"). A dial cut short at its timeout only starts over.
        dial_timeout: Duration::from_secs(30),
        give_up_after: Some(Duration::from_secs(60)),
        linger: Duration::from_millis(200),
        close_grace: Duration::from_secs(2),
        ..Timing::default()
    }
}

struct Pair {
    ka: SigningKey,
    kb: SigningKey,
    secret: StreamSecret,
    tunnel: TunnelId,
    // The mailbox connections must stay: a stream needs the device's mailbox.
    _a: batonly_relay_client::client::Client,
    _b: batonly_relay_client::client::Client,
}

async fn pair(relay: &Relay) -> Pair {
    let (ka, kb) = (key("stream client a"), key("stream client b"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, Mode::Push).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    let mut s = [0u8; 32];
    getrandom::fill(&mut s).unwrap();
    Pair {
        ka,
        kb,
        secret: StreamSecret::from_bytes(s),
        tunnel: "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap(),
        _a: a,
        _b: b,
    }
}

impl Pair {
    /// A's or B's config for `conn`, dialling `base` (the relay or a proxy).
    fn cfg(&self, a_side: bool, conn: u32, relay_url: &str, stream_url: &str) -> StreamConfig {
        let (me, peer) = if a_side {
            (&self.ka, &self.kb)
        } else {
            (&self.kb, &self.ka)
        };
        StreamConfig {
            relay_url: relay_url.to_owned(),
            stream_url: stream_url.to_owned(),
            key: me.clone(),
            peer: id_of(peer),
            secret: self.secret.clone(),
            tunnel_id: self.tunnel,
            conn,
            options: Options::default(),
            timing: timing(),
        }
    }

    fn direct(&self, relay: &Relay, a_side: bool, conn: u32) -> StreamConfig {
        self.cfg(a_side, conn, &relay.url(), &relay.running.stream_url())
    }
}

async fn connect_both(a: StreamConfig, b: StreamConfig) -> (StreamConn, StreamConn) {
    let (x, y) = tokio::time::timeout(WAIT, async {
        tokio::join!(StreamConn::connect(a), StreamConn::connect(b))
    })
    .await
    .expect("both open in time");
    (x.expect("a opens"), y.expect("b opens"))
}

/// Deterministic pseudo-random bytes (xorshift), different per seed.
fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(n);
    out
}

/// Write `data` in uneven pieces, then shut down writes.
async fn send_all(mut w: impl AsyncWrite + Unpin, data: Vec<u8>) {
    let mut i = 0;
    let mut step = 1000;
    while i < data.len() {
        let end = (i + step).min(data.len());
        w.write_all(&data[i..end]).await.unwrap();
        i = end;
        step = step * 3 % 200_000 + 1;
    }
    w.shutdown().await.unwrap();
}

async fn recv_all(mut r: impl AsyncRead + Unpin) -> Vec<u8> {
    let mut out = Vec::new();
    r.read_to_end(&mut out).await.unwrap();
    out
}

/// Exchange `na` bytes A→B and `nb` bytes B→A at once and check them;
/// `during` runs meanwhile (after A has received `trigger` bytes, if set).
async fn exchange(a: StreamConn, b: StreamConn, na: usize, nb: usize) {
    let (ad, bd) = (random_bytes(na, 1), random_bytes(nb, 2));
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let ((), (), got_b, got_a) = tokio::time::timeout(TRANSFER_WAIT, async {
        tokio::join!(
            send_all(aw, ad.clone()),
            send_all(bw, bd.clone()),
            recv_all(br),
            recv_all(ar)
        )
    })
    .await
    .expect("exchange finishes in time");
    assert_eq!(got_b.len(), ad.len());
    assert!(got_b == ad, "A to B differs");
    assert_eq!(got_a.len(), bd.len());
    assert!(got_a == bd, "B to A differs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_ends_exchange_mebibytes_byte_exact_both_ways() {
    let relay = Relay::with_config(fast_config()).await;
    let p = pair(&relay).await;
    let (a, b) = connect_both(p.direct(&relay, true, 0), p.direct(&relay, false, 0)).await;
    exchange(a, b, 6 * 1024 * 1024 + 123, 3 * 1024 * 1024 + 7).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_relay_connection_resumes_without_loss_or_duplication() {
    let relay = Relay::with_config(fast_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let small = |mut c: StreamConfig| {
        c.timing.machine = Params {
            buffer: SMALL_BUFFER,
            ..Params::default()
        };
        c
    };
    let (a, b) = connect_both(
        small(p.cfg(true, 0, &proxy.relay_url(), &proxy.stream_url())),
        small(p.direct(&relay, false, 0)),
    )
    .await;
    // Each cut lands with up to SMALL_BUFFER unacked, which must be resent
    // exactly once.
    let na = 4 * 1024 * 1024;
    let nb = 2 * 1024 * 1024;
    let (ad, bd) = (random_bytes(na, 3), random_bytes(nb, 4));
    let (mut ar, aw) = tokio::io::split(a);
    let (mut br, bw) = tokio::io::split(b);
    let sa = tokio::spawn(send_all(aw, ad.clone()));
    let sb = tokio::spawn(send_all(bw, bd.clone()));
    let ra = tokio::spawn(async move {
        let mut out = Vec::new();
        ar.read_to_end(&mut out).await.unwrap();
        out
    });
    // B reads; cut A's relay connection twice mid-transfer.
    let mut got_b = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut cuts = 0;
    tokio::time::timeout(TRANSFER_WAIT, async {
        loop {
            let n = br.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got_b.extend_from_slice(&buf[..n]);
            // The second cut waits until A has reconnected after the first:
            // under load B can read past the half from what was already
            // buffered while A is still reconnecting, and a cut then would
            // hit no connection (flaked as "A reconnected: 2").
            if (cuts == 0 && got_b.len() > na / 4)
                || (cuts == 1 && got_b.len() > na / 2 && proxy.accepted() >= 2)
            {
                proxy.cut();
                cuts += 1;
            }
        }
    })
    .await
    .expect("transfer finishes in time");
    let got_a = tokio::time::timeout(TRANSFER_WAIT, ra)
        .await
        .unwrap()
        .unwrap();
    sa.await.unwrap();
    sb.await.unwrap();
    assert_eq!(cuts, 2);
    assert!(proxy.accepted() >= 3, "A reconnected: {}", proxy.accepted());
    assert_eq!(got_b.len(), na);
    assert!(got_b == ad, "A to B differs");
    assert!(got_a == bd, "B to A differs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_peer_resets_and_the_next_conn_opens_fresh() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let (mut a, mut b) = connect_both(
        p.direct(&relay, true, 0),
        p.cfg(false, 0, &proxy.relay_url(), &proxy.stream_url()),
    )
    .await;
    a.write_all(b"hello from a").await.unwrap();
    b.write_all(b"hello from b").await.unwrap();
    let mut buf = [0u8; 12];
    a.read_exact(&mut buf).await.unwrap();
    b.read_exact(&mut buf).await.unwrap();
    // B "crashes": its relay connection goes and it never comes back, so it
    // sends nothing (no RST from the old process).
    proxy.refuse.store(true, Ordering::SeqCst);
    proxy.cut();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(b);
    // The restarted B resets conn 0 as its first frame.
    tokio::time::timeout(WAIT, StreamConn::reset(p.direct(&relay, false, 0)))
        .await
        .expect("reset in time")
        .expect("reset sent");
    let err = tokio::time::timeout(WAIT, a.read(&mut buf))
        .await
        .expect("A notices in time")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
    assert_eq!(
        *a.link_state().borrow(),
        LinkState::Dead,
        "an RST ends the link"
    );
    drop(a);
    // conn 1 is a fresh stream.
    let (a, b) = connect_both(p.direct(&relay, true, 1), p.direct(&relay, false, 1)).await;
    exchange(a, b, 100_000, 50_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_with_fresh_state_on_the_same_conn_is_reset() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let (mut a, mut b) = connect_both(
        p.direct(&relay, true, 0),
        p.cfg(false, 0, &proxy.relay_url(), &proxy.stream_url()),
    )
    .await;
    b.write_all(&[7u8; 5000]).await.unwrap();
    let mut buf = vec![0u8; 5000];
    a.read_exact(&mut buf).await.unwrap();
    proxy.refuse.store(true, Ordering::SeqCst);
    proxy.cut();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(b);
    // A new B that does not know it restarted opens conn 0 again: A's RESUME
    // acknowledges bytes the new B never sent, so the new B resets.
    let err = tokio::time::timeout(WAIT, StreamConn::connect(p.direct(&relay, false, 0)))
        .await
        .expect("in time")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    let err = tokio::time::timeout(WAIT, a.read(&mut buf))
        .await
        .expect("A notices in time")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_link_is_detected_and_resumed() {
    let relay = Relay::with_config(fast_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let quick = |mut c: StreamConfig| {
        c.timing.machine = Params {
            // 10× the keepalive: under CI load (a CI Mac at load ~100) a tighter
            // margin let healthy links be declared dead.
            keepalive: Duration::from_millis(300),
            dead_after: Duration::from_millis(3000),
            buffer: SMALL_BUFFER,
            ..Params::default()
        };
        c
    };
    let (a, b) = connect_both(
        quick(p.cfg(true, 0, &proxy.relay_url(), &proxy.stream_url())),
        quick(p.direct(&relay, false, 0)),
    )
    .await;
    // The writer can be at most SMALL_BUFFER ahead, so with the stall at an
    // eighth most of it must cross after the stall: only the dead-link rule
    // can notice and redial.
    let n = 4 * 1024 * 1024;
    let ad = random_bytes(n, 5);
    let (_ar, aw) = tokio::io::split(a);
    let (mut br, _bw) = tokio::io::split(b);
    let sa = tokio::spawn(send_all(aw, ad.clone()));
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut stalled = false;
    let started = std::time::Instant::now();
    tokio::time::timeout(TRANSFER_WAIT, async {
        loop {
            let k = br.read(&mut buf).await.unwrap();
            if k == 0 {
                break;
            }
            got.extend_from_slice(&buf[..k]);
            if !stalled && got.len() > n / 8 {
                // The link goes quiet without closing: only the 45 s rule
                // (here 3 s) can notice.
                proxy.stall();
                stalled = true;
                // Slow the reader down so the stall is not hidden by
                // buffered bytes.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    })
    .await
    .expect("transfer finishes in time");
    sa.await.unwrap();
    assert!(stalled);
    assert!(proxy.accepted() >= 2, "A redialled: {}", proxy.accepted());
    assert!(started.elapsed() >= Duration::from_millis(3000));
    assert!(got == ad, "A to B differs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_back_pressures_the_writer() {
    let relay = Relay::with_config(fast_config()).await;
    let p = pair(&relay).await;
    let small = |mut c: StreamConfig| {
        c.timing.machine = Params {
            buffer: 1024 * 1024,
            ..Params::default()
        };
        c
    };
    let (a, b) = connect_both(
        small(p.direct(&relay, true, 0)),
        small(p.direct(&relay, false, 0)),
    )
    .await;
    let n = 6 * 1024 * 1024;
    let ad = random_bytes(n, 6);
    let written = Arc::new(AtomicUsize::new(0));
    let w2 = Arc::clone(&written);
    let data = ad.clone();
    let (mut ar, mut aw) = tokio::io::split(a);
    let writer = tokio::spawn(async move {
        for chunk in data.chunks(32 * 1024) {
            aw.write_all(chunk).await.unwrap();
            w2.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        aw.shutdown().await.unwrap();
        aw
    });
    // B reads nothing: A's writes stop at the 1 MiB buffer. Wait until they
    // have reached half of it and then stopped growing, however slow the
    // machine is (backstop: TRANSFER_WAIT).
    let stuck = tokio::time::timeout(TRANSFER_WAIT, async {
        let mut last = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let now = written.load(Ordering::SeqCst);
            if now >= 512 * 1024 && now == last {
                return now;
            }
            last = now;
        }
    })
    .await
    .expect("A's writes stop at the buffer");
    assert!(stuck <= 1024 * 1024, "wrote {stuck} with nothing read");
    assert!(stuck >= 512 * 1024, "wrote only {stuck}");
    // Meanwhile the other direction still flows: B to A while A is held.
    let (mut br, mut bw) = tokio::io::split(b);
    bw.write_all(b"still talking").await.unwrap();
    let mut small_buf = [0u8; 13];
    tokio::time::timeout(WAIT, ar.read_exact(&mut small_buf))
        .await
        .expect("B to A flows while A is back-pressured")
        .unwrap();
    assert_eq!(&small_buf, b"still talking");
    // Now B reads slowly, in small bites with pauses.
    let mut got = Vec::new();
    let mut buf = vec![0u8; 256 * 1024];
    tokio::time::timeout(TRANSFER_WAIT, async {
        loop {
            let k = br.read(&mut buf).await.unwrap();
            if k == 0 {
                break;
            }
            got.extend_from_slice(&buf[..k]);
            if got.len() % 7 == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // The writer is never more than one buffer ahead of the reader.
            let w = written.load(Ordering::SeqCst);
            assert!(
                w <= got.len() + 1024 * 1024 + 32 * 1024,
                "{w} vs {}",
                got.len()
            );
        }
    })
    .await
    .expect("slow read finishes in time");
    let _ = writer.await.unwrap();
    assert!(got == ad, "A to B differs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_peer_gives_up_and_a_foreign_stream_url_is_refused() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let mut cfg = p.direct(&relay, true, 0);
    cfg.timing.give_up_after = Some(Duration::from_millis(700));
    let err = tokio::time::timeout(WAIT, StreamConn::connect(cfg))
        .await
        .expect("gives up in time")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
    // A restarted end whose peer never comes cannot deliver its RST.
    let mut cfg = p.direct(&relay, true, 0);
    cfg.timing.give_up_after = Some(Duration::from_millis(700));
    let err = tokio::time::timeout(WAIT, StreamConn::reset(cfg))
        .await
        .expect("gives up in time")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");

    let mut cfg = p.direct(&relay, true, 0);
    cfg.peer = id_of(&p.ka);
    let err = StreamConn::connect(cfg).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");

    let mut cfg = p.direct(&relay, true, 0);
    cfg.stream_url = "wss://evil.example/v1/stream".to_owned();
    let err = StreamConn::connect(cfg).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
}

/// Wait until the link state matches `f`.
async fn state(
    rx: &mut tokio::sync::watch::Receiver<LinkState>,
    f: impl FnMut(&LinkState) -> bool,
) {
    tokio::time::timeout(WAIT, rx.wait_for(f))
        .await
        .expect("link state in time")
        .expect("sender alive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_state_follows_a_cut_a_resume_and_the_end() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let mut a_cfg = p.cfg(true, 0, &proxy.relay_url(), &proxy.stream_url());
    a_cfg.timing.give_up_after = Some(Duration::from_secs(1));
    let started = tokio::time::Instant::now();
    let (mut a, mut b) = connect_both(a_cfg, p.direct(&relay, false, 0)).await;
    let (mut la, mut lb) = (a.link_state(), b.link_state());
    assert_eq!(*la.borrow(), LinkState::Attached);
    assert_eq!(*lb.borrow(), LinkState::Attached);

    // A cut: both see a detach, then both attach again and bytes flow.
    let before = tokio::time::Instant::now();
    proxy.cut();
    state(&mut lb, |s| matches!(s, LinkState::Detached { .. })).await;
    if let LinkState::Detached { since } = *lb.borrow() {
        // The last frame B had from A while open: before the cut.
        assert!(since >= started && since <= before, "{since:?}");
    }
    state(&mut la, |s| *s == LinkState::Attached).await;
    state(&mut lb, |s| *s == LinkState::Attached).await;
    a.write_all(b"after the cut").await.unwrap();
    let mut buf = [0u8; 13];
    b.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after the cut");

    // A loses the relay for good: detached, then dead at the give-up time.
    proxy.refuse.store(true, Ordering::SeqCst);
    proxy.cut();
    state(&mut la, |s| matches!(s, LinkState::Detached { .. })).await;
    state(&mut la, |s| *s == LinkState::Dead).await;
    let err = a.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
    state(&mut lb, |s| matches!(s, LinkState::Detached { .. })).await;
    // Dropping B ends it; the receiver outlives the connection.
    drop(b);
    state(&mut lb, |s| *s == LinkState::Dead).await;
    drop(a);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_stall_with_the_socket_open_survives_the_peers_reconnects() {
    // A is "asleep": its relay connection stays open but nothing moves
    // either way. B notices the silence and reconnects twice, so A's socket
    // holds two rounds of detached, attached and B's RESUME. On wake A sends
    // one RESUME, for the last attach, and both ends survive B's RESUMEs
    // from the earlier rounds (only an ACK once A's link is open).
    let relay = Relay::with_config(fast_config()).await;
    let p = pair(&relay).await;
    let pa = Proxy::start(relay.running.local_addr()).await;
    let pb = Proxy::start(relay.running.local_addr()).await;
    let mut a_cfg = p.cfg(true, 0, &pa.relay_url(), &pa.stream_url());
    a_cfg.timing.machine = Params {
        dead_after: Duration::from_secs(60),
        keepalive: Duration::from_millis(300),
        ..Params::default()
    };
    let mut b_cfg = p.cfg(false, 0, &pb.relay_url(), &pb.stream_url());
    b_cfg.timing.machine = Params {
        // Margin for CI load; B still reconnects twice well within WAIT.
        dead_after: Duration::from_millis(2000),
        keepalive: Duration::from_millis(300),
        ..Params::default()
    };
    let (mut a, mut b) = connect_both(a_cfg, b_cfg).await;
    a.write_all(b"before").await.unwrap();
    let mut buf = [0u8; 6];
    b.read_exact(&mut buf).await.unwrap();

    pa.pause_reading();
    let base = pb.accepted();
    tokio::time::timeout(WAIT, async {
        while pb.accepted() < base + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("B reconnects twice");
    // Wake A only once the proxy holds both rounds' notices towards it.
    tokio::time::timeout(TRANSFER_WAIT, async {
        while pa.held_attaches() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both rounds queued towards A");
    pa.release();

    let (lb, la) = (b.link_state(), a.link_state());
    a.write_all(b"after the stall").await.unwrap();
    b.write_all(b"and back").await.unwrap();
    let mut got = [0u8; 15];
    tokio::time::timeout(WAIT, b.read_exact(&mut got))
        .await
        .expect("A to B flows again")
        .unwrap();
    assert_eq!(&got, b"after the stall");
    let mut got = [0u8; 8];
    tokio::time::timeout(WAIT, a.read_exact(&mut got))
        .await
        .expect("B to A flows again")
        .unwrap();
    assert_eq!(&got, b"and back");
    assert_ne!(*la.borrow(), LinkState::Dead);
    assert_ne!(*lb.borrow(), LinkState::Dead);
}

/// A hand-driven stream end: authenticates and opens like a client, then
/// sends whatever sealed frames a test scripts.
struct RawPeer {
    conn: batonly_relay_client::client::RawConn,
    sealer: Sealer,
    opener: Opener,
}

impl RawPeer {
    async fn open(relay: &Relay, p: &Pair, conn: u32) -> Self {
        let (me, peer) = (&p.kb, &p.ka);
        let (mut c, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
        let auth = auth_frame(me, &hello.nonce, &hello.relay_id, &Options::default());
        c.send_text(frames::to_text("auth", Some("1"), &auth))
            .await
            .unwrap();
        assert_eq!(c.recv_json().await.unwrap()["op"], "ok");
        let id = sid(&p.secret, &p.tunnel, conn);
        c.send_text(
            json!({"op": "stream.open", "rid": "2", "sid": b64u_encode(id), "peer": id_of(peer).as_str()})
                .to_string(),
        )
        .await
        .unwrap();
        Self {
            conn: c,
            sealer: Sealer::new(&stream_key(&p.secret, &p.tunnel, conn, &id_of(me)), &id),
            opener: Opener::new(&stream_key(&p.secret, &p.tunnel, conn, &id_of(peer)), &id),
        }
    }

    /// Wait for a relay notice, skipping binary frames.
    async fn until_op(&mut self, op: &str) {
        tokio::time::timeout(WAIT, async {
            loop {
                if let RawFrame::Json(v) = self.conn.recv_frame().await.unwrap()
                    && v["op"] == op
                {
                    return;
                }
            }
        })
        .await
        .expect("relay notice in time");
    }

    /// Wait for a frame from the peer of `kind`.
    async fn until_kind(&mut self, kind: Kind) -> Inner {
        tokio::time::timeout(WAIT, async {
            loop {
                if let RawFrame::Binary(b) = self.conn.recv_frame().await.unwrap() {
                    let f = self.opener.open(&b).unwrap();
                    if f.kind == kind {
                        return f;
                    }
                }
            }
        })
        .await
        .expect("frame in time")
    }

    fn seal(&self, kind: Kind, offset: u64, ack: u64, payload: &[u8]) -> Vec<u8> {
        self.sealer
            .seal(&Inner {
                kind,
                offset,
                ack,
                payload: payload.to_vec(),
            })
            .unwrap()
    }

    async fn send(&mut self, frame: Vec<u8>) {
        self.conn.send_binary(frame).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_attaches_but_never_resumes_reaches_give_up() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let mut cfg = p.cfg(true, 0, &proxy.relay_url(), &proxy.stream_url());
    cfg.timing.give_up_after = Some(Duration::from_millis(2500));
    cfg.timing.machine = Params {
        dead_after: Duration::from_millis(700),
        ..Params::default()
    };
    let a = tokio::spawn(StreamConn::connect(cfg));
    // B attaches and keeps sending valid keepalive ACKs, but never RESUME.
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    let ack = b.seal(Kind::Ack, 0, 0, b"");
    let pinger = tokio::spawn(async move {
        loop {
            tokio::select! {
                f = b.conn.recv_frame() => if f.is_err() { return; },
                () = tokio::time::sleep(Duration::from_millis(100)) => {
                    if b.conn.send_binary(ack.clone()).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let err = tokio::time::timeout(WAIT, a)
        .await
        .expect("gives up in time")
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
    // The ACKs did not hold off the 45 s rule (here 0.7 s): A redialled.
    assert!(proxy.accepted() >= 2, "A redialled: {}", proxy.accepted());
    pinger.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_close_then_drop_sends_no_rst_and_a_drop_drains_first() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    // Both FINs through and everything read: dropping A doesn't reset B.
    let (mut a, mut b) = connect_both(p.direct(&relay, true, 0), p.direct(&relay, false, 0)).await;
    a.write_all(b"x").await.unwrap();
    a.shutdown().await.unwrap();
    b.write_all(b"y").await.unwrap();
    b.shutdown().await.unwrap();
    let (mut ga, mut gb) = (Vec::new(), Vec::new());
    a.read_to_end(&mut ga).await.unwrap();
    b.read_to_end(&mut gb).await.unwrap();
    assert_eq!((ga.as_slice(), gb.as_slice()), (&b"y"[..], &b"x"[..]));
    drop(a);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut buf = [0u8; 4];
    assert_eq!(b.read(&mut buf).await.unwrap(), 0, "EOF, not RST");
    drop(b);

    // The drain path: A shut down and read to EOF, but B has not read A's
    // bytes yet when A is dropped. A waits for B's ack instead of resetting.
    let (mut a, mut b) = connect_both(p.direct(&relay, true, 1), p.direct(&relay, false, 1)).await;
    let data = random_bytes(1024 * 1024, 9);
    a.write_all(&data).await.unwrap();
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    let mut rest = Vec::new();
    a.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, Vec::<u8>::new());
    drop(a);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut got = Vec::new();
    tokio::time::timeout(WAIT, b.read_to_end(&mut got))
        .await
        .expect("in time")
        .expect("no RST after a drain");
    assert!(got == data, "A to B differs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_while_detached_still_delivers_rst() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let (a, mut b) = connect_both(
        p.cfg(true, 0, &proxy.relay_url(), &proxy.stream_url()),
        p.direct(&relay, false, 0),
    )
    .await;
    let mut la = a.link_state();
    proxy.refuse.store(true, Ordering::SeqCst);
    proxy.cut();
    state(&mut la, |s| matches!(s, LinkState::Detached { .. })).await;
    drop(a);
    assert_eq!(*la.borrow(), LinkState::Dead);
    tokio::time::sleep(Duration::from_millis(500)).await;
    proxy.refuse.store(false, Ordering::SeqCst);
    let mut buf = [0u8; 1];
    let err = tokio::time::timeout(WAIT, b.read(&mut buf))
        .await
        .expect("B hears the RST in time")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_frames_are_trimmed_dropped_or_reset_never_delivered_wrong() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let a = tokio::spawn(StreamConn::connect(p.direct(&relay, true, 0)));
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    let resume = b.seal(Kind::Resume, 0, 0, b"");
    b.send(resume).await;
    let mut a = tokio::time::timeout(WAIT, a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Duplicates, exact replays and overlaps: trimmed or dropped.
    let f1 = b.seal(Kind::Data, 0, 0, b"hello ");
    let f2 = b.seal(Kind::Data, 3, 0, b"lo wor");
    let f3 = b.seal(Kind::Data, 9, 0, b"ld!");
    for f in [&f1, &f1, &f2, &f1, &f3, &f2, &f3] {
        b.send(f.clone()).await;
    }
    let mut got = [0u8; 12];
    tokio::time::timeout(WAIT, a.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"hello world!");

    // An injected frame that doesn't decrypt: A drops its relay connection
    // and resumes; nothing reaches the application.
    let mut junk = f1.clone();
    junk[30] ^= 0x40;
    b.send(junk).await;
    b.until_op("stream.detached").await;
    b.until_op("stream.attached").await;
    let resume = b.seal(Kind::Resume, 0, 0, b"");
    b.send(resume).await;
    let r = b.until_kind(Kind::Resume).await;
    assert_eq!(r.ack, 12, "A's RESUME acknowledges what it read");
    b.send(b.seal(Kind::Data, 12, 0, b"ok")).await;
    let mut got = [0u8; 2];
    tokio::time::timeout(WAIT, a.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"ok");

    // Reordered: a frame past the next byte is a gap, which is RST.
    b.send(b.seal(Kind::Data, 20, 0, b"x")).await;
    b.send(b.seal(Kind::Data, 14, 0, b"later")).await;
    let rst = b.until_kind(Kind::Rst).await;
    assert_eq!(rst.kind, Kind::Rst);
    let mut buf = [0u8; 8];
    let err = tokio::time::timeout(WAIT, a.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_that_resets_closes_its_relay_connection_without_a_tcp_reset() {
    // A ends on a gap with an RST while more of B's frames are on the way.
    // Were A to close its socket with them unread (or before more arrive),
    // its TCP stack would reset the connection, and the relay's side can
    // then drop what it has not read yet: A's RST frame too, so B never
    // hears of the reset (CI on Windows; here too, rarely).
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let a = tokio::spawn(StreamConn::connect(p.cfg(
        true,
        0,
        &proxy.relay_url(),
        &proxy.stream_url(),
    )));
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    let resume = b.seal(Kind::Resume, 0, 0, b"");
    b.send(resume).await;
    let mut a = tokio::time::timeout(WAIT, a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    b.send(b.seal(Kind::Data, 1, 0, b"x")).await;
    for _ in 0..32 {
        b.send(b.seal(Kind::Data, 0, 0, &[0u8; 1000])).await;
    }
    b.until_kind(Kind::Rst).await;
    let err = tokio::time::timeout(WAIT, a.read(&mut [0u8; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    // The relay closes first (it has read everything A sent), then A, with
    // a FIN.
    let relay_first = [
        End {
            client: false,
            error: None,
        },
        End {
            client: true,
            error: None,
        },
    ];
    assert_eq!(proxy.ends(2).await, relay_first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_keeps_the_stream_redialling_cannot_lock_the_device_off_the_relay() {
    // Two mailbox auths per device and three stream opens per device toward
    // each peer; the relay's clock stands still, so nothing refills.
    let mut cfg = relay_config();
    cfg.limits.auth_per_hour = 2;
    cfg.limits.stream_opens_per_peer_per_hour = 3;
    let relay = Relay::with_config(cfg).await;
    let p = pair(&relay).await; // one mailbox auth each
    let a = tokio::spawn(StreamConn::connect(p.direct(&relay, true, 0)));
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    // B answers each attach with a frame that doesn't decrypt, so A drops
    // its relay connection and dials again: its second and third opens.
    let mut junk = b.seal(Kind::Data, 0, 0, b"hello ");
    junk[30] ^= 0x40;
    for _ in 0..2 {
        b.send(junk.clone()).await;
        b.until_op("stream.detached").await;
        b.until_op("stream.attached").await;
    }
    // A's own reconnects worked: the link opens and bytes flow.
    let resume = b.seal(Kind::Resume, 0, 0, b"");
    b.send(resume).await;
    let mut a = tokio::time::timeout(WAIT, a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    b.send(b.seal(Kind::Data, 0, 0, b"still here")).await;
    let mut got = [0u8; 10];
    tokio::time::timeout(WAIT, a.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"still here");

    // Those redials used A's budget for streams with B, and only that: one
    // more open toward B waits ...
    let (mut raw, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
    let auth = auth_frame(&p.ka, &hello.nonce, &hello.relay_id, &Options::default());
    raw.send_text(frames::to_text("auth", Some("1"), &auth))
        .await
        .unwrap();
    assert_eq!(raw.recv_json().await.unwrap()["op"], "ok");
    let other = sid(&p.secret, &p.tunnel, 1);
    raw.send_text(
        json!({"op": "stream.open", "rid": "2", "sid": b64u_encode(other), "peer": id_of(&p.kb).as_str()})
            .to_string(),
    )
    .await
    .unwrap();
    let v = tokio::time::timeout(WAIT, raw.recv_json())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v["code"], "relay.rate_limited", "{v}");
    // ... while A's mailbox connection still comes back (its second auth).
    let _a_again = relay.connect(&p.ka, Mode::Push).await;
}

/// When the proxy has accepted its `n`th connection.
async fn accepted_at(proxy: &Proxy, n: usize) -> tokio::time::Instant {
    tokio::time::timeout(TRANSFER_WAIT, async {
        while proxy.accepted() < n {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::Instant::now()
    })
    .await
    .expect("connection in time")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_that_does_not_decrypt_redials_after_the_backoff() {
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let mut cfg = p.direct(&relay, true, 0);
    // Backoff waits are jittered into [w/2, w): at least 1 s here.
    cfg.timing.reconnect_min = Duration::from_secs(2);
    cfg.timing.reconnect_max = Duration::from_secs(2);
    let a = tokio::spawn(StreamConn::connect(cfg));
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    let mut junk = b.seal(Kind::Data, 0, 0, b"hello ");
    junk[30] ^= 0x40;
    let sent = tokio::time::Instant::now();
    b.send(junk).await;
    b.until_op("stream.detached").await;
    b.until_op("stream.attached").await;
    let took = sent.elapsed();
    assert!(took >= Duration::from_secs(1), "A redialled after {took:?}");
    a.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_timeout_reopens_at_once_only_after_a_stable_connection() {
    // A waits alone; the relay times each open out after 1 s.
    let relay = Relay::with_config({
        let mut c = relay_config();
        c.limits.stream_rendezvous_s = 1;
        c
    })
    .await;
    let p = pair(&relay).await;

    // Up for less than stable_for (5 s): the re-open waits for the backoff
    // (jittered into [2 s, 4 s)) after the 1 s rendezvous.
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let mut cfg = p.cfg(true, 0, &proxy.relay_url(), &proxy.stream_url());
    cfg.timing.reconnect_min = Duration::from_secs(4);
    cfg.timing.reconnect_max = Duration::from_secs(4);
    let a = tokio::spawn(StreamConn::connect(cfg));
    let first = accepted_at(&proxy, 1).await;
    let gap = accepted_at(&proxy, 2).await - first;
    assert!(gap >= Duration::from_secs(3), "re-opened after {gap:?}");
    a.abort();

    // Up for stable_for (500 ms): it re-opens at once, well before the
    // backoff (jittered into [30 s, 60 s)) could have run.
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let mut cfg = p.cfg(true, 1, &proxy.relay_url(), &proxy.stream_url());
    cfg.timing.stable_for = Duration::from_millis(500);
    cfg.timing.reconnect_min = Duration::from_secs(60);
    cfg.timing.reconnect_max = Duration::from_secs(60);
    let a = tokio::spawn(StreamConn::connect(cfg));
    let first = accepted_at(&proxy, 1).await;
    let gap = accepted_at(&proxy, 2).await - first;
    assert!(gap < Duration::from_secs(30), "re-opened after {gap:?}");
    a.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_for_the_previous_attach_crossing_a_reconnect_is_not_reset() {
    // The stress-run race (#22): A's relay connection drops and A redials
    // before B has read stream.detached and stream.attached. B's RESUME for
    // the earlier attach, and B's frames after it, then reach A's new
    // connection ahead of B's RESUME for this attach. A opens on the first
    // and must take the second as an ACK, not RST; every byte arrives once.
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let proxy = Proxy::start(relay.running.local_addr()).await;
    let a = tokio::spawn(StreamConn::connect(p.cfg(
        true,
        0,
        &proxy.relay_url(),
        &proxy.stream_url(),
    )));
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    let resume = b.seal(Kind::Resume, 0, 0, b"");
    b.send(resume).await;
    let mut a = tokio::time::timeout(WAIT, a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut la = a.link_state();
    b.send(b.seal(Kind::Data, 0, 0, b"hello")).await;
    let mut got = [0u8; 5];
    tokio::time::timeout(WAIT, a.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"hello");

    proxy.cut();
    b.until_op("stream.detached").await;
    b.until_op("stream.attached").await;
    // As if B sent these before it read the notices: its RESUME for the
    // earlier attach, a retransmission and new bytes after it ...
    for f in [
        b.seal(Kind::Resume, 0, 0, b""),
        b.seal(Kind::Data, 0, 0, b"hello"),
        b.seal(Kind::Data, 5, 0, b" wor"),
    ] {
        b.send(f).await;
    }
    // ... then its RESUME for this attach and its retransmission from A's
    // RESUME ack.
    let r = b.until_kind(Kind::Resume).await;
    assert_eq!(r.ack, 5, "A's RESUME acknowledges what it read");
    for f in [
        b.seal(Kind::Resume, 0, 0, b""),
        b.seal(Kind::Data, 5, 0, b" world"),
        b.seal(Kind::Data, 11, 0, b"!"),
    ] {
        b.send(f).await;
    }
    let mut got = [0u8; 7];
    tokio::time::timeout(WAIT, a.read_exact(&mut got))
        .await
        .expect("bytes after the reconnect in time")
        .expect("no RST");
    assert_eq!(&got, b" world!");
    // And A's bytes still reach B.
    a.write_all(b"back").await.unwrap();
    let f = b.until_kind(Kind::Data).await;
    assert_eq!((f.offset, f.payload.as_slice()), (0, &b"back"[..]));
    assert_eq!(*la.borrow_and_update(), LinkState::Attached);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_stall_an_end_sends_one_resume_for_several_waiting_attaches() {
    // mode3.md § 3.3 (SHOULD, an efficiency measure): an end whose socket
    // holds several detached/attached rounds answers only the last. A is
    // paused while B reconnects twice; on release A's socket holds both
    // rounds, and B's newest connection gets one RESUME from A.
    let relay = Relay::with_config(relay_config()).await;
    let p = pair(&relay).await;
    let pa = Proxy::start(relay.running.local_addr()).await;
    let mut cfg = p.cfg(true, 0, &pa.relay_url(), &pa.stream_url());
    cfg.timing.machine = Params {
        dead_after: Duration::from_secs(60),
        ..Params::default()
    };
    let a = tokio::spawn(StreamConn::connect(cfg));
    let mut b = RawPeer::open(&relay, &p, 0).await;
    b.until_op("stream.attached").await;
    b.send(b.seal(Kind::Resume, 0, 0, b"")).await;
    let mut a = tokio::time::timeout(WAIT, a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // A's link opens on B's RESUME, which can come before A's own RESUME
    // has left A's side of the proxy. Paused there, that RESUME would reach
    // the relay only on release and be forwarded to B's newest connection,
    // a second RESUME this test would count. So B sees it before the pause.
    b.until_kind(Kind::Resume).await;

    pa.pause_reading();
    for _ in 0..2 {
        // A newer connection for the same (device, sid) replaces B's last.
        let mut newer = RawPeer::open(&relay, &p, 0).await;
        newer.until_op("stream.attached").await;
        newer.send(newer.seal(Kind::Resume, 0, 0, b"")).await;
        b = newer;
    }
    // Wake A only once the proxy holds both rounds' notices towards it:
    // batching applies to rounds already waiting, so with only one there A
    // rightly answers each round on its own.
    tokio::time::timeout(TRANSFER_WAIT, async {
        while pa.held_attaches() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both rounds queued towards A");
    pa.release();
    a.write_all(b"x").await.unwrap();
    let mut resumes = 0;
    let count = |f: &[u8], n: &mut usize| {
        let kind = b.opener.open(f).unwrap().kind;
        if kind == Kind::Resume {
            *n += 1;
        }
        kind
    };
    // Until A's bytes arrive after a RESUME (DATA before A's RESUME is
    // stale: A sent it before it read the notices, and B would drop it) ...
    tokio::time::timeout(WAIT, async {
        loop {
            if let RawFrame::Binary(f) = b.conn.recv_frame().await.unwrap()
                && count(&f, &mut resumes) == Kind::Data
                && resumes > 0
            {
                return;
            }
        }
    })
    .await
    .expect("A's bytes arrive in time");
    // ... and a while longer: an end that answered each attach would send
    // its second RESUME after the DATA it sent on opening.
    let _ = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if let RawFrame::Binary(f) = b.conn.recv_frame().await.unwrap() {
                count(&f, &mut resumes);
            }
        }
    })
    .await;
    assert_eq!(resumes, 1, "one RESUME for the last attach");
}
