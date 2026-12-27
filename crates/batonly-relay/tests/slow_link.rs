//! #181: a request limit must cut off a dead connection, not a slow one.
//!
//! Through a proxy that passes 40 KiB/s each way, the answer to a request
//! queued behind ~160 KiB of deliveries takes about four seconds. A plain
//! one-second timeout around the request gives up every time, and since
//! the backlog comes first again on every connection, a client that
//! reconnects and retries never gets through. `client::within` with the
//! same one-second limit lets it finish, because bytes keep arriving, and
//! still gives up on a connection that stops moving altogether.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use batonly_relay_client::client::{self, Client, ClientError, Event};
use batonly_relay_client::frames::Mode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

/// Bytes per step and the pause after each: 40 KiB/s each way.
const CHUNK: usize = 1024;
const PAUSE: Duration = Duration::from_millis(25);
const LIMIT: Duration = Duration::from_secs(1);

/// A TCP proxy to `upstream` that passes at most [`CHUNK`] bytes per
/// [`PAUSE`] each way, with small socket buffers so it holds little. While
/// `frozen` is set it passes nothing (and keeps the sockets open).
fn slow_proxy(upstream: std::net::SocketAddr, frozen: Arc<AtomicBool>) -> std::net::SocketAddr {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(8 * 1024).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = TcpStream::connect(upstream).await else {
                continue;
            };
            let (dr, dw) = down.into_split();
            let (ur, uw) = up.into_split();
            let pairs: [(
                Box<dyn AsyncRead + Unpin + Send>,
                Box<dyn AsyncWrite + Unpin + Send>,
            ); 2] = [(Box::new(dr), Box::new(uw)), (Box::new(ur), Box::new(dw))];
            for (mut r, mut w) in pairs {
                let frozen = Arc::clone(&frozen);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; CHUNK];
                    loop {
                        while frozen.load(Ordering::SeqCst) {
                            tokio::time::sleep(PAUSE).await;
                        }
                        let n = match r.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        // Bytes read once the link froze (including by a
                        // read already waiting at that moment) must not slip
                        // through: hold them until the link moves again.
                        while frozen.load(Ordering::SeqCst) {
                            tokio::time::sleep(PAUSE).await;
                        }
                        if w.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(PAUSE).await;
                    }
                });
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names)] // the two devices and the client
async fn a_slow_answer_that_keeps_moving_is_not_cut_off_but_a_frozen_one_is() {
    let relay = common::Relay::start().await;
    let (a, b) = (common::key("slow-a"), common::key("slow-b"));
    let (a_id, b_id) = (common::id_of(&a), common::id_of(&b));
    // B allows A; A queues two ~80 KiB envelopes for B, over a fast link.
    let mut bc = relay.connect(&b, Mode::Pull).await;
    bc.peers_allow(&a_id).await.unwrap();
    bc.close().await;
    let mut ac = relay.connect(&a, Mode::Pull).await;
    for _ in 0..2 {
        let env = common::envelope_with(&a, &b_id, &common::uuid7(), relay.now(), 3600, 60_000);
        ac.push(&env, None).await.unwrap();
    }
    ac.close().await;

    // B comes back over a slow link. In push mode the relay sends the
    // backlog first, so the answer to B's first request waits behind
    // ~160 KiB arriving at 40 KiB/s: about four seconds.
    let frozen = Arc::new(AtomicBool::new(false));
    let proxy = slow_proxy(relay.running.local_addr(), Arc::clone(&frozen));
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let opts = client::Options {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };

    // A plain time limit on the whole request: cut off every time, and
    // the backlog is sent again on the next connection.
    let (mut c, _) = Client::connect(&url, &b, &opts).await.unwrap();
    assert!(
        tokio::time::timeout(LIMIT, c.peers_list()).await.is_err(),
        "answered within {LIMIT:?}: the link is not slow enough to test this"
    );
    drop(c);

    // A limit on progress: the answer arrives, and the backlog with it.
    let (mut c, _) = Client::connect(&url, &b, &opts).await.unwrap();
    let t = Instant::now();
    let r = client::within(&mut c, LIMIT, async |c| c.peers_list().await).await;
    assert_eq!(r.unwrap(), vec![a_id.as_str().to_owned()]);
    assert!(t.elapsed() > LIMIT * 2, "{:?}", t.elapsed());
    for _ in 0..2 {
        assert!(matches!(c.next_event().await.unwrap(), Event::Deliver(_)));
    }

    // A connection that stops moving is given up after the limit.
    frozen.store(true, Ordering::SeqCst);
    let t = Instant::now();
    let r = client::within(&mut c, LIMIT, async |c| c.peers_list().await).await;
    assert!(matches!(r, Err(ClientError::Timeout(_))), "{r:?}");
    // About two limits (the first may see the last bytes move); loaded CI
    // runners get room.
    assert!(t.elapsed() < LIMIT * 10, "{:?}", t.elapsed());
}

/// A TCP proxy to `upstream` (plain `ws://`). Once `muted` is set, nothing
/// from the relay reaches the client any more, but every 50 ms the proxy
/// sends the client an unsolicited WebSocket pong: a relay that never
/// answers yet keeps the connection moving.
fn muting_proxy(upstream: std::net::SocketAddr, muted: Arc<AtomicBool>) -> std::net::SocketAddr {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((down, _)) = listener.accept().await else {
                return;
            };
            let Ok(up) = TcpStream::connect(upstream).await else {
                continue;
            };
            let (mut dr, mut dw) = down.into_split();
            let (mut ur, mut uw) = up.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut dr, &mut uw).await;
            });
            let muted = Arc::clone(&muted);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut tick = tokio::time::interval(Duration::from_millis(50));
                loop {
                    tokio::select! {
                        r = ur.read(&mut buf) => {
                            let n = match r {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            if !muted.load(Ordering::SeqCst)
                                && dw.write_all(&buf[..n]).await.is_err()
                            {
                                return;
                            }
                        }
                        _ = tick.tick() => {
                            // An unmasked server pong with no payload.
                            if muted.load(Ordering::SeqCst)
                                && dw.write_all(&[0x8A, 0x00]).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// A relay that never answers but keeps sending frames: progress never
/// stops, so only the absolute cap ([`client::WITHIN_CAP`] times the
/// limit) ends the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_never_answers_but_keeps_talking_hits_the_cap() {
    let relay = common::Relay::start().await;
    let muted = Arc::new(AtomicBool::new(false));
    let proxy = muting_proxy(relay.running.local_addr(), Arc::clone(&muted));
    let url = format!("ws://127.0.0.1:{}/v1/ws", proxy.port());
    let opts = client::Options {
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let (mut c, _) = Client::connect(&url, &common::key("muted"), &opts)
        .await
        .unwrap();
    muted.store(true, Ordering::SeqCst);
    let limit = Duration::from_millis(200);
    let cap = limit * client::WITHIN_CAP;
    let t = Instant::now();
    let r = client::within(&mut c, limit, async |c| c.peers_list().await).await;
    let took = t.elapsed();
    assert!(
        matches!(r, Err(ClientError::Timeout(d)) if d == cap),
        "{r:?}"
    );
    // Not given up for lack of progress (the pongs), but at the cap.
    assert!(took >= cap, "{took:?}");
    assert!(took < cap * 3, "{took:?}");
    assert!(c.traffic().frames_in > 20, "{:?}", c.traffic());
}
