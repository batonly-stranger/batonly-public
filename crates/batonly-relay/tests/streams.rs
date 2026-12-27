//! Mode 3 streams on `/v1/stream` (mode3.md § 3, relay.md § Streams, #22):
//! rendezvous, forwarding, detach and hold, replacement, revocation and the
//! stream limits.

mod common;

use std::time::{Duration, Instant};

use batonly_core::types::{DeviceId, b64u_encode};
use batonly_relay::config::Config;
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{ClientError, RawConn, RawFrame, auth_frame, connect_raw};
use batonly_relay_client::clock::ManualClock;
use batonly_relay_client::frames::{self, Mode};
use common::{Relay, id_of, key, test_config, until};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WAIT: Duration = Duration::from_secs(10);

fn sid(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Authenticate on `/v1/stream` and send `stream.open`.
async fn open(relay: &Relay, k: &SigningKey, sid: [u8; 32], peer: &DeviceId) -> RawConn {
    let (mut c, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
    let auth = auth_frame(k, &hello.nonce, &hello.relay_id, &relay.opts(Mode::Push));
    c.send_text(frames::to_text("auth", Some("1"), &auth))
        .await
        .unwrap();
    let ok = c.recv_json().await.unwrap();
    assert_eq!(ok["op"], "ok", "{ok}");
    c.send_text(
        json!({"op": "stream.open", "rid": "2", "sid": b64u_encode(sid), "peer": peer.as_str()})
            .to_string(),
    )
    .await
    .unwrap();
    c
}

async fn next(c: &mut RawConn) -> Result<RawFrame, ClientError> {
    tokio::time::timeout(WAIT, c.recv_frame())
        .await
        .expect("a frame in time")
}

async fn expect_op(c: &mut RawConn, op: &str) {
    match next(c).await {
        Ok(RawFrame::Json(v)) => assert_eq!(v["op"], op, "{v}"),
        other => panic!("expected {op}, got {other:?}"),
    }
}

async fn expect_binary(c: &mut RawConn, want: &[u8]) {
    match next(c).await {
        Ok(RawFrame::Binary(b)) => assert!(b == want, "frame differs"),
        other => panic!("expected a binary frame, got {other:?}"),
    }
}

/// The relay's last text frame, then its close code.
async fn err_then_close(c: &mut RawConn) -> (Value, Option<u16>) {
    let v = match next(c).await {
        Ok(RawFrame::Json(v)) => v,
        other => panic!("expected err, got {other:?}"),
    };
    let code = tokio::time::timeout(WAIT, c.closed()).await.unwrap();
    (v, code)
}

async fn closed(c: &mut RawConn) -> Option<u16> {
    tokio::time::timeout(WAIT, c.closed())
        .await
        .expect("closed in time")
}

/// Two devices that allow each other, with their mailbox connections.
async fn paired(
    relay: &Relay,
) -> (
    SigningKey,
    SigningKey,
    batonly_relay_client::client::Client,
    batonly_relay_client::client::Client,
) {
    let (ka, kb) = (key("stream a"), key("stream b"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, Mode::Push).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    (ka, kb, a, b)
}

async fn attached(relay: &Relay, ka: &SigningKey, kb: &SigningKey, s: u8) -> (RawConn, RawConn) {
    let mut sa = open(relay, ka, sid(s), &id_of(kb)).await;
    let mut sb = open(relay, kb, sid(s), &id_of(ka)).await;
    expect_op(&mut sa, "stream.attached").await;
    expect_op(&mut sb, "stream.attached").await;
    (sa, sb)
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from(i % 251).unwrap() ^ seed)
        .collect()
}

fn config(f: impl FnOnce(&mut Config)) -> Config {
    let mut c = test_config();
    f(&mut c);
    c
}

/// A connection reset or abort, as Windows reports a socket closed with
/// unread data (os errors 10053 and 10054).
fn is_reset(e: &impl std::fmt::Display) -> bool {
    let t = e.to_string();
    t.contains("os error 10054")
        || t.contains("os error 10053")
        || t.contains("forcibly closed")
        || t.contains("without closing handshake")
}

#[tokio::test]
async fn hello_advertises_the_stream_feature_and_url() {
    let relay = Relay::start().await;
    for url in [relay.url(), relay.running.stream_url()] {
        let (_c, hello) = connect_raw(&url).await.unwrap();
        assert_eq!(hello.features, vec!["stream".to_owned()]);
        assert_eq!(
            hello.stream_url.as_deref(),
            Some(relay.running.stream_url().as_str())
        );
        assert_eq!(hello.limits.stream_max_open, 8);
        assert_eq!(hello.limits.stream_frame_max, 65_600);
    }
    // Off: no feature, no URL, no endpoint.
    let relay = Relay::with_config(config(|c| c.stream.enabled = false)).await;
    let (_c, hello) = connect_raw(&relay.url()).await.unwrap();
    assert!(hello.features.is_empty() && hello.stream_url.is_none());
    assert!(connect_raw(&relay.running.stream_url()).await.is_err());
    let mut s = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(
        b"GET /v1/stream HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Protocol: batonly.relay.v1\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = vec![0u8; 12];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 404", "no stream endpoint when off");
    // Configured elsewhere.
    let relay = Relay::with_config(config(|c| {
        c.stream.url = Some("ws://127.0.0.1:1/v1/stream".into());
    }))
    .await;
    let (_c, hello) = connect_raw(&relay.url()).await.unwrap();
    assert_eq!(
        hello.stream_url.as_deref(),
        Some("ws://127.0.0.1:1/v1/stream")
    );
}

#[tokio::test]
async fn two_devices_pair_and_frames_round_trip_byte_exact() {
    let relay = Relay::start().await;
    let (ka, kb, mut a, mut b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    assert_eq!(relay.running.stream_counts(), (0, 2));
    for (n, seed) in [(1, 1), (65_536 + 57, 2), (300, 3)] {
        let f = bytes(n, seed);
        sa.send_binary(f.clone()).await.unwrap();
        expect_binary(&mut sb, &f).await;
        let g = bytes(n, seed ^ 0x55);
        sb.send_binary(g.clone()).await.unwrap();
        expect_binary(&mut sa, &g).await;
    }
    // The empty frame is a frame too.
    sb.send_binary(Vec::new()).await.unwrap();
    expect_binary(&mut sa, &[]).await;
    // 4009 does not apply: both mailbox connections are still live, and a
    // second stream of the same device (another sid) is fine.
    a.peers_list().await.unwrap();
    b.peers_list().await.unwrap();
    let (mut sa2, mut sb2) = attached(&relay, &ka, &kb, 2).await;
    sa2.send_binary(vec![7; 10]).await.unwrap();
    expect_binary(&mut sb2, &[7; 10]).await;
    // A new mailbox connection replaces the old one, not the streams.
    let mut a2 = relay.connect(&ka, Mode::Push).await;
    assert_eq!(a.closed().await, Some(4009));
    a2.peers_list().await.unwrap();
    sa.send_binary(vec![1, 2, 3]).await.unwrap();
    expect_binary(&mut sb, &[1, 2, 3]).await;
}

#[tokio::test]
async fn unknown_not_allowed_and_revoked_by_purge_all_time_out_at_the_deadline() {
    const RENDEZVOUS: Duration = Duration::from_secs(2);
    let relay = Relay::with_config(config(|c| c.limits.stream_rendezvous_s = 2)).await;
    // a allows b, b does not allow a.
    let (ka, kb) = (key("one way a"), key("one way b"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let _b = relay.connect(&kb, Mode::Push).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    // c names a device that never connected.
    let unknown = id_of(&key("nobody"));
    let kc = key("lonely");
    let _c = relay.connect(&kc, Mode::Push).await;
    // d allows e, which never allowed d; e then removes d and purges itself.
    let (kd, ke) = (key("never allowed d"), key("purging e"));
    let mut d = relay.connect(&kd, Mode::Push).await;
    let e = relay.connect(&ke, Mode::Push).await;
    d.peers_allow(&id_of(&ke)).await.unwrap();

    let opens = [
        (open(&relay, &ka, sid(1), &id_of(&kb)).await, Instant::now()),
        (open(&relay, &kb, sid(1), &id_of(&ka)).await, Instant::now()),
        (open(&relay, &kc, sid(1), &unknown).await, Instant::now()),
        (open(&relay, &kd, sid(1), &id_of(&ke)).await, Instant::now()),
    ];
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut e = e;
    e.peers_remove(&id_of(&kd)).await.unwrap();
    e.purge().await.unwrap();
    // Every case answers alike, each at its own rendezvous deadline.
    let answers = futures_util::future::join_all(opens.into_iter().map(|(mut c, at)| async move {
        let r = err_then_close(&mut c).await;
        (r, at.elapsed())
    }))
    .await;
    for (i, ((v, code), took)) in answers.iter().enumerate() {
        assert_eq!(
            v,
            &json!({"op": "err", "rid": "2", "code": "relay.stream_timeout", "message": "no peer attached"}),
            "case {i}"
        );
        assert_eq!(*code, Some(1000), "case {i}");
        assert!(
            *took >= Duration::from_millis(1900)
                && *took <= RENDEZVOUS + Duration::from_millis(1000),
            "case {i} answered after {took:?}"
        );
    }
    assert_eq!(relay.running.stream_counts(), (0, 0));
}

#[tokio::test]
async fn a_newer_connection_for_the_same_device_and_sid_replaces_the_older() {
    let relay = Relay::start().await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    let mut sa2 = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    assert_eq!(closed(&mut sa).await, Some(4009));
    expect_op(&mut sb, "stream.detached").await;
    expect_op(&mut sb, "stream.attached").await;
    expect_op(&mut sa2, "stream.attached").await;
    sb.send_binary(vec![9; 100]).await.unwrap();
    expect_binary(&mut sa2, &[9; 100]).await;
    sa2.send_binary(vec![8; 100]).await.unwrap();
    expect_binary(&mut sb, &[8; 100]).await;
    assert_eq!(relay.running.stream_counts(), (0, 2));
}

#[tokio::test]
async fn a_detached_end_is_held_and_resumes_when_the_peer_returns() {
    let relay = Relay::with_config(config(|c| c.limits.stream_hold_s = 2)).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    drop(sa);
    expect_op(&mut sb, "stream.detached").await;
    // Frames sent while detached go nowhere and do not close the end.
    sb.send_binary(vec![1; 10]).await.unwrap();
    let mut sa = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    expect_op(&mut sa, "stream.attached").await;
    expect_op(&mut sb, "stream.attached").await;
    sa.send_binary(vec![2; 10]).await.unwrap();
    expect_binary(&mut sb, &[2; 10]).await;
    sb.send_binary(vec![3; 10]).await.unwrap();
    expect_binary(&mut sa, &[3; 10]).await;
    // Past the hold, the end is closed and must open again.
    drop(sa);
    expect_op(&mut sb, "stream.detached").await;
    let started = Instant::now();
    let (v, code) = err_then_close(&mut sb).await;
    assert_eq!(v["code"], "relay.stream_timeout");
    assert_eq!(code, Some(1000));
    assert!(started.elapsed() >= Duration::from_millis(1500));
}

#[tokio::test]
async fn removing_a_peer_closes_their_streams_at_once() {
    let relay = Relay::start().await;
    let (ka, kb, mut a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    // A third device's stream with a is not touched.
    let kc = key("stream c");
    let mut c = relay.connect(&kc, Mode::Push).await;
    c.peers_allow(&id_of(&ka)).await.unwrap();
    a.peers_allow(&id_of(&kc)).await.unwrap();
    let (mut sa3, mut sc) = attached(&relay, &ka, &kc, 3).await;
    a.peers_remove(&id_of(&kb)).await.unwrap();
    assert_eq!(closed(&mut sa).await, Some(1000));
    assert_eq!(closed(&mut sb).await, Some(1000));
    sc.send_binary(vec![5]).await.unwrap();
    expect_binary(&mut sa3, &[5]).await;
    // Re-opening now times out like any refused pairing.
    // Purging c closes its stream with a.
    c.purge().await.unwrap();
    assert_eq!(closed(&mut sa3).await, Some(1000));
    assert_eq!(closed(&mut sc).await, Some(1000));
}

#[tokio::test]
async fn a_revoked_pair_does_not_pair_again() {
    let relay = Relay::with_config(config(|c| c.limits.stream_rendezvous_s = 1)).await;
    let (ka, kb, _a, mut b) = paired(&relay).await;
    b.peers_remove(&id_of(&ka)).await.unwrap();
    let mut sa = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    let mut sb = open(&relay, &kb, sid(1), &id_of(&ka)).await;
    assert_eq!(
        err_then_close(&mut sa).await.0["code"],
        "relay.stream_timeout"
    );
    assert_eq!(
        err_then_close(&mut sb).await.0["code"],
        "relay.stream_timeout"
    );
}

#[tokio::test]
async fn each_device_has_at_most_stream_max_open_streams() {
    let relay = Relay::with_config(config(|c| c.limits.stream_max_open = 2)).await;
    let (ka, kb) = (key("many a"), key("many b"));
    let _a = relay.connect(&ka, Mode::Push).await;
    let _b = relay.connect(&kb, Mode::Push).await;
    let peer = id_of(&kb);
    let _s1 = open(&relay, &ka, sid(1), &peer).await;
    let mut s2 = open(&relay, &ka, sid(2), &peer).await;
    let mut s3 = open(&relay, &ka, sid(3), &peer).await;
    let (v, code) = err_then_close(&mut s3).await;
    assert_eq!(v["code"], "relay.rate_limited");
    assert_eq!(v["rid"], "2");
    assert_eq!(code, Some(1000));
    // Replacing one of the two is not one more.
    let _s2b = open(&relay, &ka, sid(2), &peer).await;
    assert_eq!(closed(&mut s2).await, Some(4009));
    // Another device has its own count.
    let _other = open(&relay, &kb, sid(3), &id_of(&ka)).await;
    until("the third stream is counted", || {
        relay.running.stream_counts() == (3, 0)
    })
    .await;
    assert_eq!(relay.running.stream_counts(), (3, 0));
}

#[tokio::test]
async fn stream_opens_are_counted_per_peer_and_never_use_the_auth_budget() {
    // Two mailbox auths per device, three stream opens per device toward
    // each peer. The relay's clock stands still, so nothing refills.
    let relay = Relay::with_config(config(|c| {
        c.limits.auth_per_hour = 2;
        c.limits.stream_opens_per_peer_per_hour = 3;
    }))
    .await;
    // One mailbox auth each.
    let (ka, kb, mut a, _b) = paired(&relay).await;
    let kc = key("stream c");
    let mut c = relay.connect(&kc, Mode::Push).await;
    a.peers_allow(&id_of(&kc)).await.unwrap();
    c.peers_allow(&id_of(&ka)).await.unwrap();
    let (to_a, to_b) = (id_of(&ka), id_of(&kb));

    // B's own opens (each replacing the last) use B's budget toward A.
    let mut sb = open(&relay, &kb, sid(1), &to_a).await;
    for _ in 0..2 {
        let newer = open(&relay, &kb, sid(1), &to_a).await;
        assert_eq!(closed(&mut sb).await, Some(4009));
        sb = newer;
    }
    let mut over = open(&relay, &kb, sid(1), &to_a).await;
    let (v, code) = err_then_close(&mut over).await;
    assert_eq!(v["code"], "relay.rate_limited", "{v}");
    assert_eq!(code, Some(4008));

    // None of that touched A's: A attaches, and B makes it reconnect twice
    // more (each newer connection replaces the last).
    let mut sa = open(&relay, &ka, sid(1), &to_b).await;
    expect_op(&mut sa, "stream.attached").await;
    expect_op(&mut sb, "stream.attached").await;
    for _ in 0..2 {
        let mut newer = open(&relay, &ka, sid(1), &to_b).await;
        assert_eq!(closed(&mut sa).await, Some(4009));
        expect_op(&mut newer, "stream.attached").await;
        expect_op(&mut sb, "stream.detached").await;
        expect_op(&mut sb, "stream.attached").await;
        sa = newer;
    }
    // A's budget toward B is used up: the next open waits.
    let mut over = open(&relay, &ka, sid(1), &to_b).await;
    let (v, code) = err_then_close(&mut over).await;
    assert_eq!(v["code"], "relay.rate_limited", "{v}");
    assert_eq!(code, Some(4008));
    let wait = v["retry_after_ms"].as_i64().expect("retry_after_ms");
    assert!(wait > 0, "{v}");

    // A's mailbox connection can still come back (its second auth) ...
    let _a_again = relay.connect(&ka, Mode::Push).await;
    // ... and its streams with another peer are not affected.
    let (_ac, _ca) = attached(&relay, &ka, &kc, 2).await;

    // An open off A's allowlist and refused opens use A's one bucket for
    // everything else, not the ones for its peers ...
    let stranger = id_of(&key("not a peer"));
    let _off_list = open(&relay, &ka, sid(4), &stranger).await;
    for _ in 0..2 {
        let mut bad = open(&relay, &ka, sid(3), &to_a).await;
        let (v, code) = err_then_close(&mut bad).await;
        assert_eq!(v["code"], "relay.bad_request", "{v}");
        assert_eq!(code, Some(4000));
    }
    // ... and with that one empty, A's stream connections are refused at
    // `auth`: only A's own opens drain it.
    let (mut c, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
    let auth = auth_frame(&ka, &hello.nonce, &hello.relay_id, &relay.opts(Mode::Push));
    c.send_text(frames::to_text("auth", Some("1"), &auth))
        .await
        .unwrap();
    let (v, code) = err_then_close(&mut c).await;
    assert_eq!(v["code"], "relay.rate_limited", "{v}");
    assert_eq!(v["rid"], "1", "{v}");
    assert!(v["retry_after_ms"].as_i64().is_some_and(|w| w > 0), "{v}");
    assert_eq!(code, Some(4008));
    // B's are not affected.
    let _b_more = open(&relay, &kb, sid(6), &id_of(&kc)).await;

    // Once the bucket has refilled, A reconnects to B again.
    relay.clock.advance_ms(wait);
    let mut sa2 = open(&relay, &ka, sid(1), &to_b).await;
    expect_op(&mut sa2, "stream.attached").await;
    assert_eq!(closed(&mut sa).await, Some(4009));
}

#[tokio::test]
async fn oversized_and_text_frames_close_the_stream() {
    let relay = Relay::with_config(config(|c| c.limits.stream_frame_max = 2048)).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    sa.send_binary(vec![0; 2048]).await.unwrap();
    expect_binary(&mut sb, &[0; 2048]).await;
    sa.send_binary(vec![0; 2049]).await.unwrap();
    assert_eq!(closed(&mut sa).await, Some(1009));
    expect_op(&mut sb, "stream.detached").await;
    // Far above the WebSocket's own limit: the same close.
    let mut sa = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    expect_op(&mut sa, "stream.attached").await;
    expect_op(&mut sb, "stream.attached").await;
    sa.send_binary(vec![0; 5 * 2048]).await.unwrap();
    assert_eq!(closed(&mut sa).await, Some(1009));
    expect_op(&mut sb, "stream.detached").await;
    let mut sa = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    expect_op(&mut sa, "stream.attached").await;
    expect_op(&mut sb, "stream.attached").await;
    sb.send_text(r#"{"op":"ping","rid":"3"}"#.to_owned())
        .await
        .unwrap();
    assert_eq!(closed(&mut sb).await, Some(4000));
}

#[tokio::test]
async fn bad_opens_are_refused() {
    let relay = Relay::start().await;
    let k = key("bad open");
    let _mailbox = relay.connect(&k, Mode::Push).await;
    for (frame, close) in [
        (
            json!({"op": "stream.open", "rid": "2", "sid": "short", "peer": id_of(&key("x")).as_str()}),
            4000,
        ),
        (
            json!({"op": "stream.open", "rid": "2", "sid": b64u_encode([1u8; 32]), "peer": "nope"}),
            4000,
        ),
        (
            json!({"op": "stream.open", "rid": "2", "sid": b64u_encode([1u8; 32]), "peer": id_of(&k).as_str()}),
            4000,
        ),
        (json!({"op": "peers.list", "rid": "2"}), 4000),
    ] {
        let (mut c, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
        let auth = auth_frame(&k, &hello.nonce, &hello.relay_id, &relay.opts(Mode::Push));
        c.send_text(frames::to_text("auth", Some("1"), &auth))
            .await
            .unwrap();
        assert_eq!(c.recv_json().await.unwrap()["op"], "ok");
        c.send_text(frame.to_string()).await.unwrap();
        let (v, code) = err_then_close(&mut c).await;
        assert_eq!(v["code"], "relay.bad_request", "{frame}");
        assert_eq!(code, Some(close), "{frame}");
    }
    // A bad signature fails auth as on /v1/ws.
    let (mut c, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
    let mut auth = auth_frame(&k, &hello.nonce, "elsewhere", &relay.opts(Mode::Push));
    auth.window = 0; // ignored on a stream
    c.send_text(frames::to_text("auth", Some("1"), &auth))
        .await
        .unwrap();
    let (v, code) = err_then_close(&mut c).await;
    assert_eq!(v["code"], "relay.auth_failed");
    assert_eq!(code, Some(4001));
    // A device without a mailbox (never on /v1/ws, or purged) cannot open
    // streams, so fresh keys cannot get past the per-IP new-device limit.
    let (mut c, hello) = connect_raw(&relay.running.stream_url()).await.unwrap();
    let auth = auth_frame(
        &key("never seen"),
        &hello.nonce,
        &hello.relay_id,
        &relay.opts(Mode::Push),
    );
    c.send_text(frames::to_text("auth", Some("1"), &auth))
        .await
        .unwrap();
    let (v, code) = err_then_close(&mut c).await;
    assert_eq!(v["code"], "relay.auth_failed");
    assert_eq!(code, Some(4001));
}

#[tokio::test]
async fn a_throttled_stream_is_not_idle() {
    // Over the pair budget for longer than stream_idle_s: still open.
    let clock = ManualClock::at_system_time();
    let cfg = config(|c| {
        c.limits.stream_frame_max = 1024;
        c.limits.stream_pair_bytes_per_hour = 1024;
        c.limits.stream_idle_s = 1;
        c.limits.stream_hold_s = 1;
    });
    let relay = Relay::with_clock(cfg, Arc::new(MemoryMailbox::new()), clock.clone()).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    sa.send_binary(vec![1; 1024]).await.unwrap();
    expect_binary(&mut sb, &[1; 1024]).await;
    sa.send_binary(vec![2; 1024]).await.unwrap();
    // sb sees nothing for longer than stream_idle_s, but sa holds a frame:
    // the stream is throttled, not idle, and stays open.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    clock.advance_ms(3_600_000);
    expect_binary(&mut sb, &[2; 1024]).await;
}

#[tokio::test]
async fn an_idle_stream_is_closed() {
    let relay = Relay::with_config(config(|c| {
        c.limits.stream_idle_s = 1;
        c.limits.stream_hold_s = 1;
    }))
    .await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    let started = Instant::now();
    let first = tokio::select! {
        c = closed(&mut sa) => c,
        c = closed(&mut sb) => c,
    };
    assert_eq!(first, Some(1000));
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[tokio::test]
async fn over_the_byte_limits_the_relay_stops_reading_but_never_closes() {
    // A stopped clock: the stream's rate bucket never refills until moved.
    let clock = ManualClock::at_system_time();
    let cfg = config(|c| {
        c.limits.stream_frame_max = 1024;
        c.limits.stream_rate = 4096;
    });
    let relay = Relay::with_clock(cfg, Arc::new(MemoryMailbox::new()), clock.clone()).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    for i in 0..4 {
        sa.send_binary(vec![i; 1024]).await.unwrap();
        expect_binary(&mut sb, &[i; 1024]).await;
    }
    sa.send_binary(vec![9; 1024]).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), sb.recv_frame())
            .await
            .is_err(),
        "held back"
    );
    // The bucket is shared by both directions; once it refills both flow.
    clock.advance_ms(1000);
    expect_binary(&mut sb, &[9; 1024]).await;
    sb.send_binary(vec![4; 100]).await.unwrap();
    expect_binary(&mut sa, &[4; 100]).await;
    // Hourly device and pair limits work the same way.
    let clock = ManualClock::at_system_time();
    let cfg = config(|c| {
        c.limits.stream_frame_max = 1024;
        c.limits.stream_pair_bytes_per_hour = 2048;
    });
    let relay = Relay::with_clock(cfg, Arc::new(MemoryMailbox::new()), clock.clone()).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    sa.send_binary(vec![1; 1024]).await.unwrap();
    sb.send_binary(vec![2; 1024]).await.unwrap();
    expect_binary(&mut sb, &[1; 1024]).await;
    expect_binary(&mut sa, &[2; 1024]).await;
    sa.send_binary(vec![3; 1024]).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), sb.recv_frame())
            .await
            .is_err(),
        "pair budget used up"
    );
    clock.advance_ms(3_600_000 / 2);
    expect_binary(&mut sb, &[3; 1024]).await;
}

#[tokio::test]
async fn stream_connections_show_in_metrics() {
    let mut cfg = test_config();
    cfg.metrics.listen = Some("127.0.0.1:0".parse().unwrap());
    let relay = Relay::with_config(cfg).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    sa.send_binary(vec![1; 1000]).await.unwrap();
    expect_binary(&mut sb, &[1; 1000]).await;
    let addr = relay.running.metrics_addr().unwrap();
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    s.read_to_string(&mut body).await.unwrap();
    for line in [
        "batonly_relay_connections{state=\"authed\"} 2",
        "batonly_relay_connections{state=\"stream\"} 2",
        "batonly_relay_connections{state=\"preauth\"} 0",
        "batonly_relay_streams{state=\"attached\"} 2",
        "batonly_relay_streams{state=\"waiting\"} 0",
        "batonly_relay_stream_opens_total 2",
        "batonly_relay_stream_attaches_total 1",
        "batonly_relay_stream_bytes_total 1000",
    ] {
        assert!(body.lines().any(|l| l == line), "{line} missing:\n{body}");
    }
}

#[tokio::test]
async fn a_binary_frame_before_the_first_attach_is_a_protocol_error() {
    let relay = Relay::start().await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let mut sa = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    sa.send_binary(vec![1; 10]).await.unwrap();
    assert_eq!(closed(&mut sa).await, Some(4000));
}

#[tokio::test]
async fn frames_sent_while_detached_count_against_the_hourly_budget() {
    let clock = ManualClock::at_system_time();
    let cfg = config(|c| {
        c.limits.stream_frame_max = 1024;
        c.limits.stream_bytes_per_hour = 2048;
    });
    let relay = Relay::with_clock(cfg, Arc::new(MemoryMailbox::new()), clock.clone()).await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    drop(sa);
    expect_op(&mut sb, "stream.detached").await;
    // Dropped, but charged: b's hour is used up.
    sb.send_binary(vec![1; 1024]).await.unwrap();
    sb.send_binary(vec![2; 1024]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut sa = open(&relay, &ka, sid(1), &id_of(&kb)).await;
    expect_op(&mut sa, "stream.attached").await;
    expect_op(&mut sb, "stream.attached").await;
    sb.send_binary(vec![3; 1024]).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), sa.recv_frame())
            .await
            .is_err(),
        "b has no budget left"
    );
    clock.advance_ms(3_600_000);
    expect_binary(&mut sa, &[3; 1024]).await;
}

#[tokio::test]
async fn a_client_that_stops_reading_is_dropped_and_memory_stays_bounded() {
    // Writes to a client time out after min(30 s, stream_idle_s / 2) = 1 s.
    let relay = Relay::with_config(config(|c| {
        c.limits.stream_idle_s = 2;
        c.limits.stream_hold_s = 2;
    }))
    .await;
    let (ka, kb, _a, _b) = paired(&relay).await;
    let (mut sa, mut sb) = attached(&relay, &ka, &kb, 1).await;
    // b never reads; a sends as fast as the relay takes it.
    let sender = tokio::spawn(async move {
        let started = Instant::now();
        let mut sent = 0u64;
        while started.elapsed() < Duration::from_secs(4) {
            match tokio::time::timeout(Duration::from_secs(1), sa.send_binary(vec![7; 65_536]))
                .await
            {
                Ok(Ok(())) => sent += 1,
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
        (sa, sent)
    });
    // b's relay connection is dropped within the write timeout (plus the
    // time to fill the socket buffers); a's end waits, detached.
    let started = Instant::now();
    loop {
        if relay.running.stream_counts() == (1, 0) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "b still registered: {:?}",
            relay.running.stream_counts()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (mut sa, _sent) = sender.await.unwrap();
    // a was told; frames it sent after that were dropped, not buffered.
    // On Windows, when the relay closes a's socket with a's frames still
    // unread in its receive queue, TCP sends a reset rather than a FIN, and
    // a sees WSAECONNRESET or WSAECONNABORTED (os errors 10054, 10053) and
    // may lose the note queued before it; Unix normally delivers the note.
    // b has already been dropped (counts were (1, 0) above), so a reset here
    // can only be the relay ending a's end of a dead stream. What this test is about holds
    // either way: b is dropped and nothing is buffered without bound.
    loop {
        match next(&mut sa).await {
            Ok(RawFrame::Json(v)) if v["op"] == "stream.detached" => break,
            Ok(_) => {}
            Err(e) if cfg!(windows) && is_reset(&e) => break,
            Err(e) => panic!("a closed: {e}"),
        }
    }
    // b's socket ends after what the kernel already held.
    let mut got = 0usize;
    loop {
        match tokio::time::timeout(WAIT, sb.recv_frame()).await.unwrap() {
            Ok(RawFrame::Binary(b)) => got += b.len(),
            Ok(RawFrame::Json(_)) => {}
            Err(_) => break,
        }
    }
    // Bounded by socket buffers and the 16-frame link, not by what a sent.
    assert!(got < 32 * 1024 * 1024, "b received {got} bytes");
}
