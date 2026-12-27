//! #145: per-IP limits before auth (M1), the shared control-op bucket (M2)
//! and `behind_proxy` only on loopback (L1).
//!
//! Every test client comes from 127.0.0.1. Behind a proxy, the client's
//! address is the one the proxy reports, so the tests play Cloudflare (a
//! ranges file holding loopback) or a local reverse proxy
//! (`behind_proxy`) and set the header themselves.

mod common;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use batonly_relay::config::{Config, TrustedProxy};
use batonly_relay::mailbox::{Mailbox, MemoryMailbox};
use batonly_relay_client::client::{Client, Options, auth_frame, connect_raw};
use batonly_relay_client::frames::{self, ErrorCode, Hello, Mode, SUBPROTOCOL};
use common::{Relay, id_of, key, test_config};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Open a WebSocket with `header: value` (if any). `Ok` with the socket
/// (`hello` read), or `Err` with the HTTP status and `Retry-After`.
async fn upgrade(
    relay: &Relay,
    header: Option<(&'static str, &str)>,
) -> Result<Ws, (u16, Option<String>)> {
    let mut req = relay.url().into_client_request().unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    if let Some((h, v)) = header {
        req.headers_mut()
            .insert(h, HeaderValue::from_str(v).unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((mut ws, _)) => {
            let first = ws.next().await.unwrap().unwrap();
            assert!(matches!(first, Message::Text(_)), "hello");
            Ok(ws)
        }
        Err(WsError::Http(resp)) => Err((
            resp.status().as_u16(),
            resp.headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_owned()),
        )),
        Err(e) => panic!("unexpected connect error: {e}"),
    }
}

/// Open a WebSocket with `header` and authenticate as `k`.
async fn auth_via(
    relay: &Relay,
    k: &ed25519_dalek::SigningKey,
    header: (&'static str, &str),
) -> Value {
    let mut req = relay.url().into_client_request().unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    req.headers_mut()
        .insert(header.0, HeaderValue::from_str(header.1).unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let hello: Hello = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected hello, got {other:?}"),
    };
    let opts = Options {
        mode: Mode::Push,
        ts: Some(relay.now()),
        ..Options::default()
    };
    let auth = auth_frame(k, &hello.nonce, "127.0.0.1", &opts);
    ws.send(Message::Text(
        frames::to_text("auth", Some("1"), auth).into(),
    ))
    .await
    .unwrap();
    let answer = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected an answer to auth, got {other:?}"),
    };
    // Keep the socket open a moment so the caller can look at the slot.
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(ws);
    });
    answer
}

async fn relay_behind_cloudflare(cfg: Config, dir: &tempfile::TempDir) -> Relay {
    let file = dir.path().join("ranges.txt");
    std::fs::write(&file, "127.0.0.0/8\n").unwrap();
    let mut cfg = cfg;
    cfg.proxy.trusted = TrustedProxy::Cloudflare;
    cfg.proxy.ranges_file = Some(file);
    let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::new());
    Relay::with(cfg, mailbox).await
}

async fn eventually(mut f: impl FnMut() -> bool) {
    for _ in 0..50 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("condition never held");
}

/// Whether the relay closes a fresh TCP connection at once.
async fn closed_at_once(relay: &Relay) -> bool {
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

// ---------- M1, the TCP peer is the client ----------

#[tokio::test]
async fn direct_clients_get_a_few_unauthenticated_slots_each() {
    let mut cfg = test_config();
    cfg.limits.preauth_per_ip = 2;
    let relay = Relay::with_config(cfg).await;
    let lo = ip("127.0.0.1");
    // Two sockets that never send anything hold both of loopback's slots.
    let s1 = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let s2 = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    eventually(|| relay.running.preauth_held(lo) == 2).await;
    assert!(closed_at_once(&relay).await, "third unauthenticated socket");
    drop(s1);
    eventually(|| relay.running.preauth_held(lo) == 1).await;
    // A legitimate client gets in, and gives its slot back once it has
    // authenticated, so it can stay connected for ever.
    let a = relay.connect(&key("direct a"), Mode::Push).await;
    eventually(|| relay.running.preauth_held(lo) == 1).await;
    let b = relay.connect(&key("direct b"), Mode::Push).await;
    let c = relay.connect(&key("direct c"), Mode::Push).await;
    drop(s2);
    eventually(|| relay.running.preauth_held(lo) == 0).await;
    drop((a, b, c));
}

#[tokio::test]
async fn health_and_unknown_paths_keep_the_slot_and_close() {
    // A kept-alive connection that only asks for /health (or a path that
    // does not exist) still counts against preauth_per_ip, and the relay
    // closes it after the answer, so such connections cannot pile up.
    use tokio::io::AsyncWriteExt;

    let mut cfg = test_config();
    cfg.limits.preauth_per_ip = 1;
    let relay = Relay::with_config(cfg).await;
    let lo = ip("127.0.0.1");
    for req in [
        &b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n"[..],
        &b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n"[..],
    ] {
        let mut s = TcpStream::connect(relay.running.local_addr())
            .await
            .unwrap();
        s.write_all(req).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
            .await
            .expect("the relay closes the connection")
            .unwrap();
        let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
        assert!(text.contains("connection: close"), "{text}");
        eventually(|| relay.running.preauth_held(lo) == 0).await;
    }
    // While such a connection is open, it holds the address's only slot.
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    eventually(|| relay.running.preauth_held(lo) == 1).await;
    assert!(
        closed_at_once(&relay).await,
        "second unauthenticated socket"
    );
    drop(s);
    eventually(|| relay.running.preauth_held(lo) == 0).await;
}

#[tokio::test]
async fn a_signed_blob_transfer_gives_the_slot_back() {
    // A request with a validly signed blob URL is a transfer, not a
    // connection waiting to authenticate: its slot goes back, so parallel
    // transfers from one address are not refused at accept. A bad
    // signature keeps it.
    use batonly_relay::config::BlobBackend;
    use tokio::io::AsyncWriteExt;

    let mut cfg = test_config();
    cfg.limits.preauth_per_ip = 1;
    cfg.blobs.backend = BlobBackend::Memory;
    let relay = Relay::with_config(cfg).await;
    let lo = ip("127.0.0.1");
    let (ka, kb) = (key("transfer a"), key("transfer b"));
    let mut a = relay.connect(&ka, Mode::Pull).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    let slot = a
        .blob_put(1000, &[id_of(&kb)], relay.now() + 60_000)
        .await
        .unwrap();
    let uri: tokio_tungstenite::tungstenite::http::Uri = slot.url.parse().unwrap();
    let path = uri.path_and_query().unwrap().to_string();

    // The signed upload: its slot goes back once the signature checks out,
    // so another connection from the same address gets in while it runs.
    let mut put = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    put.write_all(
        format!("PUT {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    put.write_all(&[0u8; 500]).await.unwrap();
    // Without the release, every further socket would be closed at once.
    let mut admitted = false;
    for _ in 0..50 {
        if !closed_at_once(&relay).await {
            admitted = true;
            break;
        }
    }
    assert!(admitted, "a second connection from the address gets in");
    put.write_all(&[0u8; 500]).await.unwrap();
    let text = read_all(put).await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    // A direct connection serves one HTTP request, a transfer included.
    assert!(text.contains("connection: close"), "{text}");
    eventually(|| relay.running.preauth_held(lo) == 0).await;

    // A forged signature on a real download URL: refused, the slot kept
    // until the connection, closed after the answer, is gone.
    let get = a.blob_get(&slot.blob_id).await.unwrap();
    let uri: tokio_tungstenite::tungstenite::http::Uri = get.url.parse().unwrap();
    let get_path = uri.path_and_query().unwrap().to_string();
    let (before, sig) = get_path.rsplit_once("s=").unwrap();
    let flipped = if sig.starts_with('0') { "1" } else { "0" };
    let forged = format!("{before}s={flipped}{}", &sig[1..]);
    assert_ne!(forged, get_path);
    let mut bad = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    bad.write_all(format!("GET {forged} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let text = read_all(bad).await;
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.contains("connection: close"), "{text}");
    eventually(|| relay.running.preauth_held(lo) == 0).await;

    // A signed download, then /health on the same connection: the relay
    // closes it after the download, so a connection freed by one signed
    // request cannot be kept open with cheap ones.
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(
        format!(
            "GET {get_path} HTTP/1.1\r\nHost: x\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let text = read_all(s).await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("connection: close"), "{text}");
    assert_eq!(
        text.to_ascii_lowercase().matches("http/1.1 ").count(),
        1,
        "/health not served: {text}"
    );
    eventually(|| relay.running.preauth_held(lo) == 0).await;
}

/// Read until the relay closes the connection, lowercased (headers) except
/// that the status line keeps its case.
async fn read_all(mut s: TcpStream) -> String {
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
        .await
        .expect("the relay closes the connection")
        .unwrap();
    let text = String::from_utf8_lossy(&got).into_owned();
    let (status, rest) = text.split_at(text.find("\r\n").unwrap_or(text.len()));
    format!("{status}{}", rest.to_ascii_lowercase())
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn stalled_tls_handshakes_count_per_ip() {
    use batonly_relay::config::TlsConfig;

    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()]).unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let mut cfg = test_config();
    cfg.tls = Some(TlsConfig {
        cert: cert_path,
        key: key_path,
    });
    cfg.relay_id = "relay.test".to_owned();
    cfg.limits.preauth_per_ip = 1;
    let relay = Relay::with_config(cfg).await;
    // Plenty of handshake permits, but one address gets one slot.
    let stalled = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    eventually(|| relay.running.preauth_held(ip("127.0.0.1")) == 1).await;
    assert!(closed_at_once(&relay).await, "second stalled handshake");
    drop(stalled);
    eventually(|| relay.running.preauth_held(ip("127.0.0.1")) == 0).await;
    assert!(!closed_at_once(&relay).await);
}

// ---------- M1, behind Cloudflare ----------

#[tokio::test]
async fn behind_cloudflare_the_slots_are_per_client_not_per_edge() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config();
    cfg.limits.preauth_per_ip = 1;
    let relay = relay_behind_cloudflare(cfg, &dir).await;
    // The edge's own sockets are not limited per IP: the edge is the proxy.
    let idle: Vec<_> = futures_util::future::join_all(
        (0..3).map(|_| TcpStream::connect(relay.running.local_addr())),
    )
    .await;
    assert!(!closed_at_once(&relay).await);
    assert_eq!(relay.running.preauth_held(ip("127.0.0.1")), 0);
    drop(idle);
    // One unauthenticated WebSocket per client address.
    let x = ("CF-Connecting-IP", "198.51.100.1");
    let y = ("CF-Connecting-IP", "198.51.100.2");
    let held = upgrade(&relay, Some(x)).await.unwrap();
    assert_eq!(relay.running.preauth_held(ip("198.51.100.1")), 1);
    let (status, retry) = upgrade(&relay, Some(x)).await.unwrap_err();
    assert_eq!((status, retry.as_deref()), (429, Some("1")));
    // Another client behind the same edge is unaffected.
    let _other = upgrade(&relay, Some(y)).await.unwrap();
    drop(held);
    eventually(|| relay.running.preauth_held(ip("198.51.100.1")) == 0).await;
    // Authenticating gives the slot back: a client can hold any number of
    // authenticated connections (one per device).
    for n in 0..3 {
        let k = key(&format!("cf client {n}"));
        let answer = auth_via(&relay, &k, x).await;
        assert_eq!(answer["op"], "ok", "{answer}");
        eventually(|| relay.running.preauth_held(ip("198.51.100.1")) == 0).await;
    }
}

#[tokio::test]
async fn upgrades_and_failed_auths_share_a_per_ip_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config();
    cfg.limits.upgrades_per_ip_per_min = 2; // burst 4
    cfg.limits.new_devices_per_ip_per_hour = 100;
    let relay = relay_behind_cloudflare(cfg, &dir).await;
    let x = ("CF-Connecting-IP", "203.0.113.5");
    let y = ("CF-Connecting-IP", "203.0.113.6");
    // A failed auth costs two tokens: its upgrade and the failure.
    let mut ws = upgrade(&relay, Some(x)).await.unwrap();
    ws.send(Message::Text(
        r#"{"op":"auth","rid":"1","device_id":"x"}"#.into(),
    ))
    .await
    .unwrap();
    while let Some(Ok(m)) = ws.next().await {
        if matches!(m, Message::Close(_)) {
            break;
        }
    }
    // Two tokens left: two more upgrades, then 429 with the wait.
    let a = upgrade(&relay, Some(x)).await.unwrap();
    let b = upgrade(&relay, Some(x)).await.unwrap();
    let (status, retry) = upgrade(&relay, Some(x)).await.unwrap_err();
    assert_eq!((status, retry.as_deref()), (429, Some("30")));
    // Per client address: another one behind the same edge is fine.
    assert_eq!(auth_via(&relay, &key("bucket y"), y).await["op"], "ok");
    drop((a, b));
    // The bucket refills (2/min), and a legitimate client gets back in.
    relay.clock.advance_ms(30_000);
    assert_eq!(auth_via(&relay, &key("bucket x"), x).await["op"], "ok");
    // Full buckets are forgotten by the sweep.
    relay.clock.advance_ms(600_000);
    relay.running.sweep().await.unwrap();
    assert_eq!(relay.running.upgrade_rate_entries(), 0);
}

// ---------- M1 and L1, behind a local reverse proxy ----------

#[tokio::test]
async fn behind_a_local_proxy_limits_follow_x_forwarded_for() {
    let mut cfg = test_config();
    cfg.behind_proxy = true;
    cfg.limits.preauth_per_ip = 1;
    cfg.limits.upgrades_per_ip_per_min = 1; // burst 2
    let relay = Relay::with_config(cfg).await;
    let x = ("X-Forwarded-For", "192.0.2.1, 198.51.100.7");
    let held = upgrade(&relay, Some(x)).await.unwrap();
    // The last entry (the one the proxy added) is the client.
    assert_eq!(relay.running.preauth_held(ip("198.51.100.7")), 1);
    assert_eq!(upgrade(&relay, Some(x)).await.unwrap_err().0, 429);
    drop(held);
    eventually(|| relay.running.preauth_held(ip("198.51.100.7")) == 0).await;
    // Two upgrades used the burst of 2 (the refused one took nothing).
    let _one = upgrade(&relay, Some(x)).await.unwrap();
    eventually(|| relay.running.preauth_held(ip("198.51.100.7")) == 1).await;
    let other = ("X-Forwarded-For", "198.51.100.8");
    let _two = upgrade(&relay, Some(other)).await.unwrap();
    // A last entry that is no address is refused: the entry before it is
    // the client's own word, not the proxy's.
    for bad in ["198.51.100.9, unknown", "198.51.100.9, 198.51.100.10:4711"] {
        let e = upgrade(&relay, Some(("X-Forwarded-For", bad)))
            .await
            .unwrap_err();
        assert_eq!(e.0, 400, "{bad}");
    }
    assert_eq!(relay.running.preauth_held(ip("198.51.100.9")), 0);
}

#[test]
fn behind_proxy_must_listen_on_loopback() {
    let mut c = Config {
        listen: "0.0.0.0:8080".parse().unwrap(),
        relay_id: "relay.example".into(),
        behind_proxy: true,
        ..Config::default()
    };
    let e = c.validate().unwrap_err().to_string();
    assert!(e.contains("loopback"), "{e}");
    c.listen = "127.0.0.1:8080".parse().unwrap();
    c.validate().unwrap();
}

// ---------- M2 ----------

#[tokio::test]
async fn control_ops_share_one_bucket_per_device() {
    let mut cfg = test_config();
    cfg.limits.control_ops_per_min = 2; // burst 4
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("ctl a"), key("ctl b"));
    // Advertised in hello.
    let (_raw, hello) = connect_raw(&relay.url()).await.unwrap();
    assert_eq!(hello.limits.control_ops_per_min, 2);
    let mut a = relay.connect(&ka, Mode::Pull).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    a.peers_remove(&id_of(&kb)).await.unwrap();
    a.peers_list().await.unwrap();
    a.pair_close(&common_token()).await.unwrap();
    let e = a.peers_allow(&id_of(&kb)).await.unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::RateLimited));
    let e = a.peers_list().await.unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::RateLimited));
    // Other ops have buckets of their own.
    a.fetch(0, 10).await.unwrap();
    // Another device is unaffected.
    let mut b = relay.connect(&kb, Mode::Pull).await;
    b.peers_allow(&id_of(&ka)).await.unwrap();
    // The bucket refills at the advertised rate.
    relay.clock.advance_ms(30_000);
    a.peers_allow(&id_of(&kb)).await.unwrap();
    assert!(a.peers_list().await.is_err());
    // device.purge takes from the same bucket.
    relay.clock.advance_ms(30_000);
    a.purge().await.unwrap();
}

#[tokio::test]
async fn purge_is_refused_with_the_bucket_empty() {
    let mut cfg = test_config();
    cfg.limits.control_ops_per_min = 1; // burst 2
    let relay = Relay::with_config(cfg).await;
    let mut a = relay.connect(&key("purge a"), Mode::Pull).await;
    a.peers_list().await.unwrap();
    a.peers_list().await.unwrap();
    let e = a.purge().await.unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::RateLimited));
}

#[tokio::test]
async fn defaults_leave_a_legitimate_client_alone() {
    let relay = Relay::start().await;
    let (ka, kb) = (key("legit a"), key("legit b"));
    // Reconnecting a few times and pairing are well inside every limit.
    for _ in 0..5 {
        let c = relay.connect(&ka, Mode::Push).await;
        c.close().await;
    }
    let mut a = relay.connect(&ka, Mode::Pull).await;
    let mut b: Client = relay.connect(&kb, Mode::Pull).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    b.peers_allow(&id_of(&ka)).await.unwrap();
    for _ in 0..20 {
        a.peers_list().await.unwrap();
    }
    assert_eq!(relay.running.preauth_held(ip("127.0.0.1")), 0);
}

fn common_token() -> String {
    batonly_core::types::b64u_encode([3u8; 32])
}
