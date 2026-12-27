//! `[proxy] trusted = "cloudflare"` end to end (#38): the per-IP new-device
//! limit and the connection log use `CF-Connecting-IP` only when the TCP
//! peer is a trusted proxy address. The tests replace Cloudflare's ranges
//! with a file, so loopback can play the edge (or not).

mod common;

use std::sync::Arc;

use batonly_relay::config::{Config, TrustedProxy};
use batonly_relay::mailbox::{Mailbox, MemoryMailbox};
use batonly_relay_client::client::{Options, auth_frame};
use batonly_relay_client::frames::{self, Hello, Mode, SUBPROTOCOL};
use common::{Relay, id_of, key, test_config};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

/// Connect with `CF-Connecting-IP: cf_ip` (if any), authenticate, and
/// return the `op` of the relay's answer to `auth` and its error code.
async fn auth_with_header(relay: &Relay, k: &SigningKey, cf_ip: Option<&str>) -> (String, String) {
    let mut req = relay.url().into_client_request().unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    if let Some(ip) = cf_ip {
        req.headers_mut()
            .insert("CF-Connecting-IP", HeaderValue::from_str(ip).unwrap());
    }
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
    let answer: Value = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected an answer to auth, got {other:?}"),
    };
    let op = answer["op"].as_str().unwrap_or_default().to_owned();
    let code = answer["code"].as_str().unwrap_or_default().to_owned();
    (op, code)
}

async fn relay_trusting(ranges: &str, dir: &tempfile::TempDir) -> Relay {
    let file = dir.path().join("ranges.txt");
    std::fs::write(&file, ranges).unwrap();
    let mut cfg: Config = test_config();
    cfg.limits.new_devices_per_ip_per_hour = 1;
    cfg.proxy.trusted = TrustedProxy::Cloudflare;
    cfg.proxy.ranges_file = Some(file);
    let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::new());
    Relay::with(cfg, mailbox).await
}

fn logged_ip(relay: &Relay, k: &SigningKey) -> String {
    relay.mailbox.connection_logs(&id_of(k)).unwrap()[0]
        .0
        .clone()
}

#[tokio::test]
async fn header_from_a_trusted_peer_is_honoured() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay_trusting("127.0.0.0/8\n", &dir).await;
    let (a, b, c) = (key("cf-a"), key("cf-b"), key("cf-c"));
    assert_eq!(
        auth_with_header(&relay, &a, Some("198.51.100.1")).await.0,
        "ok"
    );
    // Another client address behind the same edge: its own new-device budget.
    assert_eq!(
        auth_with_header(&relay, &b, Some("198.51.100.2")).await.0,
        "ok"
    );
    // The first address again: over its limit of 1.
    let (op, code) = auth_with_header(&relay, &c, Some("198.51.100.1")).await;
    assert_eq!((op.as_str(), code.as_str()), ("err", "relay.rate_limited"));
    assert_eq!(logged_ip(&relay, &a), "198.51.100.1");
    assert_eq!(logged_ip(&relay, &b), "198.51.100.2");
}

#[tokio::test]
async fn ipv6_clients_share_a_slash_64_budget_but_are_logged_in_full() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay_trusting("127.0.0.0/8\n", &dir).await;
    let (a, b, c) = (key("v6-a"), key("v6-b"), key("v6-c"));
    assert_eq!(
        auth_with_header(&relay, &a, Some("2001:db8:1:2::1"))
            .await
            .0,
        "ok"
    );
    // Same /64, another host: the same new-device budget, now spent.
    let (op, code) = auth_with_header(&relay, &b, Some("2001:db8:1:2:ffff::9")).await;
    assert_eq!((op.as_str(), code.as_str()), ("err", "relay.rate_limited"));
    // Another /64: a budget of its own.
    assert_eq!(
        auth_with_header(&relay, &c, Some("2001:db8:1:3::1"))
            .await
            .0,
        "ok"
    );
    // The connection log keeps the whole address, not the /64.
    assert_eq!(logged_ip(&relay, &a), "2001:db8:1:2::1");
    assert_eq!(logged_ip(&relay, &c), "2001:db8:1:3::1");
}

#[tokio::test]
async fn spoofed_header_from_an_untrusted_peer_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    // Loopback is not a trusted proxy here.
    let relay = relay_trusting("192.0.2.0/24\n", &dir).await;
    let (a, b) = (key("sp-a"), key("sp-b"));
    assert_eq!(
        auth_with_header(&relay, &a, Some("198.51.100.1")).await.0,
        "ok"
    );
    // A different header does not buy a fresh budget: both count as 127.0.0.1.
    let (op, code) = auth_with_header(&relay, &b, Some("198.51.100.2")).await;
    assert_eq!((op.as_str(), code.as_str()), ("err", "relay.rate_limited"));
    assert_eq!(logged_ip(&relay, &a), "127.0.0.1");
}

#[tokio::test]
async fn malformed_header_from_a_trusted_peer_counts_as_the_peer() {
    let dir = tempfile::tempdir().unwrap();
    let relay = relay_trusting("127.0.0.0/8\n", &dir).await;
    let (a, b) = (key("mf-a"), key("mf-b"));
    assert_eq!(
        auth_with_header(&relay, &a, Some("not-an-ip")).await.0,
        "ok"
    );
    assert_eq!(logged_ip(&relay, &a), "127.0.0.1");
    // No header: also the peer, so over the peer's limit.
    let (op, code) = auth_with_header(&relay, &b, None).await;
    assert_eq!((op.as_str(), code.as_str()), ("err", "relay.rate_limited"));
}

#[tokio::test]
async fn a_bad_ranges_file_stops_the_relay_from_starting() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ranges.txt");
    std::fs::write(&file, "not a range\n").unwrap();
    let mut cfg = test_config();
    cfg.proxy.trusted = TrustedProxy::Cloudflare;
    cfg.proxy.ranges_file = Some(file);
    let r = batonly_relay::start(
        cfg,
        Arc::new(MemoryMailbox::new()),
        Arc::new(batonly_relay_client::clock::ManualClock::new(0)),
    )
    .await;
    assert!(r.is_err());
}
