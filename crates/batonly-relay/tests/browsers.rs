//! Browsers (N12 of the Phase 2D note, #1410): which web pages may connect
//! (`[browser] origins`), the relay's ping that keeps a page's connection
//! open, and the browser count of new devices per address. And that the
//! apps, which send no `Origin`, are served as before.

mod common;

use std::sync::Arc;
use std::time::Duration;

use batonly_relay::config::{Config, TrustedProxy};
use batonly_relay::mailbox::{Mailbox, MemoryMailbox};
use batonly_relay_client::client::{Client, Options, auth_frame};
use batonly_relay_client::frames::{self, Empty, Hello, Mode, SUBPROTOCOL};
use common::{Relay, id_of, key, test_config};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

const PAGE: &str = "https://pair.example";

fn browser_config() -> Config {
    let mut c = test_config();
    c.browser.origins = vec![PAGE.to_owned(), "http://localhost:5173".to_owned()];
    c
}

/// Open a WebSocket with `headers`: the socket with `hello` read, or the
/// HTTP status of the refusal.
async fn upgrade(relay: &Relay, headers: &[(&'static str, &str)]) -> Result<(Ws, Hello), u16> {
    let mut req = relay.url().into_client_request().unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    for (h, v) in headers {
        req.headers_mut()
            .append(*h, HeaderValue::from_str(v).unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((mut ws, _)) => {
            let hello = match ws.next().await.unwrap().unwrap() {
                Message::Text(t) => serde_json::from_str(&t).unwrap(),
                other => panic!("expected hello, got {other:?}"),
            };
            Ok((ws, hello))
        }
        Err(WsError::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("unexpected connect error: {e}"),
    }
}

/// The next text frame, answering pings as a browser does on its own.
async fn next_text(ws: &mut Ws) -> Value {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => return serde_json::from_str(&t).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

/// Open a WebSocket with `headers` and authenticate as `k`: the socket and
/// the answer to `auth`.
async fn auth_with(relay: &Relay, k: &SigningKey, headers: &[(&'static str, &str)]) -> (Ws, Value) {
    let (mut ws, hello) = upgrade(relay, headers).await.expect("upgrade accepted");
    let opts = Options {
        mode: Mode::Pull,
        ts: Some(relay.now()),
        ..Options::default()
    };
    let auth = auth_frame(k, &hello.nonce, "127.0.0.1", &opts);
    ws.send(Message::Text(
        frames::to_text("auth", Some("1"), auth).into(),
    ))
    .await
    .unwrap();
    let answer = next_text(&mut ws).await;
    (ws, answer)
}

fn refused_as(answer: &Value, message: &str) {
    assert_eq!(answer["op"], "err", "{answer}");
    assert_eq!(answer["code"], "relay.rate_limited", "{answer}");
    assert_eq!(answer["message"], message, "{answer}");
}

fn exists(relay: &Relay, k: &SigningKey) -> bool {
    relay.mailbox.device_exists(&id_of(k)).unwrap()
}

// ---------- which pages may connect ----------

#[tokio::test]
async fn only_listed_origins_get_in_and_a_refusal_leaves_nothing_behind() {
    let mut cfg = browser_config();
    // One upgrade token a minute (burst 2): a refused origin must not take one.
    cfg.limits.upgrades_per_ip_per_min = 1;
    let relay = Relay::with_config(cfg).await;
    for origin in [
        "https://evil.example",
        "null",
        "https://pair.example/",
        "https://PAIR.example",
        "http://pair.example",
        "https://pair.example:443",
        "https://sub.pair.example",
    ] {
        assert_eq!(
            upgrade(&relay, &[("Origin", origin)]).await.err(),
            Some(403),
            "{origin}"
        );
    }
    // Two `Origin` headers, even both listed, are refused.
    assert_eq!(
        upgrade(&relay, &[("Origin", PAGE), ("Origin", PAGE)])
            .await
            .err(),
        Some(403)
    );
    // None of those took an upgrade token: both of the burst are still there.
    let k = key("listed page");
    let (_ws, ok) = auth_with(&relay, &k, &[("Origin", PAGE)]).await;
    assert_eq!(ok["op"], "ok", "{ok}");
    assert!(exists(&relay, &k));
    let (_ws2, ok) = auth_with(
        &relay,
        &key("local page"),
        &[("Origin", "http://localhost:5173")],
    )
    .await;
    assert_eq!(ok["op"], "ok", "{ok}");
    // And a refused origin created no device.
    let refused = key("refused page");
    assert_eq!(
        upgrade(&relay, &[("Origin", "https://evil.example")])
            .await
            .err(),
        Some(403)
    );
    assert!(!exists(&relay, &refused));
}

#[tokio::test]
async fn by_default_every_browser_is_refused_and_apps_are_not() {
    let relay = Relay::start().await;
    assert_eq!(
        upgrade(&relay, &[("Origin", "https://pair.batonly.ai")])
            .await
            .err(),
        Some(403)
    );
    // No `Origin`: the apps and the connector, served as before.
    let mut c = relay.connect(&key("app"), Mode::Pull).await;
    c.peers_list().await.unwrap();
}

#[tokio::test]
async fn the_stream_endpoint_checks_the_origin_too() {
    let relay = Relay::with_config(browser_config()).await;
    let url = relay.url().replace("/v1/ws", "/v1/stream");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    req.headers_mut()
        .insert("Origin", HeaderValue::from_static("https://evil.example"));
    match tokio_tungstenite::connect_async(req).await {
        Err(WsError::Http(resp)) => assert_eq!(resp.status().as_u16(), 403),
        other => panic!("expected 403, got {:?}", other.map(|_| ())),
    }
}

// ---------- the keepalive ----------

/// Whether the relay closes `ws` within `wait`, the client answering pings.
async fn closed_within(ws: &mut Ws, wait: Duration) -> bool {
    let end = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(end, ws.next()).await {
            Err(_) => return false,
            Ok(None | Some(Err(_) | Ok(Message::Close(_)))) => return true,
            Ok(Some(Ok(_))) => {}
        }
    }
}

#[tokio::test]
async fn the_relay_pings_a_browser_so_it_stays_open_without_using_its_limits() {
    let mut cfg = browser_config();
    cfg.timeouts.idle_ms = 2_000;
    cfg.browser.ping_ms = 1_000;
    // Burst 2; the test clock never moves, so nothing refills.
    cfg.limits.control_ops_per_min = 1;
    let relay = Relay::with_config(cfg).await;
    let (mut page, ok) = auth_with(&relay, &key("quiet page"), &[("Origin", PAGE)]).await;
    assert_eq!(ok["op"], "ok", "{ok}");
    // Count the relay's pings while the page sends nothing of its own for
    // three idle periods (its WebSocket answers each ping by itself).
    let mut pings = 0;
    let end = tokio::time::Instant::now() + Duration::from_millis(6_000);
    loop {
        match tokio::time::timeout_at(end, page.next()).await {
            Err(_) => break,
            Ok(Some(Ok(Message::Ping(_)))) => pings += 1,
            Ok(other) => panic!("the page's connection ended: {other:?}"),
        }
    }
    assert!(pings >= 4, "{pings} pings in 6 s");
    // The pongs used none of the control-op allowance: both are there.
    for rid in ["2", "3"] {
        page.send(Message::Text(
            frames::to_text("peers.list", Some(rid), Empty {}).into(),
        ))
        .await
        .unwrap();
        let a = next_text(&mut page).await;
        assert_eq!(a["op"], "ok", "{a}");
    }
    page.send(Message::Text(
        frames::to_text("peers.list", Some("4"), Empty {}).into(),
    ))
    .await
    .unwrap();
    let a = next_text(&mut page).await;
    assert_eq!(a["code"], "relay.rate_limited", "{a}");
}

#[tokio::test]
async fn an_app_gets_no_ping_and_still_closes_when_idle() {
    let mut cfg = browser_config();
    cfg.timeouts.idle_ms = 2_000;
    cfg.browser.ping_ms = 1_000;
    let relay = Relay::with_config(cfg).await;
    let (mut app, ok) = auth_with(&relay, &key("quiet app"), &[]).await;
    assert_eq!(ok["op"], "ok", "{ok}");
    let end = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let Ok(next) = tokio::time::timeout_at(end, app.next()).await else {
            panic!("an app's quiet connection stayed open past idle_ms");
        };
        match next {
            Some(Ok(Message::Ping(_))) => panic!("the relay pinged an app"),
            None | Some(Err(_) | Ok(Message::Close(_))) => break,
            Some(Ok(_)) => {}
        }
    }
    // A browser that stops answering is closed like an app.
    let (mut page, _) = auth_with(&relay, &key("gone page"), &[("Origin", PAGE)]).await;
    // Not reading: the client library answers no ping it has not read.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert!(closed_within(&mut page, Duration::from_millis(1_000)).await);
}

// ---------- new devices per address ----------

async fn relay_behind_cloudflare(cfg: Config, dir: &tempfile::TempDir) -> Relay {
    let file = dir.path().join("ranges.txt");
    std::fs::write(&file, "127.0.0.0/8\n").unwrap();
    let mut cfg = cfg;
    cfg.proxy.trusted = TrustedProxy::Cloudflare;
    cfg.proxy.ranges_file = Some(file);
    let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::new());
    Relay::with(cfg, mailbox).await
}

#[tokio::test]
async fn browsers_have_their_own_count_of_new_devices_per_address() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = browser_config();
    cfg.limits.new_devices_per_ip_per_hour = 2;
    cfg.browser.new_devices_per_ipv4_per_hour = 3;
    cfg.browser.new_devices_per_ipv6_per_hour = 2;
    let relay = relay_behind_cloudflare(cfg, &dir).await;
    let v4 = ("CF-Connecting-IP", "198.51.100.7");
    let page = ("Origin", PAGE);
    let msg = "too many new browser devices from this address";

    // IPv4: three new browser devices from one address, not a fourth.
    for i in 0..3 {
        let k = key(&format!("v4 page {i}"));
        let (_ws, a) = auth_with(&relay, &k, &[v4, page]).await;
        assert_eq!(a["op"], "ok", "{a}");
    }
    let k4 = key("v4 page 3");
    let (_ws, a) = auth_with(&relay, &k4, &[v4, page]).await;
    refused_as(&a, msg);
    assert!(!exists(&relay, &k4), "a refused new device is not kept");
    // A device the relay already knows comes back over a browser freely.
    let (_ws, a) = auth_with(&relay, &key("v4 page 0"), &[v4, page]).await;
    assert_eq!(a["op"], "ok", "{a}");
    // The apps' count from that address is apart and untouched: two.
    for i in 0..2 {
        let (_ws, a) = auth_with(&relay, &key(&format!("v4 app {i}")), &[v4]).await;
        assert_eq!(a["op"], "ok", "{a}");
    }
    let (_ws, a) = auth_with(&relay, &key("v4 app 2"), &[v4]).await;
    refused_as(&a, "too many new devices from this address");
    // Another address has its own count.
    let (_ws, a) = auth_with(&relay, &k4, &[("CF-Connecting-IP", "198.51.100.8"), page]).await;
    assert_eq!(a["op"], "ok", "{a}");
    // The count refills over the hour.
    relay.clock.advance_ms(1_200_000);
    let (_ws, a) = auth_with(&relay, &key("v4 page 4"), &[v4, page]).await;
    assert_eq!(a["op"], "ok", "{a}");

    // IPv6: two per /64, whichever address in it.
    for host in ["2001:db8:1:2::1", "2001:db8:1:2::ffff"] {
        let (_ws, a) = auth_with(&relay, &key(host), &[("CF-Connecting-IP", host), page]).await;
        assert_eq!(a["op"], "ok", "{a}");
    }
    let (_ws, a) = auth_with(
        &relay,
        &key("v6 third"),
        &[("CF-Connecting-IP", "2001:db8:1:2:abcd::1"), page],
    )
    .await;
    refused_as(&a, msg);
    let (_ws, a) = auth_with(
        &relay,
        &key("v6 other /64"),
        &[("CF-Connecting-IP", "2001:db8:1:3::1"), page],
    )
    .await;
    assert_eq!(a["op"], "ok", "{a}");
}

#[tokio::test]
async fn the_defaults_are_the_notes() {
    let c = Config::default();
    assert_eq!(c.browser.origins, Vec::<String>::new());
    assert_eq!(c.browser.new_devices_per_ipv4_per_hour, 30);
    assert_eq!(c.browser.new_devices_per_ipv6_per_hour, 10);
    assert_eq!(c.browser.ping_ms, 30_000);
    assert_eq!(c.limits.new_devices_per_ip_per_hour, 10);
    // And a client library app connects with them.
    let relay = Relay::start().await;
    let (_c, _) = Client::connect(&relay.url(), &key("plain app"), &relay.opts(Mode::Push))
        .await
        .unwrap();
}
