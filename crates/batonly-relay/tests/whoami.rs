//! The client's address as the relay sees it (C74, #1622): `auth`'s `ok`
//! carries `seen_from`, and `GET /v1/whoami` answers `{"seen_from": ...}`
//! with nothing else, never cached, never readable by a web page, limited
//! per address, and refused when the relay cannot believe the address
//! (#492: a loopback peer sending `X-Forwarded-For` with `behind_proxy`
//! off).

mod common;

use std::time::Duration;

use batonly_relay_client::client::{Client, auth_frame};
use batonly_relay_client::frames::{self, Hello, Mode, SUBPROTOCOL, WHOAMI_PATH};
use common::{Relay, key, test_config};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

/// One raw HTTP/1.1 request to the relay: the status, the headers (names
/// in lower case) and the body.
async fn ask(relay: &Relay, method: &str, extra: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let req = format!(
        "{method} {WHOAMI_PATH} HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\n{extra}Connection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
        .await
        .expect("the relay closes the connection")
        .unwrap();
    let text = String::from_utf8_lossy(&got).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_owned())
}

fn json_body(body: &str) -> Value {
    // A chunked body would have size lines; the answer is small and sent
    // with its length.
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body:?}"))
}

#[tokio::test]
async fn whoami_says_only_the_address_and_keeps_it_out_of_caches_and_pages() {
    let relay = Relay::start().await;
    let (status, head, body) = ask(&relay, "GET", "").await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(
        json_body(&body),
        serde_json::json!({"seen_from": "127.0.0.1"})
    );
    assert!(head.contains("cache-control: no-store, private"), "{head}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(!head.contains("access-control-allow"), "{head}");
    assert!(!head.contains("set-cookie"), "{head}");
    // GET only.
    for method in ["POST", "PUT", "DELETE"] {
        let (status, head, body) = ask(&relay, method, "Content-Length: 0\r\n").await;
        assert_eq!(status, 405, "{method}: {head}");
        assert!(!body.contains("127.0.0.1"), "{method}: {body}");
    }
    let (status, head, _) = ask(&relay, "OPTIONS", "").await;
    assert_ne!(status, 200, "{head}");
    assert!(!head.contains("access-control-allow"), "{head}");
}

#[tokio::test]
async fn whoami_is_limited_per_address_with_the_upgrades() {
    let mut cfg = test_config();
    cfg.limits.upgrades_per_ip_per_min = 2;
    let relay = Relay::with_config(cfg).await;
    // The upgrade bucket holds twice the minute's rate.
    for _ in 0..4 {
        assert_eq!(ask(&relay, "GET", "").await.0, 200);
    }
    let (status, head, body) = ask(&relay, "GET", "").await;
    assert_eq!(status, 429, "{head}");
    assert!(head.contains("cache-control: no-store, private"), "{head}");
    assert!(!body.contains("127.0.0.1"), "{body}");
}

#[tokio::test]
async fn an_address_the_relay_cannot_believe_is_never_told() {
    // #492: a loopback peer with `X-Forwarded-For` while `behind_proxy` is
    // off: the address would be the local proxy's, shared by all.
    let relay = Relay::start().await;
    let (status, head, body) = ask(&relay, "GET", "X-Forwarded-For: 203.0.113.7\r\n").await;
    assert_eq!(status, 400, "{head}");
    assert!(!body.contains("seen_from"), "{body}");
    assert!(head.contains("cache-control: no-store, private"), "{head}");

    let answer = auth_with_xff(&relay, "203.0.113.7").await;
    assert_eq!(answer["op"], "ok", "{answer}");
    assert!(answer["session"].is_string(), "{answer}");
    assert!(answer.get("seen_from").is_none(), "{answer}");
}

/// Connect with `X-Forwarded-For: xff`, authenticate, and return the
/// relay's answer to `auth`.
async fn auth_with_xff(relay: &Relay, xff: &'static str) -> Value {
    let mut req = relay.url().into_client_request().unwrap();
    let h = req.headers_mut();
    h.insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(SUBPROTOCOL),
    );
    h.insert("X-Forwarded-For", HeaderValue::from_static(xff));
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let hello: Hello = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected hello, got {other:?}"),
    };
    let auth = auth_frame(
        &key("whoami-492"),
        &hello.nonce,
        "127.0.0.1",
        &relay.opts(Mode::Push),
    );
    ws.send(Message::Text(
        frames::to_text("auth", Some("1"), auth).into(),
    ))
    .await
    .unwrap();
    match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected an answer to auth, got {other:?}"),
    }
}

#[tokio::test]
async fn behind_a_proxy_the_proxys_client_is_told_and_ipv6_is_null() {
    let mut cfg = test_config();
    cfg.behind_proxy = true;
    let relay = Relay::with_config(cfg).await;
    let (status, _, body) = ask(&relay, "GET", "X-Forwarded-For: 10.9.9.9, 203.0.113.7\r\n").await;
    assert_eq!(status, 200);
    assert_eq!(
        json_body(&body),
        serde_json::json!({"seen_from": "203.0.113.7"})
    );
    let (status, _, body) = ask(&relay, "GET", "X-Forwarded-For: 2001:db8::1\r\n").await;
    assert_eq!(status, 200);
    assert_eq!(json_body(&body), serde_json::json!({"seen_from": null}));
    // IPv4 inside IPv6 is the IPv4 address.
    let (_, _, body) = ask(&relay, "GET", "X-Forwarded-For: ::ffff:198.51.100.4\r\n").await;
    assert_eq!(
        json_body(&body),
        serde_json::json!({"seen_from": "198.51.100.4"})
    );
}

#[tokio::test]
async fn auth_ok_carries_the_address_the_relay_sees() {
    let relay = Relay::start().await;
    let k = key("whoami-ok");
    let (_c, ok) = Client::connect(&relay.url(), &k, &relay.opts(Mode::Push))
        .await
        .expect("auth succeeds");
    assert_eq!(ok.seen_from.as_deref(), Some("127.0.0.1"));
    // An older relay's `ok` has no `seen_from`: it reads as `None`.
    let old: batonly_relay_client::frames::AuthOk =
        serde_json::from_str(r#"{"session": "s", "queued": 0}"#).unwrap();
    assert_eq!(old.seen_from, None);
}

#[tokio::test]
async fn the_client_learns_its_ipv4_address_and_nothing_from_an_older_relay() {
    use batonly_relay_client::whoami::{NotLearned, whoami};
    let relay = Relay::start().await;
    let within = Duration::from_secs(5);
    assert_eq!(
        whoami(&relay.url(), None, within).await,
        Ok(std::net::Ipv4Addr::LOCALHOST)
    );
    // A relay without `/v1/whoami` answers 404: nothing is learned.
    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/ws", old.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut s, _) = old.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });
    assert_eq!(
        whoami(&url, None, within).await,
        Err(NotLearned::Status(404))
    );
}
