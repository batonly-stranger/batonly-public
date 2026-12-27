//! The metrics endpoint (#38): Prometheus text on its own loopback
//! listener, never on the public one, with no device IDs, addresses or
//! frame fields in it.

#![allow(clippy::many_single_char_names)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use batonly_relay::mailbox::SqliteMailbox;
use batonly_relay_client::client::{self, ClientError};
use batonly_relay_client::frames::{ErrorCode, Mode};
use common::{Relay, envelope_with, id_of, key, test_config, uuid7};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A plain HTTP/1.1 GET; the whole response, head and body.
async fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

fn metrics_config() -> batonly_relay::config::Config {
    let mut c = test_config();
    c.metrics.listen = Some("127.0.0.1:0".parse().unwrap());
    c
}

/// Samples by series (name plus labels), checking the text format on the way:
/// every sample's metric has `# HELP` and `# TYPE` before it, and every value
/// is a number.
fn parse(body: &str) -> BTreeMap<String, f64> {
    let mut typed = std::collections::HashSet::new();
    let mut helped = std::collections::HashSet::new();
    let mut out = BTreeMap::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            helped.insert(rest.split(' ').next().unwrap().to_owned());
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut it = rest.split(' ');
            let name = it.next().unwrap().to_owned();
            let kind = it.next().unwrap();
            assert!(["counter", "gauge"].contains(&kind), "{line}");
            if kind == "counter" {
                assert!(name.ends_with("_total"), "counter without _total: {name}");
            }
            assert!(typed.insert(name), "TYPE twice: {line}");
            continue;
        }
        assert!(
            !line.is_empty() && !line.starts_with('#'),
            "stray line {line:?}"
        );
        let (series, value) = line.rsplit_once(' ').expect("series and value");
        let name = series.split('{').next().unwrap();
        assert!(
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                && name.starts_with("batonly_relay_"),
            "metric name {name}"
        );
        assert!(
            typed.contains(name) && helped.contains(name),
            "no HELP/TYPE for {name}"
        );
        let v: f64 = value.parse().unwrap_or_else(|_| panic!("value in {line}"));
        assert!(
            out.insert(series.to_owned(), v).is_none(),
            "duplicate {series}"
        );
    }
    out
}

/// Label names used anywhere in the exposition.
fn label_names(body: &str) -> std::collections::BTreeSet<String> {
    body.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let open = l.find('{')?;
            let close = l.find('}')?;
            Some(l[open + 1..close].to_owned())
        })
        .flat_map(|labels| {
            labels
                .split(',')
                .map(|kv| kv.split('=').next().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .collect()
}

async fn scrape(relay: &Relay) -> (String, BTreeMap<String, f64>) {
    let addr = relay.running.metrics_addr().expect("metrics on");
    let resp = get(addr, "/metrics").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    let lower = resp.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: text/plain; version=0.0.4"),
        "{resp}"
    );
    assert!(lower.contains("cache-control: no-store"), "{resp}");
    let body = resp.split_once("\r\n\r\n").unwrap().1.to_owned();
    let samples = parse(&body);
    (body, samples)
}

#[tokio::test]
async fn metrics_are_off_by_default() {
    let relay = Relay::start().await;
    assert_eq!(relay.running.metrics_addr(), None);
    let resp = get(relay.running.local_addr(), "/metrics").await;
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
}

#[tokio::test]
async fn metrics_are_never_served_on_the_public_listener() {
    let relay = Relay::with_config(metrics_config()).await;
    let public = relay.running.local_addr();
    let metrics = relay.running.metrics_addr().unwrap();
    assert_ne!(public, metrics);
    assert!(metrics.ip().is_loopback());
    for path in ["/metrics", "/metrics/", "/v1/metrics"] {
        let resp = get(public, path).await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{path}: {resp}");
        assert!(!resp.contains("batonly_relay_"), "{path}: {resp}");
    }
    // And the metrics listener serves nothing else.
    for path in ["/health", "/v1/ws", "/"] {
        let resp = get(metrics, path).await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{path}: {resp}");
    }
}

#[tokio::test]
async fn a_non_loopback_metrics_listener_does_not_start() {
    let mut c = test_config();
    c.metrics.listen = Some("0.0.0.0:0".parse().unwrap());
    let r = batonly_relay::start(
        c,
        Arc::new(batonly_relay::mailbox::MemoryMailbox::new()),
        Arc::new(batonly_relay_client::clock::SystemClock),
    )
    .await;
    assert!(r.is_err(), "0.0.0.0 refused");
}

#[tokio::test]
async fn metrics_count_traffic_without_naming_devices() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = metrics_config();
    cfg.limits.fetch_per_min = 1; // burst 2
    cfg.limits.mailbox_items = 4000;
    let mb = Arc::new(SqliteMailbox::open(&dir.path().join("relay.db")).unwrap());
    let relay = Relay::with(cfg, mb).await;

    let (_, before) = scrape(&relay).await;
    assert_eq!(before["batonly_relay_healthy"], 1.0);
    assert_eq!(before["batonly_relay_mailbox_stats_ok"], 1.0);
    assert_eq!(before["batonly_relay_mailbox_devices"], 0.0);
    assert_eq!(before["batonly_relay_mailbox_items_limit"], 4000.0);
    assert_eq!(before["batonly_relay_unreadable_items_dropped_total"], 0.0);
    assert!(before["batonly_relay_uptime_seconds"] >= 0.0);
    assert_eq!(
        before[&format!(
            "batonly_relay_build_info{{version=\"{}\"}}",
            batonly_core::VERSION
        )],
        1.0
    );
    assert!(
        !before.keys().any(|k| k.starts_with("batonly_relay_blob")),
        "blobs off: no blob metrics"
    );

    let (ka, kb) = (key("metrics A"), key("metrics B"));
    let mut a = relay.connect(&ka, Mode::Push).await;
    let mut b = relay.connect(&kb, Mode::Pull).await;
    b.peers_allow(&id_of(&ka)).await.unwrap();
    for _ in 0..3 {
        let env = envelope_with(&ka, &id_of(&kb), &uuid7(), relay.now(), 60, 272);
        a.push(&env, None).await.unwrap();
    }
    let (items, _) = b.fetch(0, 10).await.unwrap();
    assert_eq!(items.len(), 3);
    b.fetch(0, 10).await.unwrap();
    let e = b.fetch(0, 10).await.unwrap_err();
    assert!(matches!(
        e,
        ClientError::Relay {
            code: ErrorCode::RateLimited,
            ..
        }
    ));
    // A failed auth: signed by another key.
    let (mut raw, hello) = client::connect_raw(&relay.url()).await.unwrap();
    let mut v = serde_json::to_value(client::auth_frame(
        &key("someone"),
        &hello.nonce,
        "127.0.0.1",
        &relay.opts(Mode::Push),
    ))
    .unwrap();
    let other = client::auth_frame(
        &key("else"),
        &hello.nonce,
        "127.0.0.1",
        &relay.opts(Mode::Push),
    );
    v["sig"] = json!(other.sig);
    v["op"] = json!("auth");
    v["rid"] = json!("1");
    raw.send_text(v.to_string()).await.unwrap();
    let ans = raw.recv_json().await.unwrap();
    assert_eq!(ans["code"], "relay.auth_failed");
    raw.closed().await;

    let (body, m) = scrape(&relay).await;
    assert_eq!(m["batonly_relay_connections{state=\"authed\"}"], 2.0);
    assert_eq!(m["batonly_relay_auths_total"], 2.0);
    assert_eq!(m["batonly_relay_auth_failures_total"], 1.0);
    assert_eq!(m["batonly_relay_websocket_upgrades_total"], 3.0);
    assert_eq!(m["batonly_relay_envelopes_pushed_total"], 3.0);
    assert!(m["batonly_relay_items_delivered_total"] >= 3.0);
    assert_eq!(m["batonly_relay_rate_limited_total{bucket=\"fetch\"}"], 1.0);
    assert_eq!(m["batonly_relay_rate_limited_total{bucket=\"push\"}"], 0.0);
    assert_eq!(m["batonly_relay_rate_limited_total{bucket=\"other\"}"], 0.0);
    assert_eq!(m["batonly_relay_mailbox_devices"], 2.0);
    assert_eq!(m["batonly_relay_mailbox_items"], 3.0);
    assert_eq!(m["batonly_relay_mailbox_max_items"], 3.0);
    assert!(m["batonly_relay_mailbox_bytes"] > 0.0);

    // Privacy: the only labels are version, state and bucket, and no device
    // ID, envelope ID or address appears anywhere.
    let labels = label_names(&body);
    assert!(
        labels
            .iter()
            .all(|l| ["version", "state", "bucket"].contains(&l.as_str())),
        "{labels:?}"
    );
    for secret in [
        id_of(&ka).as_str().to_owned(),
        id_of(&kb).as_str().to_owned(),
        "127.0.0.1".to_owned(),
    ] {
        assert!(!body.contains(&secret), "{secret} in metrics");
    }

    // Expiry is counted by the sweep.
    relay.clock.advance_ms(61_000);
    relay.running.sweep().await.unwrap();
    let (_, m) = scrape(&relay).await;
    assert_eq!(m["batonly_relay_envelopes_expired_total"], 3.0);
}

#[tokio::test]
async fn blob_metrics_with_the_memory_backend() {
    let mut cfg = metrics_config();
    cfg.blobs.backend = batonly_relay::config::BlobBackend::Memory;
    let relay = Relay::with_config(cfg).await;
    let (_, m) = scrape(&relay).await;
    assert_eq!(m["batonly_relay_blob_stats_ok"], 1.0);
    assert_eq!(m["batonly_relay_blobs"], 0.0);
    assert_eq!(m["batonly_relay_blob_bytes"], 0.0);
    assert_eq!(
        m["batonly_relay_blob_limit_bytes"],
        256.0 * 1024.0 * 1024.0,
        "memory_max_bytes"
    );
    let mut cfg = metrics_config();
    cfg.blobs.backend = batonly_relay::config::BlobBackend::Memory;
    cfg.blobs.max_total_bytes = Some(200 * 1024 * 1024);
    let relay = Relay::with_config(cfg).await;
    let (_, m) = scrape(&relay).await;
    assert_eq!(
        m["batonly_relay_blob_limit_bytes"],
        200.0 * 1024.0 * 1024.0,
        "the tighter max_total_bytes"
    );
}

#[tokio::test]
async fn the_metrics_port_must_be_free() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut c = test_config();
    c.metrics.listen = Some(taken.local_addr().unwrap());
    let r = batonly_relay::start(
        c,
        Arc::new(batonly_relay::mailbox::MemoryMailbox::new()),
        Arc::new(batonly_relay_client::clock::SystemClock),
    )
    .await;
    assert!(r.is_err());
}
