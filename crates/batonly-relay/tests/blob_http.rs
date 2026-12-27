//! The memory blob backend's HTTP edges behind a CDN (#38): a chunked
//! upload (no `Content-Length`) gets a clear 411, and downloads are
//! `Cache-Control: no-store, private`.

mod common;

use batonly_relay::config::BlobBackend;
use batonly_relay_client::frames::Mode;
use common::{Relay, id_of, key, test_config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Send one raw HTTP/1.1 request to the relay and return the response text.
async fn raw(relay: &Relay, request: String) -> String {
    let mut s = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").unwrap().1;
    &rest[rest.find('/').unwrap()..]
}

#[tokio::test]
async fn chunked_upload_is_refused_with_411_and_downloads_are_not_cacheable() {
    let mut cfg = test_config();
    cfg.blobs.backend = BlobBackend::Memory;
    let relay = Relay::with_config(cfg).await;
    let (ka, kb) = (key("http A"), key("http B"));
    let mut a = relay.connect(&ka, Mode::Pull).await;
    a.peers_allow(&id_of(&kb)).await.unwrap();
    let slot = a
        .blob_put(40, &[id_of(&kb)], relay.now() + 3_600_000)
        .await
        .unwrap();
    let path = path_of(&slot.url).to_owned();

    let chunked = raw(
        &relay,
        format!(
            "PUT {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n28\r\n{}\r\n0\r\n\r\n",
            "a".repeat(40)
        ),
    )
    .await;
    assert!(chunked.starts_with("HTTP/1.1 411"), "{chunked}");
    assert!(chunked.contains("Content-Length is required"), "{chunked}");

    let wrong = raw(
        &relay,
        format!(
            "PUT {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{}",
            "a".repeat(39)
        ),
    )
    .await;
    assert!(wrong.starts_with("HTTP/1.1 403"), "{wrong}");

    let ok = raw(
        &relay,
        format!(
            "PUT {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{}",
            "a".repeat(40)
        ),
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");

    let get = a.blob_get(&slot.blob_id).await.unwrap();
    let got = raw(
        &relay,
        format!(
            "GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            path_of(&get.url)
        ),
    )
    .await;
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    assert!(
        got.to_ascii_lowercase()
            .contains("cache-control: no-store, private"),
        "{got}"
    );
}
