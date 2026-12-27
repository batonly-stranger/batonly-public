//! `wss://` with rustls: a self-signed certificate, a client that trusts it,
//! and the relay's `hello` over TLS.

#![cfg(feature = "tls")]

mod common;

use std::sync::Arc;

use batonly_relay::config::{Config, TlsConfig};
use batonly_relay::mailbox::MemoryMailbox;
use futures_util::StreamExt;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

#[tokio::test]
async fn hello_over_wss() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()]).unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let config = Config {
        tls: Some(TlsConfig {
            cert: cert_path,
            key: key_path,
        }),
        relay_id: "relay.test".to_owned(),
        ..common::test_config()
    };
    let relay = common::Relay::with(config, Arc::new(MemoryMailbox::new())).await;
    assert!(relay.url().starts_with("wss://"));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert.cert.der().to_vec()))
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .unwrap();
    let port = relay.running.local_addr().port();
    let mut req = format!("wss://relay.test:{port}/v1/ws")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static("batonly.relay.v1"),
    );
    let (mut ws, resp) = tokio_tungstenite::client_async(req, tls).await.unwrap();
    assert_eq!(
        resp.headers().get("sec-websocket-protocol").unwrap(),
        "batonly.relay.v1"
    );
    let hello = ws.next().await.unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(hello.to_text().unwrap()).unwrap();
    assert_eq!(v["op"], "hello");
    assert_eq!(v["relay_id"], "relay.test");
}

#[test]
fn missing_tls_files_are_an_error() {
    let r = batonly_relay::listener::tls_acceptor(
        std::path::Path::new("/nonexistent/cert.pem"),
        std::path::Path::new("/nonexistent/key.pem"),
    );
    assert!(r.is_err());
}
