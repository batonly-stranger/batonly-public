//! `limits.max_connections` and `limits.max_tls_handshakes` (#38): sockets
//! over either bound are closed at accept, and a slot frees when its
//! connection (or handshake) ends.

mod common;

use std::sync::Arc;
use std::time::Duration;

use batonly_relay_client::client::Client;
use batonly_relay_client::frames::Mode;
use common::{Relay, key, test_config};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Whether the relay closes a fresh TCP connection on its own within a
/// moment (over a limit) or keeps it open (accepted).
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

async fn eventually(mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..50 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("condition never held");
}

#[tokio::test]
async fn connections_over_the_limit_are_closed_and_slots_come_back() {
    let mut cfg = test_config();
    cfg.limits.max_connections = 2;
    let relay = Relay::with_config(cfg).await;
    // Two idle sockets fill both slots.
    let s1 = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    let s2 = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    // The relay counts the sockets after it accepted them: ask until it does.
    eventually(async || closed_at_once(&relay).await).await;
    assert!(
        Client::connect(&relay.url(), &key("over"), &relay.opts(Mode::Push))
            .await
            .is_err()
    );
    drop((s1, s2));
    // Freed slots: a WebSocket gets in, and holds its slot after the upgrade.
    let mut ws = None;
    eventually(async || {
        ws = Client::connect(&relay.url(), &key("in"), &relay.opts(Mode::Push))
            .await
            .ok();
        ws.is_some()
    })
    .await;
    let _other = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    // The WebSocket and the idle socket hold both slots.
    eventually(async || closed_at_once(&relay).await).await;
    drop(ws);
    eventually(async || !closed_at_once(&relay).await).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn tls_handshakes_over_the_limit_are_closed() {
    use batonly_relay::config::TlsConfig;
    use batonly_relay::mailbox::MemoryMailbox;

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
    cfg.limits.max_tls_handshakes = 1;
    let relay = Relay::with(cfg, Arc::new(MemoryMailbox::new())).await;

    // A socket that never starts its handshake holds the only permit.
    let stalled = TcpStream::connect(relay.running.local_addr())
        .await
        .unwrap();
    // The second handshake is refused.
    eventually(async || closed_at_once(&relay).await).await;
    // Its end fails the handshake and frees the permit.
    drop(stalled);
    eventually(async || !closed_at_once(&relay).await).await;
}
