//! B's relay tunnel transport (#22, mode3.md § 3) against a real in-process
//! relay: B opens connection `conn` of an attempt through
//! `RelayTunnelTransport`, A's end is a plain `StreamConn`; bytes go both
//! ways, FIN is EOF, and dropping B's stream resets A's end.

use std::sync::Arc;
use std::time::Duration;

use batonly_connector::mode3::AttemptName;
use batonly_connector::mode3::relay_transport::{
    RelayEndpoint, RelayTunnelTransport, StreamTunnel,
};
use batonly_connector::mode3::tunnel::TunnelTransport;
use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, Uuid7};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, Options};
use batonly_relay_client::stream::frame::TunnelId;
use batonly_relay_client::stream::{LinkState, StreamConfig, StreamConn, Timing};
use ed25519_dalek::SigningKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T: Duration = Duration::from_secs(30);

async fn relay() -> batonly_relay::Running {
    let mut c = batonly_relay::config::Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        relay_id: "127.0.0.1".to_owned(),
        ..batonly_relay::config::Config::default()
    };
    c.timeouts.sweep_ms = 3_600_000;
    c.timeouts.shutdown_grace_ms = 2_000;
    batonly_relay::start(
        c,
        Arc::new(MemoryMailbox::new()),
        Arc::new(batonly_relay_client::clock::SystemClock),
    )
    .await
    .unwrap()
}

fn id(k: &SigningKey) -> DeviceId {
    DeviceId::from_verifying_key(&k.verifying_key())
}

fn timing() -> Timing {
    Timing {
        reconnect_min: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(200),
        give_up_after: Some(Duration::from_secs(20)),
        ..Timing::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one scenario, conn 0 then conn 1
async fn b_opens_an_attempts_conn_over_the_relay_stream() {
    let relay = relay().await;
    let (ka, kb) = (
        SigningKey::from_bytes(&[0xa; 32]),
        SigningKey::from_bytes(&[0xb; 32]),
    );
    // Both devices need a mailbox and must allow each other.
    let (mut ca, _) = Client::connect(&relay.ws_url(), &ka, &Options::default())
        .await
        .unwrap();
    let (mut cb, _) = Client::connect(&relay.ws_url(), &kb, &Options::default())
        .await
        .unwrap();
    ca.peers_allow(&id(&kb)).await.unwrap();
    cb.peers_allow(&id(&ka)).await.unwrap();
    let stream_url = cb
        .hello()
        .stream_url
        .clone()
        .expect("the relay serves streams");

    let tunnel_id: Uuid7 = "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap();
    let secret = StreamSecret::from_bytes([9; 32]);
    let b = RelayTunnelTransport::new(RelayEndpoint {
        relay_url: relay.ws_url(),
        stream_url: stream_url.clone(),
        key: kb.clone().into(),
        options: Options::default(),
        timing: timing(),
    });
    let attempt = AttemptName::new("019a7a3e-7400-7000-8000-0000000000f1").unwrap();
    b.register(
        attempt.clone(),
        StreamTunnel {
            tunnel_id: tunnel_id.clone(),
            stream_secret: secret.clone(),
            peer: id(&ka),
        },
    );
    let a_cfg = |conn| StreamConfig {
        relay_url: relay.ws_url(),
        stream_url: stream_url.clone(),
        key: ka.clone(),
        peer: id(&kb),
        secret: secret.clone(),
        tunnel_id: TunnelId::from(&tunnel_id),
        conn,
        options: Options::default(),
        timing: timing(),
    };

    // conn 0: an SSH-like exchange, then B's side closes cleanly.
    let (a, b0) = tokio::time::timeout(T, async {
        tokio::join!(StreamConn::connect(a_cfg(0)), b.connect(&attempt, 0))
    })
    .await
    .unwrap();
    let (mut a, mut b0) = (a.unwrap(), b0.unwrap());
    let mut l0 = b.link_state(&attempt, 0).expect("conn 0's link state");
    assert_eq!(*l0.borrow(), LinkState::Attached);
    assert!(b.link_state(&attempt, 1).is_none());
    b0.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await.unwrap();
    a.write_all(b"SSH-2.0-batonly-sandbox\r\n").await.unwrap();
    let mut buf = [0u8; 21];
    a.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"SSH-2.0-OpenSSH_9.9\r\n");
    let mut buf = [0u8; 25];
    b0.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"SSH-2.0-batonly-sandbox\r\n");
    a.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(T, b0.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty(), "A's FIN is EOF on B");

    // Dropping B's stream ends conn 0: A sees a reset.
    drop(b0);
    let err = tokio::time::timeout(T, a.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset, "{err}");
    tokio::time::timeout(T, l0.wait_for(|s| *s == LinkState::Dead))
        .await
        .unwrap()
        .unwrap();

    // conn 1 is a fresh stream.
    let (a1, b1) = tokio::time::timeout(T, async {
        tokio::join!(StreamConn::connect(a_cfg(1)), b.connect(&attempt, 1))
    })
    .await
    .unwrap();
    let (mut a1, mut b1) = (a1.unwrap(), b1.unwrap());
    b1.write_all(b"again").await.unwrap();
    let mut buf = [0u8; 5];
    a1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"again");
    // Only the latest conn is kept; unregistering drops it.
    assert!(b.link_state(&attempt, 0).is_none());
    assert_eq!(
        *b.link_state(&attempt, 1).unwrap().borrow(),
        LinkState::Attached
    );
    // A new registration of the attempt starts without stale link state.
    b.register(
        attempt.clone(),
        StreamTunnel {
            tunnel_id: tunnel_id.clone(),
            stream_secret: secret.clone(),
            peer: id(&ka),
        },
    );
    assert!(b.link_state(&attempt, 1).is_none());
    b.unregister(&attempt);
    assert!(b.link_state(&attempt, 1).is_none());

    // An attempt the transport doesn't know.
    let other = AttemptName::new("unknown").unwrap();
    let Err(err) = b.connect(&other, 0).await else {
        panic!("connected an unknown attempt");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

/// R929-3 (plan § 2.3 6c): the sign-in guard is asked before every sign-in
/// of a live stream, redials included. A stream that is up when the old ID's
/// session is closed does not sign in again: when its relay connection drops
/// it ends (an error on read) instead of redialling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_stream_does_not_redial_once_the_guard_refuses() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let relay = relay().await;
    let (ka, kb) = (
        SigningKey::from_bytes(&[0xa; 32]),
        SigningKey::from_bytes(&[0xb; 32]),
    );
    let (mut ca, _) = Client::connect(&relay.ws_url(), &ka, &Options::default())
        .await
        .unwrap();
    let (mut cb, _) = Client::connect(&relay.ws_url(), &kb, &Options::default())
        .await
        .unwrap();
    ca.peers_allow(&id(&kb)).await.unwrap();
    cb.peers_allow(&id(&ka)).await.unwrap();
    let stream_url = cb.hello().stream_url.clone().unwrap();
    let tunnel_id: Uuid7 = "019a7a3e-7400-7000-8000-0000000000f2".parse().unwrap();
    let secret = StreamSecret::from_bytes([8; 32]);

    let barred = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicUsize::new(0));
    let signer: batonly_connector::identity_handle::SignerHandle = kb.clone().into();
    {
        let (b, n) = (Arc::clone(&barred), Arc::clone(&asked));
        assert!(signer.set_sign_in_guard(Arc::new(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            if b.load(Ordering::SeqCst) {
                Err(batonly_connector::identity_handle::SignInRefused(
                    "closed".into(),
                ))
            } else {
                Ok(())
            }
        })));
    }
    let b = RelayTunnelTransport::new(RelayEndpoint {
        relay_url: relay.ws_url(),
        stream_url: stream_url.clone(),
        key: signer,
        options: Options::default(),
        timing: timing(),
    });
    let attempt = AttemptName::new("019a7a3e-7400-7000-8000-0000000000f2").unwrap();
    b.register(
        attempt.clone(),
        StreamTunnel {
            tunnel_id: tunnel_id.clone(),
            stream_secret: secret.clone(),
            peer: id(&ka),
        },
    );
    let a_cfg = StreamConfig {
        relay_url: relay.ws_url(),
        stream_url,
        key: ka.clone(),
        peer: id(&kb),
        secret,
        tunnel_id: TunnelId::from(&tunnel_id),
        conn: 0,
        options: Options::default(),
        timing: timing(),
    };
    let (a, b0) = tokio::time::timeout(T, async {
        tokio::join!(StreamConn::connect(a_cfg), b.connect(&attempt, 0))
    })
    .await
    .unwrap();
    let (_a, mut b0) = (a.unwrap(), b0.unwrap());
    // Up; now the old ID's session is closed, and the relay drops the link.
    barred.store(true, Ordering::SeqCst);
    let asked_up = asked.load(Ordering::SeqCst);
    relay.shutdown().await.unwrap();
    let mut buf = [0u8; 1];
    let end = tokio::time::timeout(Duration::from_secs(10), b0.read(&mut buf))
        .await
        .expect("the stream redialled (or waited to) instead of ending");
    assert!(end.is_err(), "{end:?}");
    assert!(
        asked.load(Ordering::SeqCst) > asked_up,
        "the guard was asked before the redial"
    );
}
