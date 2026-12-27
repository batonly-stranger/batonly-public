//! #181: can our own code corrupt the TLS record stream to the relay?
//!
//! The #39 gate saw rustls' "cannot decrypt peer's message" on connectors'
//! WebSocket connections to the staging relay. One way a client can cause a bad record
//! is by cancelling a write half-way through a TLS record (a `timeout` or
//! `select!` around a send) and then writing something else. These tests
//! cancel WebSocket sends and reads at random points, mid-flush, over a
//! real TLS connection, and check that every byte still arrives intact and
//! no TLS error is raised on either side: with tungstenite and tokio-rustls
//! the frame and its records stay in their buffers, so the next operation
//! finishes them.

#![cfg(feature = "tls")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use batonly_relay::config::{Config, TlsConfig};
use batonly_relay::mailbox::MemoryMailbox;
use batonly_relay_client::client::{Client, DisconnectCause};
use batonly_relay_client::frames::Mode;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

/// A tiny deterministic generator: the test must not depend on luck.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A message whose content proves its integrity: the sequence number, then
/// a pattern derived from it.
fn message(seq: u64, len: usize) -> Vec<u8> {
    let mut m = seq.to_be_bytes().to_vec();
    m.extend((0..len).map(|i| u8::try_from((i as u64 ^ seq) % 251).unwrap()));
    m
}

/// The sequence number of `m`, after checking its content.
fn check(m: &[u8]) -> u64 {
    let seq = u64::from_be_bytes(m[..8].try_into().unwrap());
    assert_eq!(
        m,
        message(seq, m.len() - 8).as_slice(),
        "message {seq} corrupted"
    );
    seq
}

fn self_signed(name: &str) -> rcgen::CertifiedKey<rcgen::KeyPair> {
    rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap()
}

fn client_config(cert: &rcgen::CertifiedKey<rcgen::KeyPair>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert.cert.der().to_vec()))
        .unwrap();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

const SENT: u64 = 300;
/// Socket buffers far smaller than the frames, on every OS, so that sends
/// stall mid-flush and the timeouts cut them there.
const SOCKET_BUFFER: u32 = 8 * 1024;
const END: &[u8] = b"END";

/// WebSocket over TLS; the client cancels sends and reads at random points
/// while the server reads slowly (so sends stall mid-flush) and writes back.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario, both ends
async fn cancelled_sends_and_reads_never_corrupt_the_tls_stream() {
    let cert = self_signed("relay.test");
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
    socket.set_send_buffer_size(SOCKET_BUFFER).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        let (mut sink, mut stream) = ws.split();
        let writer = tokio::spawn(async move {
            let mut rng = Lcg(7);
            for seq in 0..SENT {
                let len = usize::try_from(rng.below(64 * 1024)).unwrap();
                sink.send(Message::Binary(message(seq, len).into()))
                    .await
                    .unwrap();
            }
            sink.send(Message::Binary(END.to_vec().into()))
                .await
                .unwrap();
            sink
        });
        // Read slowly so that the client's sends stall in the middle of
        // writing their records.
        let mut seen = Vec::new();
        loop {
            let m = stream
                .next()
                .await
                .expect("client hung up")
                .expect("server read");
            let data = m.into_data();
            if data.as_ref() == END {
                break;
            }
            let seq = check(&data);
            assert!(seen.last().is_none_or(|&l| seq > l), "{seq} out of order");
            seen.push(seq);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let _ = writer.await.unwrap();
        seen
    });

    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(SOCKET_BUFFER).unwrap();
    socket.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
    let tcp = socket.connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_config(&cert))
        .connect(ServerName::try_from("relay.test").unwrap(), tcp)
        .await
        .unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async("wss://relay.test/", tls)
        .await
        .unwrap();
    let mut rng = Lcg(42);
    let (mut completed, mut cancelled, mut got) = (Vec::new(), 0u32, Vec::new());
    let mut server_done = false;
    for seq in 0..SENT {
        let len = usize::try_from(rng.below(256 * 1024)).unwrap();
        let wait = Duration::from_micros(rng.below(400));
        match timeout(wait, ws.send(Message::Binary(message(seq, len).into()))).await {
            Ok(r) => {
                r.expect("client send");
                completed.push(seq);
            }
            Err(_) => cancelled += 1,
        }
        // A read cancelled at a random point, as `select!` does.
        while !server_done {
            let Ok(m) = timeout(Duration::from_micros(rng.below(300)), ws.next()).await else {
                break;
            };
            let data = m.expect("server hung up").expect("client read").into_data();
            if data.as_ref() == END {
                server_done = true;
            } else {
                got.push(check(&data));
            }
        }
    }
    ws.send(Message::Binary(END.to_vec().into()))
        .await
        .expect("client send END");
    while !server_done {
        let data = ws
            .next()
            .await
            .expect("server hung up")
            .expect("client read")
            .into_data();
        if data.as_ref() == END {
            server_done = true;
        } else {
            got.push(check(&data));
        }
    }
    let seen = server.await.unwrap();

    eprintln!("{cancelled} of {SENT} sends cancelled");
    // With 8 KiB socket buffers and frames of up to 256 KiB, most sends
    // stall; a handful is enough to prove the point on any OS.
    assert!(cancelled >= 5, "only {cancelled} sends were cancelled");
    // Every send that completed arrived, in order; a cancelled one arrives
    // whole or not at all (cancelled before tungstenite took the frame).
    for seq in &completed {
        assert!(seen.contains(seq), "completed send {seq} lost");
    }
    assert_eq!(got, (0..SENT).collect::<Vec<_>>(), "server to client");
}

async fn tls_relay(
    cert: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> (common::Relay, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let config = Config {
        tls: Some(TlsConfig {
            cert: cert_path,
            key: key_path,
        }),
        ..common::test_config()
    };
    let relay = common::Relay::with(config, Arc::new(MemoryMailbox::new())).await;
    assert!(relay.url().starts_with("wss://127.0.0.1:"));
    (relay, dir)
}

/// The relay client over `wss://`: requests and pings cut short by
/// timeouts leave the connection usable, and a close from the relay is
/// classified with its code and reason.
#[tokio::test]
async fn relay_client_survives_cancelled_requests_and_reports_closes() {
    let cert = self_signed("127.0.0.1");
    let (relay, _dir) = tls_relay(&cert).await;
    let key = common::key("tls-cancel");
    let opts = batonly_relay_client::client::Options {
        tls: Some(client_config(&cert)),
        ..relay.opts(Mode::Push)
    };
    let (mut c, _) = Client::connect(&relay.url(), &key, &opts).await.unwrap();
    assert!(
        c.tls_summary().is_some_and(|t| t.starts_with("TLSv1_3/")),
        "{:?}",
        c.tls_summary()
    );
    let mut rng = Lcg(3);
    for _ in 0..200 {
        let wait = Duration::from_micros(rng.below(2_000));
        if rng.below(2) == 0 {
            let _ = timeout(wait, c.ping()).await;
        } else {
            let _ = timeout(wait, c.peers_list()).await;
        }
    }
    // Answers to cancelled requests are skipped by `rid`.
    assert_eq!(c.peers_list().await.unwrap(), Vec::<String>::new());
    let t = c.traffic();
    assert!(t.frames_out > 100 && t.bytes_in > 0, "{t:?}");

    // A second connection for the same device replaces this one.
    let (_newer, _) = Client::connect(&relay.url(), &key, &opts).await.unwrap();
    let e = c.next_event().await.unwrap_err();
    let cause = c.disconnect_cause(&e);
    assert!(
        matches!(&cause, DisconnectCause::WsClose { code: Some(_), reason } if reason.contains("replaced")),
        "{cause:?}"
    );
    let report = c.disconnect_report(&cause);
    assert!(report.starts_with("cause=ws-close code="), "{report}");
    assert!(report.contains(" tls=TLSv1_3/"), "{report}");
}

/// A TCP proxy to `upstream` that, once `corrupt` is set, flips one byte
/// inside the next chunk from the relay: a middlebox changing a record.
async fn corrupting_proxy(
    upstream: std::net::SocketAddr,
    corrupt: Arc<std::sync::atomic::AtomicBool>,
) -> std::net::SocketAddr {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (down, _) = listener.accept().await.unwrap();
        let up = TcpStream::connect(upstream).await.unwrap();
        let (mut down_r, mut down_w) = down.into_split();
        let (mut up_r, mut up_w) = up.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut down_r, &mut up_w).await;
        });
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match up_r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            // Byte 6 is past the 5-byte record header: ciphertext.
            if n > 6 && corrupt.swap(false, Ordering::SeqCst) {
                buf[6] ^= 0x01;
            }
            if down_w.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    addr
}

/// What a record changed in transit looks like: rustls' "cannot decrypt
/// peer's message", the #181 error, classified as `TlsDecrypt`. Our own
/// code is not involved: the proxy flips one bit.
#[tokio::test]
async fn a_record_changed_in_transit_is_a_tls_decrypt_error() {
    let cert = self_signed("127.0.0.1");
    let (relay, _dir) = tls_relay(&cert).await;
    let corrupt = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let proxy = corrupting_proxy(relay.running.local_addr(), Arc::clone(&corrupt)).await;
    let opts = batonly_relay_client::client::Options {
        tls: Some(client_config(&cert)),
        relay_id: Some("127.0.0.1".to_owned()),
        ..relay.opts(Mode::Push)
    };
    let url = format!("wss://127.0.0.1:{}/v1/ws", proxy.port());
    let (mut c, _) = Client::connect(&url, &common::key("tls-corrupt"), &opts)
        .await
        .unwrap();
    corrupt.store(true, std::sync::atomic::Ordering::SeqCst);
    c.ping().await.unwrap();
    let e = timeout(Duration::from_secs(10), c.next_event())
        .await
        .expect("an error, not a hang")
        .unwrap_err();
    assert!(
        e.to_string().contains("cannot decrypt peer's message"),
        "{e}"
    );
    let cause = c.disconnect_cause(&e);
    assert_eq!(cause, DisconnectCause::TlsDecrypt);
    assert!(
        c.disconnect_report(&cause)
            .starts_with("cause=tls-decrypt-error"),
    );
}
