//! The TCP listener behind axum: plain, or TLS with rustls.
//!
//! TLS handshakes run in their own tasks with a timeout, so a client that
//! stalls mid-handshake cannot hold up `accept` for everyone else. Two
//! bounds keep a flood of sockets from exhausting the relay (#38):
//!
//! - `limits.max_connections`: every accepted connection holds a slot until
//!   it closes, through the HTTP request and the WebSocket after the
//!   upgrade (the slot lives in the [`Stream`]). A socket accepted with no
//!   slot free is closed at once.
//! - `limits.max_tls_handshakes`: handshakes in progress. A socket accepted
//!   while that many are running is closed before any TLS work.
//! - `limits.preauth_per_ip` (#145): when the TCP peer is the client (not a
//!   trusted proxy), connections from its address that have not yet
//!   authenticated, handshakes included ([`crate::ip_limits`]). A socket
//!   over it is closed at accept, before any TLS work.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
#[cfg(feature = "tls")]
use tokio::sync::mpsc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ip_limits::{PeerGate, PreAuth};

/// A connection: plain TCP or TLS over TCP, holding its connection slot
/// and, until it authenticates, its per-IP pre-auth slot.
#[derive(Debug)]
pub struct Stream {
    io: Io,
    _slot: OwnedSemaphorePermit,
    preauth: PreAuth,
}

impl Stream {
    /// The connection's pre-auth slot (empty behind a trusted proxy).
    #[must_use]
    pub fn preauth(&self) -> PreAuth {
        self.preauth.clone()
    }
}

#[derive(Debug)]
enum Io {
    /// Plain TCP (loopback, or behind a TLS-terminating proxy).
    Plain(TcpStream),
    /// TLS.
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().io {
            Io::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// The relay's listener.
#[derive(Debug)]
pub enum RelayListener {
    /// Plain TCP.
    Plain {
        /// The socket.
        tcp: TcpListener,
        /// Connection slots.
        slots: Arc<Semaphore>,
        /// Per-IP pre-auth slots.
        gate: Arc<PeerGate>,
    },
    /// TLS: handshakes happen in background tasks that hand finished streams over.
    #[cfg(feature = "tls")]
    Tls {
        /// Finished handshakes.
        rx: mpsc::Receiver<(Stream, SocketAddr)>,
        /// The bound address.
        local: SocketAddr,
    },
}

/// Accept the next socket, retrying after transient errors.
async fn accept_tcp(tcp: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match tcp.accept().await {
            Ok((s, a)) => {
                let _ = s.set_nodelay(true);
                return (s, a);
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
        }
    }
}

impl RelayListener {
    /// Listen for plain TCP, serving at most `max_connections` at once and
    /// admitting each through `gate`.
    #[must_use]
    pub fn plain(tcp: TcpListener, max_connections: usize, gate: Arc<PeerGate>) -> Self {
        Self::Plain {
            tcp,
            slots: Arc::new(Semaphore::new(max_connections)),
            gate,
        }
    }

    /// Listen with TLS using `acceptor`, serving at most `max_connections`
    /// at once with at most `max_handshakes` handshakes in progress, and
    /// admitting each socket through `gate` before its handshake.
    ///
    /// # Errors
    ///
    /// The listener has no local address.
    #[cfg(feature = "tls")]
    pub fn tls(
        tcp: TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        max_connections: usize,
        max_handshakes: usize,
        gate: Arc<PeerGate>,
    ) -> io::Result<Self> {
        let local = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        let slots = Arc::new(Semaphore::new(max_connections));
        let handshakes = Arc::new(Semaphore::new(max_handshakes));
        tokio::spawn(async move {
            loop {
                let (sock, addr) = accept_tcp(&tcp).await;
                if tx.is_closed() {
                    return;
                }
                // Over any bound: close the socket before any TLS work.
                let Some(preauth) = gate.admit(addr.ip()) else {
                    continue;
                };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let Ok(hs_permit) = Arc::clone(&handshakes).try_acquire_owned() else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let handoff = tx.clone();
                tokio::spawn(async move {
                    let hs = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        acceptor.accept(sock),
                    )
                    .await;
                    drop(hs_permit);
                    if let Ok(Ok(tls)) = hs {
                        let stream = Stream {
                            io: Io::Tls(Box::new(tls)),
                            _slot: slot,
                            preauth,
                        };
                        let _ = handoff.send((stream, addr)).await;
                    }
                });
            }
        });
        Ok(Self::Tls { rx, local })
    }
}

impl Listener for RelayListener {
    type Io = Stream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Stream, SocketAddr) {
        match self {
            Self::Plain { tcp, slots, gate } => loop {
                let (s, a) = accept_tcp(tcp).await;
                let Some(preauth) = gate.admit(a.ip()) else {
                    continue;
                };
                if let Ok(slot) = Arc::clone(slots).try_acquire_owned() {
                    return (
                        Stream {
                            io: Io::Plain(s),
                            _slot: slot,
                            preauth,
                        },
                        a,
                    );
                }
                // No slot: `s` is dropped, which closes it.
            },
            #[cfg(feature = "tls")]
            Self::Tls { rx, .. } => match rx.recv().await {
                Some(x) => x,
                None => std::future::pending().await,
            },
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain { tcp, .. } => tcp.local_addr(),
            #[cfg(feature = "tls")]
            Self::Tls { local, .. } => Ok(*local),
        }
    }
}

/// The remote address of a connection, for axum's `ConnectInfo`.
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

impl Connected<IncomingStream<'_, RelayListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, RelayListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

/// Build a TLS acceptor from PEM files.
///
/// # Errors
///
/// The files cannot be read or hold no usable certificate or key.
#[cfg(feature = "tls")]
pub fn tls_acceptor(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> io::Result<tokio_rustls::TlsAcceptor> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let bad = |what: &str, e: &dyn std::fmt::Display| {
        io::Error::new(io::ErrorKind::InvalidData, format!("{what}: {e}"))
    };
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| bad("TLS certificate", &e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad("TLS certificate", &e))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| bad("TLS key", &e))?;
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| bad("TLS", &e))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| bad("TLS certificate", &e))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}
