//! B's [`TunnelTransport`] over the relay's Mode 3 stream ([mode3.md § 3],
//! #22): connection `conn` of an attempt is
//! [`batonly_relay_client::stream::StreamConn`] for that conn.
//!
//! The transport serves every attempt; the connector registers an attempt's
//! [`StreamTunnel`] (from its tunnel record) once A's `tunnel.offer` is
//! accepted, and removes it at teardown (§ 7.6). What it needs from the
//! tunnel record: `tunnel_id`, `stream_secret` (from the OS key store) and
//! the peer (A's device ID, the task's sender). From the connector: the
//! paired relay URL, the `stream_url` from that relay's `hello` (checked as
//! § 3.1 says before any dial) and the device key. The connection number
//! comes from the caller ([`super::tunnel::AttachServer`]), which persists it.
//!
//! For the § 5 / § 7.5 detach rule (stop the turn after 60 s detached),
//! [`RelayTunnelTransport::link_state`] gives the link state of an open
//! connection by `(attempt, conn)`, as a watch the connector can time
//! without polling.
//!
//! Contract, as [`TunnelTransport`] says: `connect` returns once the stream
//! attached and the sandbox end's RESUME arrived; EOF is A's FIN; a read
//! error is RST or a dead connection; dropping the stream ends the
//! connection (RST unless it ended cleanly).
//!
//! [mode3.md § 3]: ../../../../docs/protocol/mode3.md

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, Uuid7};
use batonly_relay_client::client::Options;
use batonly_relay_client::stream::frame::TunnelId;
use batonly_relay_client::stream::{LinkState, SignInGuard, StreamConfig, StreamConn, Timing};
use tokio::sync::watch;

use super::AttemptName;
use super::tunnel::{TunnelStream, TunnelTransport};
use crate::identity_handle::SignerHandle;

/// One attempt's stream parameters, from its tunnel record.
#[derive(Clone)]
pub struct StreamTunnel {
    /// `tunnel_id` from A's offer.
    pub tunnel_id: Uuid7,
    /// `stream_secret` from A's offer.
    pub stream_secret: StreamSecret,
    /// A's device ID: the task's sender.
    pub peer: DeviceId,
}

impl std::fmt::Debug for StreamTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamTunnel")
            .field("tunnel_id", &self.tunnel_id)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Where and as whom this device opens streams.
#[derive(Clone)]
pub struct RelayEndpoint {
    /// The paired relay's URL (`wss://…/v1/ws`).
    pub relay_url: String,
    /// `stream_url` from that relay's `hello`.
    pub stream_url: String,
    /// This device's key, from the shared handle: each stream's sign-in
    /// takes it at the moment it connects, through the sign-in guard
    /// ([`SignerHandle::sign_in_key`]).
    pub key: SignerHandle,
    /// Connection options (TLS roots).
    pub options: Options,
    /// Stream timing ([`Timing::default`] outside tests).
    pub timing: Timing,
}

impl std::fmt::Debug for RelayEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayEndpoint")
            .field("relay_url", &self.relay_url)
            .field("stream_url", &self.stream_url)
            .finish_non_exhaustive()
    }
}

/// [`TunnelTransport`] over the relay's stream.
#[derive(Debug)]
pub struct RelayTunnelTransport {
    endpoint: RelayEndpoint,
    tunnels: Mutex<HashMap<AttemptName, StreamTunnel>>,
    /// The link state of each attempt's latest opened connection.
    links: Mutex<HashMap<AttemptName, (u32, watch::Receiver<LinkState>)>>,
}

impl RelayTunnelTransport {
    /// A transport with no attempts yet.
    #[must_use]
    pub fn new(endpoint: RelayEndpoint) -> Self {
        Self {
            endpoint,
            tunnels: Mutex::new(HashMap::new()),
            links: Mutex::new(HashMap::new()),
        }
    }

    /// Serve `attempt` with `tunnel` (replacing any earlier entry).
    /// Any link state kept for an earlier registration of the attempt is
    /// dropped.
    pub fn register(&self, attempt: AttemptName, tunnel: StreamTunnel) {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&attempt);
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(attempt, tunnel);
    }

    /// Whether `attempt` is being served.
    #[must_use]
    pub fn is_registered(&self, attempt: &AttemptName) -> bool {
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(attempt)
    }

    /// Whether this transport dials `relay_url` and `stream_url`: a
    /// reconnect to the same pair keeps the transport. Only the two URLs
    /// are compared: the device key and the connection options (TLS roots)
    /// are fixed for the life of the process, so they cannot differ
    /// between two connections of one daemon. If either ever can change
    /// while the daemon runs, it must be compared here too.
    #[must_use]
    pub fn same_endpoint(&self, relay_url: &str, stream_url: &str) -> bool {
        self.endpoint.relay_url == relay_url && self.endpoint.stream_url == stream_url
    }

    /// Stop serving `attempt` (teardown). Open connections are not touched:
    /// dropping them ends them.
    pub fn unregister(&self, attempt: &AttemptName) {
        self.tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(attempt);
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(attempt);
    }

    /// The link state of connection `conn` of `attempt`, once `connect`
    /// returned it. Only the attempt's latest connection is kept: an older
    /// `conn` gives `None` (it is retired, § 3.1).
    #[must_use]
    pub fn link_state(
        &self,
        attempt: &AttemptName,
        conn: u32,
    ) -> Option<watch::Receiver<LinkState>> {
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(attempt)
            .filter(|(c, _)| *c == conn)
            .map(|(_, rx)| rx.clone())
    }

    fn config(&self, attempt: &AttemptName, conn: u32) -> io::Result<StreamConfig> {
        let tunnel = self
            .tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(attempt)
            .cloned()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no stream tunnel for this attempt")
            })?;
        let e = &self.endpoint;
        // Before every connect: a key change that closed the old ID's
        // session for good (plan § 2.3 6c) allows no sign-in as that ID.
        let key = e
            .key
            .sign_in_key()
            .map_err(|r| io::Error::new(io::ErrorKind::PermissionDenied, r.to_string()))?;
        Ok(StreamConfig {
            relay_url: e.relay_url.clone(),
            stream_url: e.stream_url.clone(),
            key: key.signing_key().clone(),
            peer: tunnel.peer,
            secret: tunnel.stream_secret,
            tunnel_id: TunnelId::from(&tunnel.tunnel_id),
            conn,
            options: e.options.clone(),
            timing: e.timing.clone(),
        })
    }
}

#[async_trait]
impl TunnelTransport for RelayTunnelTransport {
    async fn connect(&self, attempt: &AttemptName, conn: u32) -> io::Result<Box<dyn TunnelStream>> {
        let cfg = self.config(attempt, conn)?;
        // Asked before every sign-in of this stream, redials included.
        let signer = self.endpoint.key.clone();
        let guard: SignInGuard =
            Arc::new(move || signer.sign_in_key().map(|_| ()).map_err(|e| e.to_string()));
        let stream = StreamConn::connect_guarded(cfg, Some(guard)).await?;
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        // Unregistered meanwhile: don't bring the entry back.
        if self
            .tunnels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(attempt)
            && links.get(attempt).is_none_or(|(c, _)| *c <= conn)
        {
            links.insert(attempt.clone(), (conn, stream.link_state()));
        }
        drop(links);
        Ok(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> RelayEndpoint {
        RelayEndpoint {
            relay_url: "wss://relay.batonly.ai/v1/ws".to_owned(),
            stream_url: "wss://relay.batonly.ai/v1/stream".to_owned(),
            key: ed25519_dalek::SigningKey::from_bytes(&[1; 32]).into(),
            options: Options::default(),
            timing: Timing::default(),
        }
    }

    fn tunnel() -> StreamTunnel {
        StreamTunnel {
            tunnel_id: "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap(),
            stream_secret: StreamSecret::from_bytes([2; 32]),
            peer: batonly_core::types::b64u_encode([3; 32]).parse().unwrap(),
        }
    }

    #[test]
    fn configs_come_from_the_registered_tunnel() {
        let t = RelayTunnelTransport::new(endpoint());
        let attempt = AttemptName::new("a1").unwrap();
        assert_eq!(
            t.config(&attempt, 0).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        t.register(attempt.clone(), tunnel());
        let c = t.config(&attempt, 7).unwrap();
        assert_eq!(c.conn, 7);
        assert_eq!(c.peer, tunnel().peer);
        assert_eq!(c.tunnel_id.as_bytes()[15], 0xf1);
        assert_eq!(c.stream_url, "wss://relay.batonly.ai/v1/stream");
        let dbg = format!("{:?} {:?}", tunnel(), endpoint());
        assert!(!dbg.contains("AgICAg"), "no secret in Debug: {dbg}");
        t.unregister(&attempt);
        assert!(t.config(&attempt, 0).is_err());
    }

    /// A relay reconnect keeps the transport (and with it each attempt's
    /// link state) only for the same relay URL and stream URL.
    #[test]
    fn a_transport_is_kept_only_for_the_same_endpoint() {
        let t = RelayTunnelTransport::new(endpoint());
        let e = endpoint();
        assert!(t.same_endpoint(&e.relay_url, &e.stream_url));
        assert!(!t.same_endpoint(&e.relay_url, "wss://relay.batonly.ai/v2/stream"));
        assert!(!t.same_endpoint("wss://other.batonly.ai/v1/ws", &e.stream_url));
        // The attempts it serves stay registered across the reconnect.
        let attempt = AttemptName::new("a1").unwrap();
        t.register(attempt.clone(), tunnel());
        assert!(t.same_endpoint(&e.relay_url, &e.stream_url));
        assert!(t.is_registered(&attempt));
    }

    #[tokio::test]
    async fn a_foreign_stream_url_is_refused_before_any_dial() {
        let mut e = endpoint();
        e.stream_url = "wss://elsewhere.example/v1/stream".to_owned();
        let t = RelayTunnelTransport::new(e);
        let attempt = AttemptName::new("a1").unwrap();
        t.register(attempt.clone(), tunnel());
        let Err(err) = t.connect(&attempt, 0).await else {
            panic!("connected");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    /// Before every stream connect the endpoint's sign-in guard is asked
    /// (plan § 2.3 R2-1): a barred device makes no connection. Without a
    /// guard (no key change) nothing changes.
    #[tokio::test]
    async fn a_barred_sign_in_makes_no_stream_connection() {
        let e = endpoint();
        let handle = e.key.clone();
        let t = RelayTunnelTransport::new(e);
        let attempt = AttemptName::new("a1").unwrap();
        t.register(attempt.clone(), tunnel());
        assert!(t.config(&attempt, 0).is_ok(), "no guard: inert");
        let barred = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let b = Arc::clone(&barred);
        assert!(handle.set_sign_in_guard(Arc::new(move |_: &DeviceId| {
            if b.load(std::sync::atomic::Ordering::SeqCst) {
                Err(crate::identity_handle::SignInRefused("closed".to_owned()))
            } else {
                Ok(())
            }
        })));
        assert!(t.config(&attempt, 0).is_ok(), "guard says yes");
        barred.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            t.config(&attempt, 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let Err(err) = t.connect(&attempt, 1).await else {
            panic!("connected");
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    /// The stream takes its key from the shared handle when it connects:
    /// a replaced identity is the one it signs in with.
    #[test]
    fn a_stream_signs_in_with_the_handles_current_key() {
        use batonly_core::crypto::DeviceIdentity;
        use batonly_core::types::Timestamp;
        let h = crate::identity_handle::IdentityHandle::new(
            DeviceIdentity::generate(Timestamp::now()).unwrap(),
        );
        let mut e = endpoint();
        e.key = h.signer().clone();
        let t = RelayTunnelTransport::new(e);
        let attempt = AttemptName::new("a1").unwrap();
        t.register(attempt.clone(), tunnel());
        let before = t.config(&attempt, 0).unwrap().key.to_bytes();
        assert!(before == *h.device().seed(), "the handle's key");
        let next = DeviceIdentity::generate(Timestamp::now()).unwrap();
        let next_seed = *next.device.seed();
        h.replace(next);
        let after = t.config(&attempt, 1).unwrap().key.to_bytes();
        assert!(after == next_seed, "the replaced key");
        assert!(after != before, "the key changed");
    }
}
