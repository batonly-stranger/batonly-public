//! The limits a relay enforces and advertises in `hello`
//! ([relay.md § Limits](../../../docs/protocol/relay.md#limits)).

use serde::{Deserialize, Serialize};

/// Limits the relay enforces and advertises in `hello`.
///
/// The first ten fields are the ones relay.md lists. The rest were added in
/// #10: the two `mailbox_*_per_sender` shares (threat model RL-5: one paired
/// peer must not fill a recipient's whole mailbox), `fetch_per_min` and
/// `ack_per_min` and `auth_per_hour` (reads and reconnects cost the relay too) and
/// `dedup_per_sender` (bounds the de-dup set; an entry ends at most an hour
/// after an ack, purge or expiry). The `blob_*` limits
/// came with #12, `control_ops_per_min` with #145 and the `stream_*` limits
/// with #22 (Mode 3). Fields marked
/// `skip_serializing` are the relay's own and not advertised.
///
/// Unknown fields are ignored on the wire (a newer relay may advertise more);
/// the relay's `Config::parse` still rejects unknown keys under `[limits]`
/// in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Maximum WebSocket frame, bytes.
    pub max_frame: usize,
    /// Maximum time the relay holds an envelope, seconds (O5: 14 days).
    pub max_ttl: u64,
    /// Sustained pushes per device per minute.
    pub push_per_min: u32,
    /// Push burst per device.
    pub push_burst: u32,
    /// Envelope bytes a device may push per hour.
    pub push_bytes_per_hour: u64,
    /// Items a mailbox may hold.
    pub mailbox_items: u64,
    /// Bytes a mailbox may hold.
    pub mailbox_bytes: u64,
    /// Items one sender may hold in one recipient's mailbox.
    pub mailbox_items_per_sender: u64,
    /// Bytes one sender may hold in one recipient's mailbox.
    pub mailbox_bytes_per_sender: u64,
    /// Peers on one device's allowlist.
    pub peers: u32,
    /// `pair.open` calls per device per hour.
    pub pair_open_per_hour: u32,
    /// New devices (first `auth`) per IP address (IPv6: per /64) per hour.
    pub new_devices_per_ip_per_hour: u32,
    /// `fetch` calls per device per minute (burst: twice this).
    pub fetch_per_min: u32,
    /// `ack` calls per device per minute (burst: twice this).
    pub ack_per_min: u32,
    /// Successful `auth`s per device per hour (no extra burst). 300 since
    /// the #39 gate: every CLI command authenticates afresh, so a script
    /// polling `task status` plus the app and reconnects passed 60. A client
    /// that gets `relay.rate_limited` here must wait `retry_after_ms`.
    pub auth_per_hour: u32,
    /// Live de-dup entries one sender may have.
    pub dedup_per_sender: u64,
    /// Largest blob a device may upload, ciphertext bytes (#12).
    pub blob_max_size: u64,
    /// Blob bytes (ciphertext) one device may hold at once (#12).
    pub blob_bytes: u64,
    /// Blobs one device may hold at once (#12).
    pub blob_items: u64,
    /// Longest a blob is kept, seconds (#12: 7 days).
    pub blob_max_ttl: u64,
    /// `blob.put`, `blob.get` and `blob.delete` calls per device per minute
    /// (burst: twice this) (#12).
    pub blob_ops_per_min: u32,
    /// `peers.allow`, `peers.remove`, `peers.list`, `pair.close` and
    /// `device.purge` calls per device per minute, one shared bucket
    /// (burst: twice this) (#145). Each allow or remove is a database write.
    pub control_ops_per_min: u32,
    /// Stream connections (`/v1/stream`) one device may have open at once,
    /// waiting or attached (Mode 3, #22). One more gets `relay.rate_limited`.
    pub stream_max_open: u32,
    /// Stream connections one device may open per hour toward one peer on
    /// its own allowlist (no extra burst). Opens toward any other device,
    /// and opens the relay refuses as malformed, share one more bucket of
    /// this size. Stream connections never use `auth_per_hour`, so a peer
    /// that keeps a device's streams reconnecting cannot keep the device's
    /// mailbox connection, or its streams with other peers, off the relay.
    /// One over it gets `relay.rate_limited` on `stream.open` (#22).
    pub stream_opens_per_peer_per_hour: u32,
    /// Stream bytes one device may send and receive per hour; over it the
    /// relay stops reading (back-pressure), never closes (#22).
    pub stream_bytes_per_hour: u64,
    /// Stream bytes one pair of devices may move per hour, both directions
    /// together, so one peer cannot use up a device's whole share (#22).
    pub stream_pair_bytes_per_hour: u64,
    /// Bytes per second one stream may move, both directions together;
    /// back-pressure over it (#22).
    pub stream_rate: u64,
    /// A stream with no binary frame either way for this long is closed,
    /// seconds (#22).
    pub stream_idle_s: u64,
    /// How long a `stream.open` waits for its peer before
    /// `relay.stream_timeout`, seconds (#22).
    pub stream_rendezvous_s: u64,
    /// How long a detached end waits for its peer to come back, seconds (#22).
    pub stream_hold_s: u64,
    /// Largest binary frame on a stream, bytes; a larger one closes the
    /// connection with 1009 (#22).
    pub stream_frame_max: usize,
    /// Open TCP connections the relay serves at once (HTTP requests and
    /// WebSocket connections alike); one over it is closed at accept (#38).
    /// The relay's own, not advertised in `hello`.
    #[serde(skip_serializing)]
    pub max_connections: u32,
    /// TLS handshakes in progress at once; a socket over it is closed at
    /// accept, before any TLS work (#38). Not advertised.
    #[serde(skip_serializing)]
    pub max_tls_handshakes: u32,
    /// Connections one client IP address (IPv6: its /64) may hold before
    /// they authenticate (#145). Counted from accept (TLS handshake and
    /// HTTP request included) when the TCP peer is the client, and from the
    /// WebSocket upgrade when the client is behind a trusted proxy
    /// (Cloudflare or `behind_proxy`). One over it is closed at accept or
    /// refused with HTTP 429. Not advertised.
    #[serde(skip_serializing)]
    pub preauth_per_ip: u32,
    /// WebSocket upgrades per client IP address (IPv6: its /64) per minute,
    /// burst twice this; each failed `auth` takes one more token (#145).
    /// One over it is refused with HTTP 429. Not advertised.
    #[serde(skip_serializing)]
    pub upgrades_per_ip_per_min: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame: 393_216,
            max_ttl: 14 * 24 * 3600,
            push_per_min: 60,
            push_burst: 120,
            push_bytes_per_hour: 20 * 1024 * 1024,
            mailbox_items: 5000,
            mailbox_bytes: 100 * 1024 * 1024,
            mailbox_items_per_sender: 1000,
            mailbox_bytes_per_sender: 20 * 1024 * 1024,
            peers: 256,
            pair_open_per_hour: 10,
            new_devices_per_ip_per_hour: 10,
            fetch_per_min: 120,
            ack_per_min: 600,
            auth_per_hour: 300,
            dedup_per_sender: 50_000,
            blob_max_size: 128 * 1024 * 1024,
            blob_bytes: 1024 * 1024 * 1024,
            blob_items: 1000,
            blob_max_ttl: 7 * 24 * 3600,
            blob_ops_per_min: 60,
            control_ops_per_min: 60,
            stream_max_open: 8,
            stream_opens_per_peer_per_hour: 300,
            stream_bytes_per_hour: 2 * 1024 * 1024 * 1024,
            stream_pair_bytes_per_hour: 1024 * 1024 * 1024,
            stream_rate: 4 * 1024 * 1024,
            stream_idle_s: 900,
            stream_rendezvous_s: 120,
            stream_hold_s: 300,
            stream_frame_max: 65_600,
            max_connections: 4096,
            max_tls_handshakes: 256,
            preauth_per_ip: 32,
            upgrades_per_ip_per_min: 60,
        }
    }
}
