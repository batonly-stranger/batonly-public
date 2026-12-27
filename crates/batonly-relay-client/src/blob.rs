//! The device side of the blob store: seal and upload, download and open.
//!
//! [`RelayBlobs`] is what the connector daemon and A's app call:
//!
//! ```text
//! let blobs = RelayBlobs::new(slots, BlobHttp::new(UrlPolicy::for_relay(relay_url))?, max_size);
//! let r: BlobRef = blobs.put(bytes, &[peer], ttl_secs).await?;   // put r.to_part(..) in the envelope
//! let bytes = blobs.get(&r).await?;                              // every chunk, size and sha256 checked
//! blobs.delete(&r.id).await?;                                    // after the peer acked and fetched
//! ```
//!
//! The URLs come only from the relay the device chose (`blob.put` and
//! `blob.get` answers), never from a peer: a blob reference carries only
//! `batonly-blob:<id>`. [`BlobHttp`] still treats them as untrusted. It
//! fetches only `https` URLs (or `http` to loopback when the policy allows
//! private addresses), optionally only from configured origins; it refuses
//! hosts that are, or resolve to, loopback, private, link-local or other
//! non-public addresses unless the policy allows them; it never follows
//! redirects; it reads at most the expected number of bytes; and it never
//! puts a URL in an error or a log line, since a pre-signed URL is a
//! bearer credential while it lives.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::blob::{self as core_blob, BlobCryptoError, BlobRef};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Limited};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;

use crate::client::{Client, ClientError};
use crate::frames::{BlobGetOk, BlobPutOk, ErrorCode};

/// Why a blob transfer failed. The text never holds a URL or a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransferError {
    /// Unknown, expired or deleted blob (`relay.not_found`, or the store
    /// no longer has the object).
    #[error("blob not found or expired")]
    NotFound,
    /// This device may read the blob but not delete it: it is a reader,
    /// not the uploader (`relay.forbidden`). A device that may not read a
    /// blob gets [`TransferError::NotFound`] instead, so it cannot learn
    /// whether the blob exists (#145).
    #[error("blob not deletable by this device")]
    Forbidden,
    /// The device's blob quota is used up (`relay.quota_exceeded`).
    #[error("blob quota exceeded")]
    QuotaExceeded,
    /// Larger than this client or the relay allows.
    #[error("blob too large")]
    TooLarge,
    /// A reader is not on this device's allowlist (`relay.not_allowed`).
    #[error("blob reader not allowed")]
    NotAllowed,
    /// The ciphertext failed authentication, or the plaintext's size or
    /// hash differs from the reference. Nothing was handed on.
    #[error("blob integrity check failed")]
    Integrity,
    /// The reference is malformed.
    #[error("malformed blob reference: {0}")]
    Malformed(&'static str),
    /// The relay gave a URL this client's policy refuses.
    #[error("blob URL refused: {0}")]
    BadUrl(&'static str),
    /// The storage endpoint answered with this HTTP status.
    #[error("blob storage answered HTTP {0}")]
    Http(u16),
    /// The relay answered with another error.
    #[error("relay error {0}")]
    Relay(ErrorCode),
    /// Network, timeout or relay connection failure.
    #[error("blob transfer failed: {0}")]
    Network(String),
}

impl From<ClientError> for TransferError {
    fn from(e: ClientError) -> Self {
        match e.code() {
            Some(ErrorCode::NotFound) => Self::NotFound,
            Some(ErrorCode::Forbidden) => Self::Forbidden,
            Some(ErrorCode::QuotaExceeded) => Self::QuotaExceeded,
            Some(ErrorCode::TooLarge) => Self::TooLarge,
            Some(ErrorCode::NotAllowed) => Self::NotAllowed,
            Some(code) => Self::Relay(code),
            None => Self::Network(match e {
                ClientError::Closed(c) => format!("relay connection closed ({c:?})"),
                ClientError::Ws(_) => "relay connection failed".to_owned(),
                _ => "relay protocol error".to_owned(),
            }),
        }
    }
}

impl From<BlobCryptoError> for TransferError {
    fn from(e: BlobCryptoError) -> Self {
        match e {
            BlobCryptoError::Malformed(w) => Self::Malformed(w),
            BlobCryptoError::TooLarge => Self::TooLarge,
            BlobCryptoError::Rng => Self::Network("random number generator failed".into()),
            _ => Self::Integrity,
        }
    }
}

// ---------- URL policy and HTTP ----------

/// Whether `ip` must never be fetched, whatever the policy: link-local
/// (cloud metadata at 169.254.169.254 and `fe80::/10`), unspecified,
/// multicast and broadcast.
#[must_use]
pub fn is_never(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_never(IpAddr::V4(v4));
            }
            v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Whether `ip` is a public unicast address: not loopback, private,
/// link-local, shared (CGNAT), documentation, benchmarking, multicast,
/// unspecified, reserved, or an IPv6 transition or translation prefix that
/// can embed an IPv4 address (IPv4-compatible `::/96`, 6to4 `2002::/16`,
/// Teredo `2001::/32`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4
/// relay anycast `192.88.99.0/24`), site-local `fec0::/10` or discard-only
/// `100::/64`.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || s[..6].iter().all(|&x| x == 0)
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0)
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x0064 && s[1] == 0xff9b))
        }
    }
}

fn host_ip(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

/// `scheme://host[:port]` in lower case, without a default port, or `None`.
fn origin_of(uri: &http::Uri) -> Option<String> {
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    let a = uri.authority()?;
    let host = a.host().to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    Some(match a.port_u16() {
        Some(p) if p != default => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    })
}

/// Whether a relay host may be trusted with private addresses: a non-public
/// (but never link-local) IP literal, `localhost`, or a `.ts.net` or
/// `.local` name. `host` is already lower case.
#[allow(clippy::case_sensitive_file_extension_comparisons)] // a host name, not a file
fn private_looking(host: &str) -> bool {
    match host_ip(host) {
        Some(ip) => !is_public(ip) && !is_never(ip),
        None => {
            host == "localhost"
                || (host.len() > ".ts.net".len() && host.ends_with(".ts.net"))
                || (host.len() > ".local".len() && host.ends_with(".local"))
        }
    }
}

/// A configured storage origin (RL-09), checked and written the way
/// [`UrlPolicy`] compares origins: `https://host[:port]` (lower case, no
/// default port), or `http://` to this computer only (`localhost` or a
/// loopback address). No user name, path, query or fragment, and never a
/// link-local address. A value that does not pass is an error, never
/// skipped: a pin that silently dropped its only origin would fetch from
/// anywhere.
///
/// # Errors
///
/// The rule `text` breaks (never `text` itself).
pub fn storage_origin(text: &str) -> Result<String, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        return Err("empty");
    }
    let uri: http::Uri = text.parse().map_err(|_| "does not parse")?;
    let authority = uri.authority().ok_or("no host")?;
    if authority.as_str().contains('@') {
        return Err("user info");
    }
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err("no host");
    }
    if host.contains('*') {
        return Err("wildcard host (list each host on its own)");
    }
    // `http::Uri` keeps an empty port (`host:`) and does not range-check
    // one (`host:99999` gives no `port_u16`): refuse both, and port 0.
    if let Some(port) = authority.as_str().rsplit_once(']').map_or_else(
        || authority.as_str().rsplit_once(':').map(|(_, p)| p),
        |(_, rest)| rest.strip_prefix(':'),
    ) && !matches!(port.parse::<u16>(), Ok(p) if p != 0)
    {
        return Err("port");
    }
    let ip = host_ip(&host);
    if ip.is_some_and(is_never) {
        return Err("non-public host");
    }
    match uri.scheme_str().map(str::to_ascii_lowercase).as_deref() {
        Some("https") => {}
        Some("http") if host == "localhost" || ip.is_some_and(|i| i.is_loopback()) => {}
        _ => return Err("scheme"),
    }
    if uri.query().is_some() || text.contains('#') {
        return Err("query or fragment");
    }
    if !matches!(uri.path(), "" | "/") {
        return Err("path");
    }
    origin_of(&uri).ok_or("scheme")
}

/// [`storage_origin`] for each entry of a list separated by commas or
/// white space (`BATONLY_BLOB_ORIGINS`). Empty entries are skipped; an
/// entry that does not pass fails the whole list. An empty or white-space
/// only list is no list (`Ok([])`, unpinned), but one with a comma and no
/// origin (`","`, as a shell leaves `"$A,$B"` with both unset) fails: it
/// was meant to pin, and must not run unpinned.
///
/// # Errors
///
/// Which entry (by position, from 1) breaks which rule, or `no origin in
/// it` for a list with a comma and no entry.
pub fn storage_origins(list: &str) -> Result<Vec<String>, String> {
    let origins = list
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .enumerate()
        .map(|(n, s)| storage_origin(s).map_err(|why| format!("entry {}: {why}", n + 1)))
        .collect::<Result<Vec<_>, _>>()?;
    if origins.is_empty() && !list.trim().is_empty() {
        return Err("no origin in it".to_owned());
    }
    Ok(origins)
}

/// Which URLs [`BlobHttp`] fetches.
///
/// By default: `https` to a host that is not, and does not resolve to, a
/// non-public address. A *trusted* host (the relay's own host, and the hosts
/// of any configured storage origins) may also be, or resolve to, a
/// loopback or private address, which a self-hosted relay on loopback, a
/// LAN or a tailnet (`relay.tail1234.ts.net`) needs; plain `http` is allowed
/// only to a trusted loopback host. Link-local addresses (cloud metadata)
/// are never fetched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlPolicy {
    /// If not empty, only these origins (`https://host[:port]`; case and
    /// default ports do not matter).
    pub allowed_origins: Vec<String>,
    /// Hosts that may be, or resolve to, loopback or private addresses
    /// (lower case, no port).
    pub trusted_hosts: Vec<String>,
}

impl UrlPolicy {
    /// The policy for blobs from the relay at `relay_url` (`wss://…`): any
    /// public `https` host, plus the relay's own host as a private one, but
    /// only when that host is itself private-looking: a loopback or private
    /// IP literal, `localhost`, a Tailscale `*.ts.net` name or an mDNS
    /// `*.local` name. A relay reached by a public name is not trusted to
    /// resolve to private addresses.
    #[must_use]
    pub fn for_relay(relay_url: &str) -> Self {
        let host = relay_url
            .parse::<http::Uri>()
            .ok()
            .and_then(|u| {
                u.host().map(|h| {
                    h.trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_ascii_lowercase()
                })
            })
            .filter(|h| private_looking(h));
        Self {
            allowed_origins: Vec::new(),
            trusted_hosts: host.into_iter().collect(),
        }
    }

    /// Also allow a storage origin, such as a `MinIO` on the LAN. `origin`
    /// is checked and normalised by [`storage_origin`] first; one that does
    /// not pass is an error, never skipped, so a pin cannot silently drop
    /// an entry and leave blob URLs unpinned. Once any origin is
    /// configured, only configured origins are fetched, so add the relay's
    /// own origin too when it serves blobs. The origin's host may be, or
    /// resolve to, a private address only when it is itself
    /// private-looking (a loopback or private IP literal, `localhost`, a
    /// `*.ts.net` or `*.local` name), as for [`Self::for_relay`]: a pinned
    /// public name keeps only its public addresses.
    ///
    /// # Errors
    ///
    /// The rule `origin` breaks ([`storage_origin`]).
    pub fn with_storage_origin(mut self, origin: &str) -> Result<Self, &'static str> {
        let o = storage_origin(origin)?;
        let uri: http::Uri = o.parse().map_err(|_| "does not parse")?;
        let host = uri
            .host()
            .ok_or("no host")?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if private_looking(&host) && !self.trusted(&host) {
            self.trusted_hosts.push(host);
        }
        if !self.allowed_origins.contains(&o) {
            self.allowed_origins.push(o);
        }
        Ok(self)
    }

    /// [`Self::with_storage_origin`] for each of `origins`. An empty list
    /// changes nothing: the policy stays unpinned.
    ///
    /// # Errors
    ///
    /// Which entry (by position, from 1) breaks which rule; the whole
    /// list then fails.
    pub fn with_storage_origins(self, origins: &[String]) -> Result<Self, String> {
        origins.iter().enumerate().try_fold(self, |p, (n, o)| {
            p.with_storage_origin(o)
                .map_err(|why| format!("entry {}: {why}", n + 1))
        })
    }

    fn trusted(&self, host: &str) -> bool {
        self.trusted_hosts.iter().any(|h| h == host)
    }

    /// Check a URL from the relay.
    ///
    /// # Errors
    ///
    /// [`TransferError::BadUrl`] naming the rule broken (never the URL).
    pub fn check(&self, url: &str) -> Result<http::Uri, TransferError> {
        let uri: http::Uri = url
            .parse()
            .map_err(|_| TransferError::BadUrl("does not parse"))?;
        let authority = uri.authority().ok_or(TransferError::BadUrl("no host"))?;
        if authority.as_str().contains('@') {
            return Err(TransferError::BadUrl("user info"));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err(TransferError::BadUrl("no host"));
        }
        let ip = host_ip(&host);
        if ip.is_some_and(is_never) {
            return Err(TransferError::BadUrl("non-public host"));
        }
        let trusted = self.trusted(&host);
        let loopback = host == "localhost" || ip.is_some_and(|i| i.is_loopback());
        match uri.scheme_str() {
            Some("https") => {}
            Some("http") if loopback && trusted => {}
            _ => return Err(TransferError::BadUrl("scheme")),
        }
        if !trusted && (host == "localhost" || ip.is_some_and(|i| !is_public(i))) {
            return Err(TransferError::BadUrl("non-public host"));
        }
        if !self.allowed_origins.is_empty() {
            let origin = origin_of(&uri).ok_or(TransferError::BadUrl("scheme"))?;
            let ok = self.allowed_origins.iter().any(|o| {
                o.parse::<http::Uri>()
                    .ok()
                    .and_then(|u| origin_of(&u))
                    .is_some_and(|o| o == origin)
            });
            if !ok {
                return Err(TransferError::BadUrl("origin not allowed"));
            }
        }
        Ok(uri)
    }
}

/// DNS resolution that drops non-public addresses (and, for trusted hosts,
/// still drops link-local and other never-fetched addresses), so a
/// public-looking host name cannot point the client at a private service.
/// `localhost` is this computer or nothing ([`keeps`]).
#[derive(Debug, Clone)]
struct PolicyResolver {
    trusted_hosts: Arc<Vec<String>>,
}

/// Whether [`PolicyResolver`] keeps `ip` as an address of `name`.
/// `localhost` is the one name [`UrlPolicy::check`] lets plain `http://`
/// go to (when it is the relay's own host), because it means this
/// computer: only its loopback addresses are kept, so a `localhost` that
/// a hosts file or resolver points at another machine is never fetched
/// from, in cleartext or otherwise.
fn keeps(name: &str, trusted: bool, ip: IpAddr) -> bool {
    if name.eq_ignore_ascii_case("localhost") {
        return trusted && ip.is_loopback();
    }
    !is_never(ip) && (trusted || is_public(ip))
}

impl tower_service::Service<Name> for PolicyResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let trusted = self
            .trusted_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name.as_str()));
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| keeps(name.as_str(), trusted, a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(std::io::Error::other(
                    "blob host has no address the policy allows",
                ));
            }
            Ok(addrs.into_iter())
        })
    }
}

/// The rustls client configuration for blob transfers: the system's root
/// certificates, rustls's safe defaults. The relay's S3 store uses it too.
///
/// # Errors
///
/// When rustls refuses its safe default protocol versions.
// Public only so the relay server's S3 store can share it; hidden from the
// docs so it isn't part of this crate's client API.
#[doc(hidden)]
pub fn tls_config() -> std::io::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| std::io::Error::other(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

type Https = hyper_rustls::HttpsConnector<HttpConnector<PolicyResolver>>;

/// An HTTP client for pre-signed blob URLs, bound by a [`UrlPolicy`].
#[derive(Clone)]
pub struct BlobHttp {
    client: HyperClient<Https, SendBody>,
    policy: UrlPolicy,
    timeout: Duration,
    backoff: Duration,
}

impl std::fmt::Debug for BlobHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobHttp")
            .field("policy", &self.policy)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl BlobHttp {
    /// A client with a 15-minute limit per transfer.
    ///
    /// # Errors
    ///
    /// The TLS configuration cannot be built.
    pub fn new(policy: UrlPolicy) -> std::io::Result<Self> {
        Self::with_connect_timeout(policy, CONNECT_TIMEOUT)
    }

    /// [`BlobHttp::new`] giving up on each connect after `connect_timeout`.
    fn with_connect_timeout(policy: UrlPolicy, connect_timeout: Duration) -> std::io::Result<Self> {
        let mut http = HttpConnector::new_with_resolver(PolicyResolver {
            trusted_hosts: Arc::new(policy.trusted_hosts.clone()),
        });
        http.enforce_http(false);
        http.set_connect_timeout(Some(connect_timeout));
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_config()?)
            .https_or_http()
            .enable_http1()
            .wrap_connector(http);
        Ok(Self {
            client: HyperClient::builder(TokioExecutor::new()).build(https),
            policy,
            timeout: Duration::from_mins(15),
            backoff: Duration::from_secs(1),
        })
    }

    /// The same client with another first wait before retrying a reset or
    /// a gateway error (1 s; it doubles each time, up to 30 s). For tests.
    #[must_use]
    pub fn with_retry_backoff(mut self, first: Duration) -> Self {
        self.backoff = first;
        self
    }

    /// The same client with another limit per transfer.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Send the request `build` makes, trying again within the caller's
    /// transfer limit:
    ///
    /// - A `429` (the relay's per-device cap on memory-backend transfers,
    ///   #200, or storage throttling) is tried again after its
    ///   `Retry-After` plus jitter, for as long as the limit allows.
    /// - A request that fails after connecting, before any answer (a
    ///   server that refused an upload early and closed while its body was
    ///   still being sent resets the connection), or that gets a gateway
    ///   error (`502`, `503`, `504`, or Cloudflare's `520` to `524`, which
    ///   a proxy may answer for such a reset), is tried again with a
    ///   backoff of 1 s doubling to 30 s plus jitter (a `503`'s
    ///   `Retry-After` if it has one), at most [`MAX_TRANSIENT_RETRIES`]
    ///   times, so a server that always fails does not stall the transfer
    ///   for its whole limit.
    /// - A connect that timed out (no answer from the host, which a lost
    ///   packet or a host too busy to answer in time also gives) is tried
    ///   again after the first backoff, at most [`MAX_CONNECT_RETRIES`]
    ///   times. Any other failure to connect (refused, no address the
    ///   policy allows) is not tried again.
    /// - After such a failure, a `409` may be the failed attempt's upload
    ///   still in flight on the relay, so it is tried again too, at most
    ///   [`MAX_CONFLICT_RETRIES`] times. An upload that did land answers a
    ///   repeat of the same bytes with success (the relay compares them;
    ///   S3 overwrites).
    async fn send(
        &self,
        build: impl Fn() -> Result<http::Request<SendBody>, TransferError>,
    ) -> Result<http::Response<hyper::body::Incoming>, TransferError> {
        let mut failed = false;
        let mut conflicts = 0;
        let mut transient = 0;
        let mut connects = 0;
        let mut backoff = self.backoff;
        loop {
            let res = match self.client.request(build()?).await {
                Ok(r) => r,
                // Nothing was sent: no upload can be in flight, so this
                // does not count as a failed attempt for a later `409`.
                Err(e) if e.is_connect() && timed_out(&e) && connects < MAX_CONNECT_RETRIES => {
                    connects += 1;
                    tokio::time::sleep(with_jitter(self.backoff)).await;
                    continue;
                }
                Err(e) if e.is_connect() => {
                    return Err(TransferError::Network(
                        "cannot connect to blob storage".to_owned(),
                    ));
                }
                Err(_) if transient < MAX_TRANSIENT_RETRIES => {
                    failed = true;
                    transient += 1;
                    tokio::time::sleep(with_jitter(backoff)).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
                Err(_) => {
                    return Err(TransferError::Network(
                        "blob storage request failed".to_owned(),
                    ));
                }
            };
            let status = res.status();
            if is_gateway_error(status) && transient < MAX_TRANSIENT_RETRIES {
                failed = true;
                transient += 1;
                let wait = if status == http::StatusCode::SERVICE_UNAVAILABLE
                    && res.headers().contains_key(http::header::RETRY_AFTER)
                {
                    retry_wait(res.headers())
                } else {
                    with_jitter(backoff)
                };
                drop(res);
                tokio::time::sleep(wait).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
            if status == http::StatusCode::TOO_MANY_REQUESTS {
                let wait = retry_wait(res.headers());
                drop(res);
                tokio::time::sleep(wait).await;
                continue;
            }
            if status == http::StatusCode::CONFLICT && failed && conflicts < MAX_CONFLICT_RETRIES {
                conflicts += 1;
                drop(res);
                tokio::time::sleep(with_jitter(Duration::from_secs(1))).await;
                continue;
            }
            return Self::check_status(res);
        }
    }

    fn check_status(
        res: http::Response<hyper::body::Incoming>,
    ) -> Result<http::Response<hyper::body::Incoming>, TransferError> {
        let status = res.status();
        if status.is_success() {
            Ok(res)
        } else if status == http::StatusCode::NOT_FOUND {
            Err(TransferError::NotFound)
        } else {
            Err(TransferError::Http(status.as_u16()))
        }
    }

    /// Upload `body` to a pre-signed PUT URL.
    ///
    /// # Errors
    ///
    /// [`TransferError::BadUrl`], [`TransferError::Http`] or
    /// [`TransferError::Network`].
    pub async fn put(&self, url: &str, body: Vec<u8>) -> Result<(), TransferError> {
        let uri = self.policy.check(url)?;
        let len = body.len();
        let body = Bytes::from(body);
        let req = || {
            let (body, go) = SendBody::after_continue(body.clone());
            let mut req = http::Request::put(uri.clone())
                .header(http::header::CONTENT_LENGTH, len)
                .header(http::header::EXPECT, "100-continue")
                .body(body)
                .map_err(|_| TransferError::BadUrl("cannot build request"))?;
            // The body waits for `100 Continue`, so a server that refuses
            // the upload (a 429 from the relay's per-device cap) answers
            // before it is sent instead of resetting the connection under
            // it (#200).
            let go = std::sync::Mutex::new(Some(go));
            hyper::ext::on_informational(&mut req, move |res| {
                if res.status() == http::StatusCode::CONTINUE
                    && let Some(tx) = go
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                {
                    let _ = tx.send(());
                }
            });
            Ok(req)
        };
        tokio::time::timeout(self.timeout, async {
            let res = self.send(req).await?;
            // Drain a small answer so the connection can be reused.
            let _ = Limited::new(res.into_body(), 64 * 1024).collect().await;
            Ok(())
        })
        .await
        .map_err(|_| TransferError::Network("blob upload timed out".into()))?
    }

    /// Download exactly `len` bytes from a pre-signed GET URL.
    ///
    /// # Errors
    ///
    /// [`TransferError::BadUrl`], [`TransferError::NotFound`],
    /// [`TransferError::Http`], [`TransferError::Integrity`] (a body of
    /// another length) or [`TransferError::Network`].
    pub async fn get(&self, url: &str, len: u64) -> Result<Vec<u8>, TransferError> {
        let uri = self.policy.check(url)?;
        let limit = usize::try_from(len).map_err(|_| TransferError::TooLarge)?;
        let req = || {
            http::Request::get(uri.clone())
                .body(SendBody::empty())
                .map_err(|_| TransferError::BadUrl("cannot build request"))
        };
        tokio::time::timeout(self.timeout, async {
            let res = self.send(req).await?;
            if let Some(n) = res
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                && n != len
            {
                return Err(TransferError::Integrity);
            }
            let body = Limited::new(res.into_body(), limit)
                .collect()
                .await
                .map_err(|_| TransferError::Integrity)?
                .to_bytes();
            if body.len() != limit {
                return Err(TransferError::Integrity);
            }
            Ok(body.to_vec())
        })
        .await
        .map_err(|_| TransferError::Network("blob download timed out".into()))?
    }
}

/// Times a `409` is tried again after a failed attempt (see
/// [`BlobHttp::send`]).
const MAX_CONFLICT_RETRIES: u32 = 5;

/// How long one connect may take before it is given up (and maybe tried
/// again, see [`BlobHttp::send`]).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Times a connect that timed out is tried again (see [`BlobHttp::send`]):
/// a host that never answers fails a transfer after about 47 s, not 15 s.
const MAX_CONNECT_RETRIES: u32 = 2;

/// Whether `e`, or an error under it, is an I/O timeout: what a connect
/// given up after [`CONNECT_TIMEOUT`] (or the system's own SYN retries)
/// reports.
fn timed_out(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(e);
    while let Some(e) = next {
        if e.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        {
            return true;
        }
        next = e.source();
    }
    false
}

/// Times a reset or a gateway error is tried again (see
/// [`BlobHttp::send`]): with the default backoff about 31 s of waiting,
/// 46 s at most with jitter.
const MAX_TRANSIENT_RETRIES: u32 = 5;

/// A gateway error a proxy in front of blob storage may answer for a
/// connection the server reset or refused: `502`, `503`, `504`, and
/// Cloudflare's `520` to `524`.
fn is_gateway_error(status: http::StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504 | 520..=524)
}

/// How long an upload waits for `100 Continue` before sending its body
/// anyway, for a server that does not answer `Expect` (RFC 9110 § 10.1.1).
const CONTINUE_WAIT: Duration = Duration::from_secs(1);

/// A request body for [`BlobHttp`]: empty, or bytes sent once the server
/// says `100 Continue` (or [`CONTINUE_WAIT`] after hyper first asks for
/// the body, which it does once the connection is up and the request head
/// written, so connecting and TLS do not use up the wait).
pub(crate) struct SendBody {
    data: Option<Bytes>,
    go: Option<tokio::sync::oneshot::Receiver<()>>,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl SendBody {
    fn empty() -> Self {
        Self {
            data: None,
            go: None,
            wait: None,
        }
    }

    /// `data`, held back until the returned sender fires or
    /// [`CONTINUE_WAIT`] passes.
    fn after_continue(data: Bytes) -> (Self, tokio::sync::oneshot::Sender<()>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (
            Self {
                data: Some(data),
                go: Some(rx),
                wait: None,
            },
            tx,
        )
    }
}

impl hyper::body::Body for SendBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let me = self.get_mut();
        if let Some(go) = me.go.as_mut() {
            let continued = Pin::new(go).poll(cx).is_ready();
            let wait = me
                .wait
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(CONTINUE_WAIT)));
            let waited = wait.as_mut().poll(cx).is_ready();
            if !continued && !waited {
                return Poll::Pending;
            }
            me.go = None;
            me.wait = None;
        }
        Poll::Ready(me.data.take().map(|d| Ok(hyper::body::Frame::data(d))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.data.as_ref().map_or(0, |d| d.len() as u64))
    }
}

/// `base` plus up to half as much again at random.
fn with_jitter(base: Duration) -> Duration {
    let ms = u64::try_from(base.as_millis()).unwrap_or(u64::MAX / 4);
    let mut r = [0u8; 4];
    let jitter = match getrandom::fill(&mut r) {
        Ok(()) => u64::from(u32::from_le_bytes(r)) % (ms / 2 + 1),
        Err(_) => 0,
    };
    Duration::from_millis(ms + jitter)
}

/// How long to wait before trying a `429` again: its `Retry-After` in
/// seconds (1 to 60; 1 when missing or not a number of seconds), plus up
/// to half as much again at random, so clients refused together do not
/// come back together.
fn retry_wait(headers: &http::HeaderMap) -> Duration {
    let secs = headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(1)
        .clamp(1, 60);
    with_jitter(Duration::from_secs(secs))
}

// ---------- relay slots ----------

/// The relay's `blob.*` operations, as [`RelayBlobs`] needs them. Taking
/// `&self` lets one connection serve many tasks; implemented for
/// `tokio::sync::Mutex<Client>`, and for whatever handle a daemon uses to
/// reach its relay connection.
#[async_trait]
pub trait BlobSlots: Send + Sync {
    /// `blob.put`.
    async fn blob_put(
        &self,
        size: u64,
        readers: &[DeviceId],
        expires_at: i64,
    ) -> Result<BlobPutOk, TransferError>;
    /// `blob.get`.
    async fn blob_get(&self, blob_id: &str) -> Result<BlobGetOk, TransferError>;
    /// `blob.delete`.
    async fn blob_delete(&self, blob_id: &str) -> Result<(), TransferError>;
}

#[async_trait]
impl BlobSlots for tokio::sync::Mutex<Client> {
    async fn blob_put(
        &self,
        size: u64,
        readers: &[DeviceId],
        expires_at: i64,
    ) -> Result<BlobPutOk, TransferError> {
        Ok(self
            .lock()
            .await
            .blob_put(size, readers, expires_at)
            .await?)
    }

    async fn blob_get(&self, blob_id: &str) -> Result<BlobGetOk, TransferError> {
        Ok(self.lock().await.blob_get(blob_id).await?)
    }

    async fn blob_delete(&self, blob_id: &str) -> Result<(), TransferError> {
        Ok(self.lock().await.blob_delete(blob_id).await?)
    }
}

#[async_trait]
impl<T: BlobSlots + ?Sized> BlobSlots for Arc<T> {
    async fn blob_put(
        &self,
        size: u64,
        readers: &[DeviceId],
        expires_at: i64,
    ) -> Result<BlobPutOk, TransferError> {
        (**self).blob_put(size, readers, expires_at).await
    }

    async fn blob_get(&self, blob_id: &str) -> Result<BlobGetOk, TransferError> {
        (**self).blob_get(blob_id).await
    }

    async fn blob_delete(&self, blob_id: &str) -> Result<(), TransferError> {
        (**self).blob_delete(blob_id).await
    }
}

#[async_trait]
impl<T: BlobSlots + ?Sized> BlobSlots for &T {
    async fn blob_put(
        &self,
        size: u64,
        readers: &[DeviceId],
        expires_at: i64,
    ) -> Result<BlobPutOk, TransferError> {
        (**self).blob_put(size, readers, expires_at).await
    }

    async fn blob_get(&self, blob_id: &str) -> Result<BlobGetOk, TransferError> {
        (**self).blob_get(blob_id).await
    }

    async fn blob_delete(&self, blob_id: &str) -> Result<(), TransferError> {
        (**self).blob_delete(blob_id).await
    }
}

/// Seal, upload, download, open and delete blobs through a relay.
#[derive(Debug)]
pub struct RelayBlobs<S> {
    slots: S,
    http: BlobHttp,
    max_size: u64,
}

impl<S: BlobSlots> RelayBlobs<S> {
    /// Blobs through `slots` and `http`, refusing plaintext over
    /// `max_size` bytes either way (A's app: the Agent Card's
    /// `max_file_bytes`; the connector: its own limit).
    pub fn new(slots: S, http: BlobHttp, max_size: u64) -> Self {
        Self {
            slots,
            http,
            max_size,
        }
    }

    /// The slot source.
    pub fn slots(&self) -> &S {
        &self.slots
    }

    /// The slot source, back (for example a `Mutex<Client>` lent for a few
    /// transfers).
    pub fn into_slots(self) -> S {
        self.slots
    }

    /// Encrypt `plaintext` with a fresh key, upload it readable by
    /// `readers` for `ttl_secs` (the relay may shorten it), and return the
    /// reference to put in the envelope (`BlobRef::to_part`).
    ///
    /// # Errors
    ///
    /// [`TransferError::TooLarge`], relay refusals, or the upload failing
    /// (the slot is then deleted, best effort).
    pub async fn put(
        &self,
        plaintext: Vec<u8>,
        readers: &[DeviceId],
        ttl_secs: u64,
    ) -> Result<BlobRef, TransferError> {
        if plaintext.len() as u64 > self.max_size {
            return Err(TransferError::TooLarge);
        }
        let (ct, secret) = tokio::task::spawn_blocking(move || core_blob::seal(&plaintext))
            .await
            .map_err(|_| TransferError::Network("encryption task failed".into()))??;
        let ttl_ms = i64::try_from(ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX / 2);
        let expires_at = Timestamp::now().unix_millis().saturating_add(ttl_ms);
        let slot = self
            .slots
            .blob_put(ct.len() as u64, readers, expires_at)
            .await?;
        let id: Uuid7 = slot
            .blob_id
            .parse()
            .map_err(|_| TransferError::Relay(ErrorCode::Internal))?;
        if let Err(e) = self.http.put(&slot.url, ct).await {
            let _ = self.slots.blob_delete(id.as_str()).await;
            return Err(e);
        }
        Ok(secret.to_ref(&id, Timestamp::from_unix_millis(slot.expires_at)))
    }

    /// Download the blob `r` names, check every chunk, its size and its
    /// SHA-256, and return the plaintext. Nothing is returned unless every
    /// check passed.
    ///
    /// # Errors
    ///
    /// [`TransferError::NotFound`] once expired or deleted,
    /// [`TransferError::Integrity`], [`TransferError::Malformed`],
    /// [`TransferError::TooLarge`], or transfer failures.
    pub async fn get(&self, r: &BlobRef) -> Result<Vec<u8>, TransferError> {
        r.validate(self.max_size)?;
        let want = r.ciphertext_len().ok_or(TransferError::TooLarge)?;
        let slot = self.slots.blob_get(&r.id).await?;
        if slot.size != want {
            return Err(TransferError::Integrity);
        }
        let ct = match self.http.get(&slot.url, want).await {
            // The URL may have expired while a 429 was being retried
            // (#200): once more with a fresh one.
            Err(TransferError::Http(403)) => {
                let slot = self.slots.blob_get(&r.id).await?;
                if slot.size != want {
                    return Err(TransferError::Integrity);
                }
                self.http.get(&slot.url, want).await?
            }
            other => other?,
        };
        let r = r.clone();
        let max = self.max_size;
        Ok(
            tokio::task::spawn_blocking(move || core_blob::open(&ct, &r, max))
                .await
                .map_err(|_| TransferError::Network("decryption task failed".into()))??,
        )
    }

    /// Delete a blob this device uploaded. Deleting one that is already
    /// gone is not an error.
    ///
    /// # Errors
    ///
    /// [`TransferError::Forbidden`] when this device is a reader of the
    /// blob but not its uploader, or relay failures. For a blob this device
    /// may not read the relay answers as for a missing one (#145), so this
    /// returns `Ok` and the blob stays.
    pub async fn delete(&self, blob_id: &str) -> Result<(), TransferError> {
        match self.slots.blob_delete(blob_id).await {
            Ok(()) | Err(TransferError::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;

    #[test]
    fn a_429_is_retried_after_its_retry_after_plus_jitter() {
        let wait = |v: Option<&str>| {
            let mut h = http::HeaderMap::new();
            if let Some(v) = v {
                h.insert(http::header::RETRY_AFTER, v.parse().unwrap());
            }
            retry_wait(&h)
        };
        for _ in 0..50 {
            let w = wait(Some("2"));
            assert!(
                w >= Duration::from_secs(2) && w <= Duration::from_secs(3),
                "{w:?}"
            );
            let w = wait(None);
            assert!(
                w >= Duration::from_secs(1) && w <= Duration::from_millis(1500),
                "{w:?}"
            );
            // An HTTP date, zero or a huge value: 1 s, or at most 60 s.
            assert!(wait(Some("Wed, 21 Oct 2015 07:28:00 GMT")) <= Duration::from_millis(1500));
            assert!(wait(Some("0")) >= Duration::from_secs(1));
            let w = wait(Some("100000"));
            assert!(
                w >= Duration::from_secs(60) && w <= Duration::from_secs(90),
                "{w:?}"
            );
        }
    }

    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "192.88.99.1",
            "::1",
            "::",
            "::a9fe:a9fe",
            "::127.0.0.1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "169.254.169.254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
        ] {
            assert!(is_never(ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_never("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn url_policy() {
        let strict = UrlPolicy::default();
        strict
            .check("https://acct.r2.cloudflarestorage.com/b/k?x=1")
            .unwrap();
        for (url, why) in [
            ("http://acct.r2.cloudflarestorage.com/b/k", "scheme"),
            ("https://127.0.0.1/b/k", "non-public host"),
            (
                "https://169.254.169.254/latest/meta-data",
                "non-public host",
            ),
            ("https://[::1]:9000/b", "non-public host"),
            ("https://[::a9fe:a9fe]/b", "non-public host"),
            ("https://localhost/b", "non-public host"),
            ("https://user@example.com/b", "user info"),
            ("gopher://example.com/", "scheme"),
        ] {
            assert_eq!(strict.check(url), Err(TransferError::BadUrl(why)), "{url}");
        }
        assert!(strict.check("file:///etc/passwd").is_err());

        // A loopback relay: its own host only, not other private addresses.
        let local = UrlPolicy::for_relay("ws://127.0.0.1:8443/v1/ws");
        local.check("http://127.0.0.1:8443/v1/blobs/x").unwrap();
        assert!(
            local.check("http://127.0.0.2/x").is_err(),
            "another loopback address"
        );
        assert!(
            local.check("https://10.0.0.1/x").is_err(),
            "other private address"
        );
        assert!(local.check("https://169.254.169.254/x").is_err());

        // A relay on a tailnet, by name: its name is trusted, nothing else.
        let tail = UrlPolicy::for_relay("wss://relay.tail1234.ts.net/v1/ws");
        assert_eq!(tail.trusted_hosts, vec!["relay.tail1234.ts.net".to_owned()]);
        tail.check("https://relay.tail1234.ts.net/v1/blobs/x")
            .unwrap();
        assert!(
            tail.check("http://relay.tail1234.ts.net/v1/blobs/x")
                .is_err(),
            "http off loopback"
        );
        assert!(tail.check("https://100.64.0.1/x").is_err());

        // A relay reached by a public name is not trusted with private
        // addresses, whatever the name resolves to.
        let public = UrlPolicy::for_relay("wss://relay.batonly.ai/v1/ws");
        assert!(public.trusted_hosts.is_empty());
        assert!(public.check("https://127.0.0.1/v1/blobs/x").is_err());
        public.check("https://relay.batonly.ai/v1/blobs/x").unwrap();
        for (url, trusted) in [
            ("ws://localhost:8443/v1/ws", true),
            ("wss://192.168.1.5/v1/ws", true),
            ("wss://relay.local/v1/ws", true),
            ("wss://ts.net/v1/ws", false),
            ("wss://evil-ts.net/v1/ws", false),
            ("wss://8.8.8.8/v1/ws", false),
        ] {
            assert_eq!(
                !UrlPolicy::for_relay(url).trusted_hosts.is_empty(),
                trusted,
                "{url}"
            );
        }
        // A relay given as a link-local address is never trusted.
        assert!(
            UrlPolicy::for_relay("wss://169.254.169.254/v1/ws")
                .trusted_hosts
                .is_empty()
        );

        // Pinned storage origins: default ports and case do not matter.
        let pinned = UrlPolicy::for_relay("wss://relay.batonly.ai/v1/ws")
            .with_storage_origin("https://ACCT.r2.cloudflarestorage.com:443")
            .unwrap();
        assert_eq!(
            pinned.allowed_origins,
            vec!["https://acct.r2.cloudflarestorage.com".to_owned()]
        );
        pinned
            .check("https://acct.r2.cloudflarestorage.com:443/b/k")
            .unwrap();
        pinned
            .check("https://Acct.R2.cloudflarestorage.com/b/k")
            .unwrap();
        assert_eq!(
            pinned.check("https://evil.example/b/k"),
            Err(TransferError::BadUrl("origin not allowed"))
        );
        let lan = UrlPolicy::default()
            .with_storage_origin("https://192.168.1.20:9000")
            .unwrap();
        lan.check("https://192.168.1.20:9000/b/k").unwrap();
        assert!(lan.check("https://192.168.1.21:9000/b/k").is_err());
    }

    /// RL-09: configured origins are checked strictly, and a pinned policy
    /// refuses a URL from the relay on any other origin, whatever host,
    /// port or spelling it uses.
    #[test]
    fn configured_storage_origins_pin_blob_urls() {
        use super::{storage_origin, storage_origins};
        assert_eq!(
            storage_origin(" https://Bucket.S3.ca-west-1.amazonaws.com:443/ "),
            Ok("https://bucket.s3.ca-west-1.amazonaws.com".to_owned())
        );
        assert_eq!(
            storage_origin("http://127.0.0.1:9000"),
            Ok("http://127.0.0.1:9000".to_owned())
        );
        for (bad, why) in [
            ("", "empty"),
            ("  \n", "empty"),
            ("bucket.example", "scheme"),
            ("ftp://bucket.example", "scheme"),
            ("http://bucket.example", "scheme"),
            ("http://192.168.1.20:9000", "scheme"),
            ("https://u:p@bucket.example", "user info"),
            ("https://bucket.example/prefix", "path"),
            ("https://bucket.example/?a=b", "query or fragment"),
            ("https://169.254.169.254", "non-public host"),
            ("https://[fe80::1]", "non-public host"),
            ("https://*", "wildcard host (list each host on its own)"),
            (
                "https://*.good.com",
                "wildcard host (list each host on its own)",
            ),
            (
                "https://good.*.com:8443",
                "wildcard host (list each host on its own)",
            ),
            ("https://good.com:", "port"),
            ("https://good.com:0", "port"),
            ("https://good.com:99999", "port"),
            ("https://good.com:65536", "port"),
            ("https://[2606:4700::1111]:", "port"),
        ] {
            assert_eq!(storage_origin(bad), Err(why), "{bad:?}");
        }
        assert!(storage_origin("https://bucket.example/#x").is_err());
        for good in [
            "https://good.com:65535",
            "https://good.com:1",
            "https://[2606:4700::1111]:8443",
            "https://[2606:4700::1111]",
        ] {
            assert!(storage_origin(good).is_ok(), "{good:?}");
        }
        assert_eq!(
            storage_origins("https://a.example, https://b.example:8443\nhttps://c.example,,"),
            Ok(vec![
                "https://a.example".to_owned(),
                "https://b.example:8443".to_owned(),
                "https://c.example".to_owned(),
            ])
        );
        assert_eq!(storage_origins(""), Ok(vec![]));
        assert_eq!(storage_origins(" \n\t"), Ok(vec![]));
        // One bad entry fails the list: no pin is half applied.
        assert_eq!(
            storage_origins("https://a.example,https://b.example/path"),
            Err("entry 2: path".to_owned())
        );

        let origins = storage_origins("https://bucket.example").unwrap();
        let pinned = UrlPolicy::for_relay("wss://relay.example/v1/ws")
            .with_storage_origins(&origins)
            .unwrap();
        pinned.check("https://bucket.example/k?sig=1").unwrap();
        pinned.check("https://BUCKET.example:443/k").unwrap();
        for hostile in [
            "https://elsewhere.example/k",
            "https://bucket.example:8443/k",
            "https://bucket.example.elsewhere.example/k",
            "https://relay.example/k",
            "http://bucket.example/k",
            "https://bucket.example@elsewhere.example/k",
            "https://93.184.216.34/k",
        ] {
            assert!(pinned.check(hostile).is_err(), "{hostile}");
        }
        // Nothing configured: unpinned, as before.
        let open = UrlPolicy::for_relay("wss://relay.example/v1/ws")
            .with_storage_origins(&[])
            .unwrap();
        assert!(open.allowed_origins.is_empty());
        open.check("https://elsewhere.example/k").unwrap();
    }

    /// RL-09: a list with separators but no origin (`"$A,$B"` with both
    /// unset gives `","`) fails rather than leaving transfers unpinned.
    #[test]
    fn storage_origins_with_separators_only_fail() {
        use super::storage_origins;
        for only in [",", ",,\n ,", " , ", "\t,"] {
            assert_eq!(
                storage_origins(only),
                Err("no origin in it".to_owned()),
                "{only:?}"
            );
        }
        // Unset-like values stay unpinned.
        for open in ["", " ", "\n\t "] {
            assert_eq!(storage_origins(open), Ok(vec![]), "{open:?}");
        }
        // Empty entries next to a real one are skipped, as before.
        assert_eq!(
            storage_origins(",,https://a.example, ,"),
            Ok(vec!["https://a.example".to_owned()])
        );
    }

    /// RL-09: an origin padded with white space (from a config file or an
    /// environment variable) pins in its normalised form, and an entry that
    /// does not pass fails the policy instead of being skipped: an invalid
    /// entry can never leave the policy unpinned.
    #[test]
    fn storage_origins_pin_normalised_or_fail() {
        for padded in [
            " https://bucket.example",
            "https://bucket.example ",
            "https://bucket.example\n",
            "\thttps://Bucket.Example:443/\r\n",
        ] {
            let p = UrlPolicy::for_relay("wss://relay.example/v1/ws")
                .with_storage_origins(&[padded.to_owned()])
                .unwrap();
            assert_eq!(
                p.allowed_origins,
                vec!["https://bucket.example".to_owned()],
                "{padded:?}"
            );
            p.check("https://bucket.example/k").unwrap();
            assert_eq!(
                p.check("https://elsewhere.example/k"),
                Err(TransferError::BadUrl("origin not allowed")),
                "{padded:?}"
            );
        }
        // Every invalid entry is an error on both entry points; none can
        // reach the policy as a skipped entry.
        for bad in [
            "",
            "bucket.example",
            "https://bucket.example/path",
            "http://bucket.example",
            "https://*",
            "https://*.good.com",
            "https://good.com:",
            "https://good.com:0",
            "https://good.com:99999",
        ] {
            assert!(
                UrlPolicy::default().with_storage_origin(bad).is_err(),
                "{bad:?}"
            );
            let list = vec!["https://ok.example".to_owned(), bad.to_owned()];
            assert_eq!(
                UrlPolicy::default()
                    .with_storage_origins(&list)
                    .map(|p| p.allowed_origins),
                Err(format!(
                    "entry 2: {}",
                    super::storage_origin(bad).unwrap_err()
                )),
                "{bad:?}"
            );
        }
    }

    /// A pinned public name is not trusted with private addresses: its
    /// host is trusted only when the pin itself is private-looking.
    #[tokio::test]
    async fn a_pinned_public_name_keeps_only_public_addresses() {
        use tower_service::Service as _;
        let p = UrlPolicy::for_relay("wss://relay.example/v1/ws")
            .with_storage_origins(&[
                "https://bucket.example".to_owned(),
                "https://192.168.1.20:9000".to_owned(),
                "http://localhost:9000".to_owned(),
                "https://minio.tail1234.ts.net".to_owned(),
            ])
            .unwrap();
        assert_eq!(
            p.trusted_hosts,
            vec![
                "192.168.1.20".to_owned(),
                "localhost".to_owned(),
                "minio.tail1234.ts.net".to_owned(),
            ]
        );
        // The public name resolving to 10.x or loopback: dropped.
        let trusted = p.trusted("bucket.example");
        assert!(!trusted);
        for ip in ["10.0.0.5", "127.0.0.1", "192.168.1.20"] {
            assert!(
                !keeps("bucket.example", trusted, ip.parse().unwrap()),
                "{ip}"
            );
        }
        assert!(keeps(
            "bucket.example",
            trusted,
            "93.184.216.34".parse().unwrap()
        ));
        // Through the resolver: `localhost.` is a public-looking name that
        // resolves to loopback; pinned, it still resolves to nothing.
        let pinned = UrlPolicy::default()
            .with_storage_origin("https://localhost.:9000")
            .unwrap();
        assert!(pinned.trusted_hosts.is_empty());
        let mut resolver = PolicyResolver {
            trusted_hosts: Arc::new(pinned.trusted_hosts.clone()),
        };
        assert!(resolver.call("localhost.".parse().unwrap()).await.is_err());
    }

    #[tokio::test]
    async fn a_public_relay_name_resolving_to_loopback_is_refused() {
        use tower_service::Service as _;
        // `localhost.` is not one of the trusted forms, but resolves to
        // loopback: a stand-in for a public name pointed at 127.0.0.1.
        let policy = UrlPolicy::for_relay("wss://localhost.:8443/v1/ws");
        assert!(policy.trusted_hosts.is_empty());
        let mut resolver = PolicyResolver {
            trusted_hosts: Arc::new(policy.trusted_hosts.clone()),
        };
        assert!(resolver.call("localhost.".parse().unwrap()).await.is_err());
        // The tailnet relay's own name is still trusted.
        let tail = UrlPolicy::for_relay("wss://relay.tail1234.ts.net/v1/ws");
        let resolver = PolicyResolver {
            trusted_hosts: Arc::new(tail.trusted_hosts.clone()),
        };
        assert!(
            resolver
                .trusted_hosts
                .iter()
                .any(|h| h == "relay.tail1234.ts.net")
        );
    }

    #[tokio::test]
    async fn resolver_drops_private_answers_for_untrusted_names() {
        use tower_service::Service as _;
        let name: Name = "localhost".parse().unwrap();
        let mut untrusted = PolicyResolver {
            trusted_hosts: Arc::new(Vec::new()),
        };
        assert!(untrusted.call(name.clone()).await.is_err());
        let mut trusted = PolicyResolver {
            trusted_hosts: Arc::new(vec!["localhost".to_owned()]),
        };
        let addrs: Vec<_> = trusted.call(name).await.unwrap().collect();
        assert!(addrs.iter().all(|a| a.ip().is_loopback()));
    }

    /// `http://localhost` is allowed for a relay on this computer; what
    /// `localhost` resolves to is then held to loopback, so the cleartext
    /// fetch cannot leave the machine. Other trusted names keep private
    /// addresses (a LAN or tailnet relay over https).
    #[test]
    fn localhost_keeps_only_loopback_addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for name in ["localhost", "LOCALHOST", "LocalHost"] {
            assert!(keeps(name, true, ip("127.0.0.1")), "{name}");
            assert!(keeps(name, true, ip("::1")), "{name}");
            for elsewhere in [
                "192.168.1.21",
                "10.0.0.1",
                "100.64.0.1",
                "8.8.8.8",
                "2001:db8::1",
            ] {
                assert!(!keeps(name, true, ip(elsewhere)), "{name} {elsewhere}");
            }
            // Not the relay's host: nothing, as before.
            assert!(!keeps(name, false, ip("127.0.0.1")), "{name}");
            assert!(!keeps(name, false, ip("8.8.8.8")), "{name}");
        }
        // Any other name: unchanged.
        assert!(keeps("relay.lan", true, ip("192.168.1.21")));
        assert!(keeps("relay.lan", true, ip("127.0.0.1")));
        assert!(!keeps("relay.lan", true, ip("169.254.1.1")));
        assert!(!keeps("relay.example", false, ip("192.168.1.21")));
        assert!(keeps("relay.example", false, ip("8.8.8.8")));
    }

    /// A listener on loopback that accepts nothing, with its queue filled
    /// so a further connect gets no answer, and the connections filling it.
    /// Linux only: Linux drops a SYN to a full queue, where macOS resets
    /// and Windows refuses the connect.
    #[cfg(target_os = "linux")]
    async fn unanswering_listener() -> (tokio::net::TcpListener, Vec<tokio::net::TcpStream>) {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = sock.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut held = Vec::new();
        loop {
            let c = tokio::time::timeout(
                Duration::from_millis(300),
                tokio::net::TcpStream::connect(addr),
            );
            match c.await {
                Ok(s) => held.push(s.unwrap()),
                Err(_) => return (listener, held),
            }
            assert!(held.len() < 64, "the listen queue never filled");
        }
    }

    /// A connect that times out is tried again (the Windows CI flake of
    /// `round_trip_through_upload_slots`: one loopback connect unanswered
    /// for 15 s failed the download), and gives up after
    /// `MAX_CONNECT_RETRIES` retries.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connect_that_times_out_is_tried_again() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let connect = Duration::from_millis(300);
        let http = |base: &str| {
            BlobHttp::with_connect_timeout(UrlPolicy::for_relay(base), connect)
                .unwrap()
                .with_retry_backoff(Duration::from_millis(10))
        };

        // Never answered: given up after the retries.
        let (listener, _held) = unanswering_listener().await;
        let base = format!("http://{}", listener.local_addr().unwrap());
        let start = std::time::Instant::now();
        assert_eq!(
            http(&base).get(&format!("{base}/blob"), 3).await,
            Err(TransferError::Network(
                "cannot connect to blob storage".into()
            ))
        );
        assert!(
            start.elapsed() >= connect * (MAX_CONNECT_RETRIES + 1),
            "{:?}",
            start.elapsed()
        );

        // Answered once the queue drains: the first connect, sent to the
        // full queue, times out (the system resends a SYN only after
        // about 1 s), and the second is served.
        let (listener, held) = unanswering_listener().await;
        let base = format!("http://{}", listener.local_addr().unwrap());
        let start = std::time::Instant::now();
        let get = tokio::spawn({
            let http = http(&base);
            let url = format!("{base}/blob");
            async move { http.get(&url, 3).await }
        });
        tokio::time::sleep(connect / 3).await;
        drop(held);
        let server = tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let mut request = Vec::new();
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
                        )
                        .await;
                });
            }
        });
        assert_eq!(get.await.unwrap().unwrap(), b"abc");
        server.abort();
        // The first connect was given up, not answered.
        assert!(start.elapsed() >= connect, "{:?}", start.elapsed());
    }

    #[test]
    fn timed_out_looks_through_the_error_chain() {
        #[derive(Debug, thiserror::Error)]
        #[error("connect")]
        struct Wrap(#[source] std::io::Error);
        let t = Wrap(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "connect timeout",
        ));
        assert!(timed_out(&t));
        let r = Wrap(std::io::ErrorKind::ConnectionRefused.into());
        assert!(!timed_out(&r));
    }

    #[test]
    fn errors_never_hold_urls() {
        let e = TransferError::from(ClientError::Protocol(
            "https://secret.example/?X-Amz-Signature=abc".into(),
        ));
        assert!(!e.to_string().contains("secret"));
    }
}
