//! The image pull policy (#20; docs/protocol/mode3.md § 4.2).
//!
//! A's app pulls B's image only after A approved it, by digest, from public
//! addresses only, and stops past the card's size. Findings about the
//! Microsandbox client, checked against msb 0.7.14 on macOS (2026-11-18):
//!
//! - **The pull happens in the `msb` process itself**, with the `oci-client`
//!   0.18 registry client (its user agent), on reqwest. It honours
//!   `HTTPS_PROXY` / `HTTP_PROXY` (and their lowercase forms, `ALL_PROXY`)
//!   and sends credentials in the proxy URL as `Proxy-Authorization: Basic`.
//!   Every connection of a Docker Hub pull went through the proxy as a
//!   `CONNECT host:443`, including the CDN hop the registry redirects layer
//!   downloads to (`production.cloudfront.docker.com`), so the client never
//!   resolves a name itself: the proxy does.
//! - **It fails closed**: with the proxy unreachable the pull fails ("error
//!   sending request"); it never falls back to a direct connection.
//! - **`NO_PROXY` bypasses the proxy** for the names it lists (checked: with
//!   `NO_PROXY=.docker.io` only the CDN hop went through it). So the pull
//!   runs with every inherited `*_proxy` variable removed and only ours set.
//! - **`msb create --pull never`** never touches the network: with no image
//!   cached it fails at once with `image not cached: …` and leaves no
//!   sandbox behind. `create` always passes it, so the only network access
//!   for an image is [`crate::SandboxProvider::pull`], which A's app calls
//!   once A approved the image (no registry request before approval).
//! - `msb pull` of a cached image answers "already cached" without a
//!   connection.
//! - `msb load` takes an OCI archive, so pulling with A's own OCI client and
//!   loading the result is possible, but it means a second registry client
//!   (auth, index resolution, redirects, decompression) to maintain for no
//!   gain in the address policy, which the proxy already enforces on msb's
//!   own client. Not used.
//! - msb downloads each layer and converts it to an EROFS image in
//!   `MSB_HOME/cache/layers`; nothing else of the image stays on disk. The
//!   cache grows to roughly the image's uncompressed size (python:3.12-slim:
//!   43 MB compressed, 150 MB of cache).
//! - A killed `msb pull` leaves its partial download in `cache/tmp`
//!   (`sha256_*.part`) with `*.download.lock` files, and even a pull that
//!   never connects creates empty lock files under `cache/manifests`;
//!   `msb image remove` and `msb image prune` remove none of them.
//! - The cache can live outside `MSB_HOME` (`paths.cache` in msb's user
//!   configuration or in the managed `/Library/Application
//!   Support/microsandbox/managed.json`). `msb df --format json` lists the
//!   effective image-cache directories, so the provider reads it there.
//! - msb sends credentials stored with `msb registry login` to the registry
//!   they were stored for, and the card picks the registry. A's app never
//!   runs `msb registry login` in A's `MSB_HOME`, so no credential of A's
//!   reaches a registry B chose.
//!
//! The policy therefore runs `msb pull` with its proxy variables pointing at
//! [`PullProxy`], a minimal `CONNECT` proxy in A's app that:
//!
//! - listens on `127.0.0.1` on an ephemeral port and accepts only requests
//!   with its per-pull random credential, so no other local process can use
//!   it; before the credential is checked a connection gets one of 4 slots
//!   and 2 seconds, so other processes can't hold the 32 tunnel slots;
//! - accepts `CONNECT` to port 443 only (no plain HTTP, so no `--insecure`
//!   registry and no redirect to `http://`);
//! - resolves the name itself, refuses it if **any** address is not public
//!   ([`non_public_reason`]) or in one of A's own networks ([`LocalNets`]:
//!   every interface subnet, the whole /64 on IPv6, so A's public addresses
//!   too), and connects to the vetted address, so DNS rebinding between
//!   check and connect is impossible. Public address space routed
//!   privately (a VPN, a campus network) can't be told apart; what a
//!   registry name pointing there gets is a blind TCP and TLS probe;
//! - counts the bytes coming from registries against a budget derived from
//!   the card's size and cuts every tunnel past it.
//!
//! The size cap is enforced twice, because a compressed layer can expand far
//! beyond its download (a gzip bomb): the proxy stops the download past
//! [`PullLimit::network_budget`], and the provider watches the growth of
//! msb's image cache during the pull (every 250 ms), killing it past
//! [`PullLimit::disk_budget`]. Unpacking at about 1 GB/s can overshoot by
//! roughly 250 MB before the kill. The watch fails closed: a cache that
//! can't be located or measured stops the pull, and a "successful" pull that
//! sent no byte through the proxy or didn't grow the cache is an error.
//!
//! Any pull that doesn't succeed (refused, over a limit, failed, timed out)
//! kills msb, waits for it to exit, removes the image, and deletes every
//! file and directory that appeared in the cache since the pull started.
//! Pulls and creates on one `MSB_HOME` run one at a time, so that
//! measurement and cleanup see only the pull's own writes.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::SandboxError;

const MIB: u64 = 1 << 20;
/// The longest request head the proxy reads.
const MAX_HEAD: usize = 8192;
/// Before its credential is checked, a connection gets little: a short
/// time to send its head and one of few slots, so other local processes
/// can't hold the tunnel slots open.
const HEAD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_UNAUTHENTICATED: usize = 4;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Concurrent authenticated tunnels; a pull opens a handful.
const MAX_TUNNELS: usize = 32;
/// The most refusals kept for the error message.
const MAX_REFUSALS: usize = 8;

/// How big an image may be: the smaller of the card's `size_mib` (its
/// uncompressed size) and the sandbox's `disk_mib` (spec § 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullLimit {
    bytes: u64,
}

impl PullLimit {
    /// The limit for a card's `size_mib` and the sandbox's `disk_mib` (after
    /// A's own settings).
    ///
    /// # Errors
    ///
    /// [`SandboxError::Invalid`] if either is zero.
    pub fn new(size_mib: u64, disk_mib: u64) -> Result<Self, SandboxError> {
        let mib = size_mib.min(disk_mib);
        if mib == 0 {
            return Err(SandboxError::Invalid("image size limit must be above zero"));
        }
        Ok(Self {
            bytes: mib.saturating_mul(MIB),
        })
    }

    /// The limit in bytes.
    #[must_use]
    pub fn bytes(self) -> u64 {
        self.bytes
    }

    /// The most bytes registries may send. Compressed layers are never
    /// meaningfully larger than the uncompressed image; the slack covers
    /// manifests, auth and TLS overhead.
    #[must_use]
    pub fn network_budget(self) -> u64 {
        self.bytes
            .saturating_add(self.bytes / 16)
            .saturating_add(MIB)
    }

    /// The most msb's image cache may grow by. The slack covers EROFS
    /// overhead over the uncompressed size (block alignment, metadata).
    #[must_use]
    pub fn disk_budget(self) -> u64 {
        self.bytes
            .saturating_add(self.bytes / 4)
            .saturating_add(64 * MIB)
    }
}

/// Why an address isn't public, or `None` if it is: loopback, private,
/// shared (CGNAT), link-local (which holds the cloud metadata address),
/// multicast, unspecified, documentation, benchmarking, reserved, unique
/// local, and the like. IPv4-mapped and NAT64 (`64:ff9b::/96`) IPv6
/// addresses are judged by the IPv4 address inside; other IPv6 is public
/// only in global unicast (`2000::/3`) outside its special blocks.
#[must_use]
pub fn non_public_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => v4_reason(v4),
        IpAddr::V6(v6) => v6_reason(v6),
    }
}

/// Whether the pull may connect to `ip`.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    non_public_reason(ip).is_none()
}

fn v4_reason(ip: Ipv4Addr) -> Option<&'static str> {
    const BLOCKS: &[([u8; 4], u32, &str)] = &[
        ([0, 0, 0, 0], 8, "this network"),
        ([10, 0, 0, 0], 8, "private"),
        ([100, 64, 0, 0], 10, "shared address space (CGNAT)"),
        ([127, 0, 0, 0], 8, "loopback"),
        ([169, 254, 0, 0], 16, "link-local (cloud metadata)"),
        ([172, 16, 0, 0], 12, "private"),
        ([192, 0, 0, 0], 24, "IETF protocol assignments"),
        ([192, 0, 2, 0], 24, "documentation"),
        ([192, 88, 99, 0], 24, "6to4 relay anycast"),
        ([192, 168, 0, 0], 16, "private"),
        ([198, 18, 0, 0], 15, "benchmarking"),
        ([198, 51, 100, 0], 24, "documentation"),
        ([203, 0, 113, 0], 24, "documentation"),
        ([224, 0, 0, 0], 4, "multicast"),
        ([240, 0, 0, 0], 4, "reserved or broadcast"),
        // Azure's host endpoint (wireserver and metadata), in public space.
        ([168, 63, 129, 16], 32, "cloud metadata"),
    ];
    let n = u32::from(ip);
    let within = |base: [u8; 4], bits: u32| (n ^ u32::from_be_bytes(base)) >> (32 - bits) == 0;
    BLOCKS
        .iter()
        .find(|(base, bits, _)| within(*base, *bits))
        .map(|(_, _, why)| *why)
}

fn v6_reason(ip: Ipv6Addr) -> Option<&'static str> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_reason(v4);
    }
    let s = ip.segments();
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        // NAT64: the IPv4 address it reaches is what counts.
        let o = ip.octets();
        return v4_reason(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    if s[0] & 0xfe00 == 0xfc00 {
        return Some("unique local");
    }
    if s[0] & 0xffc0 == 0xfe80 {
        return Some("link-local");
    }
    if s[0] & 0xff00 == 0xff00 {
        return Some("multicast");
    }
    if s[0] & 0xe000 != 0x2000 {
        // IPv4-compatible, discard, local-use NAT64, site-local, reserved.
        return Some("not global unicast");
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 || s[0] == 0x3fff && s[1] & 0xf000 == 0 {
        return Some("documentation");
    }
    if s[0] == 0x2001 && s[1] < 0x0200 {
        return Some("IETF protocol assignments (Teredo and others)");
    }
    if s[0] == 0x2002 {
        return Some("6to4");
    }
    None
}

/// A's own networks: every subnet of A's network interfaces (on IPv6 at
/// least the whole /64 of each address), which covers A's own public
/// addresses too. A registry name resolving into one of them is refused,
/// like a private address: it would reach A's machine or its LAN.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNets {
    v4: Vec<(Ipv4Addr, u8)>,
    v6: Vec<(Ipv6Addr, u8)>,
}

impl LocalNets {
    /// The subnets of this machine's interfaces.
    ///
    /// # Errors
    ///
    /// When the interfaces can't be listed (the pull then fails closed).
    pub fn from_system() -> std::io::Result<Self> {
        let mut nets = Self::default();
        for iface in if_addrs::get_if_addrs()? {
            match iface.addr {
                if_addrs::IfAddr::V4(a) => nets.add(IpAddr::V4(a.ip), a.prefixlen),
                if_addrs::IfAddr::V6(a) => nets.add(IpAddr::V6(a.ip), a.prefixlen),
            }
        }
        Ok(nets)
    }

    /// Adds `ip`'s subnet. An implausibly wide prefix (below /8 on IPv4,
    /// /16 on IPv6, as some VPN interfaces report) counts as the address
    /// alone on IPv4 and its /64 on IPv6; IPv6 subnets narrower than /64
    /// are widened to it.
    pub fn add(&mut self, ip: IpAddr, prefix: u8) {
        match ip {
            IpAddr::V4(v4) => {
                let p = if (8..=32).contains(&prefix) {
                    prefix
                } else {
                    32
                };
                self.v4.push((v4, p));
            }
            IpAddr::V6(v6) => {
                let p = if (16..=64).contains(&prefix) {
                    prefix
                } else {
                    64
                };
                self.v6.push((v6, p));
            }
        }
    }

    /// Whether `ip` is in one of A's networks.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        // IPv4-mapped and NAT64 addresses reach the IPv4 address inside, as
        // in [`non_public_reason`].
        let ip = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None if v6.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] => {
                    let o = v6.octets();
                    IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
                }
                None => IpAddr::V6(v6),
            },
            v4 @ IpAddr::V4(_) => v4,
        };
        match ip {
            IpAddr::V4(a) => self.v4.iter().any(|(net, p)| {
                // `add` keeps prefixes within 8..=32, so the shift is in range.
                (u32::from(a) ^ u32::from(*net)) >> (32 - u32::from(*p)) == 0
            }),
            IpAddr::V6(a) => self
                .v6
                .iter()
                .any(|(net, p)| (u128::from(a) ^ u128::from(*net)) >> (128 - u32::from(*p)) == 0),
        }
    }
}

/// How the proxy reaches the network. A trait so tests can stand in for
/// DNS and the registry.
#[async_trait]
pub(crate) trait Net: Send + Sync {
    /// Every address of `host`.
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
    /// A connection to exactly `addr`.
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream>;
}

/// The system resolver and plain TCP.
pub(crate) struct SystemNet;

#[async_trait]
impl Net for SystemNet {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        // The system resolver: names (and anything else, such as a decimal
        // or octal-looking host) are resolved there, never parsed here; what
        // comes back is what gets checked.
        Ok(tokio::net::lookup_host((host, 443))
            .await?
            .map(|a| a.ip())
            .collect())
    }

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        TcpStream::connect(addr).await
    }
}

struct Shared {
    budget: u64,
    received: AtomicU64,
    over: tokio::sync::watch::Sender<bool>,
    refused: Mutex<Vec<String>>,
    /// The `Proxy-Authorization` value a request must carry.
    auth: String,
    net: Arc<dyn Net>,
    local: LocalNets,
    unauthenticated: Arc<tokio::sync::Semaphore>,
    tunnels: Arc<tokio::sync::Semaphore>,
}

impl Shared {
    fn refuse(&self, what: String) {
        tracing::warn!(target: "batonly_sandbox::pull", "image pull refused: {what}");
        let mut r = self
            .refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if r.len() < MAX_REFUSALS {
            r.push(what);
        }
    }
}

/// A one-pull filtering `CONNECT` proxy (see the module docs). It stops
/// serving when dropped.
pub struct PullProxy {
    addr: SocketAddr,
    password: String,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for PullProxy {
    fn drop(&mut self) {
        // Dropping the accept task drops its JoinSet, which ends every tunnel.
        self.task.abort();
    }
}

impl PullProxy {
    /// Starts a proxy on `127.0.0.1` that lets registries send at most
    /// `budget` bytes and refuses A's own networks.
    ///
    /// # Errors
    ///
    /// I/O errors binding the port or listing the interfaces.
    pub async fn start(budget: u64) -> std::io::Result<Self> {
        Self::start_with(budget, Arc::new(SystemNet), LocalNets::from_system()?).await
    }

    pub(crate) async fn start_with(
        budget: u64,
        net: Arc<dyn Net>,
        local: LocalNets,
    ) -> std::io::Result<Self> {
        use base64::Engine;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw).expect("OS random number generator");
        let password = raw.iter().fold(String::with_capacity(48), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("batonly:{password}"))
        );
        let shared = Arc::new(Shared {
            budget,
            received: AtomicU64::new(0),
            over: tokio::sync::watch::Sender::new(false),
            refused: Mutex::new(Vec::new()),
            auth,
            net,
            local,
            unauthenticated: Arc::new(tokio::sync::Semaphore::new(MAX_UNAUTHENTICATED)),
            tunnels: Arc::new(tokio::sync::Semaphore::new(MAX_TUNNELS)),
        });
        let task = tokio::spawn(serve(listener, Arc::clone(&shared)));
        Ok(Self {
            addr,
            password,
            shared,
            task,
        })
    }

    /// The proxy URL with its credential.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://batonly:{}@{}", self.password, self.addr)
    }

    /// The variables that send msb's registry client through this proxy.
    /// The caller removes every inherited `*_proxy` variable first
    /// (`NO_PROXY` would bypass it).
    #[must_use]
    pub fn env(&self) -> Vec<(String, String)> {
        let url = self.url();
        [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ]
        .iter()
        .map(|k| ((*k).to_owned(), url.clone()))
        .collect()
    }

    /// Bytes registries have sent so far.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.shared.received.load(Ordering::SeqCst)
    }

    /// Whether the budget was exceeded.
    #[must_use]
    pub fn is_over_budget(&self) -> bool {
        *self.shared.over.borrow()
    }

    /// Resolves once the budget is exceeded.
    pub async fn over_budget(&self) {
        let mut rx = self.shared.over.subscribe();
        let _ = rx.wait_for(|over| *over).await;
    }

    /// The connections refused for a non-public address (at most a few).
    #[must_use]
    pub fn refused(&self) -> Vec<String> {
        self.shared
            .refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Is `name` one of the proxy variables an HTTP client reads? (Tests: msb
/// starts from a cleared environment, so none of A's can reach it.)
#[cfg(test)]
pub(crate) fn is_proxy_var(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("_proxy")
}

async fn serve(listener: TcpListener, shared: Arc<Shared>) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            // Out of descriptors, say: back off rather than spin.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        while conns.try_join_next().is_some() {}
        // No free unauthenticated slot: drop it unread.
        let Ok(slot) = Arc::clone(&shared.unauthenticated).try_acquire_owned() else {
            continue;
        };
        let sh = Arc::clone(&shared);
        conns.spawn(async move { handle(sock, &sh, slot).await });
    }
}

/// An answer that ends the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    BadRequest,
    Forbidden,
    NotAllowed,
    AuthRequired,
    BadGateway,
    Busy,
}

impl Reply {
    pub(crate) fn bytes(self) -> &'static [u8] {
        match self {
            Self::BadRequest => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::Forbidden => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::NotAllowed => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::AuthRequired => b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"batonly\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::BadGateway => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::Busy => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        }
    }
}

async fn handle(mut client: TcpStream, sh: &Shared, slot: tokio::sync::OwnedSemaphorePermit) {
    let host = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client)).await {
        Ok(Ok(head)) => {
            let r = check_request(&head, &sh.auth);
            if matches!(r, Err(Reply::Forbidden | Reply::NotAllowed)) {
                // Authenticated but not allowed: a port other than 443 or
                // plain HTTP. Kept for the error, like an address refusal.
                let line: String = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect();
                sh.refuse(format!("request not allowed: {line}"));
            }
            r
        }
        Ok(Err(_)) => Err(Reply::BadRequest),
        Err(_) => return,
    };
    // Authenticated (or answered): the unauthenticated slot is free again.
    drop(slot);
    let tunnel = Arc::clone(&sh.tunnels).try_acquire_owned();
    let host = match (host, tunnel) {
        (Ok(h), Ok(t)) => Ok((h, t)),
        (Err(r), _) => Err(r),
        (Ok(_), Err(_)) => Err(Reply::Busy),
    };
    let (host, _tunnel) = match host {
        Ok(h) => h,
        Err(reply) => {
            let _ = client.write_all(reply.bytes()).await;
            return;
        }
    };
    match open_upstream(&host, sh).await {
        Ok(upstream) => {
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            let mut upstream = Counted {
                inner: upstream,
                sh,
            };
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(reply) => {
            let _ = client.write_all(reply.bytes()).await;
        }
    }
}

/// Resolves `host`, refuses it if any address isn't public, and connects to
/// a vetted address (pinned: never resolved again).
async fn open_upstream(host: &str, sh: &Shared) -> Result<TcpStream, Reply> {
    connect_vetted(host, sh.net.as_ref(), &sh.local, &|why| sh.refuse(why)).await
}

/// Resolves `host` (a name or an address literal) and connects to port 443
/// of a vetted address: refused if **any** address is not public
/// ([`non_public_reason`]) or in one of A's own networks (`local`), and
/// never resolved again, so DNS rebinding between the check and the connect
/// is impossible. `refuse` gets one line per refusal. Shared by the pull
/// proxy and the sandboxes' egress proxy ([`crate::egress`]).
pub(crate) async fn connect_vetted(
    host: &str,
    net: &dyn Net,
    local: &LocalNets,
    refuse: &(dyn Fn(String) + Send + Sync),
) -> Result<TcpStream, Reply> {
    // A host that only looks like an address (2130706433, 0x7f.1, 127.1,
    // 017700000001) means whatever the platform's resolver makes of it, and
    // that differs between systems. It is refused outright; real addresses
    // are written in full and real names never end in a numeric label.
    if ambiguous_numeric(host) {
        refuse(format!("{host} (not a plain IP address)"));
        return Err(Reply::Forbidden);
    }
    let addrs = match tokio::time::timeout(RESOLVE_TIMEOUT, net.resolve(host)).await {
        Ok(Ok(a)) if !a.is_empty() => a,
        _ => return Err(Reply::BadGateway),
    };
    if let Some((ip, why)) = addrs
        .iter()
        .find_map(|ip| non_public_reason(*ip).map(|why| (ip, why)))
    {
        refuse(format!("{host} resolves to {ip} ({why})"));
        return Err(Reply::Forbidden);
    }
    if let Some(ip) = addrs.iter().find(|ip| local.contains(**ip)) {
        refuse(format!("{host} resolves to {ip} (A's own network)"));
        return Err(Reply::Forbidden);
    }
    for ip in addrs {
        if let Ok(Ok(s)) =
            tokio::time::timeout(CONNECT_TIMEOUT, net.connect(SocketAddr::new(ip, 443))).await
        {
            return Ok(s);
        }
    }
    Err(Reply::BadGateway)
}

/// Whether `host` is a numeric-looking name that isn't a plain IP literal:
/// its last label is all decimal digits or `0x` plus hex digits (no real
/// top-level domain is), and it doesn't parse as an IPv4 or IPv6 address.
fn ambiguous_numeric(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok() {
        return false;
    }
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()));
    hex || (!last.is_empty() && last.chars().all(|c| c.is_ascii_digit()))
}

/// Reads a request head up to its blank line. Nothing may follow it: the
/// client speaks TLS only after the proxy's answer.
pub(crate) async fn read_head(s: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if end + 4 != buf.len() {
                return Err(std::io::Error::other("data after the request head"));
            }
            buf.truncate(end);
            return String::from_utf8(buf).map_err(std::io::Error::other);
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::Error::other("request head too long"));
        }
    }
}

/// Checks a request head; returns the host to connect to on port 443.
fn check_request(head: &str, auth: &str) -> Result<String, Reply> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return Err(Reply::BadRequest);
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Reply::BadRequest);
    }
    // The credential before anything else: an unauthenticated client learns
    // nothing about what the proxy would allow.
    let authed = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("proxy-authorization")
                && ct_eq(v.trim().as_bytes(), auth.as_bytes())
        })
    });
    if !authed {
        return Err(Reply::AuthRequired);
    }
    if method != "CONNECT" {
        return Err(Reply::NotAllowed);
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        return Err(Reply::BadRequest);
    };
    if port != "443" {
        return Err(Reply::Forbidden);
    }
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !ok {
        return Err(Reply::BadRequest);
    }
    Ok(host.to_owned())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The registry side of a tunnel: counts what it sends against the budget
/// and fails every read once the budget is spent.
struct Counted<'a> {
    inner: TcpStream,
    sh: &'a Shared,
}

fn over_budget_error() -> std::io::Error {
    std::io::Error::other("image download over its size limit")
}

impl AsyncRead for Counted<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if *this.sh.over.borrow() {
            return Poll::Ready(Err(over_budget_error()));
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = r {
            let n = (buf.filled().len() - before) as u64;
            let total = this.sh.received.fetch_add(n, Ordering::SeqCst) + n;
            if total > this.sh.budget {
                this.sh.over.send_replace(true);
                buf.set_filled(before);
                return Poll::Ready(Err(over_budget_error()));
            }
        }
        r
    }
}

impl AsyncWrite for Counted<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) mod tests;
