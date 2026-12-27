//! The sandboxes' egress proxy (#20; docs/protocol/mode3.md § 4.3).
//!
//! B's card lists the hosts its sandbox may reach, by name. Microsandbox
//! enforces the names; this proxy makes sure an allowed name can only ever
//! lead to a public address outside A's own networks, at the moment of
//! each connection. How Microsandbox handles egress, checked against msb
//! 0.7.14 on macOS (2026-11-19, `tests/msb_live.rs` keeps it checked):
//!
//! - **Names:** with `--net-default-egress deny` and one
//!   `--net-rule allow@<host>:tcp:443` per entry, only listed names resolve
//!   in the guest, through msb's own resolver on the host. Its DNS rebinding
//!   protection (on unless `--no-dns-rebind-protection`, which A never
//!   passes) drops answers in loopback, private, link-local (cloud
//!   metadata), shared (CGNAT, which includes Tailscale addresses), unique
//!   local and IPv4-mapped space, so such a name doesn't resolve at all.
//! - **Addresses:** a guest connection to an allowed name is let through
//!   only to an address msb's resolver gave for that name: the guest
//!   forcing another address (public or private) for an allowed name gets
//!   msb's `403`. msb connects to that same address; it doesn't resolve the
//!   name again on the host, so a later DNS change can't redirect an open
//!   or a new connection.
//! - **What msb lets through:** public addresses by its own definition. It
//!   resolves and connects to **A's own public addresses** (an allowed name
//!   answering with A's global IPv6 address reached a server on A's host),
//!   NAT64 addresses (`64:ff9b::/96`, which reach a private IPv4 address
//!   on a network with NAT64) and Azure's host endpoint `168.63.129.16`.
//! - **`--proxy http://IP:PORT`** sends every allowed guest connection
//!   through an HTTP proxy as `CONNECT <address>:443` (the address msb
//!   checked, never a name), after msb's own checks: a connection msb
//!   refuses never reaches the proxy. With the proxy unreachable the
//!   connection fails; msb never falls back to a direct one. The URL is
//!   fixed at `msb create` (`msb modify` can't change it), and DNS queries
//!   don't go through it. msb refuses credentials in the URL ("outbound
//!   proxy credentials are not supported in the URI"), but takes them as
//!   `--http-connect-username` and `--http-connect-password-env`: it keeps
//!   only the variable's name in the sandbox's configuration, reads the
//!   value when the sandbox starts, and sends `Proxy-Authorization: Basic`
//!   on every `CONNECT` (also after a pause and resume). `msb inspect`
//!   shows the proxy address and user name the sandbox was created with.
//!
//! So [`crate::msb::MsbProvider`] creates every sandbox with `--proxy`
//! pointing at this proxy, which:
//!
//! - listens on `127.0.0.1` only and accepts `CONNECT` to port 443 only,
//!   from a sandbox it knows: each sandbox has its own random credential
//!   ([`EgressProxy::register`]), at most [`PER_SANDBOX`] open tunnels, and
//!   its refusals are recorded under its name;
//! - takes only an address literal (msb sends addresses; a host name is
//!   refused, so a change in msb's behaviour shows up as refusals), refuses
//!   it unless it is public ([`crate::pull::non_public_reason`]) and outside
//!   every network of A's interfaces **listed again for each connection**
//!   ([`crate::pull::LocalNets`]), so a laptop that moves to another network
//!   is judged against the new one; and connects to exactly that address;
//! - closes a tunnel after [`IDLE`] with no bytes either way.
//!
//! It keeps its port across restarts of A's app where it can, since a kept
//! sandbox's `--proxy` can't change. A kept sandbox is used again only if
//! the proxy it was created with is the one running now (address and user
//! name from `msb inspect`, credential on file): otherwise the provider
//! stops it and refuses it ([`crate::msb::MsbProvider`]), because whatever
//! listens on its old port now would carry its traffic. While A's app isn't
//! running, a kept sandbox's connections go to whatever listens on that
//! port; any other process of A's user could take it then.
//!
//! On Windows the listener doesn't set `SO_EXCLUSIVEADDRUSE`: that needs
//! `unsafe` (the workspace forbids it), and without it Windows lets only a
//! process of the same user bind the port too. The relaxed profile, the
//! only one on Windows, isn't offered egress yet (spec § 4.3).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use crate::pull::{LocalNets, Net, Reply, SystemNet, connect_vetted, read_head};

/// How long a connection may take to send its request.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrent connections, all sandboxes together.
const MAX_TUNNELS: usize = 256;
/// Concurrent tunnels of one sandbox (package managers open many).
pub const PER_SANDBOX: usize = 64;
/// A tunnel with no bytes either way for this long is closed.
pub const IDLE: Duration = Duration::from_mins(10);
/// The most recent refusals kept.
const MAX_REFUSALS: usize = 16;
/// One warning per sandbox and reason per this long; the rest are counted.
const LOG_EVERY: Duration = Duration::from_mins(1);

/// Limits; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) idle: Duration,
    pub(crate) per_sandbox: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            idle: IDLE,
            per_sandbox: PER_SANDBOX,
        }
    }
}

struct Sandbox {
    token: String,
    open: usize,
}

/// When a (sandbox, reason) was last logged, and how many since.
type LogState = (Option<Instant>, u64);

struct Shared {
    net: Arc<dyn Net>,
    /// A's networks for tests; `None` lists the interfaces per connection.
    local: Option<LocalNets>,
    limits: Limits,
    sandboxes: Mutex<HashMap<String, Sandbox>>,
    refused: Mutex<Vec<String>>,
    /// Per (sandbox, reason): when it was last logged, and how many since.
    logged: Mutex<HashMap<(String, String), LogState>>,
    tunnelled: AtomicU64,
    slots: Arc<tokio::sync::Semaphore>,
}

/// Where refusals of connections that named no known sandbox go.
pub const UNKNOWN: &str = "unknown";

/// `s` with control characters escaped, for logs.
fn printable(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let e: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            e
        })
        .collect()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    fn refuse(&self, sandbox: &str, what: &str) {
        // The reason is the part in parentheses at the end, if any.
        let reason = what
            .rsplit_once('(')
            .map_or(what, |(_, r)| r.trim_end_matches(')'))
            .to_owned();
        let now = Instant::now();
        let suppressed = {
            let mut l = lock(&self.logged);
            let e = l.entry((sandbox.to_owned(), reason)).or_insert((None, 0));
            if e.0.is_none_or(|t| now.duration_since(t) >= LOG_EVERY) {
                let n = e.1;
                *e = (Some(now), 0);
                Some(n)
            } else {
                e.1 += 1;
                None
            }
        };
        if let Some(n) = suppressed {
            tracing::warn!(
                target: "batonly_sandbox::egress",
                "sandbox egress refused ({}): {}{}",
                printable(sandbox),
                printable(what),
                if n > 0 { format!(" ({n} more like it not logged)") } else { String::new() }
            );
        }
        let mut r = lock(&self.refused);
        if r.len() == MAX_REFUSALS {
            r.remove(0);
        }
        r.push(format!("{sandbox}: {what}"));
    }

    /// Refuses with `who` as the key only if it is a known sandbox: any
    /// other user name (chosen by whoever connects) goes under [`UNKNOWN`],
    /// so the log's rate-limit map can't grow without bound.
    fn refuse_user(&self, who: &str, what: &str) {
        if lock(&self.sandboxes).contains_key(who) {
            self.refuse(who, what);
        } else {
            self.refuse(UNKNOWN, what);
        }
    }

    /// The sandbox named by a valid credential, with a tunnel slot taken.
    fn admit(&self, auth: Option<&str>) -> Result<String, (Reply, String, &'static str)> {
        let Some((user, token)) = auth.and_then(decode_basic) else {
            return Err((Reply::AuthRequired, UNKNOWN.into(), "no credential"));
        };
        let mut s = lock(&self.sandboxes);
        let Some(sb) = s.get_mut(&user) else {
            return Err((Reply::AuthRequired, UNKNOWN.into(), "unknown sandbox"));
        };
        if !ct_eq(sb.token.as_bytes(), token.as_bytes()) {
            return Err((Reply::AuthRequired, user, "wrong credential"));
        }
        if sb.open >= self.limits.per_sandbox {
            return Err((Reply::Busy, user, "too many open tunnels"));
        }
        sb.open += 1;
        Ok(user)
    }

    fn release(&self, sandbox: &str) {
        if let Some(sb) = lock(&self.sandboxes).get_mut(sandbox) {
            sb.open = sb.open.saturating_sub(1);
        }
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `Basic <base64(user:password)>` to its two parts.
fn decode_basic(v: &str) -> Option<(String, String)> {
    use base64::Engine;
    let b64 = v.trim().strip_prefix("Basic ")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_owned(), p.to_owned()))
}

/// A new random credential for one sandbox (48 hex digits).
///
/// # Panics
///
/// If the OS random number generator fails.
#[must_use]
pub fn new_token() -> String {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).expect("OS random number generator");
    raw.iter().fold(String::with_capacity(48), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The sandboxes' egress proxy (see the module docs). It stops serving
/// when dropped.
pub struct EgressProxy {
    addr: SocketAddr,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        // Dropping the accept task drops its JoinSet, which ends every tunnel.
        self.task.abort();
    }
}

impl std::fmt::Debug for EgressProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProxy")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl EgressProxy {
    /// Starts the proxy on `127.0.0.1`, on `port` if given and free, else
    /// on an ephemeral port.
    ///
    /// # Errors
    ///
    /// I/O errors binding the port.
    pub async fn start(port: Option<u16>) -> std::io::Result<Self> {
        Self::start_with(port, Arc::new(SystemNet), None, Limits::default()).await
    }

    pub(crate) async fn start_with(
        port: Option<u16>,
        net: Arc<dyn Net>,
        local: Option<LocalNets>,
        limits: Limits,
    ) -> std::io::Result<Self> {
        let preferred = match port {
            Some(p) if p != 0 => TcpListener::bind((Ipv4Addr::LOCALHOST, p)).await.ok(),
            _ => None,
        };
        let listener = match preferred {
            Some(l) => l,
            None => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?,
        };
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            net,
            local,
            limits,
            sandboxes: Mutex::new(HashMap::new()),
            refused: Mutex::new(Vec::new()),
            logged: Mutex::new(HashMap::new()),
            tunnelled: AtomicU64::new(0),
            slots: Arc::new(tokio::sync::Semaphore::new(MAX_TUNNELS)),
        });
        let task = tokio::spawn(serve(listener, Arc::clone(&shared)));
        Ok(Self { addr, shared, task })
    }

    /// Lets sandbox `name` connect with `token` (replacing any earlier one).
    pub fn register(&self, name: &str, token: String) {
        lock(&self.shared.sandboxes).insert(name.to_owned(), Sandbox { token, open: 0 });
    }

    /// Forgets sandbox `name`; its open tunnels run until they end.
    pub fn unregister(&self, name: &str) {
        lock(&self.shared.sandboxes).remove(name);
    }

    /// Whether sandbox `name` has a credential here.
    #[must_use]
    pub fn is_registered(&self, name: &str) -> bool {
        lock(&self.shared.sandboxes).contains_key(name)
    }

    /// The port it listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The address it listens on, as `msb inspect` shows a sandbox's proxy.
    #[must_use]
    pub fn address(&self) -> String {
        self.addr.to_string()
    }

    /// The URL for `msb create --proxy`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The most recent refused connections (at most 16), oldest first, each
    /// as `<sandbox>: <why>` (`?` when no credential named one).
    #[must_use]
    pub fn refused(&self) -> Vec<String> {
        lock(&self.shared.refused).clone()
    }

    /// How many connections it has tunnelled.
    #[must_use]
    pub fn tunnelled(&self) -> u64 {
        self.shared.tunnelled.load(Ordering::SeqCst)
    }
}

async fn serve(listener: TcpListener, shared: Arc<Shared>) {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            // Out of descriptors, say: back off rather than spin.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        while conns.try_join_next().is_some() {}
        let Ok(slot) = Arc::clone(&shared.slots).try_acquire_owned() else {
            let _ = sock.write_all(Reply::Busy.bytes()).await;
            continue;
        };
        let sh = Arc::clone(&shared);
        conns.spawn(async move {
            handle(sock, &sh).await;
            drop(slot);
        });
    }
}

async fn handle(mut client: TcpStream, sh: &Shared) {
    let head = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client)).await {
        Ok(Ok(head)) => head,
        Ok(Err(_)) => {
            let _ = client.write_all(Reply::BadRequest.bytes()).await;
            return;
        }
        Err(_) => return,
    };
    let sandbox = match sh.admit(proxy_authorization(&head)) {
        Ok(s) => s,
        Err((reply, who, why)) => {
            sh.refuse_user(&who, &format!("request refused ({why})"));
            let _ = client.write_all(reply.bytes()).await;
            return;
        }
    };
    serve_admitted(&mut client, sh, &sandbox, &head).await;
    sh.release(&sandbox);
}

async fn serve_admitted(client: &mut TcpStream, sh: &Shared, sandbox: &str, head: &str) {
    let host = match parse_connect(head) {
        Ok(h) => h,
        Err((reply, why)) => {
            if reply != Reply::BadRequest || why == "host name" {
                sh.refuse(sandbox, &format!("request refused ({why})"));
            }
            let _ = client.write_all(reply.bytes()).await;
            return;
        }
    };
    let local = match &sh.local {
        Some(l) => l.clone(),
        // Listed per connection: the laptop may have moved networks. Fails
        // closed when they can't be listed.
        None => match LocalNets::from_system() {
            Ok(l) => l,
            Err(e) => {
                sh.refuse(
                    sandbox,
                    &format!("{host}: can't list this machine's networks: {e} (no networks)"),
                );
                let _ = client.write_all(Reply::Forbidden.bytes()).await;
                return;
            }
        },
    };
    match connect_vetted(&host, sh.net.as_ref(), &local, &|why| {
        sh.refuse(sandbox, &why);
    })
    .await
    {
        Ok(mut upstream) => {
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            sh.tunnelled.fetch_add(1, Ordering::SeqCst);
            relay(client, &mut upstream, sh.limits.idle).await;
        }
        Err(reply) => {
            let _ = client.write_all(reply.bytes()).await;
        }
    }
}

/// Copies both ways until both sides have ended or an error, or until
/// `idle` passes with no byte moved either way (a separate timer, so a
/// direction that is waiting to write doesn't hold up the other).
async fn relay(a: &mut TcpStream, b: &mut TcpStream, idle: Duration) {
    let start = tokio::time::Instant::now();
    let last = AtomicU64::new(0);
    let mut a = Active {
        inner: a,
        start,
        last: &last,
    };
    let mut b = Active {
        inner: b,
        start,
        last: &last,
    };
    let watch = async {
        loop {
            let at = start + Duration::from_millis(last.load(Ordering::Relaxed)) + idle;
            if tokio::time::Instant::now() >= at {
                return;
            }
            tokio::time::sleep_until(at).await;
        }
    };
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
        () = watch => {}
    }
}

/// A stream that notes when bytes last moved through it.
struct Active<'a> {
    inner: &'a mut TcpStream,
    start: tokio::time::Instant,
    /// Milliseconds after `start`.
    last: &'a AtomicU64,
}

impl Active<'_> {
    fn touch(&self) {
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.fetch_max(ms, Ordering::Relaxed);
    }
}

impl tokio::io::AsyncRead for Active<'_> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.touch();
        }
        r
    }
}

impl tokio::io::AsyncWrite for Active<'_> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let r = std::pin::Pin::new(&mut *this.inner).poll_write(cx, data);
        if matches!(r, std::task::Poll::Ready(Ok(n)) if n > 0) {
            this.touch();
        }
        r
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The `Proxy-Authorization` header's value, if any.
fn proxy_authorization(head: &str) -> Option<&str> {
    head.split("\r\n").skip(1).find_map(|l| {
        l.split_once(':')
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, v)| v.trim())
    })
}

/// Checks a request head; returns the address (a literal, without
/// brackets) to connect to on port 443, or the answer and why.
fn parse_connect(head: &str) -> Result<String, (Reply, &'static str)> {
    let bad = |why| Err((Reply::BadRequest, why));
    let first = head.split("\r\n").next().unwrap_or("");
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return bad("malformed");
    };
    if !version.starts_with("HTTP/1.") {
        return bad("malformed");
    }
    if method != "CONNECT" {
        return Err((Reply::NotAllowed, "not CONNECT"));
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        return bad("malformed");
    };
    if port != "443" {
        return Err((Reply::Forbidden, "a port other than 443"));
    }
    let ip = match host.strip_prefix('[') {
        Some(h) => match h.strip_suffix(']').map(str::parse::<std::net::Ipv6Addr>) {
            Some(Ok(v6)) => IpAddr::V6(v6),
            _ => return bad("malformed"),
        },
        None => match host.parse::<std::net::Ipv4Addr>() {
            Ok(v4) => IpAddr::V4(v4),
            // msb sends addresses only; a name means its behaviour changed.
            Err(_) if !host.is_empty() && !host.contains(':') => return bad("host name"),
            Err(_) => return bad("malformed"),
        },
    };
    Ok(ip.to_string())
}

#[cfg(test)]
mod tests;
