//! Opening one page (phase2d-note-part2.md § 7.1, steps 2 to 7): look the
//! name up once, check every answer, connect to exactly an address that
//! was checked (the name kept for TLS), follow at most five redirects
//! through the same steps, and read at most 2 MB of text within 15
//! seconds. Nothing of the owner's goes with a request: the connection is
//! opened here, so no system proxy and no proxy variable is ever read;
//! there is no cookie store and no login; the user agent is fixed; `GET`
//! only.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use url::Position;

use super::Refusal;
use super::address::{self, Checked, Target};
use super::net::{self, NetView};
use super::router::RouterView;
use super::text;

/// The most redirects followed for one page (§ 7.1 step 5).
pub const MAX_REDIRECTS: usize = 5;

/// The most bytes of a page read (§ 7.1 step 7: 2 MB).
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

/// The time a page may take, from the first lookup to the last byte,
/// redirects included (§ 7.1 step 7).
pub const PAGE_WITHIN: Duration = Duration::from_secs(15);

/// The most time one address is given to accept a connection, when
/// several were checked.
pub const DIAL_WITHIN: Duration = Duration::from_secs(5);

/// The user agent every request carries: the same for every owner,
/// install and version (§ 7.1 step 6).
pub const USER_AGENT: &str = "Mozilla/5.0 (compatible; Batonly-lookup/1)";

/// What every request accepts: the kinds § 7.1 step 7 reads.
const ACCEPT: &str =
    "text/html,application/xhtml+xml,application/json,application/xml,text/*;q=0.9";

/// A byte stream to a web server.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// Looks a web name up.
#[async_trait]
pub trait Resolve: Send + Sync {
    /// Every address `name` has, looked up once.
    ///
    /// # Errors
    ///
    /// The name was not found.
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Vec<IpAddr>>;
}

/// Opens a TCP connection to one address.
#[async_trait]
pub trait Dial: Send + Sync {
    /// A connection to exactly `addr`.
    ///
    /// # Errors
    ///
    /// It could not be opened.
    async fn dial(&self, addr: SocketAddr) -> io::Result<Box<dyn Io>>;
}

/// The system's resolver (`getaddrinfo`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

#[async_trait]
impl Resolve for SystemResolver {
    async fn lookup(&self, name: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        let mut out: Vec<IpAddr> = Vec::new();
        for a in tokio::net::lookup_host((name, port)).await? {
            if !out.contains(&a.ip()) {
                out.push(a.ip());
            }
        }
        Ok(out)
    }
}

/// A plain TCP connection, opened by this process to the address given
/// (no proxy of any kind).
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectDial;

#[async_trait]
impl Dial for DirectDial {
    async fn dial(&self, addr: SocketAddr) -> io::Result<Box<dyn Io>> {
        let s = tokio::net::TcpStream::connect(addr).await?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s))
    }
}

/// What the tool needs from the computer and the network.
#[derive(Clone)]
pub struct Deps {
    /// The name lookup.
    pub resolver: Arc<dyn Resolve>,
    /// The connection.
    pub dialer: Arc<dyn Dial>,
    /// The computer's own networks and routes.
    pub net: Arc<dyn NetView>,
    /// The home router's outside address.
    pub router: Arc<dyn RouterView>,
    /// The home's public addresses, as the connector learned them (C74).
    pub home: Arc<dyn super::home::HomeSource>,
    /// TLS: the system's root certificates, HTTP/1.1.
    pub tls: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for Deps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Deps")
    }
}

impl Deps {
    /// The real ones.
    ///
    /// # Errors
    ///
    /// TLS could not be set up.
    pub fn system() -> io::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        Ok(Self {
            resolver: Arc::new(SystemResolver),
            dialer: Arc::new(DirectDial),
            net: Arc::new(net::SystemNet),
            router: Arc::new(super::router::SystemRouter::default()),
            // No connector yet: the tool sets its own ([`super::serve_stdio`]).
            home: Arc::new(super::home::NoHome),
            tls: Arc::new(tls_config(roots)?),
        })
    }
}

/// A TLS client configuration trusting `roots`, speaking HTTP/1.1 only.
///
/// # Errors
///
/// The protocol versions could not be set.
pub fn tls_config(roots: rustls::RootCertStore) -> io::Result<rustls::ClientConfig> {
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(c)
}

/// A page that was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Where it was read from, after redirects.
    pub url: String,
    /// Its text.
    pub text: String,
    /// It was longer than [`MAX_PAGE_BYTES`].
    pub short_read: bool,
}

/// Open the page at `address`.
///
/// # Errors
///
/// Why it was not opened, as a [`Refusal`].
pub async fn open(deps: &Deps, address: &str) -> Result<Page, Refusal> {
    match tokio::time::timeout(PAGE_WITHIN, open_within(deps, address)).await {
        Ok(r) => r,
        Err(_) => Err(Refusal::Timeout),
    }
}

async fn open_within(deps: &Deps, address: &str) -> Result<Page, Refusal> {
    let mut checked = address::check_form(address, None)?;
    for _ in 0..=MAX_REDIRECTS {
        let addrs = checked_addresses(deps, &checked).await?;
        // C74: the home's own public addresses, after every other check.
        super::home::check_now(deps.net.as_ref(), deps.home.as_ref(), &addrs).await?;
        match exchange(deps, &checked, &addrs).await? {
            Step::Page(p) => return Ok(p),
            Step::Redirect(location) => {
                checked = address::check_form(&location, Some(&checked.url))?;
            }
        }
    }
    Err(Refusal::TooManyRedirects)
}

/// Steps 2 and 3: the addresses `c` may be reached at, every one checked;
/// a refusal when any answer fails a check.
///
/// An answer the system itself says it has no route to
/// ([`net::is_no_route`]: on an IPv4-only computer, a site's IPv6
/// addresses) is left out: it is never connected to, and it is no reason
/// to refuse the others. A route that cannot be read, or an ambiguous
/// table, still refuses the whole request ([`Refusal::CannotCheck`]).
/// When no answer has a route, the page could not be reached
/// ([`Refusal::Unreachable`]).
///
/// # Errors
///
/// The [`Refusal`].
pub async fn checked_addresses(deps: &Deps, c: &Checked) -> Result<Vec<IpAddr>, Refusal> {
    let answers = match &c.target {
        Target::Ip(ip) => vec![*ip],
        Target::Name(name) => match deps.resolver.lookup(name, c.port).await {
            Ok(a) if !a.is_empty() => a,
            _ => return Err(Refusal::NameNotFound),
        },
    };
    // Read once for this request, used for every answer.
    let networks = deps
        .net
        .own_networks()
        .await
        .map_err(|_| Refusal::CannotCheck)?;
    // First the ranges and this computer's own networks, on every answer:
    // any hit refuses the whole name, whatever the routes would say, so an
    // answer left out for having no route never hides a private one.
    for ip in &answers {
        in_public_range(*ip, &networks)?;
    }
    // Only then the routes.
    let mut out = Vec::with_capacity(answers.len());
    for ip in answers {
        if check_route(deps, ip, &networks).await? == Reach::Routed {
            out.push(address::wire_address(ip));
        }
    }
    if out.is_empty() {
        return Err(Refusal::Unreachable);
    }
    Ok(out)
}

/// Whether one checked answer can be reached at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Through the default route, and passed every check.
    Routed,
    /// The system has no route to it ([`net::is_no_route`]): left out.
    NoRoute,
}

/// Step 3 for one address, first part: the range list and this computer's
/// own networks.
fn in_public_range(ip: IpAddr, networks: &[(IpAddr, u8)]) -> Result<(), Refusal> {
    if address::never_public(ip) {
        return Err(Refusal::NotPublic);
    }
    if net::on_own_network(address::wire_address(ip), networks) {
        return Err(Refusal::OwnNetwork);
    }
    Ok(())
}

/// Step 3 for one address, second part, after [`in_public_range`] passed
/// for every answer: the route rule and the router's outside address.
async fn check_route(deps: &Deps, ip: IpAddr, networks: &[(IpAddr, u8)]) -> Result<Reach, Refusal> {
    let wire = address::wire_address(ip);
    let route = match deps.net.route(wire).await {
        Ok(r) => r,
        // The system's own "no route" (not an unreadable or ambiguous
        // table): nothing could be sent there.
        Err(e) if net::is_no_route(&e) => return Ok(Reach::NoRoute),
        Err(_) => return Err(Refusal::CannotCheck),
    };
    if !route.via_default {
        return Err(Refusal::PrivateRoute);
    }
    // The home router's outside address (hairpin): asked of the router of
    // the route (on Linux, of every default route), and only when that router is on one of the
    // computer's own networks (never a server further away).
    if router_outside(deps, &route, wire, networks).await? {
        return Err(Refusal::RouterOutside);
    }
    Ok(Reach::Routed)
}

/// Whether `wire` is the home router's outside address (hairpin), also
/// when it carries that address inside IPv6 (NAT64 or IPv4-in-IPv6): a
/// router that translates would turn it back into its own address.
///
/// `route` is `wire`'s own default route: its next hop and the next hops
/// of the family's other default routes ([`net::Route::other_routers`],
/// Linux) are each asked, so a hairpin through the other of two networks
/// (Wi-Fi and a cable) is refused too where that router answers (NAT-PMP;
/// `UPnP`'s multicast search leaves by one link only). For an IPv6 address those are IPv6
/// routers, which name no outside address, so for an address that
/// carries an IPv4 address the IPv4 route to that address is read as
/// well and, when it is the default route, its routers are asked for the
/// IPv4 outside address (a gateway of another route, such as a VPN's, is
/// never asked).
/// When there is no IPv4 route (a network with IPv6 only) there is no
/// IPv4 router to ask, and this check, like the router's own silence,
/// lets the address through: the range list and the route rule have
/// already passed it. Any other failure to read that IPv4 route (on
/// Linux, an ambiguous table, #1581) refuses the address, as the route
/// rule does ([`net::no_route`]).
///
/// # Errors
///
/// [`Refusal::CannotCheck`] when the IPv4 route could not be read.
async fn router_outside(
    deps: &Deps,
    route: &net::Route,
    wire: IpAddr,
    networks: &[(IpAddr, u8)],
) -> Result<bool, Refusal> {
    if names_as_outside(deps, route, wire, networks).await {
        return Ok(true);
    }
    let IpAddr::V6(a) = wire else {
        return Ok(false);
    };
    let Some(inside) = address::embedded_v4(a).map(IpAddr::V4) else {
        return Ok(false);
    };
    let route4 = match deps.net.route(inside).await {
        Ok(r) => r,
        Err(e) if net::no_route(&e) => return Ok(false),
        Err(_) => return Err(Refusal::CannotCheck),
    };
    if !route4.via_default {
        return Ok(false);
    }
    Ok(names_as_outside(deps, &route4, inside, networks).await)
}

/// Whether a router of `route` (its next hop, then the other default
/// routes' next hops), on one of the computer's own networks, names `ip`
/// as its outside address. The routers are asked one after another; each
/// answer, or its silence, is kept ([`super::router::KEEP_FOR`]).
async fn names_as_outside(
    deps: &Deps,
    route: &net::Route,
    ip: IpAddr,
    networks: &[(IpAddr, u8)],
) -> bool {
    for gw in route.gateway.iter().chain(&route.other_routers) {
        if net::on_own_network(*gw, networks)
            && deps.router.outside_addresses(*gw).await.contains(&ip)
        {
            return true;
        }
    }
    false
}

enum Step {
    Page(Page),
    Redirect(String),
}

/// Step 4 to 7 for one hop: connect to one of `addrs` (all checked), ask,
/// and read.
async fn exchange(deps: &Deps, c: &Checked, addrs: &[IpAddr]) -> Result<Step, Refusal> {
    let stream = connect(deps, c, addrs).await?;
    let (mut send, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|_| Refusal::Unreachable)?;
    let driver = tokio::spawn(conn);
    let result = ask(&mut send, c).await;
    driver.abort();
    result
}

/// Step 4: a connection to one of `addrs` (all checked by
/// [`checked_addresses`]), with TLS for the checked name when `c` is
/// `https`. Web search (C63) connects to its fixed address through this
/// too.
///
/// # Errors
///
/// [`Refusal::Unreachable`] or [`Refusal::NotSecure`].
pub(crate) async fn connect(
    deps: &Deps,
    c: &Checked,
    addrs: &[IpAddr],
) -> Result<Box<dyn Io>, Refusal> {
    let mut stream = None;
    for ip in addrs {
        // Each address gets at most [`DIAL_WITHIN`], so one that drops
        // packets (a broken IPv6 path) leaves time for the next.
        let dial = deps.dialer.dial(SocketAddr::new(*ip, c.port));
        if let Ok(Ok(s)) = tokio::time::timeout(DIAL_WITHIN, dial).await {
            stream = Some(s);
            break;
        }
    }
    let stream = stream.ok_or(Refusal::Unreachable)?;
    let stream: Box<dyn Io> = if c.tls {
        let name = match &c.target {
            Target::Name(n) => rustls::pki_types::ServerName::try_from(n.clone())
                .map_err(|_| Refusal::NotAnAddress)?,
            Target::Ip(ip) => {
                rustls::pki_types::ServerName::IpAddress(address::wire_address(*ip).into())
            }
        };
        let tls = tokio_rustls::TlsConnector::from(Arc::clone(&deps.tls));
        Box::new(
            tls.connect(name, stream)
                .await
                .map_err(|_| Refusal::NotSecure)?,
        )
    } else {
        stream
    };
    Ok(stream)
}

async fn ask(
    send: &mut hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
    c: &Checked,
) -> Result<Step, Refusal> {
    let host = c.url.host_str().ok_or(Refusal::NotAnAddress)?;
    let default_port = if c.tls { 443 } else { 80 };
    let host = if c.port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{}", c.port)
    };
    let path = &c.url[Position::BeforePath..Position::AfterQuery];
    let req = http::Request::get(if path.is_empty() { "/" } else { path })
        .header(http::header::HOST, host)
        .header(http::header::USER_AGENT, USER_AGENT)
        .header(http::header::ACCEPT, ACCEPT)
        .header(http::header::ACCEPT_ENCODING, "identity")
        .header(http::header::CONNECTION, "close")
        .body(Empty::new())
        .map_err(|_| Refusal::NotAnAddress)?;
    let res = send
        .send_request(req)
        .await
        .map_err(|_| Refusal::Unreachable)?;
    let status = res.status().as_u16();
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return match res
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
        {
            Some(l) => Ok(Step::Redirect(l.to_owned())),
            None => Err(Refusal::Status(status)),
        };
    }
    if !(200..300).contains(&status) {
        return Err(Refusal::Status(status));
    }
    let ctype = res
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let Some(kind) = text::kind_of(&ctype) else {
        return Err(Refusal::NotText);
    };
    let mut body = res.into_body();
    let mut bytes: Vec<u8> = Vec::new();
    let mut short_read = false;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return Err(Refusal::Unreachable);
        };
        if let Ok(data) = frame.into_data() {
            let room = MAX_PAGE_BYTES - bytes.len();
            if data.len() > room {
                bytes.extend_from_slice(&data[..room]);
                short_read = true;
                break;
            }
            bytes.extend_from_slice(&data);
        }
    }
    let raw = text::decode(&bytes, &ctype);
    let text = match kind {
        text::Kind::Html => text::html_to_text(&raw),
        text::Kind::Plain => text::plain(&raw),
    };
    Ok(Step::Page(Page {
        url: c.url.to_string(),
        text,
        short_read,
    }))
}
