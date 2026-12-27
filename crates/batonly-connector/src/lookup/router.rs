//! The home router's own outside address (phase2d-note-part2.md § 7.1,
//! known gap PD-7, finding F4). A router that answers on its outside
//! (public) address from inside the home (hairpin) would pass every other
//! rule: the address is public, is not on any of the computer's networks
//! and is reached through the default route. The computer does not know
//! that address, so the tool asks the router itself, on the home network
//! only and never a server of ours:
//!
//! - NAT-PMP (RFC 6886): a two-byte question to the gateway's port 5351;
//! - `UPnP` IGD: a search on the home network, answered by the gateway
//!   only, then `GetExternalIPAddress` from the gateway's own description.
//!
//! Both are asked at once, within [`ASK_WITHIN`], and the answers (or that
//! there were none) are kept for [`KEEP_FOR`]. Where the router says
//! nothing, the gap stays the written residual risk of § 7.1. Only IPv4:
//! neither protocol names an IPv6 outside address.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpStream, UdpSocket};

/// How long the router is given to answer, both questions together.
pub const ASK_WITHIN: Duration = Duration::from_secs(2);

/// How long the router's answer is kept.
pub const KEEP_FOR: Duration = Duration::from_secs(300);

/// NAT-PMP's port on the gateway (RFC 6886 § 3).
pub const NAT_PMP_PORT: u16 = 5351;

/// Where a `UPnP` search is sent (SSDP).
pub const SSDP_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);

/// The most a router's description or answer may hold.
const UPNP_BODY_MAX: usize = 64 * 1024;

/// The router's own outside addresses.
#[async_trait]
pub trait RouterView: Send + Sync {
    /// The outside addresses the router at `gateway` names (empty when it
    /// names none).
    async fn outside_addresses(&self, gateway: IpAddr) -> Vec<IpAddr>;
}

/// Ask the real router, keeping the answer for [`KEEP_FOR`].
#[derive(Debug)]
pub struct SystemRouter {
    nat_pmp_port: u16,
    ssdp: SocketAddr,
    kept: Mutex<HashMap<IpAddr, (Instant, Vec<IpAddr>)>>,
}

impl Default for SystemRouter {
    fn default() -> Self {
        Self::with_ports(NAT_PMP_PORT, SSDP_ADDR)
    }
}

impl SystemRouter {
    /// A router asked on other ports (tests: stand-ins on this computer).
    #[must_use]
    pub fn with_ports(nat_pmp_port: u16, ssdp: SocketAddr) -> Self {
        Self {
            nat_pmp_port,
            ssdp,
            kept: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl RouterView for SystemRouter {
    async fn outside_addresses(&self, gateway: IpAddr) -> Vec<IpAddr> {
        let IpAddr::V4(gw) = gateway else {
            return Vec::new();
        };
        if let Ok(kept) = self.kept.lock()
            && let Some((at, addrs)) = kept.get(&gateway)
            && at.elapsed() < KEEP_FOR
        {
            return addrs.clone();
        }
        let nat_pmp = nat_pmp_outside(SocketAddr::new(gateway, self.nat_pmp_port));
        let upnp = upnp_outside(gw, self.ssdp);
        let (a, b) = tokio::join!(
            tokio::time::timeout(ASK_WITHIN, nat_pmp),
            tokio::time::timeout(ASK_WITHIN, upnp),
        );
        let mut addrs: Vec<IpAddr> = [a, b]
            .into_iter()
            .filter_map(|r| r.ok().and_then(Result::ok))
            .map(IpAddr::V4)
            .collect();
        addrs.dedup();
        if let Ok(mut kept) = self.kept.lock() {
            kept.insert(gateway, (Instant::now(), addrs.clone()));
        }
        addrs
    }
}

/// NAT-PMP's "external address" question (RFC 6886 § 3.2), sent up to
/// four times, 250 ms apart (shorter than the RFC's doubling waits: the
/// whole question has [`ASK_WITHIN`]).
///
/// # Errors
///
/// No answer, or not a successful one.
pub async fn nat_pmp_outside(gateway: SocketAddr) -> io::Result<Ipv4Addr> {
    let sock = UdpSocket::bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)).await?;
    sock.connect(gateway).await?;
    let mut buf = [0u8; 64];
    for _ in 0..4 {
        sock.send(&[0, 0]).await?;
        if let Ok(r) = tokio::time::timeout(Duration::from_millis(250), sock.recv(&mut buf)).await
            && let Some(a) = parse_nat_pmp(&buf[..r?])
        {
            return Ok(a);
        }
    }
    Err(io::Error::from(io::ErrorKind::TimedOut))
}

/// A NAT-PMP answer: version 0, opcode 128, result 0, then the epoch and
/// the address.
#[must_use]
pub fn parse_nat_pmp(b: &[u8]) -> Option<Ipv4Addr> {
    if b.len() < 12 || b[0] != 0 || b[1] != 128 || b[2] != 0 || b[3] != 0 {
        return None;
    }
    Some(Ipv4Addr::new(b[8], b[9], b[10], b[11]))
}

/// `UPnP` IGD: search, read the gateway's description, ask it.
///
/// # Errors
///
/// No gateway answered, or its answers could not be read.
pub async fn upnp_outside(gateway: Ipv4Addr, ssdp: SocketAddr) -> io::Result<Ipv4Addr> {
    let location = ssdp_location(gateway, ssdp).await?;
    let (port, path) = location_on(gateway, &location)?;
    let at = SocketAddr::new(IpAddr::V4(gateway), port);
    let description = http_exchange(at, gateway, "GET", &path, &[], Bytes::new()).await?;
    let (service, control) = control_url(&String::from_utf8_lossy(&description))
        .ok_or_else(|| io::Error::other("no WAN connection service"))?;
    let control = if control.starts_with('/') {
        control
    } else if control.starts_with("http://") {
        let (p, c) = location_on(gateway, &control)?;
        if p != port {
            return Err(io::Error::other("control on another port"));
        }
        c
    } else {
        format!("/{control}")
    };
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:GetExternalIPAddress xmlns:u=\"{service}\"></u:GetExternalIPAddress></s:Body></s:Envelope>"
    );
    let action = format!("\"{service}#GetExternalIPAddress\"");
    let answer = http_exchange(
        at,
        gateway,
        "POST",
        &control,
        &[
            ("content-type", "text/xml; charset=\"utf-8\""),
            ("soapaction", &action),
        ],
        Bytes::from(body),
    )
    .await?;
    let text = String::from_utf8_lossy(&answer);
    between(&text, "<NewExternalIPAddress>", "</NewExternalIPAddress>")
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| io::Error::other("no outside address in the answer"))
}

/// Search for an internet gateway; the `LOCATION` of the first answer
/// that comes from `gateway` itself.
async fn ssdp_location(gateway: Ipv4Addr, ssdp: SocketAddr) -> io::Result<String> {
    let sock = UdpSocket::bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)).await?;
    let search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
                  MX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    sock.send_to(search.as_bytes(), ssdp).await?;
    let mut buf = [0u8; 2048];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        if from.ip() != IpAddr::V4(gateway) {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("location")
            {
                return Ok(v.trim().to_owned());
            }
        }
    }
}

/// `http://<gateway>:<port>/<path>`: the port and path, only when the
/// address is the gateway's own (a description elsewhere is not asked).
fn location_on(gateway: Ipv4Addr, location: &str) -> io::Result<(u16, String)> {
    let url = url::Url::parse(location).map_err(io::Error::other)?;
    if url.scheme() != "http" || url.host() != Some(url::Host::Ipv4(gateway)) {
        return Err(io::Error::other("the description is not on the gateway"));
    }
    let port = url.port_or_known_default().unwrap_or(80);
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    Ok((port, path))
}

/// The first WAN connection service in a description: its type and its
/// control URL.
#[must_use]
pub fn control_url(description: &str) -> Option<(String, String)> {
    let mut rest = description;
    while let Some(start) = rest.find("<service>") {
        let after = &rest[start + "<service>".len()..];
        let end = after.find("</service>")?;
        let service = &after[..end];
        if let Some(kind) = between(service, "<serviceType>", "</serviceType>") {
            let kind = kind.trim();
            if kind.starts_with("urn:schemas-upnp-org:service:WANIPConnection:")
                || kind.starts_with("urn:schemas-upnp-org:service:WANPPPConnection:")
            {
                let control = between(service, "<controlURL>", "</controlURL>")?;
                return Some((kind.to_owned(), control.trim().to_owned()));
            }
        }
        rest = &after[end..];
    }
    None
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let a = s.find(open)? + open.len();
    let b = s[a..].find(close)? + a;
    Some(&s[a..b])
}

/// One HTTP/1.1 exchange with the gateway; the body of a 200 answer, at
/// most [`UPNP_BODY_MAX`] bytes.
async fn http_exchange(
    at: SocketAddr,
    gateway: Ipv4Addr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> io::Result<Vec<u8>> {
    let stream = TcpStream::connect(at).await?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let driver = tokio::spawn(conn);
    let mut req = http::Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, format!("{gateway}:{}", at.port()))
        .header(http::header::CONNECTION, "close");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req.body(Full::new(body)).map_err(io::Error::other)?;
    let res = send.send_request(req).await.map_err(io::Error::other)?;
    if res.status() != http::StatusCode::OK {
        driver.abort();
        return Err(io::Error::other("the router refused"));
    }
    let mut body = res.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
            out.extend_from_slice(&data);
            if out.len() > UPNP_BODY_MAX {
                driver.abort();
                return Err(io::Error::other("the router's answer is too long"));
            }
        }
    }
    driver.abort();
    Ok(out)
}
