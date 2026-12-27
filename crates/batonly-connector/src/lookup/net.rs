//! What the computer itself says about an address (phase2d-note-part2.md
//! § 7.1 step 3, the two rules that C2's traps did not have, finding F3):
//! an address inside a network the computer is on right now, and an
//! address the system would not reach through its default route. Both are
//! read fresh for each request; when either cannot be read, the request is
//! refused.
//!
//! - The networks are every address and prefix of the computer's own
//!   interfaces (`if-addrs`).
//! - The route is asked of the system's routing table for each address:
//!   `route -n get` on the Mac, `GetBestRoute2` on Windows
//!   (`batonly-winpipe`), netlink on Linux ([`super::netlink`], #1581).
//!   Elsewhere the route cannot be read, so every lookup is refused.

use std::io;
use std::net::IpAddr;
#[cfg(target_os = "macos")]
use std::time::Duration;

use async_trait::async_trait;

use super::address::{v4_in, v6_in};

/// The route the system would take to an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The route is the default route (destination prefix length 0).
    pub via_default: bool,
    /// The next hop, when the route has one (the home router, for the
    /// default route of a home network).
    pub gateway: Option<IpAddr>,
    /// When the route is the default route, the next hops of the family's
    /// other default routes (Linux, #1581: Wi-Fi and a cable at once, each
    /// network's router), asked for their outside address as well as
    /// `gateway`. Empty on the Mac and Windows, which name the chosen
    /// route only.
    pub other_routers: Vec<IpAddr>,
}

/// The computer's own networks and routing table.
#[async_trait]
pub trait NetView: Send + Sync {
    /// Every address of the computer's own interfaces, with its prefix
    /// length, read now.
    ///
    /// # Errors
    ///
    /// The interfaces could not be read.
    async fn own_networks(&self) -> io::Result<Vec<(IpAddr, u8)>>;

    /// The route the system would take to `ip`, read now.
    ///
    /// # Errors
    ///
    /// The routing table could not be read, or has no route to `ip`.
    async fn route(&self, ip: IpAddr) -> io::Result<Route>;
}

/// Whether `ip` is inside one of `networks`. A prefix length of 0 (which a
/// point-to-point interface can report) counts as the address alone: no
/// interface really holds the whole internet, and the route rule still
/// sees such a network.
#[must_use]
pub fn on_own_network(ip: IpAddr, networks: &[(IpAddr, u8)]) -> bool {
    networks.iter().any(|(net, len)| match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let len = if *len == 0 { 32 } else { *len };
            v4_in(a, *n, len)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let len = if *len == 0 { 128 } else { *len };
            v6_in(a, *n, len)
        }
        _ => false,
    })
}

/// Whether a failed [`NetView::route`] means only that there is no route
/// at all (a network with IPv6 only has no IPv4 route), not that the
/// table could not be read. Linux's reader marks every other failure
/// ([`super::netlink::TableUnreadable`], #1581: an ambiguous table among
/// them); the Mac's and Windows's readers report no ambiguity, so their
/// failures count as no route, as C26 has it.
#[must_use]
pub fn no_route(e: &io::Error) -> bool {
    !matches!(e.get_ref(), Some(inner) if inner.is::<super::netlink::TableUnreadable>())
}

/// The mark on a route failure that is the system's own "no route at all"
/// (C27): the Mac's `route` saying so, Windows's
/// `ERROR_NETWORK_UNREACHABLE`, `ERROR_HOST_UNREACHABLE` or
/// `ERROR_NOT_FOUND`, Linux's kernel answer (any failure not
/// [`super::netlink::TableUnreadable`]). Only [`super::paused`] reads it,
/// to tell "offline" from a route that could not be read; the address
/// rule's [`no_route`] is unchanged by it.
#[derive(Debug)]
pub struct NoRoute;

impl std::fmt::Display for NoRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no route")
    }
}

impl std::error::Error for NoRoute {}

/// Whether a failed [`NetView::route`] is marked [`NoRoute`].
#[must_use]
pub fn is_no_route(e: &io::Error) -> bool {
    matches!(e.get_ref(), Some(inner) if inner.is::<NoRoute>())
}

/// The system's own answers.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNet;

#[async_trait]
impl NetView for SystemNet {
    async fn own_networks(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        tokio::task::spawn_blocking(|| {
            let list = if_addrs::get_if_addrs()?;
            Ok(list
                .into_iter()
                .map(|i| match i.addr {
                    if_addrs::IfAddr::V4(a) => (IpAddr::V4(a.ip), a.prefixlen),
                    if_addrs::IfAddr::V6(a) => (IpAddr::V6(a.ip), a.prefixlen),
                })
                .collect())
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn route(&self, ip: IpAddr) -> io::Result<Route> {
        system_route(ip).await
    }
}

/// `/sbin/route -n get` on the Mac: the route the kernel would use.
#[cfg(target_os = "macos")]
async fn system_route(ip: IpAddr) -> io::Result<Route> {
    let family = if ip.is_ipv4() { "-inet" } else { "-inet6" };
    let mut cmd = tokio::process::Command::new("/sbin/route");
    cmd.args(["-n", "get", family, &ip.to_string()])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if !out.status.success() {
        // `route: writing to routing socket: not in table`.
        return Err(io::Error::other(NoRoute));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // A host route the system cloned for an address it talked to recently
    // names the address itself: asked again for the family's default route,
    // it counts as that route only when it leaves the same way.
    let default = if is_cloned_host_route(&text) {
        let mut cmd = tokio::process::Command::new("/sbin/route");
        cmd.args(["-n", "get", family, "default"])
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(3), cmd.output())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    };
    read_route_get(&text, default.as_deref())
        .ok_or_else(|| io::Error::other("route: unreadable answer"))
}

/// Whether `route -n get`'s answer is a host route the Mac cloned from
/// another route for one address it talked to (`flags` with `HOST` and
/// `WASCLONED`): its `destination` is the address itself, whichever route
/// it was cloned from.
#[must_use]
pub fn is_cloned_host_route(text: &str) -> bool {
    field(text, "flags").is_some_and(|f| {
        let flags: Vec<&str> = f
            .trim_matches(|c| c == '<' || c == '>')
            .split(',')
            .map(str::trim)
            .collect();
        flags.contains(&"HOST") && flags.contains(&"WASCLONED")
    })
}

/// [`parse_route_get`] of `answer`, the answer for one address, where a
/// cloned host route ([`is_cloned_host_route`]) counts as the default
/// route when `default`, the answer for the family's default route, is the
/// default route with the same next hop and the same interface. Anything
/// else (another next hop or interface, a VPN's route, an unreadable or
/// missing `default`) leaves it as it reads: not the default route, so
/// refused. A route added by hand through the same router and interface as
/// the default route is not told apart from it.
#[must_use]
pub fn read_route_get(answer: &str, default: Option<&str>) -> Option<Route> {
    let route = parse_route_get(answer)?;
    if route.via_default || !is_cloned_host_route(answer) {
        return Some(route);
    }
    let Some(parent) = default.and_then(parse_route_get) else {
        return Some(route);
    };
    let interface = field(answer, "interface");
    let same = parent.via_default
        && route.gateway.is_some()
        && parent.gateway == route.gateway
        && interface.is_some()
        && default.and_then(|d| field(d, "interface")) == interface;
    Some(Route {
        via_default: same,
        ..route
    })
}

/// One `key: value` line of `route -n get`'s answer, trimmed.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        (k.trim() == key).then(|| v.trim())
    })
}

/// `GetBestRoute2` on Windows: the route the system would use.
#[cfg(windows)]
async fn system_route(ip: IpAddr) -> io::Result<Route> {
    // ERROR_NOT_FOUND, ERROR_NETWORK_UNREACHABLE, ERROR_HOST_UNREACHABLE.
    const NO_ROUTE: [i32; 3] = [1168, 1231, 1232];
    let r = tokio::task::spawn_blocking(move || batonly_winpipe::best_route(ip))
        .await
        .map_err(io::Error::other)?
        .map_err(|e| {
            if e.raw_os_error().is_some_and(|c| NO_ROUTE.contains(&c)) {
                io::Error::other(NoRoute)
            } else {
                e
            }
        })?;
    Ok(Route {
        via_default: r.prefix_len == 0,
        gateway: r.next_hop,
        other_routers: Vec::new(),
    })
}

/// Netlink on Linux: the route the kernel would use, refused when the
/// table is ambiguous ([`super::netlink`]). Every failure but the
/// kernel's own "no route" is marked, the socket's and the blocking
/// task's included.
#[cfg(target_os = "linux")]
async fn system_route(ip: IpAddr) -> io::Result<Route> {
    linux_joined(
        tokio::task::spawn_blocking(move || {
            super::netlink::open_and_route(super::netlink::SystemKernel::open, ip)
        })
        .await,
    )
    .map_err(|e| {
        if no_route(&e) {
            io::Error::other(NoRoute)
        } else {
            e
        }
    })
}

/// The blocking task's result on Linux: a task that did not finish (a
/// panic) is marked as an unreadable table, never "no route".
///
/// # Errors
///
/// The route's own error, or the task's, marked.
#[cfg(any(target_os = "linux", test))]
pub fn linux_joined(
    joined: Result<io::Result<Route>, tokio::task::JoinError>,
) -> io::Result<Route> {
    joined.map_err(|e| super::netlink::unreadable(io::Error::other(e)))?
}

/// Elsewhere the routing table is not read, so nothing is opened (and
/// nothing is waited for: the answer is ready at once).
#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn system_route(_ip: IpAddr) -> std::future::Ready<io::Result<Route>> {
    std::future::ready(Err(io::Error::from(io::ErrorKind::Unsupported)))
}

/// Read `route -n get`'s answer: `destination: default` with no mask, or
/// with `mask: default` or an all-zero mask, is the default route (the
/// Mac prints `destination: default` for any route to 0.0.0.0, so a
/// full-tunnel VPN's `0.0.0.0/1` reads `destination: default` with
/// `mask: 128.0.0.0`, and is not the default route); `gateway:` is the next hop when it is an address (an on-link
/// route names a link or a hardware address instead). The zone of an
/// IPv6 next hop (`fe80::1%en0`) is dropped.
#[must_use]
pub fn parse_route_get(text: &str) -> Option<Route> {
    let mut destination = None;
    let mut mask = None;
    let mut gateway = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "destination" => destination = Some(v.trim().to_owned()),
            "mask" => mask = Some(v.trim().to_owned()),
            "gateway" => {
                let v = v.trim();
                let v = v.split('%').next().unwrap_or(v);
                gateway = v.parse::<IpAddr>().ok();
            }
            _ => {}
        }
    }
    let destination = destination?;
    let whole = mask
        .is_none_or(|m| m == "default" || m.parse::<IpAddr>().is_ok_and(|a| a.is_unspecified()));
    Some(Route {
        via_default: destination == "default" && whole,
        gateway,
        other_routers: Vec::new(),
    })
}
