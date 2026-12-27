//! Linux's routing table, read over netlink (#1581). The kernel is a
//! stand-in that holds a fixture route table, written as `ip route` prints
//! it, and answers every question in netlink's own bytes: the route it
//! would choose (rules, then the longest prefix), the dump of every route,
//! and the link's kind. So the parsing, the rules of § 7.1 and the tool's
//! answer are all checked as on a real Linux computer, on every system.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

use async_trait::async_trait;

use super::super::address::{v4_in, v6_in};
use super::super::net::{self, NetView, Route};
use super::super::netlink::{
    self, ARPHRD_ETHER, Kernel, Message, RT_TABLE_MAIN, RTM_GETLINK, RTM_GETROUTE, RTM_NEWLINK,
    RTM_NEWROUTE, RTN_LOCAL, RTN_UNICAST, RouteRow,
};
use super::{
    Home, PUBLIC, PUBLIC6, Refusal, Router, Told, World, ip, nothing_reached, ok, trap_server,
};

const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_NONE: u16 = 65534;
const ARPHRD_PPP: u16 = 512;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RT_TABLE_LOCAL: u32 = 255;

/// One fixture route: `[local] <prefix>|default [via <gw>] dev <index>
/// [table <id>] [metric <n>] [nexthops] [-6]` (`-6`: an IPv6 route the words do not
/// show as one).
fn r(line: &str) -> RouteRow {
    let mut words = line.split_whitespace().peekable();
    let mut kind = RTN_UNICAST;
    if words.peek() == Some(&"local") {
        kind = RTN_LOCAL;
        words.next();
    }
    let dst = words.next().unwrap();
    let mut row = RouteRow {
        family: 0,
        dst_len: 0,
        dst: None,
        table: if kind == RTN_LOCAL {
            RT_TABLE_LOCAL
        } else {
            RT_TABLE_MAIN
        },
        kind,
        gateway: None,
        oif: None,
        multipath: false,
        metric: 0,
    };
    let mut prefix = None;
    if dst != "default" {
        let (a, len) = dst.split_once('/').unwrap();
        prefix = Some(ip(a));
        row.dst = prefix;
        row.dst_len = len.parse().unwrap();
    }
    while let Some(w) = words.next() {
        match w {
            "via" => row.gateway = Some(ip(words.next().unwrap())),
            "dev" => row.oif = Some(words.next().unwrap().parse().unwrap()),
            "table" => row.table = words.next().unwrap().parse().unwrap(),
            "metric" => row.metric = words.next().unwrap().parse().unwrap(),
            "nexthops" => row.multipath = true,
            "-6" => row.family = AF_INET6,
            other => panic!("fixture word {other}"),
        }
    }
    if row.family == 0 {
        row.family = match (prefix, row.gateway) {
            (Some(IpAddr::V6(_)), _) | (None, Some(IpAddr::V6(_))) => AF_INET6,
            _ => AF_INET,
        };
    }
    row
}

/// The prefix of a fixture line, for the stand-in's choice.
fn prefix_of(line: &str) -> Option<IpAddr> {
    let dst = line
        .trim_start_matches("local ")
        .split_whitespace()
        .next()?;
    dst.split_once('/').map(|(a, _)| ip(a))
}

/// A stand-in kernel.
#[derive(Clone)]
struct Fixture {
    /// The route table, as `ip route` lines.
    routes: Vec<&'static str>,
    /// The tables asked in order (the rules): the local table, then main,
    /// unless a test adds one (a VPN's rule).
    rules: Vec<u32>,
    /// Each link's kind (`ARPHRD_*`), by index.
    links: HashMap<u32, u16>,
    /// What the kernel does instead of answering.
    fault: Option<Fault>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    /// The socket cannot be read.
    Unreadable,
    /// The socket fails every IPv4 question with `ENETUNREACH`, a code
    /// that is not the kernel's answer.
    SocketFailsIpv4,
    /// The dump is interrupted by a change of the table.
    Interrupted,
    /// An answer cut short.
    CutShort,
    /// The dump fails part-way, and says so in its end.
    DumpFailed,
    /// The answer is a copy made for the address (a kernel older than
    /// 4.13, which does not know the match flag).
    OldKernel,
}

/// Links: 1 `lo`, 2 `wlan0`, 3 `eth0`, 5 `wg0`, 6 `tun0`, 7 `ppp0`.
fn links() -> HashMap<u32, u16> {
    HashMap::from([
        (1, ARPHRD_LOOPBACK),
        (2, ARPHRD_ETHER),
        (3, ARPHRD_ETHER),
        (5, ARPHRD_NONE),
        (6, ARPHRD_NONE),
        (7, ARPHRD_PPP),
    ])
}

/// A home: Wi-Fi on 192.168.1.0/24 and an IPv6 /64, one default route of
/// each family through the home router.
fn home(extra: &[&'static str]) -> Fixture {
    let mut routes = vec![
        "local 127.0.0.0/8 dev 1",
        "local 192.168.1.23/32 dev 2",
        "local ::1/128 dev 1 -6",
        "local 2a01:4f8:1:2::23/128 dev 2",
        "default via 192.168.1.1 dev 2",
        "192.168.1.0/24 dev 2",
        "default via fe80::1 dev 2",
        "2a01:4f8:1:2::/64 dev 2",
        "fe80::/64 dev 2",
    ];
    routes.extend_from_slice(extra);
    Fixture {
        routes,
        rules: vec![RT_TABLE_LOCAL, RT_TABLE_MAIN],
        links: links(),
        fault: None,
    }
}

impl Fixture {
    fn without(mut self, line: &str) -> Self {
        self.routes.retain(|l| *l != line);
        self
    }

    fn with(mut self, line: &'static str) -> Self {
        self.routes.push(line);
        self
    }

    /// The route the kernel would choose: the first table, in rule order,
    /// with a route that holds `ip`; in it the longest prefix, then the
    /// lowest metric, then (equal metrics) the first listed, as the
    /// kernel keeps routes of one prefix in the order they were added.
    fn choose(&self, ip: IpAddr) -> Option<RouteRow> {
        let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
        for table in &self.rules {
            let best = self
                .routes
                .iter()
                .map(|l| (prefix_of(l), r(l)))
                .filter(|(p, row)| {
                    row.family == family
                        && row.table == *table
                        && match (ip, p) {
                            (_, None) => true,
                            (IpAddr::V4(a), Some(IpAddr::V4(n))) => v4_in(a, *n, row.dst_len),
                            (IpAddr::V6(a), Some(IpAddr::V6(n))) => v6_in(a, *n, row.dst_len),
                            _ => false,
                        }
                })
                .fold(
                    None::<(Option<IpAddr>, RouteRow)>,
                    |best, (p, row)| match best {
                        Some((_, ref b))
                            if (b.dst_len, std::cmp::Reverse(b.metric))
                                >= (row.dst_len, std::cmp::Reverse(row.metric)) =>
                        {
                            best
                        }
                        _ => Some((p, row)),
                    },
                );
            if let Some((_, row)) = best {
                return Some(row);
            }
        }
        None
    }
}

/// Netlink's bytes for a route.
fn route_bytes(row: &RouteRow, prefix: Option<IpAddr>) -> Vec<u8> {
    let mut body = vec![
        row.family,
        row.dst_len,
        0,
        0,
        u8::try_from(row.table).unwrap_or(252),
        0,
        0,
        row.kind,
    ];
    body.extend_from_slice(&0u32.to_ne_bytes());
    let mut attr = |kind: u16, data: &[u8]| {
        let len = 4 + data.len();
        body.extend_from_slice(&u16::try_from(len).unwrap().to_ne_bytes());
        body.extend_from_slice(&kind.to_ne_bytes());
        body.extend_from_slice(data);
        body.resize(body.len().div_ceil(4) * 4, 0);
    };
    attr(15, &row.table.to_ne_bytes());
    if let Some(p) = prefix {
        attr(1, &octets(p));
    }
    if let Some(gw) = row.gateway {
        attr(5, &octets(gw));
    }
    if let Some(oif) = row.oif {
        attr(4, &oif.to_ne_bytes());
    }
    if row.metric != 0 {
        attr(6, &row.metric.to_ne_bytes());
    }
    if row.multipath {
        attr(9, &[0; 8]);
    }
    body
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// One netlink message.
fn message(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = 16 + body.len();
    let mut b = Vec::new();
    b.extend_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(body);
    b.resize(b.len().div_ceil(4) * 4, 0);
    b
}

fn error(seq: u32, errno: i32) -> Vec<u8> {
    let mut body = (-errno).to_ne_bytes().to_vec();
    body.extend_from_slice(&[0; 16]);
    message(2, 0, seq, &body)
}

/// Read a request the way the kernel does.
fn read_request(req: &[u8]) -> (u16, u16, u8, Option<IpAddr>, u32) {
    let kind = u16::from_ne_bytes([req[4], req[5]]);
    let flags = u16::from_ne_bytes([req[6], req[7]]);
    let family = req[16];
    let mut dst = None;
    let mut index = 0;
    if kind == RTM_GETROUTE && req.len() > 28 {
        let a = &req[32..32 + usize::from(u16::from_ne_bytes([req[28], req[29]])) - 4];
        dst = Some(match a.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(a).unwrap()),
            _ => IpAddr::from(<[u8; 16]>::try_from(a).unwrap()),
        });
    }
    if kind == RTM_GETLINK {
        index = u32::from_ne_bytes(req[20..24].try_into().unwrap());
    }
    (kind, flags, family, dst, index)
}

impl Kernel for Fixture {
    fn ask(&mut self, seq: u32, request: &[u8]) -> io::Result<Vec<Message>> {
        if self.fault == Some(Fault::Unreadable) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let (kind, flags, family, dst, index) = read_request(request);
        if self.fault == Some(Fault::SocketFailsIpv4) && family == AF_INET {
            return Err(io::Error::from_raw_os_error(101));
        }
        // A message for another question first: it is passed over.
        let mut datagrams = vec![message(RTM_NEWROUTE, 0, seq + 100, &[0; 12])];
        match (kind, dst) {
            (RTM_GETROUTE, Some(ip)) => {
                assert_eq!(flags, 1, "one route, not a dump");
                let flag = u32::from_ne_bytes(request[24..28].try_into().unwrap());
                assert_eq!(flag, 0x2000, "the matching route is asked for");
                match self.choose(ip) {
                    Some(row) if self.fault == Some(Fault::OldKernel) => {
                        let full = RouteRow {
                            dst_len: if ip.is_ipv4() { 32 } else { 128 },
                            dst: Some(ip),
                            ..row
                        };
                        datagrams.push(message(
                            RTM_NEWROUTE,
                            0,
                            seq,
                            &route_bytes(&full, Some(ip)),
                        ));
                    }
                    Some(row) => {
                        let prefix = self
                            .routes
                            .iter()
                            .find(|l| r(l) == row)
                            .and_then(|l| prefix_of(l));
                        let mut bytes = message(RTM_NEWROUTE, 0, seq, &route_bytes(&row, prefix));
                        if self.fault == Some(Fault::CutShort) {
                            bytes.truncate(bytes.len() - 6);
                        }
                        datagrams.push(bytes);
                    }
                    // ENETUNREACH.
                    None => datagrams.push(error(seq, 101)),
                }
            }
            (RTM_GETROUTE, None) => {
                assert_eq!(flags & 0x300, 0x300, "a dump");
                let dump_flags = if self.fault == Some(Fault::Interrupted) {
                    0x12
                } else {
                    0x2
                };
                for l in &self.routes {
                    let row = r(l);
                    if row.family == family {
                        datagrams.push(message(
                            RTM_NEWROUTE,
                            dump_flags,
                            seq,
                            &route_bytes(&row, prefix_of(l)),
                        ));
                    }
                }
                // EMSGSIZE when the dump failed part-way.
                let code: i32 = if self.fault == Some(Fault::DumpFailed) {
                    -90
                } else {
                    0
                };
                datagrams.push(message(3, 0x2, seq, &code.to_ne_bytes()));
            }
            (RTM_GETLINK, _) => match self.links.get(&index) {
                Some(t) => {
                    let mut body = vec![0, 0];
                    body.extend_from_slice(&t.to_ne_bytes());
                    body.extend_from_slice(&index.to_ne_bytes());
                    body.extend_from_slice(&[0; 8]);
                    datagrams.push(message(RTM_NEWLINK, 0, seq, &body));
                }
                // ENODEV.
                None => datagrams.push(error(seq, 19)),
            },
            other => panic!("unexpected question {other:?}"),
        }
        let mut out = Vec::new();
        for d in datagrams {
            out.extend(netlink::parse_datagram(&d, seq)?);
        }
        Ok(out)
    }
}

fn route(f: &Fixture, to: &str) -> io::Result<Route> {
    netlink::route_to(&mut f.clone(), ip(to))
}

/// The route to `to` is refused as unreadable: marked, never "no route".
fn unreadable(f: &Fixture, to: &str) -> bool {
    route(f, to).is_err_and(|e| !net::no_route(&e))
}

fn via_default(f: &Fixture, to: &str) -> bool {
    route(f, to)
        .unwrap_or_else(|e| panic!("{to}: {e}"))
        .via_default
}

// ---------------------------------------------------------------------
// The answers read from fixture tables.

#[test]
fn ipv4_one_default_route() {
    let f = home(&[]);
    assert_eq!(
        route(&f, PUBLIC).unwrap(),
        Route {
            via_default: true,
            gateway: Some(ip("192.168.1.1")),
            other_routers: Vec::new(),
        }
    );
    // The home network, and this computer's own addresses.
    assert!(!via_default(&f, "192.168.1.50"));
    assert!(!via_default(&f, "192.168.1.23"));
    assert!(!via_default(&f, "127.0.0.1"));
}

/// F3: IPv6 at home. The default route's next hop is the router's
/// link-local address.
#[test]
fn ipv6_one_default_route() {
    let f = home(&[]);
    assert_eq!(
        route(&f, PUBLIC6).unwrap(),
        Route {
            via_default: true,
            gateway: Some(ip("fe80::1")),
            other_routers: Vec::new(),
        }
    );
    assert!(!via_default(&f, "2a01:4f8:1:2::77"));
    assert!(!via_default(&f, "2a01:4f8:1:2::23"));
    assert!(!via_default(&f, "::1"));
    // The home's other /64s, when the router announces a route to them.
    let f = home(&["2a01:4f8:1::/56 via fe80::1 dev 2"]);
    assert!(!via_default(&f, "2a01:4f8:1:7::9"));
}

/// Wi-Fi (metric 600) and a cable (metric 100) at once: the kernel's
/// choice, the lowest metric, is used, and the other network's router is
/// named to be asked too. Each family on its own.
#[test]
fn two_default_routes_with_different_metrics_take_the_kernels_choice() {
    let wifi_and_cable = |wifi: u32, cable: u32| {
        let mut f = home(&["10.0.0.0/24 dev 3"]).without("default via 192.168.1.1 dev 2");
        f.routes.push(Box::leak(
            format!("default via 192.168.1.1 dev 2 metric {wifi}").into_boxed_str(),
        ));
        f.routes.push(Box::leak(
            format!("default via 10.0.0.1 dev 3 metric {cable}").into_boxed_str(),
        ));
        f
    };
    let cable_first = wifi_and_cable(600, 100);
    assert_eq!(
        route(&cable_first, PUBLIC).unwrap(),
        Route {
            via_default: true,
            gateway: Some(ip("10.0.0.1")),
            other_routers: vec![ip("192.168.1.1")],
        }
    );
    let wifi_first = wifi_and_cable(100, 600);
    assert_eq!(
        route(&wifi_first, PUBLIC).unwrap(),
        Route {
            via_default: true,
            gateway: Some(ip("192.168.1.1")),
            other_routers: vec![ip("10.0.0.1")],
        }
    );
    // Each home network is still not the default route.
    assert!(!via_default(&cable_first, "192.168.1.50"));
    assert!(!via_default(&cable_first, "10.0.0.50"));
    // The other family keeps its one default route.
    assert_eq!(
        route(&cable_first, PUBLIC6).unwrap().other_routers,
        Vec::<IpAddr>::new()
    );

    let both6 = home(&["default via fe80::2 dev 3 metric 100 -6"])
        .without("default via fe80::1 dev 2")
        .with("default via fe80::1 dev 2 metric 600");
    assert_eq!(
        route(&both6, PUBLIC6).unwrap(),
        Route {
            via_default: true,
            gateway: Some(ip("fe80::2")),
            other_routers: vec![ip("fe80::1")],
        }
    );
}

/// Equal metrics: whichever default route the kernel names is used, and
/// the other router is named too, in either order.
#[test]
fn two_default_routes_with_equal_metrics_take_the_kernels_choice() {
    for (first, second) in [("192.168.1.1", "10.0.0.1"), ("10.0.0.1", "192.168.1.1")] {
        let dev = |gw: &str| if gw == "10.0.0.1" { 3 } else { 2 };
        let mut f = home(&["10.0.0.0/24 dev 3"]).without("default via 192.168.1.1 dev 2");
        for gw in [first, second] {
            f.routes.push(Box::leak(
                format!("default via {gw} dev {} metric 100", dev(gw)).into_boxed_str(),
            ));
        }
        assert_eq!(
            route(&f, PUBLIC).unwrap(),
            Route {
                via_default: true,
                gateway: Some(ip(first)),
                other_routers: vec![ip(second)],
            },
            "{first} listed first"
        );
    }
}

/// What stays ambiguous with several default routes: refused, each family
/// on its own.
#[test]
fn ambiguous_default_routes_are_refused() {
    // One with several next hops.
    let multipath =
        home(&["default via 192.168.1.1 dev 2 nexthops"]).without("default via 192.168.1.1 dev 2");
    assert!(unreadable(&multipath, PUBLIC));
    assert!(unreadable(&multipath, "192.168.1.50"));
    assert!(via_default(&multipath, PUBLIC6));

    // One in another table, even with one in main as well.
    let other = home(&["default via 10.0.0.1 dev 3 table 100"]);
    assert!(unreadable(&other, PUBLIC));

    // A second one over a tunnel or a modem, even when the kernel would
    // not use it (a higher metric).
    let tun = home(&["default via 10.8.0.1 dev 6 metric 900"]);
    assert!(unreadable(&tun, PUBLIC));
    let ppp = home(&["default dev 7 metric 900"]);
    assert!(unreadable(&ppp, PUBLIC));
    let wg6 = home(&["default dev 5 metric 900 -6"]);
    assert!(unreadable(&wg6, PUBLIC6));
    assert!(via_default(&wg6, PUBLIC));
    // A second one with no link.
    let no_link = home(&["default via 10.0.0.1 metric 900"]);
    assert!(unreadable(&no_link, PUBLIC));
}

/// The default route the kernel names is not among those dumped (the
/// table changed between the questions): refused.
#[test]
fn a_chosen_default_route_missing_from_the_dump_is_refused() {
    let wifi = r("default via 192.168.1.1 dev 2");
    let cable = r("default via 10.0.0.1 dev 3");
    let links = [(2, ARPHRD_ETHER), (3, ARPHRD_ETHER)];
    assert!(netlink::decide(&cable, AF_INET, std::slice::from_ref(&wifi), &links).is_err());
    assert!(netlink::decide(&wifi, AF_INET, std::slice::from_ref(&wifi), &links).is_ok());
}

/// A VPN's routes to its own networks: not the default route.
#[test]
fn a_vpns_own_routes_are_not_the_default_route() {
    let f = home(&[
        "10.8.0.0/24 dev 6",
        "45.12.0.0/16 via 10.8.0.1 dev 6",
        "2a0c:5bc0::/32 dev 6",
    ]);
    assert!(!via_default(&f, "45.12.3.4"));
    assert!(!via_default(&f, "2a0c:5bc0::1"));
    assert!(via_default(&f, PUBLIC));
}

/// A full-tunnel VPN, each way it takes the traffic: every lookup is
/// refused while it is on.
#[test]
fn a_full_tunnel_vpn_is_refused() {
    // wg-quick: a default route in its own table, and a rule before main.
    let mut wg = home(&["default dev 5 table 51820", "default dev 5 table 51820 -6"]);
    wg.rules = vec![RT_TABLE_LOCAL, 51820, RT_TABLE_MAIN];
    assert!(unreadable(&wg, PUBLIC));
    assert!(unreadable(&wg, PUBLIC6));

    // The same with no default route left in main.
    let mut wg_only = home(&["default dev 5 table 51820"]).without("default via 192.168.1.1 dev 2");
    wg_only.rules = vec![RT_TABLE_LOCAL, 51820, RT_TABLE_MAIN];
    assert!(unreadable(&wg_only, PUBLIC));

    // A VPN that replaced the default route with its tunnel.
    let tun = home(&["default via 10.8.0.1 dev 6", "10.8.0.0/24 dev 6"])
        .without("default via 192.168.1.1 dev 2");
    assert!(unreadable(&tun, PUBLIC));
    let wg_main = home(&["default dev 5 -6"]).without("default via fe80::1 dev 2");
    assert!(unreadable(&wg_main, PUBLIC6));

    // Two halves of the internet (OpenVPN's def1): not the default route.
    let halves = home(&[
        "0.0.0.0/1 via 10.8.0.1 dev 6",
        "128.0.0.0/1 via 10.8.0.1 dev 6",
    ]);
    assert!(!via_default(&halves, PUBLIC));
    assert!(!via_default(&halves, "8.8.8.8"));
    let halves6 = home(&["2000::/3 dev 6"]);
    assert!(!via_default(&halves6, PUBLIC6));
}

/// A default route over a link Batonly cannot tell from a tunnel (a modem
/// on PPP) is refused too: fail closed.
#[test]
fn a_default_route_over_another_kind_of_link_is_refused() {
    let ppp = home(&["default dev 7"]).without("default via 192.168.1.1 dev 2");
    assert!(unreadable(&ppp, PUBLIC));
    // A link the kernel does not know.
    let gone = home(&["default via 192.168.1.1 dev 9"]).without("default via 192.168.1.1 dev 2");
    assert!(unreadable(&gone, PUBLIC));
    // A default route with no link.
    let mut none = home(&[]);
    none.routes = none
        .routes
        .iter()
        .map(|l| {
            if *l == "default via 192.168.1.1 dev 2" {
                "default via 192.168.1.1"
            } else {
                l
            }
        })
        .collect();
    assert!(unreadable(&none, PUBLIC));
}

/// The table cannot be read, or the answer cannot: refused.
#[test]
fn an_unreadable_table_is_refused() {
    for fault in [
        Fault::Unreadable,
        Fault::Interrupted,
        Fault::CutShort,
        Fault::DumpFailed,
    ] {
        let f = Fixture {
            fault: Some(fault),
            ..home(&[])
        };
        assert!(unreadable(&f, PUBLIC), "{fault:?}");
        assert!(unreadable(&f, PUBLIC6), "{fault:?}");
    }
    // No default route at all: the kernel has no route, the one failure
    // that is not marked.
    let none = home(&[])
        .without("default via 192.168.1.1 dev 2")
        .without("default via fe80::1 dev 2");
    for to in [PUBLIC, PUBLIC6] {
        let e = route(&none, to).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable, "{to}");
        assert!(net::no_route(&e), "{to}");
    }
    // A kernel older than 4.13 answers with a copy made for the address,
    // in no table: which route it took is not known.
    let old = Fixture {
        fault: Some(Fault::OldKernel),
        ..home(&[])
    };
    for to in [PUBLIC, PUBLIC6, "192.168.1.50"] {
        assert!(unreadable(&old, to), "{to}");
    }
    // A real route to one address (a /32 or /128) is in the table: not
    // the default route.
    let host = home(&["45.12.3.4/32 via 10.8.0.1 dev 6", "2a0c:5bc0::1/128 dev 6"]);
    assert!(!via_default(&host, "45.12.3.4"));
    assert!(!via_default(&host, "2a0c:5bc0::1"));
}

/// A socket whose every question fails with `code`.
struct Fails(i32);

impl Kernel for Fails {
    fn ask(&mut self, _: u32, _: &[u8]) -> io::Result<Vec<Message>> {
        Err(io::Error::from_raw_os_error(self.0))
    }
}

/// A kernel that answers every question with the error `code`.
struct Answers(i32);

impl Kernel for Answers {
    fn ask(&mut self, seq: u32, _: &[u8]) -> io::Result<Vec<Message>> {
        netlink::parse_datagram(&error(seq, self.0), seq)
    }
}

/// Every failure before or around the kernel's answer is marked, so the
/// NAT64 router check refuses rather than passes: the socket that cannot
/// be opened, its timeouts that cannot be set, a question that cannot be
/// sent (whatever its code, `ENETUNREACH` too), the kernel's other error
/// answers, and a blocking task that did not finish.
#[tokio::test]
async fn every_failure_but_the_kernels_no_route_is_marked() {
    for e in [
        io::Error::from(io::ErrorKind::PermissionDenied),
        io::Error::from_raw_os_error(97),
        io::Error::from_raw_os_error(22),
        io::Error::from_raw_os_error(101),
    ] {
        let opened = netlink::open_and_route(|| Err::<Fixture, _>(e), ip(PUBLIC));
        assert!(opened.is_err_and(|e| !net::no_route(&e)));
    }

    for code in [101, 1, 105] {
        let e = netlink::route_to(&mut Fails(code), ip(PUBLIC)).unwrap_err();
        assert!(!net::no_route(&e), "{code}");
    }

    assert!(net::no_route(
        &netlink::route_to(&mut Answers(101), ip(PUBLIC)).unwrap_err()
    ));
    for code in [1, 19, 22, 113] {
        let e = netlink::route_to(&mut Answers(code), ip(PUBLIC)).unwrap_err();
        assert!(!net::no_route(&e), "{code}");
    }

    let panicked = tokio::task::spawn_blocking(|| -> io::Result<Route> {
        panic!("the blocking task did not finish")
    })
    .await;
    assert!(net::linux_joined(panicked).is_err_and(|e| !net::no_route(&e)));
    let fine = tokio::task::spawn_blocking(|| route(&home(&[]), PUBLIC)).await;
    assert!(net::linux_joined(fine).unwrap().via_default);
}

#[test]
fn the_questions_are_netlinks() {
    let q = netlink::route_get_request(7, ip("93.184.215.14"));
    assert_eq!(q.len(), 36);
    assert_eq!(u32::from_ne_bytes(q[0..4].try_into().unwrap()), 36);
    assert_eq!(
        read_request(&q),
        (RTM_GETROUTE, 1, AF_INET, Some(ip(PUBLIC)), 0)
    );
    assert_eq!(u32::from_ne_bytes(q[8..12].try_into().unwrap()), 7);
    let q6 = netlink::route_get_request(7, ip(PUBLIC6));
    assert_eq!(q6.len(), 48);
    assert_eq!(read_request(&q6).3, Some(ip(PUBLIC6)));
    let d = netlink::route_dump_request(8, AF_INET6);
    assert_eq!(read_request(&d), (RTM_GETROUTE, 0x301, AF_INET6, None, 0));
    let l = netlink::link_get_request(9, 42);
    assert_eq!(read_request(&l).4, 42);
    // Malformed answers are refused, never read past.
    assert!(netlink::parse_datagram(&[0; 10], 1).is_err());
    let mut long = message(RTM_NEWROUTE, 0, 1, &[0; 12]);
    long[0] = 200;
    assert!(netlink::parse_datagram(&long, 1).is_err());
    assert!(netlink::parse_route(&[2, 0, 0]).is_err());
    let mut bad_attr = route_bytes(&r("default via 192.168.1.1 dev 2"), None);
    bad_attr[12] = 99;
    assert!(netlink::parse_route(&bad_attr).is_err());
}

// ---------------------------------------------------------------------
// The tool, on a Linux computer.

/// The networks of [`Home`] and a cable's network (10.0.0.0/24, this
/// computer .23, its router .1), and the routes of a fixture kernel.
struct LinuxHome(Fixture);

#[async_trait]
impl NetView for LinuxHome {
    async fn own_networks(&self) -> io::Result<Vec<(IpAddr, u8)>> {
        let mut networks = Home::default().own_networks().await?;
        networks.push((ip("10.0.0.23"), 24));
        Ok(networks)
    }
    async fn route(&self, ip: IpAddr) -> io::Result<Route> {
        // Marked as `SystemNet` marks the kernel's own "no route".
        netlink::route_to(&mut self.0.clone(), ip).map_err(|e| {
            if net::no_route(&e) {
                io::Error::other(net::NoRoute)
            } else {
                e
            }
        })
    }
}

/// One default route, or Wi-Fi and a cable at once: the page opens. An
/// ambiguous table or a full-tunnel VPN: every lookup is refused with
/// C26's words, and nothing is reached.
#[tokio::test]
async fn the_tool_on_linux_opens_a_page_or_refuses_in_c26s_words() {
    for kernel in [
        home(&[]),
        home(&["10.0.0.0/24 dev 3", "default via 10.0.0.1 dev 3 metric 100"]),
        home(&["10.0.0.0/24 dev 3", "default via 10.0.0.1 dev 3"]),
    ] {
        let w = World::with(LinuxHome(kernel), Router::default(), Told::default());
        let s = super::Server::start(|_| ok("text/plain", "hello")).await;
        w.serve_from(&s);
        w.names.set("public.example", &[ip(PUBLIC)]);
        assert!(w.open("http://public.example/").await.is_ok());
    }

    let mut wg = home(&["default dev 5 table 51820"]);
    wg.rules = vec![RT_TABLE_LOCAL, 51820, RT_TABLE_MAIN];
    for kernel in [
        home(&["default via 192.168.1.1 dev 2 nexthops"]).without("default via 192.168.1.1 dev 2"),
        home(&["default via 10.8.0.1 dev 6 metric 900"]),
        wg,
        Fixture {
            fault: Some(Fault::Unreadable),
            ..home(&[])
        },
        Fixture {
            fault: Some(Fault::OldKernel),
            ..home(&[])
        },
    ] {
        let w = World::with(LinuxHome(kernel), Router::default(), Told::default());
        let trap = trap_server(&w).await;
        w.names.set("public.example", &[ip(PUBLIC)]);
        assert_eq!(
            w.open("http://public.example/").await.err(),
            Some(Refusal::CannotCheck)
        );
        assert_eq!(
            w.tool().answer("http://public.example/").await,
            Refusal::CannotCheck.words()
        );
        nothing_reached(&w, &trap);
    }

    // A VPN's own network: refused as on the Mac.
    let w = World::with(
        LinuxHome(home(&["45.12.0.0/16 via 10.8.0.1 dev 6"])),
        Router::default(),
        Told::default(),
    );
    let trap = trap_server(&w).await;
    w.names.set("intranet.example", &[ip("45.12.3.4")]);
    assert_eq!(
        w.open("http://intranet.example/").await.err(),
        Some(Refusal::PrivateRoute)
    );
    nothing_reached(&w, &trap);
}

/// F4 on Linux: the router on the default route is asked for its outside
/// address, which is refused.
#[tokio::test]
async fn f4_on_linux_the_routers_outside_address_is_refused() {
    let router = Router {
        outside: vec![ip("81.2.69.160")],
        ..Router::default()
    };
    let w = World::with(LinuxHome(home(&[])), router, Told::default());
    let trap = trap_server(&w).await;
    assert_eq!(
        w.open("http://81.2.69.160/").await.err(),
        Some(Refusal::RouterOutside)
    );
    nothing_reached(&w, &trap);
}

/// F4 on Linux with Wi-Fi and a cable at once: the router of each default
/// route is asked, so the outside address of either is refused, whichever
/// route the kernel chose.
#[tokio::test]
async fn f4_on_linux_with_two_default_routes_asks_both_routers() {
    for (cable_metric, hairpin_at) in [
        (100, "192.168.1.1"),
        (100, "10.0.0.1"),
        (900, "192.168.1.1"),
        (900, "10.0.0.1"),
        (0, "10.0.0.1"),
    ] {
        let mut f = home(&["10.0.0.0/24 dev 3"]);
        f.routes.push(Box::leak(
            format!("default via 10.0.0.1 dev 3 metric {cable_metric}").into_boxed_str(),
        ));
        let router = Router {
            outside: vec![ip("81.2.69.160")],
            at: Some(ip(hairpin_at)),
            ..Router::default()
        };
        let w = World::with(LinuxHome(f), router, Told::default());
        let trap = trap_server(&w).await;
        for url in ["http://81.2.69.160/", "http://[64:ff9b::81.2.69.160]/"] {
            assert_eq!(
                w.open(url).await.err(),
                Some(Refusal::RouterOutside),
                "{url}: cable metric {cable_metric}, hairpin at {hairpin_at}"
            );
        }
        nothing_reached(&w, &trap);
    }

    // Another public address: both routers are asked, and the page opens.
    let f = home(&["10.0.0.0/24 dev 3", "default via 10.0.0.1 dev 3 metric 100"]);
    let router = Router {
        outside: vec![ip("81.2.69.160")],
        ..Router::default()
    };
    let w = World::with(LinuxHome(f), router, Told::default());
    let s = super::Server::start(|_| ok("text/plain", "hello")).await;
    w.serve_from(&s);
    w.names.set("public.example", &[ip(PUBLIC)]);
    assert!(w.open("http://public.example/").await.is_ok());
    let mut asked = w.router.asked_at.lock().unwrap().clone();
    asked.sort_unstable();
    asked.dedup();
    assert_eq!(asked, vec![ip("10.0.0.1"), ip("192.168.1.1")]);
}

/// F4 through NAT64 on Linux: the IPv6 route's next hop is the router's
/// link-local IPv6 address, so the IPv4 route to the address inside is
/// read, and its router is asked.
#[tokio::test]
async fn f4_on_linux_the_routers_outside_address_through_nat64_is_refused() {
    let f = home(&[]);
    assert_eq!(
        route(&f, "64:ff9b::5102:45a0").unwrap(),
        Route {
            via_default: true,
            gateway: Some(ip("fe80::1")),
            other_routers: Vec::new(),
        }
    );
    let router = Router {
        outside: vec![ip("81.2.69.160")],
        ..Router::default()
    };
    let w = World::with(LinuxHome(f), router, Told::default());
    let trap = trap_server(&w).await;
    for url in [
        "http://[64:ff9b::81.2.69.160]/",
        "http://[::ffff:0:81.2.69.160]/",
    ] {
        assert_eq!(
            w.open(url).await.err(),
            Some(Refusal::RouterOutside),
            "{url}"
        );
    }
    nothing_reached(&w, &trap);
}

/// A full-tunnel VPN's two halves of the internet, IPv4 and IPv6: not the
/// default route, refused as C26 refuses them on the Mac.
#[tokio::test]
async fn the_halves_of_a_full_tunnel_vpn_refuse_as_a_private_route() {
    let w = World::with(
        LinuxHome(home(&[
            "0.0.0.0/1 via 10.8.0.1 dev 6",
            "128.0.0.0/1 via 10.8.0.1 dev 6",
            "::/1 dev 6 -6",
            "8000::/1 dev 6 -6",
        ])),
        Router::default(),
        Told::default(),
    );
    let trap = trap_server(&w).await;
    for url in [format!("http://{PUBLIC}/"), format!("http://[{PUBLIC6}]/")] {
        assert_eq!(
            w.open(&url).await.err(),
            Some(Refusal::PrivateRoute),
            "{url}"
        );
    }
    nothing_reached(&w, &trap);
}

/// F4 through NAT64 when the IPv4 table is ambiguous (a default route
/// with several next hops): the router to ask is not known, so the
/// address is refused with C26's words, not let through. With no IPv4 route at all (IPv6
/// only), there is no router to ask, as C26 has it.
#[tokio::test]
async fn f4_on_linux_nat64_with_an_ambiguous_ipv4_table_is_refused() {
    let router = Router {
        outside: vec![ip("81.2.69.160")],
        ..Router::default()
    };
    let w = World::with(
        LinuxHome(
            home(&["default via 192.168.1.1 dev 2 nexthops"])
                .without("default via 192.168.1.1 dev 2"),
        ),
        router,
        Told::default(),
    );
    let trap = trap_server(&w).await;
    assert_eq!(
        w.open("http://[64:ff9b::81.2.69.160]/").await.err(),
        Some(Refusal::CannotCheck)
    );
    nothing_reached(&w, &trap);

    // The IPv4 question fails at the socket, even with ENETUNREACH's code:
    // not the kernel's "no route", so refused.
    let router = Router {
        outside: vec![ip("81.2.69.160")],
        ..Router::default()
    };
    let socket = Fixture {
        fault: Some(Fault::SocketFailsIpv4),
        ..home(&[])
    };
    assert!(via_default(&socket, PUBLIC6));
    let w = World::with(LinuxHome(socket), router, Told::default());
    let trap = trap_server(&w).await;
    assert_eq!(
        w.open("http://[64:ff9b::81.2.69.160]/").await.err(),
        Some(Refusal::CannotCheck)
    );
    nothing_reached(&w, &trap);

    let v6_only = home(&[]).without("default via 192.168.1.1 dev 2");
    let err = route(&v6_only, "81.2.69.160").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NetworkUnreachable);
    let w = World::with(LinuxHome(v6_only), Router::default(), Told::default());
    let s = super::Server::start(|_| ok("text/plain", "hello")).await;
    w.serve_from(&s);
    assert!(w.open("http://[64:ff9b::81.2.69.160]/").await.is_ok());
}
