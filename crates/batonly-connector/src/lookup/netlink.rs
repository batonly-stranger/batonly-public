//! The route Linux would take to an address (#1581; phase2d-note-part2.md
//! § 7.1 step 3, finding F3), asked of the kernel over netlink: the same
//! question as `route get` on the Mac and `GetBestRoute2` on Windows, with
//! no program run and no unsafe code (`rustix`'s socket calls).
//!
//! For each address three things are read, fresh:
//!
//! 1. The route the kernel would use (`RTM_GETROUTE` with
//!    `RTM_F_FIB_MATCH`, as `ip route get fibmatch`): the route itself,
//!    with its prefix length and table, not a copy made for the address.
//! 2. Every route of the address's family, in every table (a dump), to
//!    find every default route.
//! 3. The kind of link each default route leaves by (`RTM_GETLINK`).
//!
//! Several default routes of a family (Wi-Fi and a cable at once, each
//! with its own metric) are normal: the kernel's own choice is used, the
//! lowest metric or, for equal metrics, the one the kernel's answer to
//! question 1 names. The router of every default route, not only the
//! chosen one, is then asked for its outside address
//! ([`Route::other_routers`]), so a hairpin through the other network is
//! refused too where its router answers: NAT-PMP is sent to each router's
//! address, but the `UPnP` search is multicast and leaves by one link
//! only, and two routers at the same address are asked once.
//!
//! The route is refused, so every lookup is (§ 7.1: "If the routing table
//! cannot be read, the request is refused"), when any of these cannot be
//! read or when the table is ambiguous:
//!
//! - a default route of the family with several next hops (multipath);
//! - a default route of the family in a table other than main (a rule
//!   sends the traffic elsewhere: a full-tunnel VPN such as `wg-quick`);
//! - a default route of the family that leaves by a link whose type is not
//!   Ethernet (`ARPHRD_ETHER`, which Wi-Fi also shows), or by no link: a
//!   full-tunnel VPN that put a default route on its own `tun` or `wg`
//!   link, a modem on PPP. A VPN on a link that shows as Ethernet (`tap`,
//!   as `OpenVPN`'s `dev tap` makes) is not told apart, as on the Mac;
//! - the route the kernel names is not among the dumped ones: the table
//!   changed between the questions, or a kernel older than 4.13, which
//!   does not know `RTM_F_FIB_MATCH`, answered with a route made for the
//!   address alone (a full-length prefix that is in no table).
//!
//! Only the kernel's own answer "no route" (`ENETUNREACH` to question 1)
//! is not marked; every other failure is, from the socket's opening on
//! ([`open_and_route`]), so the NAT64 router check refuses rather than
//! passes ([`super::net::no_route`]).
//!
//! A VPN that covers the internet with two halves (`0.0.0.0/1` and
//! `128.0.0.0/1`) needs no rule of its own: a public address then takes a
//! route that is not the default route, and is refused as on the Mac.
//!
//! The parsing and the decision are plain functions over bytes, so the
//! tests run them on every system with fixture route tables; only
//! [`SystemKernel`] is Linux's own.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::net::Route;

// Netlink and rtnetlink constants (linux/netlink.h, linux/rtnetlink.h,
// linux/if_arp.h). Every number is native-endian.
const NLMSG_HDR_LEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
/// `RTM_NEWLINK`: the answer to [`RTM_GETLINK`].
pub const RTM_NEWLINK: u16 = 16;
/// `RTM_GETLINK`: one link, by index.
pub const RTM_GETLINK: u16 = 18;
/// `RTM_NEWROUTE`: one route, in an answer or a dump.
pub const RTM_NEWROUTE: u16 = 24;
/// `RTM_GETROUTE`: the route to an address, or every route.
pub const RTM_GETROUTE: u16 = 26;
const RTMSG_LEN: usize = 12;
const IFINFOMSG_LEN: usize = 16;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTM_F_FIB_MATCH: u32 = 0x2000;
/// `RTN_UNICAST`: an ordinary route.
pub const RTN_UNICAST: u8 = 1;
/// `RTN_LOCAL`: an address of this computer.
pub const RTN_LOCAL: u8 = 2;
/// The main routing table.
pub const RT_TABLE_MAIN: u32 = 254;
/// `ARPHRD_ETHER`: Ethernet, and Wi-Fi as Linux shows it.
pub const ARPHRD_ETHER: u16 = 1;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// The most datagrams one question may be answered with: far more than a
/// computer's route table needs, so a kernel that never says "done" still
/// ends the question.
#[cfg(target_os = "linux")]
const MAX_DATAGRAMS: usize = 4096;

/// One route, as the kernel describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRow {
    /// `AF_INET` or `AF_INET6`.
    pub family: u8,
    /// The destination prefix length: 0 is a default route.
    pub dst_len: u8,
    /// The destination prefix (`RTA_DST`; none for a default route).
    pub dst: Option<IpAddr>,
    /// The routing table (`RTA_TABLE` when given, else the header's).
    pub table: u32,
    /// The route type (`RTN_*`).
    pub kind: u8,
    /// The next hop, when the route has one.
    pub gateway: Option<IpAddr>,
    /// The link the route leaves by.
    pub oif: Option<u32>,
    /// The route has several next hops (`RTA_MULTIPATH`).
    pub multipath: bool,
    /// The route's metric (`RTA_PRIORITY`; 0 when not given).
    pub metric: u32,
}

/// What one netlink message said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A message with a payload: its type and its body.
    Data(u16, Vec<u8>),
    /// The end of a dump.
    Done,
    /// The kernel's error answer (`NLMSG_ERROR`): its errno, positive.
    Error(i32),
}

/// The kernel, asked one question at a time: each answer is the messages
/// it sent back for that question, in order, up to the end of the answer.
/// The kernel's own error answer is a [`Message::Error`], never an `Err`.
pub trait Kernel {
    /// Send `request` (sequence number `seq`) and read the answer.
    ///
    /// # Errors
    ///
    /// The question could not be sent, or the answer could not be read:
    /// never "no route", whatever the error's code.
    fn ask(&mut self, seq: u32, request: &[u8]) -> io::Result<Vec<Message>>;
}

/// Linux's errno for "no route to this network" (`ENETUNREACH`).
const ENETUNREACH: i32 = 101;

/// The mark on every failure of [`route_to`] and [`open_and_route`] except
/// the kernel's own "no route": the table could not be read or is
/// ambiguous ([`super::net::no_route`]).
#[derive(Debug)]
pub struct TableUnreadable(pub io::Error);

impl std::fmt::Display for TableUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the routing table could not be read: {}", self.0)
    }
}

impl std::error::Error for TableUnreadable {}

/// `e`, marked [`TableUnreadable`] (once).
#[must_use]
pub fn unreadable(e: io::Error) -> io::Error {
    if matches!(e.get_ref(), Some(i) if i.is::<TableUnreadable>()) {
        e
    } else {
        io::Error::other(TableUnreadable(e))
    }
}

/// [`route_to`] on a kernel `open` opens: a failure to open it (the
/// socket, its timeouts) is marked too.
///
/// # Errors
///
/// As [`route_to`].
pub fn open_and_route<K: Kernel>(
    open: impl FnOnce() -> io::Result<K>,
    ip: IpAddr,
) -> io::Result<Route> {
    let mut kernel = open().map_err(unreadable)?;
    route_to(&mut kernel, ip)
}

/// The route the kernel would take to `ip`, with the rules of the module
/// documentation.
///
/// # Errors
///
/// The kernel answered that it has no route to `ip`
/// (`ErrorKind::NetworkUnreachable`, not marked), or anything else failed:
/// a question could not be asked or answered, or the table is ambiguous
/// (marked [`TableUnreadable`]).
pub fn route_to(kernel: &mut dyn Kernel, ip: IpAddr) -> io::Result<Route> {
    let answer = kernel
        .ask(1, &route_get_request(1, ip))
        .map_err(unreadable)?;
    if answer.contains(&Message::Error(ENETUNREACH)) {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "netlink: no route",
        ));
    }
    read_route(kernel, family_of(ip), &answer).map_err(unreadable)
}

fn read_route(kernel: &mut dyn Kernel, family: u8, answer: &[Message]) -> io::Result<Route> {
    let chosen = only_route(answer)?;
    let table = kernel.ask(2, &route_dump_request(2, family))?;
    no_error(&table)?;
    let rows = table
        .iter()
        .filter_map(|m| match m {
            Message::Data(RTM_NEWROUTE, body) => Some(parse_route(body)),
            _ => None,
        })
        .collect::<io::Result<Vec<_>>>()?;
    // The kind of every link a default route of the family leaves by.
    let mut oifs: Vec<u32> = defaults_of(&rows, family).filter_map(|r| r.oif).collect();
    oifs.sort_unstable();
    oifs.dedup();
    let mut links = Vec::with_capacity(oifs.len());
    for (seq, oif) in (3u32..).zip(oifs) {
        links.push((
            oif,
            link_type(&kernel.ask(seq, &link_get_request(seq, oif))?)?,
        ));
    }
    decide(&chosen, family, &rows, &links)
}

/// The default routes of `family` in `table`.
fn defaults_of(table: &[RouteRow], family: u8) -> impl Iterator<Item = &RouteRow> {
    table
        .iter()
        .filter(move |r| r.family == family && r.dst_len == 0 && r.kind == RTN_UNICAST)
}

/// The decision, once everything was read: `chosen` is the route the
/// kernel would use, `table` every route of `family`, `links` the kind
/// (`ARPHRD_*`) of each link a default route of `family` leaves by.
///
/// # Errors
///
/// The table is ambiguous, or `chosen` is a kind of route Batonly does not
/// read.
pub fn decide(
    chosen: &RouteRow,
    family: u8,
    table: &[RouteRow],
    links: &[(u32, u16)],
) -> io::Result<Route> {
    if chosen.family != family {
        return Err(io::Error::other("netlink: a route of another family"));
    }
    // Every default route of the family, whichever the kernel chose: one
    // with several next hops, one outside the main table, or one that
    // does not leave by Ethernet or Wi-Fi makes the table ambiguous.
    let defaults: Vec<&RouteRow> = defaults_of(table, family).collect();
    for d in &defaults {
        if d.multipath {
            return Err(io::Error::other("netlink: several next hops"));
        }
        if d.table != RT_TABLE_MAIN {
            return Err(io::Error::other(
                "netlink: a default route is not the main table's",
            ));
        }
        let ethernet = d
            .oif
            .and_then(|oif| links.iter().find(|(i, _)| *i == oif))
            .is_some_and(|(_, t)| *t == ARPHRD_ETHER);
        if !ethernet {
            return Err(io::Error::other(
                "netlink: a default route does not leave by Ethernet or Wi-Fi",
            ));
        }
    }
    match chosen.kind {
        // The computer's own address (the local table): never the
        // default route.
        RTN_LOCAL => {
            return Ok(Route {
                via_default: false,
                gateway: None,
                other_routers: Vec::new(),
            });
        }
        RTN_UNICAST => {}
        _ => return Err(io::Error::other("netlink: not an ordinary route")),
    }
    // The kernel's choice must be one of the routes read (a default one
    // was checked above). When it is not, the table changed in between,
    // or a kernel older than 4.13, which does not know `RTM_F_FIB_MATCH`,
    // answered with a route made for the address alone (a full-length
    // prefix in no table): which route it took is not known.
    if !table.contains(chosen) {
        return Err(io::Error::other(
            "netlink: the chosen route is not in the table",
        ));
    }
    if chosen.dst_len != 0 {
        return Ok(Route {
            via_default: false,
            gateway: chosen.gateway,
            other_routers: Vec::new(),
        });
    }
    let mut other_routers: Vec<IpAddr> = defaults
        .iter()
        .filter(|d| **d != chosen)
        .filter_map(|d| d.gateway)
        .filter(|gw| Some(*gw) != chosen.gateway)
        .collect();
    other_routers.sort_unstable();
    other_routers.dedup();
    Ok(Route {
        via_default: true,
        gateway: chosen.gateway,
        other_routers,
    })
}

fn family_of(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { AF_INET } else { AF_INET6 }
}

/// An answer with the kernel's error in it is not read.
fn no_error(answer: &[Message]) -> io::Result<()> {
    match answer.iter().find_map(|m| match m {
        Message::Error(code) => Some(*code),
        _ => None,
    }) {
        Some(code) => Err(io::Error::from_raw_os_error(code)),
        None => Ok(()),
    }
}

/// The one route of a non-dump answer.
fn only_route(answer: &[Message]) -> io::Result<RouteRow> {
    no_error(answer)?;
    let mut routes = answer.iter().filter_map(|m| match m {
        Message::Data(RTM_NEWROUTE, body) => Some(body),
        _ => None,
    });
    match (routes.next(), routes.next()) {
        (Some(body), None) => parse_route(body),
        _ => Err(io::Error::other("netlink: not one route in the answer")),
    }
}

/// The link type (`ARPHRD_*`) of a `RTM_GETLINK` answer.
fn link_type(answer: &[Message]) -> io::Result<u16> {
    no_error(answer)?;
    let mut links = answer.iter().filter_map(|m| match m {
        Message::Data(RTM_NEWLINK, body) => Some(body),
        _ => None,
    });
    match (links.next(), links.next()) {
        (Some(body), None) if body.len() >= IFINFOMSG_LEN => {
            Ok(u16::from_ne_bytes([body[2], body[3]]))
        }
        _ => Err(io::Error::other("netlink: not one link in the answer")),
    }
}

/// A route message's body (`struct rtmsg` and its attributes).
///
/// # Errors
///
/// The body is cut short or malformed.
pub fn parse_route(body: &[u8]) -> io::Result<RouteRow> {
    let bad = || io::Error::other("netlink: a malformed route");
    if body.len() < RTMSG_LEN {
        return Err(bad());
    }
    let family = body[0];
    let mut row = RouteRow {
        family,
        dst_len: body[1],
        dst: None,
        table: u32::from(body[4]),
        kind: body[7],
        gateway: None,
        oif: None,
        multipath: false,
        metric: 0,
    };
    for (kind, data) in attributes(&body[RTMSG_LEN..]).ok_or_else(bad)? {
        match kind {
            RTA_DST => row.dst = Some(address(family, data).ok_or_else(bad)?),
            RTA_GATEWAY => row.gateway = Some(address(family, data).ok_or_else(bad)?),
            RTA_OIF => row.oif = Some(u32_of(data).ok_or_else(bad)?),
            RTA_TABLE => row.table = u32_of(data).ok_or_else(bad)?,
            RTA_PRIORITY => row.metric = u32_of(data).ok_or_else(bad)?,
            RTA_MULTIPATH => row.multipath = true,
            _ => {}
        }
    }
    Ok(row)
}

fn u32_of(data: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

fn address(family: u8, data: &[u8]) -> Option<IpAddr> {
    match (family, data.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?))),
        (AF_INET6, 16) => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?))),
        _ => None,
    }
}

/// The attributes (`struct rtattr`) in `b`: their types and data; `None`
/// when one is cut short.
fn attributes(mut b: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([b[0], b[1]]));
        let kind = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            return None;
        }
        out.push((kind, &b[4..len]));
        b = &b[align(len).min(b.len())..];
    }
    b.is_empty().then_some(out)
}

const fn align(n: usize) -> usize {
    (n + 3) & !3
}

/// The messages of one datagram that answer `seq`: data, the end of a
/// dump, or the kernel's error answer.
///
/// # Errors
///
/// The datagram is malformed, a dump was interrupted by a change of the
/// table, or a dump failed part-way.
pub fn parse_datagram(mut b: &[u8], seq: u32) -> io::Result<Vec<Message>> {
    let bad = || io::Error::other("netlink: a malformed answer");
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < NLMSG_HDR_LEN {
            return Err(bad());
        }
        let len = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
        let kind = u16::from_ne_bytes([b[4], b[5]]);
        let flags = u16::from_ne_bytes([b[6], b[7]]);
        let their_seq = u32::from_ne_bytes([b[8], b[9], b[10], b[11]]);
        if len < NLMSG_HDR_LEN || len > b.len() {
            return Err(bad());
        }
        let body = &b[NLMSG_HDR_LEN..len];
        b = &b[align(len).min(b.len())..];
        if their_seq != seq {
            continue;
        }
        if flags & NLM_F_DUMP_INTR != 0 {
            return Err(io::Error::other("netlink: the table changed while read"));
        }
        match kind {
            NLMSG_ERROR => {
                let code = body
                    .get(..4)
                    .map(|c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]]))
                    .ok_or_else(bad)?;
                // 0 is an acknowledgement, which these questions do not
                // ask for: read as the end.
                if code == 0 {
                    out.push(Message::Done);
                } else {
                    out.push(Message::Error(code.saturating_neg()));
                }
            }
            // A dump that failed part-way says so in its end (a negative
            // code): what came before it is not the whole table.
            NLMSG_DONE => {
                let code = body
                    .get(..4)
                    .map_or(0, |c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
                if code < 0 {
                    return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                }
                out.push(Message::Done);
            }
            _ => out.push(Message::Data(kind, body.to_vec())),
        }
    }
    Ok(out)
}

fn header(len: usize, kind: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(len);
    b.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_ne_bytes());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b
}

/// `RTM_GETROUTE` for `ip`, with `RTM_F_FIB_MATCH`.
#[must_use]
pub fn route_get_request(seq: u32, ip: IpAddr) -> Vec<u8> {
    let (family, full, addr): (u8, u8, Vec<u8>) = match ip {
        IpAddr::V4(a) => (AF_INET, 32, a.octets().to_vec()),
        IpAddr::V6(a) => (AF_INET6, 128, a.octets().to_vec()),
    };
    let attr_len = 4 + addr.len();
    let len = NLMSG_HDR_LEN + RTMSG_LEN + align(attr_len);
    let mut b = header(len, RTM_GETROUTE, NLM_F_REQUEST, seq);
    b.extend_from_slice(&[family, full, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&RTM_F_FIB_MATCH.to_ne_bytes());
    b.extend_from_slice(&u16::try_from(attr_len).unwrap_or(0).to_ne_bytes());
    b.extend_from_slice(&RTA_DST.to_ne_bytes());
    b.extend_from_slice(&addr);
    b.resize(len, 0);
    b
}

/// `RTM_GETROUTE` dump of every route of `family`, in every table.
#[must_use]
pub fn route_dump_request(seq: u32, family: u8) -> Vec<u8> {
    let len = NLMSG_HDR_LEN + RTMSG_LEN;
    let mut b = header(len, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.extend_from_slice(&[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b
}

/// `RTM_GETLINK` for the link numbered `index`.
#[must_use]
pub fn link_get_request(seq: u32, index: u32) -> Vec<u8> {
    let len = NLMSG_HDR_LEN + IFINFOMSG_LEN;
    let mut b = header(len, RTM_GETLINK, NLM_F_REQUEST, seq);
    b.extend_from_slice(&[0, 0, 0, 0]);
    b.extend_from_slice(&index.to_ne_bytes());
    b.extend_from_slice(&[0; 8]);
    b
}

/// The kernel itself, over a `NETLINK_ROUTE` socket opened for one
/// address and closed after it.
#[cfg(target_os = "linux")]
pub struct SystemKernel {
    fd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl SystemKernel {
    /// How long the kernel is given for each datagram.
    const WAIT: std::time::Duration = std::time::Duration::from_secs(3);

    /// A new socket.
    ///
    /// # Errors
    ///
    /// The socket could not be opened.
    pub fn open() -> io::Result<Self> {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};
        // `NETLINK_ROUTE` is protocol 0, which rustix spells as none.
        let fd = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )?;
        sockopt::set_socket_timeout(&fd, sockopt::Timeout::Recv, Some(Self::WAIT))?;
        sockopt::set_socket_timeout(&fd, sockopt::Timeout::Send, Some(Self::WAIT))?;
        Ok(Self { fd })
    }
}

#[cfg(target_os = "linux")]
impl Kernel for SystemKernel {
    fn ask(&mut self, seq: u32, request: &[u8]) -> io::Result<Vec<Message>> {
        use rustix::net::{RecvFlags, SendFlags, netlink::SocketAddrNetlink};
        let to_kernel = SocketAddrNetlink::new(0, 0);
        let sent = rustix::net::sendto(&self.fd, request, SendFlags::empty(), &to_kernel)?;
        if sent != request.len() {
            return Err(io::Error::other("netlink: the question was cut short"));
        }
        let mut buf = vec![0u8; 64 * 1024];
        let mut out = Vec::new();
        for _ in 0..MAX_DATAGRAMS {
            let (_, len, from) = rustix::net::recvfrom(&self.fd, &mut buf[..], RecvFlags::TRUNC)?;
            if len > buf.len() {
                return Err(io::Error::other("netlink: an answer too long to read"));
            }
            // Only the kernel's own answers (port 0): another program on
            // this computer can send to this socket too.
            let from_kernel = from
                .and_then(|a| SocketAddrNetlink::try_from(a).ok())
                .is_some_and(|a| a.pid() == 0);
            if !from_kernel {
                continue;
            }
            let messages = parse_datagram(&buf[..len], seq)?;
            let done = messages
                .iter()
                .any(|m| matches!(m, Message::Done | Message::Error(_)))
                || (request_is_single(request)
                    && messages.iter().any(|m| matches!(m, Message::Data(..))));
            out.extend(messages);
            if done {
                return Ok(out);
            }
        }
        Err(io::Error::other("netlink: the answer did not end"))
    }
}

/// Whether `request` asks for one answer (not a dump).
#[cfg(target_os = "linux")]
fn request_is_single(request: &[u8]) -> bool {
    request
        .get(6..8)
        .is_some_and(|f| u16::from_ne_bytes([f[0], f[1]]) & NLM_F_DUMP == 0)
}
