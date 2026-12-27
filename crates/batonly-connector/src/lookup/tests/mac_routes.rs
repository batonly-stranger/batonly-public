//! The Mac's `route -n get` answers that need more than one question: a
//! host route the Mac cloned for an address it talked to recently.

use std::net::IpAddr;

use super::super::net::{self, Route};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A host route the Mac cloned for an address it talked to recently names
/// the address itself (`destination: 162.159.142.41`, `WASCLONED`), as this
/// Mac answered on 15 Dec 2026: read as the default route only when the
/// family's default route leaves by the same next hop and interface.
#[test]
fn a_cloned_host_route_counts_as_the_default_route_it_leaves_by() {
    let cloned = "   route to: 162.159.142.41\ndestination: 162.159.142.41\n    gateway: 192.168.100.1\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>\n recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n       0         0         0         0         0         0      1500         0 \n";
    let default = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.100.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
    assert!(net::is_cloned_host_route(cloned));
    assert!(!net::is_cloned_host_route(default));
    // Read alone it is not the default route (the bug): with the default
    // route's answer it is.
    assert_eq!(
        net::parse_route_get(cloned).map(|r| r.via_default),
        Some(false)
    );
    assert_eq!(
        net::read_route_get(cloned, Some(default)),
        Some(Route {
            via_default: true,
            gateway: Some(ip("192.168.100.1")),
            other_routers: Vec::new()
        })
    );
    // The same for IPv6, with the zone dropped from both next hops.
    let cloned6 = "   route to: 2606:4700::6810:84e5\ndestination: 2606:4700::6810:84e5\n    gateway: fe80::1%en0\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>\n";
    let default6 = "   route to: default\ndestination: default\n       mask: default\n    gateway: fe80::1%en0\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
    assert_eq!(
        net::read_route_get(cloned6, Some(default6)).map(|r| r.via_default),
        Some(true)
    );

    // Fail closed: cloned from a route that is not the default route.
    for (why, answer, default) in [
        // Another interface: a VPN's tunnel.
        (
            "a tunnel",
            cloned.replace("interface: en0", "interface: utun4"),
            default.to_owned(),
        ),
        // Another next hop on the same interface: a router of another
        // network (the home's other subnet, a VPN on Ethernet).
        (
            "another next hop",
            cloned.replace("gateway: 192.168.100.1", "gateway: 192.168.100.7"),
            default.to_owned(),
        ),
        // The default route's answer is itself not the default route.
        (
            "a half-internet default",
            cloned.to_owned(),
            default.replace("mask: default", "mask: 128.0.0.0"),
        ),
        // No interface named in the answer.
        (
            "no interface",
            cloned.replace("  interface: en0\n", ""),
            default.to_owned(),
        ),
    ] {
        assert_eq!(
            net::read_route_get(&answer, Some(&default)).map(|r| r.via_default),
            Some(false),
            "{why}"
        );
    }
    // The default route's answer missing or unreadable: not the default.
    assert_eq!(
        net::read_route_get(cloned, None).map(|r| r.via_default),
        Some(false)
    );
    assert_eq!(
        net::read_route_get(
            cloned,
            Some("route: writing to routing socket: not in table")
        )
        .map(|r| r.via_default),
        Some(false)
    );
    // A really private route (on-link, or a VPN's network) is still not the
    // default route, whatever the default route's answer.
    let on_link = "   route to: 192.168.100.50\ndestination: 192.168.100.0\n       mask: 255.255.255.0\n  interface: en0\n      flags: <UP,DONE,CLONING>\n";
    let vpn = "   route to: 45.12.3.4\ndestination: 45.12.0.0\n       mask: 255.255.0.0\n    gateway: 10.8.0.1\n  interface: utun4\n";
    for private in [on_link, vpn] {
        assert_eq!(
            net::read_route_get(private, Some(default)).map(|r| r.via_default),
            Some(false),
            "{private}"
        );
    }
    // A cloned host route to an on-link neighbour (no next hop) is never
    // the default route.
    let neighbour = "   route to: 192.168.100.50\ndestination: 192.168.100.50\n    gateway: 0:11:22:33:44:55\n  interface: en0\n      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>\n";
    assert_eq!(
        net::read_route_get(neighbour, Some(default)).map(|r| r.via_default),
        Some(false)
    );
}
