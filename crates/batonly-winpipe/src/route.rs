//! The route Windows would take to an address (`GetBestRoute2`), for the
//! connector's lookup tool (C26, phase2d-note-part2.md § 7.1 step 3: an
//! address the system would not reach through its default route is
//! refused). It has no safe binding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET,
};

/// The best route to an address, as Windows chose it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BestRoute {
    /// The length of the route's destination prefix: 0 is the default
    /// route.
    pub prefix_len: u8,
    /// The route's next hop, when it has one (an on-link route has none).
    pub next_hop: Option<IpAddr>,
}

/// The route Windows would take to `ip` now.
///
/// # Errors
///
/// Windows's error: no route, or the table could not be read.
pub fn best_route(ip: IpAddr) -> std::io::Result<BestRoute> {
    let mut dest = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(a) => {
            dest.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(a.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
        }
        IpAddr::V6(a) => {
            dest.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: a.octets() },
                },
                Anonymous: windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6_0::default(),
            };
        }
    }
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: no interface LUID and no source address are given (null
    // pointers, which the call takes as "any"). `dest` is a fully
    // initialised `SOCKADDR_INET` on this stack frame that Windows only
    // reads; `row` and `source` are live, zeroed structures of the exact
    // types the call writes, on this frame, read only after it returns.
    #[allow(unsafe_code)]
    let rc = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &raw const dest,
            0,
            &raw mut row,
            &raw mut source,
        )
    };
    if rc != 0 {
        #[allow(clippy::cast_possible_wrap)]
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    // SAFETY: every member of `SOCKADDR_INET` starts with the address
    // family, so `si_family` is valid whichever member Windows wrote (and
    // zero if it wrote none: the structure was zeroed).
    #[allow(unsafe_code)]
    let family = unsafe { row.NextHop.si_family };
    let next_hop = match family {
        AF_INET => {
            // SAFETY: the family says Windows wrote the `Ipv4` member, and
            // `S_addr` covers all four bytes of the address.
            #[allow(unsafe_code)]
            let raw = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        }
        AF_INET6 => {
            // SAFETY: the family says Windows wrote the `Ipv6` member, and
            // `Byte` covers all sixteen bytes of the address.
            #[allow(unsafe_code)]
            let raw = unsafe { row.NextHop.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(raw)))
        }
        _ => None,
    }
    .filter(|a| !a.is_unspecified());
    Ok(BestRoute {
        prefix_len: row.DestinationPrefix.PrefixLength,
        next_hop,
    })
}
