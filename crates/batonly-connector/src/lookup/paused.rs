//! Whether lookups are paused for the whole computer (C27, #1428), and
//! why: the state a screen shows, in Dee's words, under the owner's switch
//! and on the friend's card. A refusal of one address is never this: the
//! agent gets its plain answer and carries on, and nobody is shown
//! anything. Paused means the tool can check no public address at all.
//!
//! Worked out by asking the system's routing table the route to two fixed
//! public addresses ([`PROBES`], one per family): a question to the
//! computer itself, so nothing is sent on the network. When either family
//! reaches the internet through its default route, lookups are not
//! paused. Otherwise:
//! - a route that covers the public address but is not the default route
//!   (a full-tunnel VPN's two halves of the internet, an exit node, a
//!   static route added by hand): [`Paused::Vpn`];
//! - no route at all in either family, as the system itself says it
//!   ([`super::net::NoRoute`]): [`Paused::Offline`];
//! - anything else: a routing table that cannot be read (on Linux an
//!   ambiguous table, a default route over a tunnel or modem link, a kernel
//!   older than 4.13), the Mac's `route` command failing, or the
//!   computer's own networks that cannot be read: [`Paused::CannotCheck`].
//!
//! A route an administrator added by hand over the whole internet reads as
//! a tunnel: nothing here tells the two apart, so the VPN line stands for
//! it (Dee, 15 Dec).
//!
//! Read fresh each time, so a pause ends by itself when the network
//! changes, with nothing restarted.
//!
//! The tool and the owner's screen also count a home address not known on
//! this network as [`Paused::CannotCheck`] ([`paused_at_home`], C74): every
//! page is refused then, until the connector learns it again.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::net::{self, NetView};

// Dee's words for each code are in the app (`lookupWords.ts`), never here.

/// The public addresses whose routes are asked, one per family. Only the
/// routing table is asked; nothing is sent to them.
pub const PROBES: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
];

/// Why lookups are paused for the whole computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paused {
    /// A VPN (or another tunnel) carries all of the computer's traffic.
    Vpn,
    /// The computer has no route to the internet.
    Offline,
    /// Where web pages lead cannot be checked on this network.
    CannotCheck,
}

impl Paused {
    /// The code a screen gets (ui-contract.md, "Lookups paused").
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Vpn => "vpn",
            Self::Offline => "offline",
            Self::CannotCheck => "cannot_check",
        }
    }

    /// The pause of `code`, as [`Self::code`] writes it.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        [Self::Vpn, Self::Offline, Self::CannotCheck]
            .into_iter()
            .find(|p| p.code() == code)
    }
}

/// Whether lookups are paused for the whole computer now, and why.
pub async fn paused(net: &dyn NetView) -> Option<Paused> {
    if net.own_networks().await.is_err() {
        return Some(Paused::CannotCheck);
    }
    let (mut tunnel, mut unreadable) = (false, false);
    for probe in PROBES {
        match net.route(probe).await {
            Ok(r) if r.via_default => return None,
            Ok(_) => tunnel = true,
            Err(e) if net::is_no_route(&e) => {}
            Err(_) => unreadable = true,
        }
    }
    Some(if tunnel {
        Paused::Vpn
    } else if unreadable {
        Paused::CannotCheck
    } else {
        Paused::Offline
    })
}

/// [`paused`], and also [`Paused::CannotCheck`] while the home's public
/// IPv4 address is not known on the network the computer is on now (C74,
/// SF1, [`super::home::known_now`]): every page is refused until the
/// connector learns it.
pub async fn paused_at_home(
    net: &dyn NetView,
    home: &dyn super::home::HomeSource,
) -> Option<Paused> {
    if let Some(p) = paused(net).await {
        return Some(p);
    }
    (!super::home::known_now(net, home).await).then_some(Paused::CannotCheck)
}
