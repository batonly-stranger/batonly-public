//! The home's own public addresses (C74, #1622): a page at one of them is
//! the home router's outside address, and opening it from inside the home
//! reaches the router (hairpin), so the tool refuses it
//! ([`Refusal::RouterOutside`]) even when the router does not say it on
//! NAT-PMP or `UPnP` ([`super::router`]).
//!
//! The connector learns the home's public IPv4 address from its relay
//! (`GET /v1/whoami` over IPv4, and `seen_from` in `auth`'s `ok`; relay.md
//! § Who is asking) and keeps it in memory with the network it was learned
//! on ([`Network`]). The tool asks the connector for it on every page
//! ([`OP`], within [`ASK_WITHIN`]). The check is added after the range
//! list, the computer's own networks and the route rule
//! ([`super::fetch::checked_addresses`]); it can only refuse more:
//!
//! - **Known, fresh and of this network (Randy, B1).** While the computer
//!   has an IPv4 default route, a page is opened only when the connector
//!   holds an IPv4 home address learned at most [`FRESH_FOR`] ago on the
//!   network the computer is on now (the same IPv4 default router and the
//!   same own IPv4 addresses). Otherwise every page is refused
//!   ([`Refusal::CannotCheck`]) and the connector is asked to learn it
//!   again; a connector that cannot be asked refuses too.
//! - **The addresses.** An answer that is, or carries inside IPv6 (NAT64,
//!   mapped), an IPv4 home address, the one held now or any held in the
//!   last 24 hours, is refused; so is an IPv6 answer in the same /56 as any
//!   of the computer's own global IPv6 addresses, the IPv6 address the
//!   relay saw, or one held in the last 24 hours (Randy, B2): a home's
//!   prefix is commonly a /56, and its router's own IPv6 address sits in
//!   it.
//! - **Only a believable address is learned (B3).** An address in a range
//!   that is never public or on one of the computer's own networks is not
//!   kept: a relay behind a misconfigured proxy, or one on this network,
//!   cannot make the check pass ([`believable`]).
//!
//! On a network with IPv6 only (no IPv4 default route), nothing IPv4 is
//! required: the IPv6 rule still applies (SF7).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::Refusal;
use super::address::{embedded_v4, never_public, wire_address};
use super::net::{self, NetView};

/// The control op the tool asks.
pub const OP: &str = "lookup.home_addresses";

/// How old the IPv4 home address may be for a page to be opened (B1).
pub const FRESH_FOR: Duration = Duration::from_mins(30);

/// How long the tool waits for the connector's answer (SF2).
pub const ASK_WITHIN: Duration = Duration::from_secs(3);

/// How long an address once learned is still refused (SF3).
pub const KEEP_FOR: Duration = Duration::from_hours(24);

/// The IPv6 prefix length refused around each home IPv6 address (B2).
pub const V6_PREFIX: u8 = 56;

/// The IPv4 network the computer is on: its IPv4 default router and its
/// own IPv4 addresses. Another network (another Wi-Fi, a cable, a hotspot)
/// has another of either, so an address learned there does not count here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// The IPv4 default route's next hop, when it has one.
    pub gateway: Option<Ipv4Addr>,
    /// The computer's own IPv4 addresses (not loopback, not link-local),
    /// sorted.
    pub own: Vec<Ipv4Addr>,
}

/// The network the computer is on now, or `None` when it has no IPv4
/// default route (a network with IPv6 only, or offline, or IPv4 through a
/// tunnel, which the route rule refuses anyway).
///
/// # Errors
///
/// The routing table or the interfaces could not be read.
pub async fn current_network(net: &dyn NetView) -> io::Result<Option<Network>> {
    let route = match net.route(super::paused::PROBES[0]).await {
        Ok(r) if r.via_default => r,
        Ok(_) => return Ok(None),
        Err(e) if net::is_no_route(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut own: Vec<Ipv4Addr> = net
        .own_networks()
        .await?
        .into_iter()
        .filter_map(|(ip, _)| match ip {
            IpAddr::V4(a) if !a.is_loopback() && !a.is_link_local() => Some(a),
            _ => None,
        })
        .collect();
    own.sort_unstable();
    own.dedup();
    let gateway = match route.gateway {
        Some(IpAddr::V4(g)) => Some(g),
        _ => None,
    };
    Ok(Some(Network { gateway, own }))
}

/// The IPv4 home address the connector holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Learned {
    /// The address.
    pub address: Ipv4Addr,
    /// How long ago it was learned, seconds.
    pub age_s: u64,
    /// The network it was learned on.
    pub network: Network,
}

/// What the connector holds ([`OP`]'s answer).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeView {
    /// The IPv4 home address, if one is held.
    #[serde(default)]
    pub v4: Option<Learned>,
    /// The IPv6 address the relay saw the connector come from, if any.
    #[serde(default)]
    pub v6: Option<Ipv6Addr>,
    /// Every address learned in the last [`KEEP_FOR`], refused too.
    #[serde(default)]
    pub recent: Vec<IpAddr>,
}

/// Where the tool gets the connector's [`HomeView`].
#[async_trait]
pub trait HomeSource: Send + Sync {
    /// What the connector holds now.
    ///
    /// # Errors
    ///
    /// The connector could not be asked, or refused.
    async fn view(&self) -> io::Result<HomeView>;
}

/// No connector to ask: every page refuses while the computer has an IPv4
/// default route ([`crate::lookup::fetch::Deps::system`] until the tool is
/// given its connector).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHome;

#[async_trait]
impl HomeSource for NoHome {
    async fn view(&self) -> io::Result<HomeView> {
        Err(io::Error::other("no connector to ask"))
    }
}

/// Whether `ip` can be a home's public address (B3): not in a range that
/// is never public, not on one of the computer's own networks.
#[must_use]
pub fn believable(ip: IpAddr, own: &[(IpAddr, u8)]) -> bool {
    let w = wire_address(ip);
    !never_public(w) && !net::on_own_network(w, own)
}

/// The IPv4 address `ip` stands for: itself, or the one it carries inside
/// IPv6 (SF8, compared the same way on both sides).
fn v4_of(ip: IpAddr) -> Option<Ipv4Addr> {
    match wire_address(ip) {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(b) => embedded_v4(b),
    }
}

/// A plain IPv6 address (`ip` carries no IPv4 address).
fn v6_of(ip: IpAddr) -> Option<Ipv6Addr> {
    match wire_address(ip) {
        IpAddr::V6(b) if embedded_v4(b).is_none() => Some(b),
        _ => None,
    }
}

/// Whether `a` and `b` share their first [`V6_PREFIX`] bits.
fn same_prefix(a: Ipv6Addr, b: Ipv6Addr) -> bool {
    let mask = u128::MAX << (128 - u32::from(V6_PREFIX));
    u128::from(a) & mask == u128::from(b) & mask
}

/// Whether `view` lets pages be opened on `current` at all (B1): with an
/// IPv4 default route, an IPv4 home address at most [`FRESH_FOR`] old,
/// learned on this network.
#[must_use]
pub fn known_here(view: &HomeView, current: Option<&Network>) -> bool {
    let Some(cur) = current else {
        return true;
    };
    view.v4
        .as_ref()
        .is_some_and(|l| l.age_s <= FRESH_FOR.as_secs() && &l.network == cur)
}

/// The check for the addresses a page may be reached at (`addrs`, every
/// one already through the range list, the own networks and the route
/// rule), with the connector's `view`, the network the computer is on now
/// and its own networks.
///
/// # Errors
///
/// [`Refusal::CannotCheck`] when the home address is not known here
/// ([`known_here`]); [`Refusal::RouterOutside`] when an answer is a home
/// address.
pub fn check(
    addrs: &[IpAddr],
    view: &HomeView,
    current: Option<&Network>,
    own: &[(IpAddr, u8)],
) -> Result<(), Refusal> {
    if !known_here(view, current) {
        return Err(Refusal::CannotCheck);
    }
    let homes_v4: Vec<Ipv4Addr> = view
        .v4
        .iter()
        .map(|l| l.address)
        .chain(view.recent.iter().filter_map(|ip| v4_of(*ip)))
        .collect();
    let homes_v6: Vec<Ipv6Addr> = own
        .iter()
        .filter(|(ip, _)| !never_public(*ip))
        .filter_map(|(ip, _)| v6_of(*ip))
        .chain(view.v6.and_then(|a| v6_of(IpAddr::V6(a))))
        .chain(view.recent.iter().filter_map(|ip| v6_of(*ip)))
        .collect();
    for ip in addrs {
        if v4_of(*ip).is_some_and(|a| homes_v4.contains(&a)) {
            return Err(Refusal::RouterOutside);
        }
        if v6_of(*ip).is_some_and(|b| homes_v6.iter().any(|h| same_prefix(*h, b))) {
            return Err(Refusal::RouterOutside);
        }
    }
    Ok(())
}

/// The whole check for one hop, as the tool makes it: the network now,
/// the computer's networks, and the connector's view within
/// [`ASK_WITHIN`]. Anything that cannot be read refuses.
///
/// # Errors
///
/// As [`check`], and [`Refusal::CannotCheck`] when something could not be
/// read or the connector did not answer in time.
pub async fn check_now(
    net: &dyn NetView,
    home: &dyn HomeSource,
    addrs: &[IpAddr],
) -> Result<(), Refusal> {
    let own = net.own_networks().await.map_err(|_| Refusal::CannotCheck)?;
    let current = current_network(net)
        .await
        .map_err(|_| Refusal::CannotCheck)?;
    let Ok(Ok(view)) = tokio::time::timeout(ASK_WITHIN, home.view()).await else {
        return Err(Refusal::CannotCheck);
    };
    check(addrs, &view, current.as_ref(), &own)
}

/// Whether the home address is known on the network the computer is on
/// now, for the pause (SF1): `false` when anything cannot be read.
pub async fn known_now(net: &dyn NetView, home: &dyn HomeSource) -> bool {
    let current = match current_network(net).await {
        Ok(Some(c)) => c,
        // No IPv4 default route: nothing IPv4 is needed.
        Ok(None) => return true,
        Err(_) => return false,
    };
    match tokio::time::timeout(ASK_WITHIN, home.view()).await {
        Ok(Ok(v)) => known_here(&v, Some(&current)),
        _ => false,
    }
}
