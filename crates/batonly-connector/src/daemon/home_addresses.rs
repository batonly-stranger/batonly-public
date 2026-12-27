//! The home's own public addresses, as the connector learns them from its
//! relay (C74, #1622), for the lookup tool's check
//! ([`crate::lookup::home`]). In memory only; never written, never logged.
//!
//! Learned two ways:
//! - `GET /v1/whoami` over IPv4 ([`batonly_relay_client::whoami`]): the
//!   home's public IPv4 address, kept with the network it was learned on
//!   ([`home::Network`]). Asked when the relay connection comes up, every
//!   [`REFRESH_EVERY`], when the network changes (looked at every
//!   [`LOOK_EVERY`]), and when the tool found it stale
//!   ([`HomeAddresses::view_on`] asks for a refresh); only while the relay
//!   connection is up, and never more often than every [`MIN_GAP`] (the
//!   gap doubles after a question that taught nothing, up to
//!   [`REFRESH_EVERY`], so an older relay's 404 is asked rarely).
//! - `seen_from` in the relay's `auth` `ok`: the address the relay
//!   connection came from. The connection may be IPv4 or IPv6 (the
//!   connector dials whatever the relay's name resolves to): an IPv6 one is
//!   kept as the IPv6 home address, an IPv4 one among the recent addresses.
//!
//! Only a believable address is kept ([`home::believable`], B3), and only
//! when the network did not change while it was asked. Every address
//! learned in the last [`home::KEEP_FOR`] is kept and refused (SF3).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::Notify;

use crate::lookup::home::{self, HomeSource, HomeView, Learned, Network};
use crate::lookup::net::NetView;

/// How often the IPv4 home address is asked again while nothing changes.
pub const REFRESH_EVERY: Duration = Duration::from_mins(10);

/// How often the network is looked at for a change (only the computer is
/// asked: the routing table and the interfaces).
pub const LOOK_EVERY: Duration = Duration::from_secs(30);

/// The least time between two questions to the relay.
pub const MIN_GAP: Duration = Duration::from_secs(30);

/// How long the relay is given to answer.
pub const ASK_WITHIN: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
struct Inner {
    v4: Option<(Ipv4Addr, Instant, Network)>,
    v6: Option<Ipv6Addr>,
    recent: Vec<(IpAddr, Instant)>,
}

impl Inner {
    fn keep(&mut self, ip: IpAddr, now: Instant) {
        self.recent.retain(|(a, _)| *a != ip);
        self.recent.push((ip, now));
    }

    fn forget_old(&mut self, now: Instant) {
        self.recent
            .retain(|(_, at)| now.saturating_duration_since(*at) <= home::KEEP_FOR);
    }
}

/// The addresses, shared by the refresh task, the relay loop and the
/// control socket.
#[derive(Debug, Default)]
pub struct HomeAddresses {
    inner: Mutex<Inner>,
    refresh: Notify,
}

impl HomeAddresses {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The IPv4 home address `addr`, learned on `network` with the
    /// computer's `own` networks. Whether it was kept (B3).
    pub fn learned_v4(&self, addr: Ipv4Addr, network: Network, own: &[(IpAddr, u8)]) -> bool {
        self.learned_v4_at(addr, network, own, Instant::now())
    }

    fn learned_v4_at(
        &self,
        addr: Ipv4Addr,
        network: Network,
        own: &[(IpAddr, u8)],
        now: Instant,
    ) -> bool {
        if !home::believable(IpAddr::V4(addr), own) {
            return false;
        }
        let mut g = self.lock();
        g.v4 = Some((addr, now, network));
        g.keep(IpAddr::V4(addr), now);
        true
    }

    /// `seen_from` from the relay's `auth` `ok`. Whether it was kept.
    pub fn seen_from(&self, seen: &str, own: &[(IpAddr, u8)]) -> bool {
        let Ok(ip) = seen.parse::<IpAddr>() else {
            return false;
        };
        let ip = crate::lookup::address::wire_address(ip);
        if !home::believable(ip, own) {
            return false;
        }
        let now = Instant::now();
        let mut g = self.lock();
        if let IpAddr::V6(a) = ip {
            g.v6 = Some(a);
        }
        g.keep(ip, now);
        true
    }

    /// What is held now ([`home::OP`]'s answer). When it does not let pages
    /// be opened on `current` (no IPv4 home address, too old, or of another
    /// network), the refresh task is asked to learn it again.
    pub fn view_on(&self, current: Option<&Network>) -> HomeView {
        let v = self.view_at(Instant::now());
        if !home::known_here(&v, current) {
            self.refresh.notify_one();
        }
        v
    }

    fn view_at(&self, now: Instant) -> HomeView {
        let mut g = self.lock();
        g.forget_old(now);
        HomeView {
            v4: g.v4.as_ref().map(|(address, at, network)| Learned {
                address: *address,
                age_s: now.saturating_duration_since(*at).as_secs(),
                network: network.clone(),
            }),
            v6: g.v6,
            recent: g.recent.iter().map(|(a, _)| *a).collect(),
        }
    }

    /// Ask the refresh task to learn the address again soon.
    pub fn refresh_soon(&self) {
        self.refresh.notify_one();
    }

    /// The control op's answer: what is held, with the network read now
    /// (`net`), asking for a refresh when needed. `None` when the network
    /// could not be read: the op refuses, so the tool refuses.
    pub async fn view_now(&self, net: &dyn NetView) -> Option<HomeView> {
        let current = home::current_network(net).await.ok()?;
        Some(self.view_on(current.as_ref()))
    }

    /// Keep the IPv4 home address fresh while the daemon runs: `relay`
    /// gives the relay's WebSocket URL when one is in use, `connected`
    /// changes when the relay connection comes up or goes, and `tls` is
    /// the relay connection's TLS settings. Ends when `stop` is set.
    pub async fn keep_fresh(
        self: Arc<Self>,
        net: Arc<dyn NetView>,
        relay: impl Fn() -> Option<String> + Send,
        tls: Option<Arc<rustls::ClientConfig>>,
        mut connected: tokio::sync::watch::Receiver<bool>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut last_network: Option<Option<Network>> = None;
        let mut last_ask: Option<Instant> = None;
        // A question is owed: the network changed, the relay connection
        // came up, a view found the address stale, or the last one failed.
        let mut owed = true;
        // The wait after a question before the next: [`MIN_GAP`], doubled
        // after each one that taught nothing (an older relay's 404), up to
        // [`REFRESH_EVERY`].
        let mut gap = MIN_GAP;
        loop {
            tokio::select! {
                () = tokio::time::sleep(LOOK_EVERY) => {}
                () = self.refresh.notified() => owed = true,
                r = connected.changed() => {
                    if r.is_err() {
                        return;
                    }
                    owed |= *connected.borrow();
                }
                r = stop.changed() => {
                    if r.is_err() {
                        return;
                    }
                }
            }
            if *stop.borrow() {
                return;
            }
            let Ok(current) = home::current_network(net.as_ref()).await else {
                continue;
            };
            if last_network.as_ref() != Some(&current) {
                owed = true;
                last_network = Some(current.clone());
            }
            if last_ask.is_none_or(|t| t.elapsed() >= REFRESH_EVERY) {
                owed = true;
            }
            let too_soon = last_ask.is_some_and(|t| t.elapsed() < gap);
            // Only over a live relay connection: its URL is the one in use.
            if !owed || too_soon || !*connected.borrow() {
                continue;
            }
            let (Some(network), Some(url)) = (current, relay()) else {
                continue;
            };
            last_ask = Some(Instant::now());
            let Ok(addr) =
                batonly_relay_client::whoami::whoami(&url, tls.clone(), ASK_WITHIN).await
            else {
                gap = (gap * 2).min(REFRESH_EVERY);
                continue;
            };
            // Kept only when the network is still the one asked from.
            let (Ok(Some(after)), Ok(own)) = (
                home::current_network(net.as_ref()).await,
                net.own_networks().await,
            ) else {
                continue;
            };
            if after == network && self.learned_v4(addr, network, &own) {
                owed = false;
                gap = MIN_GAP;
            } else {
                gap = (gap * 2).min(REFRESH_EVERY);
            }
        }
    }
}

#[async_trait]
impl HomeSource for HomeAddresses {
    async fn view(&self) -> std::io::Result<HomeView> {
        self.view_now(&crate::lookup::net::SystemNet)
            .await
            .ok_or_else(|| std::io::Error::other("the network could not be read"))
    }
}

#[cfg(test)]
mod tests;
