//! Per-IP limits before auth (#145 M1).
//!
//! Before a connection authenticates, the relay knows only where it comes
//! from, so one address must not be able to take every slot the relay has
//! (`limits.max_connections`, `limits.max_tls_handshakes`). Two limits key
//! on the client's address ([`crate::server::ip_key`]: IPv4 address, IPv6
//! /64), as [`crate::proxy::client_ip`] resolves it:
//!
//! - **`limits.preauth_per_ip`**: connections not yet authenticated. When
//!   the TCP peer is the client (no proxy in front, or a peer outside the
//!   trusted proxy ranges), the slot is taken at accept, before the TLS
//!   handshake, so stalled handshakes count. Behind a trusted proxy (every
//!   connection then comes from the proxy's address) it is taken at the
//!   WebSocket upgrade, keyed by the address the proxy reports. Either way
//!   it is released when `auth` succeeds, when a memory-backend blob
//!   request's signed URL checks out (a transfer, not a connection waiting
//!   to authenticate), or when the connection closes. On a direct
//!   connection every plain HTTP answer carries `Connection: close`
//!   ([`PreAuth::is_direct`]), so a freed slot cannot be kept open.
//! - **`limits.upgrades_per_ip_per_min`**: a token bucket (burst twice the
//!   rate) that each WebSocket upgrade takes from, and each failed `auth`
//!   takes one more token from.
//!
//! Both are in memory: a restart forgets them (docs/mvp-decisions.md).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::proxy::TrustedRanges;
use crate::server::ip_key;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Counts of connections held per client address, bounded by `max`.
#[derive(Debug)]
pub struct IpSlots {
    max: u32,
    held: Mutex<HashMap<IpAddr, u32>>,
}

impl IpSlots {
    /// At most `max` slots per address.
    #[must_use]
    pub fn new(max: u32) -> Arc<Self> {
        Arc::new(Self {
            max,
            held: Mutex::new(HashMap::new()),
        })
    }

    /// Take a slot for `ip`, or `None` when its address already holds `max`.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        let key = ip_key(ip.to_canonical());
        let mut held = lock(&self.held);
        let n = held.entry(key).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            slots: Arc::clone(self),
            key,
        })
    }

    /// Slots `ip`'s address holds now.
    #[must_use]
    pub fn held(&self, ip: IpAddr) -> u32 {
        lock(&self.held)
            .get(&ip_key(ip.to_canonical()))
            .copied()
            .unwrap_or(0)
    }

    /// Addresses holding at least one slot.
    #[must_use]
    pub fn addresses(&self) -> usize {
        lock(&self.held).len()
    }
}

/// One held slot; dropping it gives it back.
#[derive(Debug)]
pub struct IpSlot {
    slots: Arc<IpSlots>,
    key: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut held = lock(&self.slots.held);
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// A connection's pre-auth slot, shared by the HTTP connection and the
/// WebSocket it may become, and given back at `auth`. Empty when the slot
/// is not taken at accept (behind a trusted proxy).
///
/// `direct` marks a connection whose TCP peer is the client: it stays set
/// after the slot is given back, so every plain HTTP answer on it closes
/// the connection (#145) and a slot freed by one signed blob request cannot
/// be kept open with cheap ones.
#[derive(Debug, Clone, Default)]
pub struct PreAuth {
    slot: Arc<Mutex<Option<IpSlot>>>,
    direct: bool,
}

impl PreAuth {
    /// Holding `slot`, for a WebSocket upgrade behind a trusted proxy.
    #[must_use]
    pub fn held(slot: IpSlot) -> Self {
        Self {
            slot: Arc::new(Mutex::new(Some(slot))),
            direct: false,
        }
    }

    /// Holding `slot`, for a connection whose TCP peer is the client.
    #[must_use]
    pub fn direct(slot: IpSlot) -> Self {
        Self {
            slot: Arc::new(Mutex::new(Some(slot))),
            direct: true,
        }
    }

    /// Whether the TCP peer is the client ([`PreAuth::direct`]).
    #[must_use]
    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// Whether a slot is held.
    #[must_use]
    pub fn is_held(&self) -> bool {
        lock(&self.slot).is_some()
    }

    /// Give the slot back (the connection authenticated).
    pub fn release(&self) {
        drop(lock(&self.slot).take());
    }
}

/// Decides at accept whether the TCP peer is the client, and if so takes
/// its pre-auth slot.
#[derive(Debug)]
pub struct PeerGate {
    slots: Arc<IpSlots>,
    trusted: Option<TrustedRanges>,
    behind_proxy: bool,
}

impl PeerGate {
    /// A gate taking from `slots`. With `behind_proxy` every peer is the
    /// proxy; with `trusted` ranges, peers inside them are.
    #[must_use]
    pub fn new(slots: Arc<IpSlots>, trusted: Option<TrustedRanges>, behind_proxy: bool) -> Self {
        Self {
            slots,
            trusted,
            behind_proxy,
        }
    }

    /// The pre-auth slot for a connection from `peer`: an empty one when
    /// `peer` is a trusted proxy (the slot is taken at the upgrade), `None`
    /// when `peer` is the client and its address holds every slot.
    #[must_use]
    pub fn admit(&self, peer: IpAddr) -> Option<PreAuth> {
        let peer = peer.to_canonical();
        if self.behind_proxy || self.trusted.as_ref().is_some_and(|t| t.contains(peer)) {
            return Some(PreAuth::default());
        }
        self.slots.try_acquire(peer).map(PreAuth::direct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn slots_per_address_and_given_back() {
        let slots = IpSlots::new(2);
        let a1 = slots.try_acquire(ip("203.0.113.1")).unwrap();
        let _a2 = slots.try_acquire(ip("203.0.113.1")).unwrap();
        assert!(slots.try_acquire(ip("203.0.113.1")).is_none(), "third");
        assert!(
            slots.try_acquire(ip("::ffff:203.0.113.1")).is_none(),
            "IPv4-mapped is the same address"
        );
        // Another address is unaffected.
        let _b = slots.try_acquire(ip("203.0.113.2")).unwrap();
        drop(a1);
        assert_eq!(slots.held(ip("203.0.113.1")), 1);
        let _a3 = slots.try_acquire(ip("203.0.113.1")).unwrap();
        // IPv6 counts per /64.
        let _c1 = slots.try_acquire(ip("2001:db8:1:2::1")).unwrap();
        let _c2 = slots.try_acquire(ip("2001:db8:1:2::ffff")).unwrap();
        assert!(slots.try_acquire(ip("2001:db8:1:2:abcd::1")).is_none());
        let _d = slots.try_acquire(ip("2001:db8:1:3::1")).unwrap();
    }

    #[test]
    fn empty_entries_are_forgotten() {
        let slots = IpSlots::new(1);
        let s = slots.try_acquire(ip("198.51.100.7")).unwrap();
        assert_eq!(slots.addresses(), 1);
        drop(s);
        assert_eq!(slots.addresses(), 0);
    }

    #[test]
    fn preauth_release_and_drop() {
        let slots = IpSlots::new(1);
        let pre = PreAuth::held(slots.try_acquire(ip("198.51.100.7")).unwrap());
        let shared = pre.clone();
        assert!(shared.is_held());
        shared.release();
        assert!(!pre.is_held());
        assert_eq!(slots.held(ip("198.51.100.7")), 0);
        let pre = PreAuth::held(slots.try_acquire(ip("198.51.100.7")).unwrap());
        drop(pre);
        assert_eq!(
            slots.held(ip("198.51.100.7")),
            0,
            "dropped with the connection"
        );
    }

    #[test]
    fn gate_exempts_trusted_proxies_only() {
        let slots = IpSlots::new(1);
        let cf = PeerGate::new(Arc::clone(&slots), Some(TrustedRanges::cloudflare()), false);
        // A Cloudflare edge is the proxy: no slot taken at accept.
        let edge = ip("172.69.130.135");
        let e1 = cf.admit(edge).unwrap();
        let e2 = cf.admit(edge).unwrap();
        assert!(!e1.is_held() && !e2.is_held() && !e1.is_direct());
        // A peer outside the ranges is the client.
        let direct = cf.admit(ip("203.0.113.9")).unwrap();
        assert!(direct.is_held() && direct.is_direct());
        direct.release();
        assert!(direct.is_direct(), "still direct after the slot goes back");
        let _held = cf.admit(ip("203.0.113.9")).unwrap();
        assert!(cf.admit(ip("203.0.113.9")).is_none());
        let proxied = PeerGate::new(Arc::clone(&slots), None, true);
        assert!(!proxied.admit(ip("127.0.0.1")).unwrap().is_held());
        let plain = PeerGate::new(slots, None, false);
        let _l = plain.admit(ip("127.0.0.1")).unwrap();
        assert!(plain.admit(ip("127.0.0.1")).is_none());
    }
}
