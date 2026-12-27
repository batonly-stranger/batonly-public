//! The client's IP address when the relay sits behind a proxy (#38).
//!
//! Per-IP limits and the connection log use the client's address. Behind
//! Cloudflare the TCP peer is a Cloudflare edge server, and the client's
//! address is in the `CF-Connecting-IP` header. Anyone can send that
//! header, so the relay believes it only when the TCP peer is inside the
//! trusted ranges: Cloudflare's published list, embedded in the binary, or
//! a file that replaces it (`proxy.ranges_file`). A request from any other
//! peer, or with a missing or malformed header, counts as coming from the
//! peer itself.

use std::net::IpAddr;
use std::path::Path;

use axum::http::HeaderMap;

use crate::config::{ProxyConfig, TrustedProxy};

/// Cloudflare's IPv4 and IPv6 ranges, one CIDR per line
/// (<https://www.cloudflare.com/ips/>). Update it when Cloudflare does, or
/// set `proxy.ranges_file`.
pub const CLOUDFLARE_RANGES: &str = include_str!("cloudflare-ips.txt");

/// The header Cloudflare sets to the client's address.
pub const CF_CONNECTING_IP: &str = "cf-connecting-ip";

/// An IP network: an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parse `addr/prefix`, or a bare address (a single host). Host bits
    /// below the prefix are ignored. An IPv4-mapped IPv6 range of prefix 96
    /// or longer (`::ffff:10.0.0.0/104`) becomes the IPv4 range it maps
    /// (`10.0.0.0/8`), since addresses are compared in canonical form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net: IpAddr = addr.parse().ok()?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
            Some(_) => return None,
            None => max,
        };
        if prefix > max {
            return None;
        }
        if let IpAddr::V6(v6) = net
            && let Some(v4) = v6.to_ipv4_mapped()
            && prefix >= 96
        {
            return Some(Self {
                net: IpAddr::V4(v4),
                prefix: prefix - 96,
            });
        }
        Some(Self { net, prefix })
    }

    /// Whether `ip` is inside this network. An IPv4-mapped IPv6 address
    /// counts as the IPv4 address.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// The proxy ranges whose `CF-Connecting-IP` the relay believes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRanges(Vec<Cidr>);

impl TrustedRanges {
    /// Parse a list: one CIDR per line; blank lines and `#` comments are
    /// skipped.
    ///
    /// # Errors
    ///
    /// A line is not a CIDR, or the list is empty.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut out = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let cidr = Cidr::parse(line)
                .ok_or_else(|| format!("line {}: not an IP range: {line:?}", n + 1))?;
            out.push(cidr);
        }
        if out.is_empty() {
            return Err("no IP ranges".to_owned());
        }
        Ok(Self(out))
    }

    /// Cloudflare's ranges, as embedded in this binary.
    ///
    /// # Panics
    ///
    /// Never: the embedded list is checked by a test.
    #[must_use]
    pub fn cloudflare() -> Self {
        Self::parse(CLOUDFLARE_RANGES).expect("embedded Cloudflare ranges parse")
    }

    /// The trusted ranges `config` names: `None` when no proxy is trusted.
    ///
    /// # Errors
    ///
    /// The ranges file cannot be read or does not parse.
    pub fn load(config: &ProxyConfig) -> std::io::Result<Option<Self>> {
        match config.trusted {
            TrustedProxy::None => Ok(None),
            TrustedProxy::Cloudflare => match &config.ranges_file {
                None => Ok(Some(Self::cloudflare())),
                Some(p) => Self::from_file(p).map(Some),
            },
        }
    }

    fn from_file(path: &Path) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("proxy.ranges_file {}: {e}", path.display()),
            )
        })?;
        Self::parse(&text).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("proxy.ranges_file {}: {e}", path.display()),
            )
        })
    }

    /// Whether `ip` is inside one of the ranges.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }

    /// How many ranges there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none (never, once parsed).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The address of the client behind `peer`, the TCP peer.
///
/// - With `trusted` ranges: `CF-Connecting-IP` when `peer` is inside them
///   and the request carries exactly one header that is a valid IP address;
///   otherwise `peer`. `X-Forwarded-For` is never read in this mode.
/// - With `behind_proxy` (a TLS-terminating reverse proxy in front of plain
///   `ws://`): the last `X-Forwarded-For` entry, the one that proxy added,
///   and only that one: earlier entries are whatever the client sent.
///   `None` when that entry is not an IP address (a proxy that appends
///   `unknown` or `address:port`): the request is then refused, since no
///   entry before it can be believed. Without the header, `peer` (a
///   request made on the relay's own host, not through the proxy).
/// - Otherwise `peer`.
///
/// IPv4-mapped IPv6 addresses are returned as IPv4.
#[must_use]
pub fn client_ip(
    trusted: Option<&TrustedRanges>,
    behind_proxy: bool,
    peer: IpAddr,
    headers: &HeaderMap,
) -> Option<IpAddr> {
    let peer = peer.to_canonical();
    if let Some(t) = trusted {
        if !t.contains(peer) {
            return Some(peer);
        }
        let mut values = headers.get_all(CF_CONNECTING_IP).iter();
        return Some(match (values.next(), values.next()) {
            (Some(v), None) => v
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .map_or(peer, |ip| ip.to_canonical()),
            _ => peer,
        });
    }
    if behind_proxy && let Some(last) = headers.get_all("x-forwarded-for").iter().next_back() {
        return last
            .to_str()
            .ok()
            .and_then(|v| v.rsplit(',').next())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
    }
    Some(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cf_header(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CF_CONNECTING_IP, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn embedded_cloudflare_list_parses() {
        let cf = TrustedRanges::cloudflare();
        assert_eq!(cf.len(), 22, "15 IPv4 and 7 IPv6 ranges");
        // The edge address seen reaching the staging VM in #38.
        assert!(cf.contains(ip("172.69.130.135")));
        assert!(cf.contains(ip("2606:4700:130:436c:6f75:6466:6c61:7265")));
        assert!(cf.contains(ip("::ffff:104.16.0.1")), "IPv4-mapped");
        for outside in ["203.0.113.9", "8.8.8.8", "127.0.0.1", "2001:db8::1", "::1"] {
            assert!(!cf.contains(ip(outside)), "{outside}");
        }
    }

    #[test]
    fn cidr_parsing_and_edges() {
        let c = Cidr::parse("198.41.128.0/17").unwrap();
        assert!(c.contains(ip("198.41.128.0")));
        assert!(c.contains(ip("198.41.255.255")));
        assert!(!c.contains(ip("198.42.0.0")));
        assert!(!c.contains(ip("198.41.127.255")));
        let c = Cidr::parse("2a06:98c0::/29").unwrap();
        assert!(c.contains(ip("2a06:98c7:ffff::1")));
        assert!(!c.contains(ip("2a06:98c8::1")));
        assert!(!c.contains(ip("198.41.128.1")), "family mismatch");
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("9.9.9.9")));
        assert!(Cidr::parse("::/0").unwrap().contains(ip("2001:db8::1")));
        assert!(Cidr::parse("10.0.0.1").unwrap().contains(ip("10.0.0.1")));
        // A v4-mapped range is the IPv4 range it maps.
        let m = Cidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(m, Cidr::parse("10.0.0.0/8").unwrap());
        assert!(m.contains(ip("10.1.2.3")));
        assert!(m.contains(ip("::ffff:10.1.2.3")));
        assert!(!m.contains(ip("11.0.0.1")));
        assert!(!Cidr::parse("10.0.0.1").unwrap().contains(ip("10.0.0.2")));
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "x/8",
            "",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
        assert!(TrustedRanges::parse("# only a comment\n\n").is_err());
        let err = TrustedRanges::parse("10.0.0.0/8\nnope\n").unwrap_err();
        assert!(err.contains("line 2"), "{err}");
        let t = TrustedRanges::parse("10.0.0.0/8 # lan\n  fd00::/8\n").unwrap();
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn spoofed_header_from_a_non_cloudflare_peer_is_ignored() {
        let cf = TrustedRanges::cloudflare();
        let peer = ip("203.0.113.9");
        assert_eq!(
            client_ip(Some(&cf), false, peer, &cf_header("198.51.100.1")),
            Some(peer)
        );
        // X-Forwarded-For is not read in Cloudflare mode either.
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
        assert_eq!(client_ip(Some(&cf), false, peer, &h), Some(peer));
        let edge = ip("172.69.130.135");
        assert_eq!(client_ip(Some(&cf), false, edge, &h), Some(edge));
    }

    #[test]
    fn header_from_a_cloudflare_peer_is_honoured() {
        let cf = TrustedRanges::cloudflare();
        let edge = ip("172.69.130.135");
        assert_eq!(
            client_ip(Some(&cf), false, edge, &cf_header("198.51.100.1")),
            Some(ip("198.51.100.1"))
        );
        assert_eq!(
            client_ip(Some(&cf), false, edge, &cf_header(" 2001:db8::7 ")),
            Some(ip("2001:db8::7"))
        );
        // An IPv6 edge address, and a v4-mapped peer from a dual-stack socket.
        let edge6 = ip("2400:cb00:2049::1");
        assert_eq!(
            client_ip(Some(&cf), false, edge6, &cf_header("198.51.100.2")),
            Some(ip("198.51.100.2"))
        );
        assert_eq!(
            client_ip(
                Some(&cf),
                false,
                ip("::ffff:172.69.130.135"),
                &cf_header("::ffff:198.51.100.3")
            ),
            Some(ip("198.51.100.3"))
        );
    }

    #[test]
    fn malformed_header_falls_back_to_the_peer() {
        let cf = TrustedRanges::cloudflare();
        let edge = ip("172.69.130.135");
        for bad in [
            "",
            "not-an-ip",
            "198.51.100.1, 198.51.100.2",
            "198.51.100.1:443",
            "[::1]",
        ] {
            assert_eq!(
                client_ip(Some(&cf), false, edge, &cf_header(bad)),
                Some(edge),
                "{bad:?}"
            );
        }
        // Non-UTF-8 bytes.
        let mut h = HeaderMap::new();
        h.insert(
            CF_CONNECTING_IP,
            HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        assert_eq!(client_ip(Some(&cf), false, edge, &h), Some(edge));
        // Two headers: ambiguous, so neither is believed.
        let mut h = cf_header("198.51.100.1");
        h.append(CF_CONNECTING_IP, HeaderValue::from_static("198.51.100.2"));
        assert_eq!(client_ip(Some(&cf), false, edge, &h), Some(edge));
        // No header at all.
        assert_eq!(
            client_ip(Some(&cf), false, edge, &HeaderMap::new()),
            Some(edge)
        );
    }

    #[test]
    fn without_a_trusted_proxy_the_header_is_ignored() {
        let peer = ip("203.0.113.9");
        assert_eq!(
            client_ip(None, false, peer, &cf_header("198.51.100.1")),
            Some(peer)
        );
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("192.0.2.1, 198.51.100.4"),
        );
        assert_eq!(client_ip(None, true, peer, &h), Some(ip("198.51.100.4")));
        assert_eq!(client_ip(None, false, peer, &h), Some(peer));
    }

    /// Behind a reverse proxy only the entry that proxy appended counts:
    /// the last one of the last header. When it is not an address the
    /// client is unknown, and no earlier entry stands in for it.
    #[test]
    fn only_the_last_forwarded_entry_is_believed() {
        let peer = ip("127.0.0.1");
        let xff = |values: &[&'static str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append("x-forwarded-for", HeaderValue::from_static(v));
            }
            h
        };
        for (values, want) in [
            (&["198.51.100.4"][..], Some("198.51.100.4")),
            (&["192.0.2.1,198.51.100.4"], Some("198.51.100.4")),
            (&["192.0.2.1", " 2001:db8::7 "], Some("2001:db8::7")),
            (
                &["192.0.2.1", "192.0.2.2, ::ffff:198.51.100.5"],
                Some("198.51.100.5"),
            ),
            // The proxy's own entry is not an address.
            (&["192.0.2.1, unknown"], None),
            (&["192.0.2.1, 198.51.100.4:51234"], None),
            (&["192.0.2.1", "[2001:db8::7]:443"], None),
            (&["192.0.2.1, "], None),
            (&["192.0.2.1", ""], None),
        ] {
            assert_eq!(
                client_ip(None, true, peer, &xff(values)),
                want.map(ip),
                "{values:?}"
            );
        }
        let mut h = xff(&["192.0.2.1"]);
        h.append("x-forwarded-for", HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(client_ip(None, true, peer, &h), None);
        // No header: the request did not come through the proxy.
        assert_eq!(client_ip(None, true, peer, &HeaderMap::new()), Some(peer));
    }

    #[test]
    fn load_reads_the_override_file() {
        let none = ProxyConfig::default();
        assert!(TrustedRanges::load(&none).unwrap().is_none());
        let cf = ProxyConfig {
            trusted: TrustedProxy::Cloudflare,
            ranges_file: None,
        };
        assert_eq!(
            TrustedRanges::load(&cf).unwrap(),
            Some(TrustedRanges::cloudflare())
        );
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ranges.txt");
        std::fs::write(&p, "127.0.0.0/8\n").unwrap();
        let t = TrustedRanges::load(&ProxyConfig {
            ranges_file: Some(p.clone()),
            ..cf.clone()
        })
        .unwrap()
        .unwrap();
        assert!(t.contains(ip("127.0.0.1")));
        assert!(
            !t.contains(ip("172.69.130.135")),
            "the file replaces the list"
        );
        std::fs::write(&p, "garbage\n").unwrap();
        assert!(
            TrustedRanges::load(&ProxyConfig {
                ranges_file: Some(p),
                ..cf.clone()
            })
            .is_err()
        );
        assert!(
            TrustedRanges::load(&ProxyConfig {
                ranges_file: Some(dir.path().join("missing")),
                ..cf
            })
            .is_err()
        );
    }
}
