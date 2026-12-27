//! The address form and the range list (phase2d-note-part2.md § 7.1, steps
//! 1 to 3, the part that needs nothing from the computer).
//!
//! The address is parsed by one strict parser (the WHATWG URL parser of the
//! `url` crate, which also normalises every spelling of an IPv4 address:
//! decimal, octal, hex and the short forms). Every check here and in
//! [`super::net`] is on what that parser produced, never on the text.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use super::Refusal;

/// The longest address the tool takes, in characters (§ 7.1 step 1).
pub const MAX_URL_CHARS: usize = 2000;

/// The ports a page may be on (§ 7.1 step 1).
pub const PORTS: [u16; 2] = [80, 443];

/// Where a checked address points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A web name, still to be looked up once.
    Name(String),
    /// An IP address written in the address, in its normalised form.
    Ip(IpAddr),
}

/// An address that passed step 1: the parsed URL (without its fragment),
/// where it points and its port.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The parsed address, fragment removed.
    pub url: Url,
    /// Its host.
    pub target: Target,
    /// Its port (80 or 443).
    pub port: u16,
    /// Whether it is `https`.
    pub tls: bool,
}

/// Step 1: the address form. `text` is what the agent (or a redirect)
/// gave; `base` is the page that redirected, for a relative `Location`.
///
/// # Errors
///
/// The [`Refusal`] in plain words.
pub fn check_form(text: &str, base: Option<&Url>) -> Result<Checked, Refusal> {
    if text.chars().count() > MAX_URL_CHARS {
        return Err(Refusal::TooLong);
    }
    // The WHATWG parser quietly drops tabs and newlines and reads `\` as
    // `/`; a strict reading refuses them instead (and every other control
    // character or space), so what is checked is what was written.
    if text.is_empty()
        || text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(Refusal::NotAnAddress);
    }
    let parsed = match base {
        Some(b) => b.join(text),
        None => Url::parse(text),
    };
    let Ok(mut url) = parsed else {
        return Err(Refusal::NotAnAddress);
    };
    let tls = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(Refusal::NotAWebPage),
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Refusal::Login);
    }
    // The parsed result again: a relative `Location` joined onto the base
    // can make it longer than the text was.
    if url.as_str().chars().count() > MAX_URL_CHARS {
        return Err(Refusal::TooLong);
    }
    let Some(port) = url.port_or_known_default() else {
        return Err(Refusal::NotAWebPage);
    };
    if !PORTS.contains(&port) {
        return Err(Refusal::Port);
    }
    let target = match url.host() {
        Some(Host::Domain(d)) => {
            // The parser lower-cases and IDNA-encodes a name, and reads a
            // host that ends in a number as an IPv4 address (or fails), so
            // a name here is never a number in disguise.
            let d = d.trim_end_matches('.');
            if d.is_empty() {
                return Err(Refusal::NotAnAddress);
            }
            Target::Name(d.to_owned())
        }
        Some(Host::Ipv4(a)) => Target::Ip(IpAddr::V4(a)),
        Some(Host::Ipv6(a)) => Target::Ip(IpAddr::V6(a)),
        None => return Err(Refusal::NotAnAddress),
    };
    url.set_fragment(None);
    Ok(Checked {
        url,
        target,
        port,
        tls,
    })
}

/// IPv4 ranges that are never public (§ 7.1 step 3).
const V4_REFUSED: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::UNSPECIFIED, 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    // AS112-v4 (RFC 7535), AMT (RFC 7450), direct delegation AS112 (RFC 7534).
    (Ipv4Addr::new(192, 31, 196, 0), 24),
    (Ipv4Addr::new(192, 52, 193, 0), 24),
    (Ipv4Addr::new(192, 175, 48, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// IPv6 ranges that are never public (§ 7.1 step 3). The ranges that
/// carry an IPv4 address are in [`embedded_v4`], not here.
const V6_REFUSED: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    // Direct delegation AS112 (RFC 7534).
    (Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// Whether `ip` is inside `net`/`len`.
#[must_use]
pub fn v4_in(ip: Ipv4Addr, net: Ipv4Addr, len: u8) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len.min(32)))
    };
    u32::from(ip) & mask == u32::from(net) & mask
}

/// Whether `ip` is inside `net`/`len`.
#[must_use]
pub fn v6_in(ip: Ipv6Addr, net: Ipv6Addr, len: u8) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len.min(128)))
    };
    u128::from(ip) & mask == u128::from(net) & mask
}

/// The IPv4 address an IPv6 address carries, for the ranges § 7.1 checks
/// "as the IPv4 inside": `::ffff:0:0/96` (mapped), `::/96` (compatible,
/// which holds `::` and `::1` too), `::ffff:0:0:0/96` (translated) and
/// `64:ff9b::/96` (NAT64).
#[must_use]
pub fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let carriers = [
        Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0),
        Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
    ];
    if carriers.iter().any(|c| v6_in(ip, *c, 96)) {
        let low = u32::try_from(u128::from(ip) & u128::from(u32::MAX)).unwrap_or(u32::MAX);
        Some(Ipv4Addr::from(low))
    } else {
        None
    }
}

/// Step 3's range list: whether `ip` is in a range that is never public.
/// An IPv6 address outside the global unicast block `2000::/3` is refused
/// too (nothing public is there), except the NAT64 block, which is checked
/// as the IPv4 inside so that lookups work on a network with IPv6 only.
#[must_use]
pub fn never_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => V4_REFUSED.iter().any(|(n, l)| v4_in(a, *n, *l)),
        IpAddr::V6(a) => {
            if a == Ipv6Addr::UNSPECIFIED || a == Ipv6Addr::LOCALHOST {
                return true;
            }
            if let Some(inside) = embedded_v4(a) {
                return never_public(IpAddr::V4(inside));
            }
            if V6_REFUSED.iter().any(|(n, l)| v6_in(a, *n, *l)) {
                return true;
            }
            !v6_in(a, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3)
        }
    }
}

/// The address a connection to `ip` really goes to: an IPv4-mapped IPv6
/// address is its IPv4 address (that is how the system sends it). Every
/// other address is itself.
#[must_use]
pub fn wire_address(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(a),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}
