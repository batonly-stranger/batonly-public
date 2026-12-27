//! The IDs of instances.md § 2.2 and § 2.3: who a requester is to B's
//! connector, which copy is theirs, and which conversation epoch a copy
//! serves. All three are random and minted by the connector; none is ever
//! derived from a device key, a grant or another ID, and none goes on the
//! wire except the epoch (§ 6.1, `conversation_epoch`).

use std::fmt;
use std::str::FromStr;

use batonly_core::types::Uuid7;

/// An ID that is not in its exact shape.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a valid {kind}")]
pub struct IdError {
    /// Which ID was expected.
    pub kind: &'static str,
}

/// Lowercase hex of `n` random bytes.
fn random_hex<const N: usize>() -> String {
    let mut b = [0u8; N];
    // The OS generator failing is not something the connector can work
    // around; every other ID minter in the crate treats it the same way.
    if let Err(e) = getrandom::fill(&mut b) {
        panic!("OS random number generator: {e}");
    }
    b.iter().fold(String::with_capacity(N * 2), |mut s, byte| {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
        s
    })
}

/// Exactly `len` lowercase hex digits.
fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A requester (§ 2.2): `rq-` and a `UUIDv7`, minted by the connector at
/// the first grant to a paired device. Random, never derived from a key, and
/// never sent off B's machine.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequesterId(String);

impl RequesterId {
    /// The prefix.
    pub const PREFIX: &'static str = "rq-";

    /// A new requester ID.
    #[must_use]
    pub fn mint() -> Self {
        Self(format!("{}{}", Self::PREFIX, crate::ids::new_id()))
    }

    /// The ID as stored.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RequesterId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, IdError> {
        match s.strip_prefix(Self::PREFIX) {
            Some(rest) if rest.parse::<Uuid7>().is_ok() => Ok(Self(s.to_owned())),
            _ => Err(IdError {
                kind: "requester ID",
            }),
        }
    }
}

impl fmt::Display for RequesterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An instance (§ 2.3): `rh-req-` and 12 lowercase hex digits from the OS
/// generator. Not derived from a device, grant or requester, and never
/// reused (the store's primary key keeps every ID ever minted, tombstones
/// included).
///
/// Parsing is the only way to get one from text, and the only input to a
/// path ([`super::paths::Namespace::dir_for`]) or a runtime name, so nothing
/// that is not exactly this shape can name a directory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceId(String);

impl InstanceId {
    /// The prefix, reserved in B's runtime namespace (§ 2.3).
    pub const PREFIX: &'static str = "rh-req-";
    /// Hex digits after the prefix.
    pub const HEX_LEN: usize = 12;

    /// A new, random instance ID. The caller checks it against the store
    /// (whose primary key refuses a reused one).
    ///
    /// # Panics
    ///
    /// If the OS random number generator fails.
    #[must_use]
    pub fn mint() -> Self {
        Self(format!("{}{}", Self::PREFIX, random_hex::<6>()))
    }

    /// The ID: also the runtime agent, peer name and directory name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The 12 hex digits (OpenClaw's per-instance provider suffix, § 5.3).
    #[must_use]
    pub fn hex(&self) -> &str {
        &self.0[Self::PREFIX.len()..]
    }
}

impl FromStr for InstanceId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, IdError> {
        match s.strip_prefix(Self::PREFIX) {
            Some(rest) if is_lower_hex(rest, Self::HEX_LEN) => Ok(Self(s.to_owned())),
            _ => Err(IdError {
                kind: "instance ID",
            }),
        }
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A copy's `conversation_epoch` (§ 6.1): 12 lowercase hex digits, random,
/// new whenever the requester's copy is new, and never reused.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConversationEpoch(String);

impl ConversationEpoch {
    /// A new epoch.
    ///
    /// # Panics
    ///
    /// If the OS random number generator fails.
    #[must_use]
    pub fn mint() -> Self {
        Self(random_hex::<6>())
    }

    /// The epoch as sent on the card.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ConversationEpoch {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, IdError> {
        if is_lower_hex(s, 12) {
            Ok(Self(s.to_owned()))
        } else {
            Err(IdError {
                kind: "conversation epoch",
            })
        }
    }
}

impl fmt::Display for ConversationEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether `name` is reserved and may not be a shared agent's ID, or a
/// B-owned runtime agent, peer or binding next to the connector's (§ 2.3
/// "Reserved names"): `rh-req-*`, `rh-slot-*`, `rh-none`, `templates`,
/// `instances` and `orphans` (the quarantine next to the instance
/// directories, § 4.9 step 4). Compared without regard to ASCII case, so a look-alike in
/// another case is refused too.
#[must_use]
pub fn reserved_agent_id(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with(InstanceId::PREFIX)
        || n.starts_with("rh-slot-")
        || n == "rh-none"
        || n == "templates"
        || n == "instances"
        || n == "orphans"
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn minted_ids_have_their_shape() {
        let r = RequesterId::mint();
        assert_eq!(r.as_str().parse::<RequesterId>().unwrap(), r);
        let i = InstanceId::mint();
        assert_eq!(i.as_str().parse::<InstanceId>().unwrap(), i);
        assert_eq!(i.hex().len(), 12);
        let e = ConversationEpoch::mint();
        assert_eq!(e.as_str().parse::<ConversationEpoch>().unwrap(), e);
        assert_ne!(InstanceId::mint(), i);
    }

    #[test]
    fn instance_id_refuses_near_misses() {
        for bad in [
            "",
            "rh-req-",
            "rh-req-0123456789a",
            "rh-req-0123456789abc",
            "rh-req-0123456789AB",
            "RH-REQ-0123456789ab",
            "rh-req-../0123456",
            "rh-req-0123456789a/",
            "rh-req-0123456789a\0",
            "rh-req-0123456789aé",
            " rh-req-0123456789ab",
            "rh-req-0123456789ab ",
            "rh-slot-0123456789ab",
            "rh-req-0123456789ag",
        ] {
            assert!(bad.parse::<InstanceId>().is_err(), "{bad:?}");
        }
        assert!("rh-req-0123456789ab".parse::<InstanceId>().is_ok());
    }

    #[test]
    fn requester_id_is_exact() {
        let good = "rq-019a7a3e-4000-7000-8000-000000000001";
        assert!(good.parse::<RequesterId>().is_ok());
        for bad in [
            "019a7a3e-4000-7000-8000-000000000001",
            "RQ-019a7a3e-4000-7000-8000-000000000001",
            "rq-019A7A3E-4000-7000-8000-000000000001",
            "rq-019a7a3e-4000-4000-8000-000000000001",
            "rq-019a7a3e-4000-7000-8000-0000000000011",
        ] {
            assert!(bad.parse::<RequesterId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn reserved_names() {
        for r in [
            "rh-req-0123456789ab",
            "rh-req-x",
            "rh-slot-1",
            "rh-none",
            "templates",
            "instances",
            "orphans",
            "RH-NONE",
            "Instances",
            "Orphans",
        ] {
            assert!(reserved_agent_id(r), "{r}");
        }
        for ok in [
            "research",
            "rh-other",
            "template",
            "my-instances",
            "rh-nonee",
        ] {
            assert!(!reserved_agent_id(ok), "{ok}");
        }
    }

    proptest! {
        /// Only the exact shape parses: `rh-req-` and 12 lowercase hex.
        #[test]
        fn instance_id_from_str_is_exact(s in "\\PC{0,24}") {
            let exact = s.len() == 19
                && s.starts_with("rh-req-")
                && s[7..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            prop_assert_eq!(s.parse::<InstanceId>().is_ok(), exact);
        }

        #[test]
        fn instance_id_from_str_near_shape(
            hex in "[0-9a-fA-F./\\x00é]{10,14}",
        ) {
            let s = format!("rh-req-{hex}");
            let exact = hex.len() == 12
                && hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            prop_assert_eq!(s.parse::<InstanceId>().is_ok(), exact);
        }
    }
}
