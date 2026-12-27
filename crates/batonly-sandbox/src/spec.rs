//! What A asks a backend to create, validated before any backend sees it
//! (docs/protocol/mode3.md § 4.2, § 4.3).
//!
//! Every value here ends up on a backend's command line, so each type only
//! accepts a narrow, fixed shape: an image pinned by digest and egress host
//! names (both the shared wire types from `batonly_core::mode3`, so A's
//! card and sidecar checks and the backend's are one parser), and a
//! sandbox name of a fixed alphabet. Nothing is quoted or
//! escaped later; a value that needs escaping is refused here.

use std::fmt;
use std::time::Duration;

pub use batonly_core::mode3::{EgressEntry, ImageRef};

use crate::SandboxError;

/// A sandbox's name on the backend: `bt-` and 8 to 64 characters from
/// `[a-z0-9-]`. A's app derives it from the tunnel, so names never collide
/// with sandboxes the user made by hand, and the orphan sweep can tell its
/// own sandboxes apart by the prefix and the label (see [`crate::OWNER_LABEL`]).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SandboxName(String);

impl SandboxName {
    /// Prefix of every name this crate creates.
    pub const PREFIX: &'static str = "bt-";

    /// Validates a name.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Invalid`] for any other shape.
    pub fn parse(s: &str) -> Result<Self, SandboxError> {
        let rest = s
            .strip_prefix(Self::PREFIX)
            .ok_or_else(|| invalid("sandbox name must start with bt-"))?;
        let ok = (8..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !rest.starts_with('-');
        if !ok {
            return Err(invalid("sandbox name must be bt- and 8 to 64 of [a-z0-9-]"));
        }
        Ok(Self(s.to_owned()))
    }

    /// The name as the backend takes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SandboxName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for SandboxName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// CPU, memory and disk for one sandbox (spec § 4.3). A's app has already
/// taken the smaller of the card's request and A's own settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources {
    /// Virtual CPUs, 1–8.
    pub vcpus: u8,
    /// Memory in MiB, 256–16,384.
    pub memory_mib: u32,
}

impl Resources {
    /// A's default (spec § 4.3): 2 vCPUs, 2 GiB.
    pub const DEFAULT: Self = Self {
        vcpus: 2,
        memory_mib: 2048,
    };

    /// Checks the bounds.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Invalid`] when a value is out of range.
    pub fn check(self) -> Result<Self, SandboxError> {
        if !(1..=8).contains(&self.vcpus) {
            return Err(invalid("vcpus must be 1 to 8"));
        }
        if !(256..=16_384).contains(&self.memory_mib) {
            return Err(invalid("memory_mib must be 256 to 16384"));
        }
        Ok(self)
    }
}

/// Everything a backend needs to create one sandbox.
#[derive(Clone, Debug)]
pub struct SandboxSpec {
    /// Backend name of the sandbox.
    pub name: SandboxName,
    /// The image, pinned by digest.
    pub image: ImageRef,
    /// CPU and memory.
    pub resources: Resources,
    /// Hosts the sandbox may reach on 443. Everything else is denied.
    pub egress: Vec<EgressEntry>,
    /// The longest the sandbox may live. The backend enforces it on the host
    /// even if A's app is gone (spec § 4.4 deadline).
    pub max_lifetime: Duration,
    /// The guest's disk, MiB (`None`: [`SandboxSpec::DEFAULT_DISK_MIB`]).
    /// Microsandbox takes whole GiB (`--root-disk`): the value is rounded
    /// down ([`SandboxSpec::disk_gib`]) and at least 1024.
    pub disk_mib: Option<u64>,
}

impl SandboxSpec {
    /// The most egress hosts one sandbox may have.
    pub const MAX_EGRESS: usize = 64;
    /// The longest lifetime a spec may ask for: 30 days, the longest
    /// wall-clock cap, plus `keep_s` and margin (spec § 4.4).
    pub const MAX_LIFETIME: Duration = Duration::from_hours(32 * 24);
    /// The largest disk a spec may ask for: 1 TiB.
    pub const MAX_DISK_MIB: u64 = 1 << 20;
    /// The smallest disk a spec may ask for, MiB: msb's smallest is 1 GiB, and
    /// a smaller approved cap is refused, never rounded up past what A approved.
    pub const MIN_DISK_MIB: u64 = 1024;
    /// The disk of a spec that names none: A's default of 8 GiB (spec § 4.3),
    /// never the backend's own default.
    pub const DEFAULT_DISK_MIB: u64 = 8192;

    /// The disk the backend gets, in whole GiB: the spec's disk (or
    /// [`Self::DEFAULT_DISK_MIB`]) rounded DOWN, and at most [`Self::MAX_DISK_MIB`]. Clamped here
    /// too, so no caller of the argument builder can pass a value that
    /// [`Self::check`] refuses.
    #[must_use]
    pub fn disk_gib(&self) -> u64 {
        let mib = self
            .disk_mib
            .unwrap_or(Self::DEFAULT_DISK_MIB)
            .min(Self::MAX_DISK_MIB);
        (mib / 1024).max(1)
    }

    /// Checks the parts that can't be checked one at a time.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Invalid`] for too many egress hosts, a duplicate one,
    /// or a lifetime of zero or above [`Self::MAX_LIFETIME`].
    pub fn check(&self) -> Result<(), SandboxError> {
        self.resources.check()?;
        if self.egress.len() > Self::MAX_EGRESS {
            return Err(invalid("too many egress hosts"));
        }
        let mut hosts: Vec<&str> = self.egress.iter().map(EgressEntry::host).collect();
        hosts.sort_unstable();
        if hosts.windows(2).any(|w| w[0] == w[1]) {
            return Err(invalid("duplicate egress host"));
        }
        if self
            .disk_mib
            .is_some_and(|d| !(Self::MIN_DISK_MIB..=Self::MAX_DISK_MIB).contains(&d))
        {
            return Err(invalid("disk_mib must be 1024 to 1048576"));
        }
        if self.max_lifetime.is_zero() || self.max_lifetime > Self::MAX_LIFETIME {
            return Err(invalid(
                "max_lifetime must be above zero and at most 32 days",
            ));
        }
        Ok(())
    }
}

fn invalid(why: &'static str) -> SandboxError {
    SandboxError::Invalid(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29";

    #[test]
    fn names_have_a_fixed_shape() {
        assert!(SandboxName::parse("bt-0123abcd").is_ok());
        assert!(SandboxName::parse("bt-019a7a3e-5c00-7000-8000").is_ok());
        for bad in [
            "0123abcd",
            "bt-short",
            "bt--0123abcd",
            "bt-0123ABCD",
            "bt-0123abcd/x",
            "bt-0123 abcd",
        ] {
            assert!(SandboxName::parse(bad).is_err(), "{bad}");
        }
        assert!(SandboxName::parse(&format!("bt-{}", "a".repeat(65))).is_err());
    }

    #[test]
    fn resources_and_lifetime_are_bounded() {
        assert!(Resources::DEFAULT.check().is_ok());
        assert!(
            Resources {
                vcpus: 0,
                memory_mib: 512
            }
            .check()
            .is_err()
        );
        assert!(
            Resources {
                vcpus: 9,
                memory_mib: 512
            }
            .check()
            .is_err()
        );
        assert!(
            Resources {
                vcpus: 1,
                memory_mib: 128
            }
            .check()
            .is_err()
        );
        let mut spec = SandboxSpec {
            name: SandboxName::parse("bt-0123abcd").unwrap(),
            image: format!("alpine@sha256:{D}").parse::<ImageRef>().unwrap(),
            resources: Resources::DEFAULT,
            egress: vec!["a.com:443".parse::<EgressEntry>().unwrap()],
            max_lifetime: Duration::from_secs(60),
            disk_mib: None,
        };
        assert!(spec.check().is_ok());
        spec.egress
            .push("a.com:443".parse::<EgressEntry>().unwrap());
        assert!(spec.check().is_err(), "duplicate host");
        spec.egress.pop();
        spec.max_lifetime = Duration::ZERO;
        assert!(spec.check().is_err());
        spec.max_lifetime = SandboxSpec::MAX_LIFETIME + Duration::from_secs(1);
        assert!(spec.check().is_err());
    }
}
