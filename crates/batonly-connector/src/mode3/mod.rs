//! Mode 3 on B: the connector-owned SSH client ([mode3.md § 7.3]).
//!
//! In Mode 3 the runtime's tools run in A's sandbox over SSH. Neither
//! runtime's own `ssh` is safe on B (they read B's `~/.ssh/config`, offer B's
//! keys and agent, and Hermes writes B's `known_hosts`), so the connector owns
//! every SSH client of an attempt:
//!
//! - **The master** ([`master`]): one `ssh -F <attempt config> -M -N -f
//!   rh-<attempt>` per attempt, started only by the connector, whose
//!   `ProxyCommand` is `<connector> tunnel attach <attempt>` (the token goes
//!   through a `0600` file, never a command line). The
//!   [`master::Supervisor`] restarts it as `conn + 1` with the § 7.5 backoff.
//! - **The wrapper** ([`args`], [`wrapper`]): the `batonly-ssh` program the
//!   runtimes call instead of `ssh`. It checks the runtime's arguments against
//!   an allowlist, finds the attempt, and runs `/usr/bin/ssh` as a session on
//!   the master, with a `ProxyCommand` that is `/bin/sh` printing an error
//!   (§ 7.3), so that a call without a live master fails instead of opening
//!   a second connection. It enforces the per-call limits of § 7.7.
//! - **The local tunnel end** ([`tunnel`]): `tunnel attach` connects the
//!   master to the attempt's stream through a Unix socket in the attempt's
//!   short socket directory ([`sockdir`]). The stream itself is behind
//!   [`tunnel::TunnelTransport`], which [`relay_transport`] implements over
//!   the relay's Mode 3 stream.
//! - **The gateway's port** ([`port_owner`]): after every start of a
//!   Hermes attempt's gateway, its A2A port must be shown to be that
//!   start's own before anything is sent there (audit M3-09).
//! - **What they trust** ([`trust`]): never `$HOME`, never a data directory
//!   sync-back could write, never a program or path a record names unchecked.
//! - **The live-attempt lookup** ([`registry`]): how the wrapper and `tunnel
//!   attach` (separate processes) find a running attempt, and which attempt
//!   each OpenClaw slot runs now (the slot binding).
//! - **OpenClaw attempt workspaces** ([`openclaw_workspace`]): the approved
//!   template, copied and hash-checked per attempt; the slot pool that runs
//!   them is [`crate::runtime::openclaw::slots`].
//! - **The tunnel record** ([`record`], rows in [`crate::store`]): the
//!   attempt's key, `tunnel.request`, A's offer and close, the connection
//!   number, teardown and the orphan sweep; and the 60 s detach rule
//!   ([`detach`]).
//!
//! Mode 3 with B on Windows is deferred (§ 7.3, owner decision 4): the parsing
//! and rendering here compile everywhere, the process and socket parts are
//! Unix only.
//!
//! [mode3.md § 7.3]: ../../../../docs/protocol/mode3.md

pub mod args;
pub mod detach;
#[cfg(unix)]
pub mod diagnostics;
#[cfg(unix)]
mod dirfd;
#[cfg(unix)]
pub mod hermes_home;
#[cfg(unix)]
pub mod hermes_pinned;
#[cfg(unix)]
pub mod host;
#[cfg(unix)]
pub mod master;
#[cfg(unix)]
pub mod openclaw_workspace;
pub mod policy;
#[cfg(unix)]
pub mod port_owner;
pub mod record;
pub mod registry;
pub mod relay_transport;
#[cfg(unix)]
pub mod sockdir;
pub mod sshconf;
pub mod template;
#[cfg(unix)]
pub mod trust;
pub mod tunnel;
#[cfg(unix)]
pub mod wrapper;

use std::fmt;

use serde::{Deserialize, Serialize};

/// The SSH user in the sandbox, always (§ 2.2). Nothing A sends is a user name.
pub const SSH_USER: &str = "batonly";

/// The system `ssh`, by absolute path: the wrapper may itself be the first
/// `ssh` on the runtime's `PATH` (Hermes), so a `PATH` lookup could find it.
pub const SSH_PROGRAM: &str = "/usr/bin/ssh";

/// The system `scp`, for the `scp` shim.
pub const SCP_PROGRAM: &str = "/usr/bin/scp";

/// The prefix of an attempt's SSH host name: `rh-<attempt>` (§ 7.2).
pub const HOST_PREFIX: &str = "rh-";

/// The longest attempt name. A UUID (36 characters) fits with room to spare.
pub const MAX_ATTEMPT_LEN: usize = 64;

/// The name of one attempt (the first run of a task, or a resubmission),
/// which the SSH host name `rh-<attempt>` carries (§ 7.2).
///
/// Lowercase ASCII letters, digits and `-`, starting with a letter or digit,
/// at most [`MAX_ATTEMPT_LEN`] characters: safe in a host name, a file name,
/// an `ssh_config` value and a shell word without quoting. The tunnel record
/// (#22) picks the value (for example the attempt's `tunnel_id`); nothing A
/// sends is used as one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AttemptName(String);

/// A string that isn't a valid [`AttemptName`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a valid Mode 3 attempt name")]
pub struct BadAttemptName;

impl AttemptName {
    /// Checks `s`.
    ///
    /// # Errors
    ///
    /// [`BadAttemptName`] when `s` is empty, too long, or has a character
    /// other than `a-z`, `0-9` and `-` (or starts with `-`).
    pub fn new(s: &str) -> Result<Self, BadAttemptName> {
        let ok = !s.is_empty()
            && s.len() <= MAX_ATTEMPT_LEN
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(BadAttemptName)
        }
    }

    /// The attempt from an SSH host name `rh-<attempt>`.
    ///
    /// # Errors
    ///
    /// [`BadAttemptName`] when `host` isn't `rh-` followed by a valid name.
    pub fn from_host(host: &str) -> Result<Self, BadAttemptName> {
        host.strip_prefix(HOST_PREFIX)
            .ok_or(BadAttemptName)
            .and_then(Self::new)
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The SSH host name, `rh-<attempt>`.
    #[must_use]
    pub fn host(&self) -> String {
        format!("{HOST_PREFIX}{}", self.0)
    }
}

impl fmt::Display for AttemptName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for AttemptName {
    type Error = BadAttemptName;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<AttemptName> for String {
    fn from(a: AttemptName) -> Self {
        a.0
    }
}

/// Which runtime an attempt runs on. The wrapper accepts only that runtime's
/// call shape for the attempt: OpenClaw always passes its own `-F` file,
/// Hermes never does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode3Runtime {
    /// OpenClaw: `sandbox.ssh.command` is the wrapper.
    OpenClaw,
    /// Hermes: the wrapper is the first `ssh` on the gateway's `PATH`.
    Hermes,
}

/// The per-call limits of § 7.7, enforced by the wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallLimits {
    /// `[mode3] call_timeout_s`: wall clock per tool call.
    pub call_timeout_s: u64,
    /// `[mode3] call_output_bytes`: stdout and stderr together per call.
    pub call_output_bytes: u64,
}

impl CallLimits {
    /// The defaults: 600 s and 64 MiB.
    pub const DEFAULT: Self = Self {
        call_timeout_s: 600,
        call_output_bytes: 64 * 1024 * 1024,
    };
}

impl Default for CallLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// `[mode3] max_stream_bytes`'s default (§ 7.7): 1 GiB per direction, per
/// attempt, over all its connections (audit M3-07).
pub const DEFAULT_MAX_STREAM_BYTES: u64 = 1 << 30;

/// A per-master random token: 32 random bytes as 64 lowercase hex digits.
/// `tunnel attach` presents it and the attach side checks it (§ 7.3), so only
/// a master the connector started can reach the stream.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterToken(String);

impl MasterToken {
    /// A fresh token.
    ///
    /// # Panics
    ///
    /// If the OS random source fails, which leaves nothing safe to do.
    #[must_use]
    pub fn generate() -> Self {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("OS random source");
        Self(b.iter().fold(String::with_capacity(64), |mut s, x| {
            use fmt::Write as _;
            let _ = write!(s, "{x:02x}");
            s
        }))
    }

    /// Parses a token from `tunnel attach`'s command line.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        (s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(s.to_owned()))
    }

    /// The hex text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison.
    #[must_use]
    pub fn matches(&self, other: &str) -> bool {
        use subtle::ConstantTimeEq as _;
        self.0.len() == other.len() && bool::from(self.0.as_bytes().ct_eq(other.as_bytes()))
    }
}

impl fmt::Debug for MasterToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterToken(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_names() {
        for ok in [
            "a",
            "0",
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            &"a".repeat(64),
        ] {
            assert!(AttemptName::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "A",
            "a_b",
            "a.b",
            "a b",
            "a/b",
            "a%h",
            "a\n",
            &"a".repeat(65),
        ] {
            assert!(AttemptName::new(bad).is_err(), "{bad:?}");
        }
        let a = AttemptName::from_host("rh-abc").unwrap();
        assert_eq!(a.as_str(), "abc");
        assert_eq!(a.host(), "rh-abc");
        assert!(AttemptName::from_host("abc").is_err());
        assert!(AttemptName::from_host("rh-").is_err());
        assert!(AttemptName::from_host("openclaw-sandbox").is_err());
    }

    #[test]
    fn attempt_name_serde_validates() {
        let a: AttemptName = serde_json::from_str("\"abc\"").unwrap();
        assert_eq!(a.as_str(), "abc");
        assert!(serde_json::from_str::<AttemptName>("\"../x\"").is_err());
    }

    #[test]
    fn tokens() {
        let t = MasterToken::generate();
        assert_eq!(t.as_str().len(), 64);
        assert_ne!(t, MasterToken::generate());
        assert!(t.matches(t.as_str()));
        assert!(!t.matches(&t.as_str()[..63]));
        let mut other = t.as_str().to_owned();
        other.replace_range(0..1, if other.starts_with('0') { "1" } else { "0" });
        assert!(!t.matches(&other));
        assert_eq!(MasterToken::parse(t.as_str()), Some(t.clone()));
        assert!(MasterToken::parse("abc").is_none());
        assert!(MasterToken::parse(&"G".repeat(64)).is_none());
        assert!(!format!("{t:?}").contains(t.as_str()));
    }
}
