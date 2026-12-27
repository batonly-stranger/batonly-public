//! Profiles: the long-lived tokens a runtime's model config holds, each
//! with its own session slot (instances.md § 5.3, #425).
//!
//! One proxy serves several profiles on one loopback listener. A profile
//! token names exactly one profile, and each profile runs at most one
//! session at a time (O22, per profile: instances.md § 4.10), so a call
//! made with a profile token is charged to that profile's session and no
//! other. The legacy shared agent is the profile [`ProfileId::DEFAULT`]
//! ([`crate::ProxyConfig::profile_token`]); a per-requester copy (an
//! instance) or a Mode 3 attempt is one more profile
//! ([`crate::Proxy::add_profile`]).

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use crate::session::SessionInner;
use crate::{EndedWith, Payer, Secret};

/// Longest [`ProfileId`].
pub const MAX_PROFILE_ID_LEN: usize = 64;

/// A profile's name: 1 to [`MAX_PROFILE_ID_LEN`] characters of `a-z`, `0-9`
/// and `-`, not starting with `-`. Instance IDs (`rh-req-<12 hex>`), Mode 3
/// attempt names and the legacy [`Self::DEFAULT`] all fit. Opaque to the
/// proxy; never a secret (it may be logged).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileId(String);

/// A [`ProfileId`] that is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a profile ID ([a-z0-9][a-z0-9-]{{0,63}})")]
pub struct BadProfileId(pub String);

impl ProfileId {
    /// The legacy shared agent's profile: the one
    /// [`crate::ProxyConfig::profile_token`] registers and
    /// [`crate::Proxy::start_session`] runs on.
    pub const DEFAULT: &'static str = "default";

    /// Checks `s`.
    ///
    /// # Errors
    ///
    /// [`BadProfileId`] when `s` is empty, longer than
    /// [`MAX_PROFILE_ID_LEN`], starts with `-`, or has a character other
    /// than `a-z`, `0-9` and `-`.
    pub fn new(s: &str) -> Result<Self, BadProfileId> {
        let ok = !s.is_empty()
            && s.len() <= MAX_PROFILE_ID_LEN
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(BadProfileId(s.to_owned()))
        }
    }

    /// [`Self::DEFAULT`].
    #[must_use]
    pub fn default_profile() -> Self {
        Self(Self::DEFAULT.to_owned())
    }

    /// The ID as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for ProfileId {
    type Err = BadProfileId;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// A profile to register with [`crate::Proxy::add_profile`].
#[derive(Debug, Clone)]
pub struct ProfileSpec {
    /// The token the runtime's model config presents (minted by the
    /// connector per instance, or per Mode 3 attempt; instances.md § 10.2).
    /// At least 16 characters, and unlike every other profile's.
    pub token: Secret,
    /// Who pays for the profile's sessions. It must be the proxy's own
    /// payer: [`Payer::Provider`] on a metered Mode 1 proxy
    /// ([`crate::ProxyConfig::passthrough`]), [`Payer::Requester`] on a
    /// Mode 2 one. One proxy holds one payer; the connector runs one per
    /// payer (see [`crate::Proxy::add_profile`]).
    pub payer: Payer,
    /// Refuse every request with this token that offers the model tools
    /// (403 `shared_agent_tools`, nothing upstream): a Hermes copy, whose
    /// lockdown allows no tool (instances.md § 5.3; #438). The legacy
    /// profile takes [`crate::ProxyConfig::refuse_profile_tools`].
    pub refuse_tools: bool,
    /// With [`Self::refuse_tools`], the function tools the profile may
    /// still offer, by exact name: the lookup tool, when the agent's
    /// lookups are on (C62). Empty: none.
    pub allowed_tools: Vec<String>,
    /// This profile's own readiness-probe secret ([`crate::probe`]): a
    /// request with this profile's token whose `user` text carries it is
    /// the probe; no other profile's secret (the legacy
    /// [`crate::ProxyConfig::probe_secret`] included) is, so a copy that
    /// learns its own secret can't probe as another copy. `None`: the
    /// profile has no probe. It must start with
    /// [`crate::secret::PROBE_PREFIX`] ([`crate::Secret::generate_probe`])
    /// and be unlike every other profile's. Never logged; compared in
    /// constant time.
    pub probe_secret: Option<Secret>,
    /// The status a request with this token gets when no session of it
    /// may spend (none runs, or the profile is disabled), with the reason
    /// as today (`task_ended`, or the cap or key reason its last session
    /// ended with). See [`IdleRefusal`].
    pub idle_refusal: IdleRefusal,
}

/// How a profile token's request is refused when the profile may not
/// spend (instances.md § 5.3). The body (OpenAI-shaped error, the reason
/// code) is the same either way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IdleRefusal {
    /// 403, so an agent fails the turn instead of retrying (Hermes, the
    /// legacy profile).
    #[default]
    Forbidden,
    /// 400: OpenClaw 2026.11.3 records a cooldown against a provider's
    /// inline key for a 401, 403 or 402 (an `auth` or `billing` failure),
    /// which would hold back the copy's next task for tens of seconds; a
    /// 400 it counts as neither, and it fails the turn without retrying
    /// (OpenClaw copies).
    BadRequest,
}

impl IdleRefusal {
    /// The HTTP status.
    #[must_use]
    pub fn status(self) -> http::StatusCode {
        match self {
            Self::Forbidden => http::StatusCode::FORBIDDEN,
            Self::BadRequest => http::StatusCode::BAD_REQUEST,
        }
    }
}

/// Shortest profile token [`crate::Proxy::add_profile`] accepts.
pub const MIN_PROFILE_TOKEN_LEN: usize = 16;

/// One profile's state in the proxy's map.
pub(crate) struct ProfileState {
    /// The token; `None` only for the legacy profile on a proxy built
    /// without [`crate::ProxyConfig::profile_token`] (its sessions are then
    /// reached by their per-task secret only).
    pub(crate) token: Option<Secret>,
    pub(crate) payer: Payer,
    pub(crate) tools: crate::server::ToolRule,
    /// [`ProfileSpec::probe_secret`]; the legacy profile's is
    /// [`crate::ProxyConfig::probe_secret`].
    pub(crate) probe_secret: Option<Secret>,
    /// [`ProfileSpec::idle_refusal`].
    pub(crate) idle_refusal: IdleRefusal,
    /// Whether the token is served (instances.md § 5.3: only while the
    /// copy may spend). A disabled token gets what an idle one gets.
    pub(crate) enabled: bool,
    /// The profile's running session (O22: at most one).
    pub(crate) slot: Option<Arc<SessionInner>>,
    /// The reason the profile's last session ended with, for its token's
    /// requests until its next session starts.
    pub(crate) last_ended: Option<EndedWith>,
    /// When the profile was last busy without a session: its session
    /// ended, or its token was refused for want of one.
    pub(crate) last_idle_activity: Instant,
    /// When the profile's last session ended, or the profile was added
    /// (the proxy bound, for the legacy one): what
    /// [`crate::Proxy::profile_free_for`] counts from (M2-06). Requests
    /// with the token don't move it. A token moved to the other payer's
    /// proxy at a payer switch restarts this and `last_idle_activity` at
    /// its `add_profile` there: the handover then holds longer, the safe
    /// side.
    pub(crate) freed_at: Instant,
    /// Held for reading by every request with the profile's token while
    /// its handler runs; [`crate::Proxy::remove_profile`] takes it for
    /// writing to wait until none is left (a token live in one proxy at a
    /// time, instances.md § 5.3).
    pub(crate) calls: Arc<tokio::sync::RwLock<()>>,
    /// How many requests hold [`Self::calls`] now.
    pub(crate) calls_now: Arc<std::sync::atomic::AtomicUsize>,
}

impl ProfileState {
    pub(crate) fn new(
        token: Option<Secret>,
        payer: Payer,
        tools: crate::server::ToolRule,
        probe_secret: Option<Secret>,
    ) -> Self {
        Self {
            token,
            payer,
            tools,
            probe_secret,
            idle_refusal: IdleRefusal::Forbidden,
            enabled: true,
            slot: None,
            last_ended: None,
            last_idle_activity: Instant::now(),
            freed_at: Instant::now(),
            calls: Arc::new(tokio::sync::RwLock::new(())),
            calls_now: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Whether `token` is this profile's (constant time for equal lengths).
    pub(crate) fn has_token(&self, token: &str) -> bool {
        self.token.as_ref().is_some_and(|t| t.matches(token))
    }

    /// Whether `secret` is this profile's probe secret (constant time for
    /// equal lengths).
    pub(crate) fn has_probe_secret(&self, secret: &str) -> bool {
        self.probe_secret
            .as_ref()
            .is_some_and(|p| p.matches(secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_ids() {
        for ok in [
            "default",
            "rh-req-0123456789ab",
            "0abc",
            "a",
            &"a".repeat(64),
        ] {
            assert!(ProfileId::new(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "A", "a_b", "a.b", "a b", &"a".repeat(65), "é"] {
            assert!(ProfileId::new(bad).is_err(), "{bad}");
        }
        assert_eq!(ProfileId::default_profile().as_str(), ProfileId::DEFAULT);
    }
}
