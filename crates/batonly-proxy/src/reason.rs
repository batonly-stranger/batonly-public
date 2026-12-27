//! The proxy's machine-readable refusal reasons ([errors.md § Task
//! reasons](../../../docs/protocol/errors.md#task-reasons)) and the
//! OpenAI-shaped HTTP 403 body it returns for them
//! ([usage.md § Cap enforcement](../../../docs/protocol/usage.md#cap-enforcement)).

use std::fmt;

use serde_json::{Value, json};

/// Why a Mode 2 task's model access ended: the `cap_hit` values of a usage
/// record. Each one ends the task `FAILED` with that reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The spend cap is reached, or the next request could not produce a
    /// single output token within it.
    CapSpend,
    /// The wall-clock cap passed.
    CapWallClock,
    /// The turn cap (upstream model requests) is used up.
    CapTurns,
    /// OpenRouter's key limit fired (the backstop; logged as an anomaly).
    KeyLimit,
    /// A's key passed its `expires_at`.
    KeyExpired,
    /// A's key was deleted or disabled.
    KeyRevoked,
    /// The provider account or workspace budget is exhausted.
    UpstreamBudget,
}

impl Reason {
    /// Every reason.
    pub const ALL: [Reason; 7] = [
        Self::CapSpend,
        Self::CapWallClock,
        Self::CapTurns,
        Self::KeyLimit,
        Self::KeyExpired,
        Self::KeyRevoked,
        Self::UpstreamBudget,
    ];

    /// The spec code (`cap_spend`, …).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::CapSpend => "cap_spend",
            Self::CapWallClock => "cap_wall_clock",
            Self::CapTurns => "cap_turns",
            Self::KeyLimit => "key_limit",
            Self::KeyExpired => "key_expired",
            Self::KeyRevoked => "key_revoked",
            Self::UpstreamBudget => "upstream_budget",
        }
    }

    /// Parse a spec code.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }

    /// The default `resubmittable` value on `FAILED` ([usage.md § Cap
    /// enforcement](../../../docs/protocol/usage.md#cap-enforcement)).
    #[must_use]
    pub fn resubmittable(self) -> bool {
        matches!(
            self,
            Self::KeyExpired | Self::KeyRevoked | Self::UpstreamBudget
        )
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// An OpenAI-shaped error body: `{"error": {"message", "type", "code", "param": null}}`.
#[must_use]
pub fn error_body(message: &str, kind: &str, code: &str) -> Value {
    json!({"error": {"message": message, "type": kind, "code": code, "param": null}})
}

/// The `error.type` of all seven refusal reasons (usage.md § Cap
/// enforcement); agents match on `code`.
pub const CAP_ERROR_TYPE: &str = "batonly_cap";
