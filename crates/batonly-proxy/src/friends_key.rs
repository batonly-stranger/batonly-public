//! Why the owner's key stopped serving friends' cards (C16 part 4, #1417).
//!
//! The sorter that marks a starter key failed
//! ([`crate::upstream::starter_key_failure`]) decides whether a refusal is
//! the key's at all; this module then names the cause the owner can act
//! on, by the field OpenRouter names it with, never by the refusal's number
//! alone and never by message text (G-c). OpenRouter's own documents
//! ("Handling 402 errors", <https://openrouter.ai/docs/api-reference/limits>,
//! read 15 Dec 2026) name a 402's cause in `error.metadata.limit_source`:
//! `openrouter_credits` (the balance cannot cover the request),
//! `openrouter_key_limit` (the key's own credit limit is spent) and
//! `openrouter_in_flight_budget` (requests still running filled the
//! in-flight budget: a short wait, not a key failure).

use http::StatusCode;
use serde_json::Value;

use crate::reason::Reason;

/// The 402 `limit_source` that names an empty balance.
pub const NO_CREDIT_SOURCE: &str = "openrouter_credits";
/// The `limit_source` that names the key's own credit limit (402 or 403).
pub const KEY_LIMIT_SOURCE: &str = "openrouter_key_limit";
/// The 402 `limit_source` of a full in-flight budget: a wait, so the key
/// is not marked.
pub const IN_FLIGHT_SOURCE: &str = "openrouter_in_flight_budget";

/// What stopped the owner's key, as the owner's notices tell it apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendsKeyCause {
    /// A 401: OpenRouter no longer accepts the key (removed or expired).
    Revoked,
    /// The key's own spending limit is reached.
    Limit,
    /// The account has no credit left.
    NoCredit,
    /// A refusal of the key that names no cause the owner can be told
    /// apart (a 402 with no known `limit_source`, a workspace budget).
    Unnamed,
}

impl FriendsKeyCause {
    /// The code in the connector's status and log.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Limit => "limit",
            Self::NoCredit => "no_credit",
            Self::Unnamed => "unnamed",
        }
    }
}

/// The cause of an upstream refusal of the owner's key on a friend's card,
/// `None` when it is not the key's (the turn fails as any failed turn does).
#[must_use]
pub fn friends_key_cause(status: StatusCode, body: &[u8]) -> Option<FriendsKeyCause> {
    let reason = crate::upstream::starter_key_failure(status, body)?;
    let source = serde_json::from_slice::<Value>(body).ok().and_then(|j| {
        j.get("error")?
            .get("metadata")?
            .get("limit_source")?
            .as_str()
            .map(str::to_owned)
    });
    match (reason, source.as_deref()) {
        (Reason::KeyRevoked, _) => Some(FriendsKeyCause::Revoked),
        (Reason::KeyLimit, _) | (_, Some(KEY_LIMIT_SOURCE)) => Some(FriendsKeyCause::Limit),
        (_, Some(IN_FLIGHT_SOURCE)) if status == StatusCode::PAYMENT_REQUIRED => None,
        (_, Some(NO_CREDIT_SOURCE)) if status == StatusCode::PAYMENT_REQUIRED => {
            Some(FriendsKeyCause::NoCredit)
        }
        _ => Some(FriendsKeyCause::Unnamed),
    }
}

#[cfg(test)]
#[path = "friends_key/tests.rs"]
mod tests;
