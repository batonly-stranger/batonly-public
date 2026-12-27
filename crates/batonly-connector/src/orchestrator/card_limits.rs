//! The limits a card ends at (C28, #1429): the `params.code` the friend's
//! slip reads.
//!
//! A task's own reason (`cap_wall_clock`, `cap_spend`) stays as it is for
//! every task. A card ([`TaskRecord::card_id`] set) that ends `FAILED` at
//! one of those caps also carries a code of the friend's page: the time
//! limit's or the cost limit's. A code the end already names (the owner's
//! key, [`super::friends_key::FRIENDS_KEY_FAILED`], or one of its own) is
//! kept: that is the cause the friend is told.

use batonly_core::a2a::TaskState;
use batonly_core::protocol::TaskReason;
use serde_json::{Map, Value, json};

use crate::store::TaskRecord;

/// The `params.code` of a card that ran out of its time
/// ([`crate::daemon::pair_invite::ADMISSION_WALL_CLOCK_S`] at most, C28).
pub const LIMIT_TIME: &str = "limit_time";
/// The `params.code` of a card that reached its spend limit
/// ([`crate::daemon::ADMISSION_SPEND_USD`] at most, C16).
pub const LIMIT_COST: &str = "limit_cost";

/// The card code for the end `reason`, if it is a limit's.
fn code_of(reason: TaskReason) -> Option<&'static str> {
    match reason {
        TaskReason::CapWallClock => Some(LIMIT_TIME),
        TaskReason::CapSpend => Some(LIMIT_COST),
        _ => None,
    }
}

/// Adds the limit's code to `fields` when `t` is a card ending `state`
/// `FAILED` at a limit and no code is given yet.
pub(super) fn insert_limit_code(t: &TaskRecord, state: TaskState, fields: &mut Map<String, Value>) {
    if t.card_id.is_none() || state != TaskState::Failed || fields.contains_key("code") {
        return;
    }
    let code = fields
        .get("reason")
        .cloned()
        .and_then(|v| serde_json::from_value::<TaskReason>(v).ok())
        .and_then(code_of);
    if let Some(code) = code {
        fields.insert("code".into(), json!(code));
    }
}

#[cfg(test)]
mod ceiling_tests;
#[cfg(test)]
mod tests;
