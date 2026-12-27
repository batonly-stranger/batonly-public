//! The times on a card (C24, #1425; card.md § Times on a card).
//!
//! A task to an agent offered as cards ([`TaskRecord::card_id`] set: a
//! first pass, a change, or "Something else") carries, under the Batonly
//! task metadata:
//!
//! - `received_at`: when this connector received the pass and made the
//!   task ([`TaskRecord::created_at`]). On the first event and in
//!   `Task.metadata` for the task's whole life.
//! - `ended_at`: when the task ended ([`TaskRecord::terminal_at`]). On the
//!   event that ends it and in `Task.metadata` from then on.
//!
//! When the agent took the card is `wall_clock_started_at`, which every
//! task already carries once it has started. All three are this
//! computer's clock, so "Done in 3 minutes" (`ended_at` minus
//! `wall_clock_started_at`) never mixes two clocks. A refused pass keeps no
//! card ID, so it carries neither: its `REJECTED` answer is immediate.
//!
//! C61 (#1462): a task that ends or is refused with `sharing_paused`
//! carries `received_at` (and `ended_at` once it ended) even when it keeps
//! no card ID (a pass refused while sharing is paused, or one to an agent
//! not offered as cards), so the friend's page can tell it never started.

use serde_json::{Map, Value, json};

use batonly_core::protocol::TaskReason;

use super::Orchestrator;
use crate::store::TaskRecord;

/// The metadata member: when the connector received the pass.
pub(super) const RECEIVED_AT: &str = "received_at";
/// The metadata member: when the task ended.
pub(super) const ENDED_AT: &str = "ended_at";

impl Orchestrator {
    /// A card task's `received_at`, and `ended_at` once it ended; nothing
    /// for any other task, so its metadata is unchanged. A task that ends
    /// with `sharing_paused` (C61) carries the times too, card ID or not.
    pub(super) fn insert_card_times(t: &TaskRecord, m: &mut Map<String, Value>) {
        let paused =
            m.get("reason").and_then(Value::as_str) == Some(TaskReason::SharingPaused.as_str());
        if t.card_id.is_none() && !paused {
            return;
        }
        m.insert(RECEIVED_AT.into(), json!(t.created_at));
        if let Some(e) = t.terminal_at {
            m.insert(ENDED_AT.into(), json!(e));
        }
    }
}
