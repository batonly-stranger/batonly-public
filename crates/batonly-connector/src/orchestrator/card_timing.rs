//! Three timed lines per card in the connector log (C101, item for Tess's 152 s Windows card): when the turn
//! started, when the agent answered (and how long it took), and, in `daemon/relay.rs`, when the result was sent to the
//! relay (its size and how long the send took). Never any card content, name or key: the task's short ID, the runtime's
//! kind, a fixed word for how the agent ended, and milliseconds.

use super::Orchestrator;
use super::drive::failure_reason;
use crate::notices::short_task;
use crate::runtime::RuntimeState;

/// How many turn starts are remembered at most: a turn whose answer never comes leaves its entry, so the map is cut.
const MAX_TURNS: usize = 4096;

/// How the agent ended, in a fixed word: `None` for a state that is not an answer (the turn goes on).
pub(super) fn answer_word(state: RuntimeState) -> Option<String> {
    Some(match state {
        RuntimeState::Completed => "completed".to_owned(),
        RuntimeState::Failed(f) => format!("failed, {}", failure_reason(f).as_str()),
        RuntimeState::InputRequired => "input required".to_owned(),
        RuntimeState::Rejected => "rejected".to_owned(),
        RuntimeState::Canceled => "canceled".to_owned(),
        RuntimeState::NotFound => "not found".to_owned(),
        RuntimeState::Submitted | RuntimeState::Working | RuntimeState::AuthRequired => {
            return None;
        }
    })
}

impl Orchestrator {
    /// The turn is about to be sent to the runtime: one line, and the clock's reading for the answer's line.
    pub(super) fn log_turn_started(&self, task_id: &str, taken_at: batonly_core::types::Timestamp) {
        let now = self.now().unix_millis();
        {
            let mut turns = self.lock_turns();
            if turns.len() >= MAX_TURNS
                && let Some(oldest) = turns
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone())
            {
                turns.remove(&oldest);
            }
            turns.insert(task_id.to_owned(), now);
        }
        batonly_core::elog!(
            "batonly-connector: task {}: turn started ({}), {:.1} s after the card was taken",
            short_task(task_id),
            self.inner.adapter.info().kind,
            std::time::Duration::from_millis(
                u64::try_from(now.saturating_sub(taken_at.unix_millis())).unwrap_or(0)
            )
            .as_secs_f64()
        );
    }

    /// The runtime answered (or ended) the turn: one line, with the time since [`Self::log_turn_started`].
    pub(super) fn log_agent_answered(&self, task_id: &str, state: RuntimeState) {
        let Some(how) = answer_word(state) else {
            return;
        };
        let started = self.lock_turns().remove(task_id);
        match started {
            Some(at) => batonly_core::elog!(
                "batonly-connector: task {}: agent answered ({how}) after {} ms",
                short_task(task_id),
                self.now().unix_millis().saturating_sub(at)
            ),
            None => batonly_core::elog!(
                "batonly-connector: task {}: agent answered ({how})",
                short_task(task_id)
            ),
        }
    }

    /// The task ended without an answer to log (canceled, replaced): its turn is forgotten.
    pub(super) fn forget_turn(&self, task_id: &str) {
        self.lock_turns().remove(task_id);
    }

    fn lock_turns(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, i64>> {
        self.inner
            .turn_started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Orchestrator {
    /// A card held `SUBMITTED` because the runtime is not ready (item F3): one line with the reason, as a fixed word,
    /// and how long the readiness check took. Never the runtime's own text.
    pub(super) fn log_held_for_readiness(task_id: &str, why: &str, check_ms: i64) {
        batonly_core::elog!(
            "batonly-connector: task {}: held, the runtime is {why} (the readiness check took {check_ms} ms)",
            short_task(task_id)
        );
    }
}

#[cfg(test)]
#[path = "card_timing_tests.rs"]
mod tests;
