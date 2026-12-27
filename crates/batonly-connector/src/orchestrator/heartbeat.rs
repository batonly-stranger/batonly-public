//! Signs of life for A (#408; task-lifecycle.md § Heartbeat and turn end).
//!
//! - **Heartbeat.** While a task's turn runs (`WORKING`, its driver
//!   running, no cancel pending, the connector not ending it), at most one
//!   `statusUpdate` per [`BEAT_EVERY_S`] per task, counted from the later of
//!   the last heartbeat and the task's last state change. It repeats
//!   `WORKING` with no message and only the Batonly metadata member `beat`
//!   (a counter): no text, no spend, no model data. It is checked and
//!   queued in one store transaction, so none goes after the task ended,
//!   and it is not recorded among the task's events. The envelope side
//!   gives it a short lifetime ([`crate::outbox::is_heartbeat`]) and
//!   drops it, first of all, when the peer's byte budget is short.
//! - **Turn ended.** An ended task whose turn might still run
//!   (`runtime_may_continue: true`) that the connector has since seen
//!   settled ([`super::context_queue`]) gets one more `statusUpdate` in its
//!   ended state with `turn_ended: true` ([`Self::settle_lost_turns`] asks
//!   the runtime from the tick, within [`super::Config::turn_end_grace`]).

use batonly_core::a2a::{StreamResponse, TaskState, TaskStatus, TaskStatusUpdateEvent};
use batonly_core::types::{Mode, Timestamp};
use serde_json::{Map, json};

use super::{Orchestrator, ext};
use crate::outbox::{BEAT, Outbound};
use crate::store::TaskRecord;

/// The least time between two signs of life for one task, seconds.
pub(crate) const BEAT_EVERY_S: i64 = 60;

/// The heartbeats sent for one task.
#[derive(Debug, Clone, Copy)]
pub(super) struct Beat {
    /// When the last one was queued.
    last: Timestamp,
    /// How many have been, the last included.
    n: u64,
}

impl Orchestrator {
    /// Queue a heartbeat for each of `open` whose turn runs and that has
    /// sent no sign of life for [`BEAT_EVERY_S`] at `now`; forget the
    /// counts of tasks no longer `WORKING`. A store failure is logged and
    /// the others go on; the caller flushes.
    pub(super) fn send_heartbeats(&self, open: &[TaskRecord], now: Timestamp) {
        let mut beats = self
            .inner
            .beats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        beats.retain(|id, _| {
            open.iter()
                .any(|t| t.task_id == *id && t.state == TaskState::Working)
        });
        for t in open {
            if t.state != TaskState::Working
                || t.cancel_pending
                || !self.driver_running(&t.task_id)
                || self.is_ending(&t.task_id)
            {
                continue;
            }
            let prev = beats.get(&t.task_id).copied();
            let since = prev.map_or(t.status_at, |b| b.last.max(t.status_at));
            if now < since.plus_seconds(BEAT_EVERY_S) {
                continue;
            }
            let n = prev.map_or(1, |b| b.n.saturating_add(1));
            let msg = Self::message_to(t, heartbeat_event(t, n, now));
            match self.inner.store.enqueue_while_working(
                &t.task_id,
                now,
                std::slice::from_ref(&msg),
            ) {
                Ok(true) => {
                    beats.insert(t.task_id.clone(), Beat { last: now, n });
                }
                Ok(false) => {
                    beats.remove(&t.task_id);
                }
                Err(e) => batonly_core::elog!(
                    "batonly-connector: task {}: heartbeat not queued: {e}",
                    t.task_id
                ),
            }
        }
    }

    /// Ask the runtime about each task that ended within
    /// [`super::Config::turn_end_grace`] with `runtime_may_continue: true`
    /// and has not been seen settled ([`Self::settle_each`], which marks a
    /// settled one and sends A its `turn_ended`), whether or not a later
    /// task waits in its runtime context. Not a Mode 3 task: its turn ran
    /// in A's sandbox, not in B's runtime. A store failure is logged.
    pub(super) async fn settle_lost_turns(&self, now: Timestamp) {
        let grace = i64::try_from(self.inner.config.turn_end_grace.as_secs()).unwrap_or(i64::MAX);
        let ended = match self
            .inner
            .store
            .unsettled_ended_since(now.plus_seconds(-grace))
        {
            Ok(e) => e,
            Err(e) => {
                batonly_core::elog!("batonly-connector: lost turns not checked: {e}");
                return;
            }
        };
        let ended: Vec<TaskRecord> = ended
            .into_iter()
            .filter(|t| t.mode != Mode::AHostsExecution && may_continue(t))
            .collect();
        if !ended.is_empty() {
            let _ = self.settle_each(ended).await;
        }
    }

    /// `r`, an ended task just seen settled: if it ended saying its turn
    /// might go on (`runtime_may_continue: true`), it now says the turn
    /// ended (`turn_ended: true`, kept in its metadata, so `GetTask` says
    /// it too), and the returned event repeats its ended state with that.
    pub(super) fn note_turn_ended(r: &mut TaskRecord, now: Timestamp) -> Vec<super::OutboxMessage> {
        if !r.state.is_terminal() || !may_continue(r) || r.meta.contains_key(TURN_ENDED) {
            return Vec::new();
        }
        r.meta.insert(TURN_ENDED.into(), json!(true));
        vec![Self::restate_event(r, now)]
    }
}

/// The Batonly metadata member that says a lost turn has ended.
pub(crate) const TURN_ENDED: &str = "turn_ended";

/// Whether `t` ended saying its runtime turn might go on.
fn may_continue(t: &TaskRecord) -> bool {
    t.meta
        .get("runtime_may_continue")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}

/// Heartbeat number `n` of `WORKING` task `t` at `now`.
fn heartbeat_event(t: &TaskRecord, n: u64, now: Timestamp) -> Outbound {
    let mut fields = Map::new();
    fields.insert(BEAT.into(), json!(n));
    Outbound::Event {
        event: StreamResponse::StatusUpdate(TaskStatusUpdateEvent {
            task_id: t.task_id.clone(),
            context_id: t.context_id.clone(),
            status: TaskStatus {
                state: TaskState::Working,
                message: None,
                timestamp: Some(now),
            },
            metadata: Some(ext(fields)),
        }),
    }
}
