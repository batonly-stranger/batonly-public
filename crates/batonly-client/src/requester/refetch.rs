//! Reading a task again when B says an event about it could not be sent in
//! full (task-lifecycle.md § Reconciliation on A's side, *Shortened
//! events*).
//!
//! B's connector replaces a task's status or full-task event that can never
//! be delivered (too large for an envelope, say) with a short status event:
//! the same state, no message or artifacts, and `refetch: true` in its
//! Batonly metadata. A takes the state from it as from any status event,
//! then reads the task with `GetTask` and takes the rest (artifacts, the
//! status message) from the answer, as reconciliation does.
//!
//! A `requester/refetch/<local id>` row ([`Row`]) keeps what was asked. B,
//! not A, decides when a short event comes, so A bounds what it asks:
//!
//! - **Once per state.** At most one refetch per task per state B names,
//!   and one in all once the task has ended: by the state the short event
//!   names, or by the state A holds for the task (whatever event ended
//!   it). A short event for a state already read again only sets the
//!   state.
//! - **One at a time.** While a refetch is asked and unanswered (up to
//!   [`REFETCH_WAIT_MS`]), a short event asks nothing more: B answers in
//!   order, so the answer A waits for is at least as new.
//! - **Spaced out.** A refetch wanted within [`REFETCH_SPACING_MS`] of B's
//!   last answer for the task waits until then (reconciliation, every
//!   minute or so, asks it), and at most [`PEER_REFETCHES`] are asked of one
//!   device per [`PEER_WINDOW_MS`]; the rest wait the same way.
//! - **No loop.** Only an `a2a.event` can want a refetch. B's answer to
//!   `GetTask` is a response, never read for `refetch`, and any answer
//!   (the task, or an error) ends the refetch.
//! - The wanted refetch is committed with the event, and the asked one with
//!   its `GetTask`, which also counts as the task's `GetTask` for the
//!   once-per-10-minutes reconciliation limit.
//! - **Asked again when an ended task gets no answer.** Reconciliation
//!   keeps asking about an open task, but an ended one is read only
//!   through its refetch. So when that `GetTask` gets no answer (B was
//!   away until the request expired, say), it is asked again: at most
//!   [`MAX_REASKS`] more times, [`REASK_AFTER_MS`] after the one before
//!   (10 minutes, 1 hour, 24 hours). Any answer ends it. A late answer is
//!   still taken: its request row is kept for as long as it can arrive.
//! - **Kept until asked.** A refetch that could not be queued (the store
//!   failed, say) stays wanted and is tried again by reconciliation, at
//!   most once per [`REFETCH_RETRY_MS`]. It is dropped only when it can
//!   never be asked: the pair is gone or its key can't be used, A no longer
//!   holds the task, or B's ID for it is longer than A takes.
//!
//! Unpairing a device removes the rows of its tasks and its count
//! ([`Requester::forget_refetches`]).

use batonly_core::a2a::StreamResponse;
use batonly_core::types::DeviceId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{GET_TASK, GET_TASK_EVERY_MS, Requester, Result, ext, model_state, now_ms};
use crate::model::TaskState;

/// `<prefix><local id>`: a task's [`Row`].
pub(super) const REFETCH: &str = "requester/refetch/";

/// `<prefix><device id>`: refetches asked of a device in the current
/// window ([`PeerRate`]).
const PEER_RATE: &str = "requester/refetch_rate/";

/// How long an asked refetch waits for B's answer before it is given up
/// (an open task's), or asked again the first time (an ended task's).
pub(super) const REFETCH_WAIT_MS: u64 = GET_TASK_EVERY_MS;

/// Most times the unanswered refetch of an ended task is asked again.
pub(super) const MAX_REASKS: u32 = 3;

/// How long the refetch of an ended task waits for B's answer before it
/// is asked again, by how often it was asked again before: 10 minutes, 1
/// hour, then 24 hours (as long as a `GetTask` waits for B at the relay).
pub(super) const REASK_AFTER_MS: [u64; MAX_REASKS as usize] =
    [REFETCH_WAIT_MS, 60 * 60 * 1000, 24 * 60 * 60 * 1000];

/// Least time between B's answer to a task's refetch and the next one.
pub(super) const REFETCH_SPACING_MS: u64 = 60_000;

/// Least time between two tries to queue a task's refetch after one
/// failed: the reconciliation limit.
pub(super) const REFETCH_RETRY_MS: u64 = GET_TASK_EVERY_MS;

/// Most refetches asked of one device per [`PEER_WINDOW_MS`].
pub(super) const PEER_REFETCHES: u32 = 30;

/// The window [`PEER_REFETCHES`] counts in.
pub(super) const PEER_WINDOW_MS: u64 = 60_000;

/// What A asked about one task.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Row {
    /// A refetch is wanted and not asked yet.
    #[serde(default)]
    pub(super) wanted: bool,
    /// When the refetch was asked; cleared by B's answer or after
    /// [`REFETCH_WAIT_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) asked_ms: Option<u64>,
    /// When B last answered a refetch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) answered_ms: Option<u64>,
    /// When queuing the wanted refetch last failed; cleared once it is
    /// asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) failed_ms: Option<u64>,
    /// How often the refetch of the ended task was asked again for want
    /// of an answer (at most [`MAX_REASKS`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(super) reasks: u32,
    /// The states (A2A names) a refetch was wanted for.
    #[serde(default)]
    pub(super) states: Vec<String>,
    /// A refetch was wanted for an ended task: no more.
    #[serde(default)]
    pub(super) ended: bool,
}

/// Refetches asked of one device since `from_ms`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct PeerRate {
    from_ms: u64,
    n: u32,
}

/// The state B's shortened event names: a status event with
/// `refetch: true` in its Batonly metadata.
pub(super) fn refetch_state(ev: &StreamResponse) -> Option<batonly_core::a2a::TaskState> {
    match ev {
        StreamResponse::StatusUpdate(s)
            if ext(s.metadata.as_ref()).get("refetch") == Some(&Value::Bool(true)) =>
        {
            Some(s.status.state)
        }
        _ => None,
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn row_text(row: &Row) -> String {
    serde_json::to_string(row).unwrap_or_else(|_| "{}".into())
}

impl Requester {
    fn refetch_row(&self, key: &str) -> Result<Option<Row>> {
        Ok(self
            .store
            .meta(key)?
            .map(|v| serde_json::from_str(&v).unwrap_or_default()))
    }

    /// The row that marks a refetch of `local_id` wanted for `state`, to
    /// commit with the event; none when one is already wanted, asked and
    /// still waiting for B's answer, or was wanted for this state (or for
    /// an ended task) before. The task counts as ended when `state` is an
    /// ended one, or the task A holds has ended already (by any event, a
    /// shortened one or not): then one refetch in all, whatever states
    /// B's later events name.
    pub(super) fn plan_refetch(
        &self,
        local_id: &str,
        state: batonly_core::a2a::TaskState,
    ) -> Result<Option<(String, String)>> {
        let key = format!("{REFETCH}{local_id}");
        let mut row = self.refetch_row(&key)?.unwrap_or_default();
        let waiting = row
            .asked_ms
            .is_some_and(|at| now_ms().saturating_sub(at) < REFETCH_WAIT_MS);
        let name = serde_json::to_value(state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let ended = model_state(state).is_some_and(TaskState::is_terminal)
            || self
                .store
                .task(local_id)?
                .is_some_and(|t| t.state.is_some_and(TaskState::is_terminal));
        if row.wanted || waiting || row.ended || (!ended && row.states.contains(&name)) {
            return Ok(None);
        }
        if !row.states.contains(&name) {
            row.states.push(name);
        }
        row.ended = ended;
        row.wanted = true;
        row.asked_ms = None;
        row.failed_ms = None;
        Ok(Some((key, row_text(&row))))
    }

    /// Queue `GetTask` for every refetch wanted that is due. One asked
    /// more than [`REFETCH_WAIT_MS`] ago with no answer is given up, or,
    /// for an ended task, wanted again (at most [`MAX_REASKS`] times,
    /// [`REASK_AFTER_MS`] apart). Returns how many were asked.
    ///
    /// # Errors
    ///
    /// The store fails. A refetch that can never be asked (the pair is
    /// gone or its key can't be used, the task is gone, B's ID for it is
    /// longer than A takes) is dropped. One that could not be queued this
    /// time is logged and kept: a later pass tries again, at most once per
    /// [`REFETCH_RETRY_MS`].
    pub(super) fn serve_refetches(&mut self) -> Result<usize> {
        let mut n = 0;
        let now = now_ms();
        for (key, text) in self.store.meta_prefixed(REFETCH)? {
            let mut row: Row = serde_json::from_str(&text).unwrap_or_default();
            let local_id = &key[REFETCH.len()..];
            if !row.wanted {
                self.unanswered(&key, local_id, &mut row, now)?;
            }
            if !row.wanted {
                // Nothing more to keep for a task A no longer holds.
                if row.asked_ms.is_none() && self.store.task(local_id)?.is_none() {
                    self.store.delete_meta(&key)?;
                }
                continue;
            }
            // Too soon after B's last answer, or after a try that failed:
            // a later pass asks.
            if row
                .answered_ms
                .is_some_and(|at| now.saturating_sub(at) < REFETCH_SPACING_MS)
                || row
                    .failed_ms
                    .is_some_and(|at| now.saturating_sub(at) < REFETCH_RETRY_MS)
            {
                continue;
            }
            // Never asked: the task or the pair is gone, its key can't be
            // used, or B's ID is longer than A takes (kept by an earlier
            // build).
            let target = self.store.task(local_id)?.and_then(|t| {
                let id = t
                    .task_id
                    .clone()
                    .filter(|id| id.len() <= crate::bounds::MAX_TASK_ID_BYTES)?;
                let peer: DeviceId = Self::task_peer(&t).ok()?;
                self.peers
                    .get(&peer)
                    .is_some_and(|r| !r.enc_key_invalid())
                    .then_some((peer, id))
            });
            let Some((peer, id)) = target else {
                row.wanted = false;
                self.store.set_meta(&key, &row_text(&row))?;
                continue;
            };
            // At most PEER_REFETCHES per device per window: a later pass
            // asks the rest.
            let rate_key = format!("{PEER_RATE}{peer}");
            let mut rate: PeerRate = self
                .store
                .meta(&rate_key)?
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or_default();
            if now.saturating_sub(rate.from_ms) >= PEER_WINDOW_MS {
                rate = PeerRate { from_ms: now, n: 0 };
            }
            if rate.n >= PEER_REFETCHES {
                continue;
            }
            rate.n += 1;
            let mut asked = row.clone();
            asked.wanted = false;
            asked.asked_ms = Some(now);
            asked.failed_ms = None;
            // In the GetTask's transaction.
            let meta = vec![
                (key.clone(), row_text(&asked)),
                (format!("{GET_TASK}{local_id}"), now.to_string()),
                (
                    rate_key,
                    json!({"from_ms": rate.from_ms, "n": rate.n}).to_string(),
                ),
            ];
            if let Err(e) = self.a2a_with_meta(
                &peer,
                "GetTask",
                json!({"id": id}),
                None,
                local_id,
                None,
                meta,
            ) {
                batonly_core::elog!(
                    "batonly: reading task {} again from {peer}: {e}",
                    crate::bounds::shown_id(&id)
                );
                // Still wanted: tried (and logged) again by a pass after
                // REFETCH_RETRY_MS, not by every pass. It counts as the
                // task's GetTask meanwhile, so reconciliation doesn't try
                // the same request in between.
                row.failed_ms = Some(now);
                self.store.write_meta(
                    &[
                        (key.clone(), row_text(&row)),
                        (format!("{GET_TASK}{local_id}"), now.to_string()),
                    ],
                    &[],
                )?;
                continue;
            }
            n += 1;
        }
        Ok(n)
    }

    /// `row`'s refetch was asked: if it has no answer once its wait is
    /// over, it is given up, or, for an ended task, wanted again. An ended
    /// task is read through its refetch alone (reconciliation asks about
    /// open ones only), so it is asked again up to [`MAX_REASKS`] times,
    /// each [`REASK_AFTER_MS`] after the one before. The row is stored
    /// when it changed.
    fn unanswered(&self, key: &str, local_id: &str, row: &mut Row, now: u64) -> Result<()> {
        let Some(at) = row.asked_ms else {
            return Ok(());
        };
        let reask = REASK_AFTER_MS
            .get(row.reasks as usize)
            .copied()
            .filter(|_| self.task_ended(local_id));
        if now.saturating_sub(at) < reask.unwrap_or(REFETCH_WAIT_MS) {
            return Ok(());
        }
        row.asked_ms = None;
        if reask.is_some() {
            row.wanted = true;
            row.reasks += 1;
        }
        self.store.set_meta(key, &row_text(row))?;
        Ok(())
    }

    /// Whether the task A holds as `local_id` has ended. A task that is
    /// gone, or that can't be read, counts as not ended.
    fn task_ended(&self, local_id: &str) -> bool {
        self.store
            .task(local_id)
            .ok()
            .flatten()
            .is_some_and(|t| t.state.is_some_and(TaskState::is_terminal))
    }

    /// `peer` is unpaired: remove what A kept about refetches of its tasks
    /// (their rows, and those of tasks A no longer holds) and the count of
    /// what was asked of it.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn forget_refetches(&self, peer: &DeviceId) -> Result<()> {
        self.store.delete_meta(&format!("{PEER_RATE}{peer}"))?;
        for (key, _) in self.store.meta_prefixed(REFETCH)? {
            let theirs = self
                .store
                .task(&key[REFETCH.len()..])?
                .is_none_or(|t| Self::task_peer(&t).ok().as_ref() == Some(peer));
            if theirs {
                self.store.delete_meta(&key)?;
            }
        }
        Ok(())
    }

    /// B answered a `GetTask` about `local_id` (with the task or an
    /// error): an asked refetch is over, and the next waits
    /// [`REFETCH_SPACING_MS`].
    pub(super) fn refetch_answered(&self, local_id: &str) -> Result<()> {
        let key = format!("{REFETCH}{local_id}");
        if let Some(mut row) = self.refetch_row(&key)?
            && row.asked_ms.is_some()
        {
            row.asked_ms = None;
            row.answered_ms = Some(now_ms());
            self.store.set_meta(&key, &row_text(&row))?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use serde_json::{Value, json};

    use super::super::peer_tests::{B, a_paired_with};
    use super::super::{RPC, Received};
    use super::*;
    use crate::model::TaskState;

    /// `a2a.event` with a status event for B's task `tid`.
    fn status_of(tid: &str, state: &str, ext: &Value) -> Value {
        json!({"a2a_version": "1.0", "event": {"statusUpdate": {
            "taskId": tid, "contextId": "c",
            "status": {"state": state},
            "metadata": {batonly_core::a2a::TASK_EXTENSION: ext}}}})
    }

    fn status(state: &str, ext: &Value) -> Value {
        status_of("t1", state, ext)
    }

    fn short(state: &str) -> Value {
        status(state, &json!({"refetch": true}))
    }

    /// How many requests A has queued about task `l` (only `GetTask`s in
    /// these tests).
    fn asked(a: &Requester) -> usize {
        a.store
            .outbox_pending()
            .unwrap()
            .iter()
            .filter(|e| e.local_id.as_deref() == Some("l"))
            .count()
    }

    /// The RPC ID of the `GetTask` about `l` still waiting for an answer.
    fn open_get_task(a: &Requester) -> String {
        let ids: Vec<String> = a
            .store
            .meta_prefixed(RPC)
            .unwrap()
            .into_iter()
            .filter(|(_, v)| {
                let v: Value = serde_json::from_str(v).unwrap();
                v["method"] == "GetTask" && v["local_id"] == "l"
            })
            .map(|(k, _)| k[RPC.len()..].to_owned())
            .collect();
        assert_eq!(ids.len(), 1, "{ids:?}");
        ids[0].clone()
    }

    fn answer(b: &mut B, a: &Requester, rpc: Value) -> Value {
        let mut rpc = rpc;
        rpc["jsonrpc"] = json!("2.0");
        rpc["id"] = json!(open_get_task(a));
        b.envelope(a, "a2a.response", json!({ "rpc": rpc }))
    }

    fn accepted(r: &Received) {
        assert!(matches!(r, Received::Accepted { .. }), "{r:?}");
    }

    fn row(a: &Requester) -> Row {
        serde_json::from_str(&a.store.meta(&format!("{REFETCH}l")).unwrap().unwrap()).unwrap()
    }

    /// As if B's last answer came `ms` ago.
    fn answered_ago(a: &Requester, ms: u64) {
        let mut r = row(a);
        r.answered_ms = Some(now_ms() - ms);
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&r))
            .unwrap();
    }

    fn completed_task(id: &str) -> Value {
        json!({"id": id, "contextId": "c",
            "status": {"state": "TASK_STATE_COMPLETED",
                "message": {"messageId": "m1", "role": "ROLE_AGENT", "parts": [{"text": "All done."}]}},
            "artifacts": [{"artifactId": "a1", "name": "result", "parts": [{"text": "the result"}]}],
            "metadata": {batonly_core::a2a::TASK_EXTENSION: {"refetch": true}}})
    }

    /// B's shortened final event: A takes the state, asks `GetTask` once
    /// (not again for a second shortened event while it waits), and the
    /// answer brings the result and the message. A `refetch` in the
    /// answer asks nothing more; its request row goes.
    #[test]
    fn a_shortened_final_event_reads_the_task_again_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!(t.state, Some(TaskState::Completed));
        assert_eq!(t.artifacts.len(), 0);
        assert_eq!(asked(&a), 1, "one GetTask");
        // Counts as the task's GetTask for reconciliation, in the same
        // commit as the request.
        assert!(a.store.meta(&format!("{GET_TASK}l")).unwrap().is_some());
        assert!(row(&a).asked_ms.is_some());
        // Another shortened event while it waits: nothing more.
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(a.reconcile().unwrap(), 0);
        assert_eq!(asked(&a), 1);

        let rpc = open_get_task(&a);
        let env = answer(&mut b, &a, json!({ "result": completed_task("t1") }));
        accepted(&a.receive(&env).unwrap());
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!(t.state, Some(TaskState::Completed));
        assert_eq!(t.artifacts.len(), 1);
        assert_eq!(t.artifacts[0].text.as_deref(), Some("the result"));
        assert_eq!(t.status_message.as_deref(), Some("All done."));
        assert!(
            a.store.meta(&format!("{RPC}{rpc}")).unwrap().is_none(),
            "the request row goes with its answer"
        );
        let r = row(&a);
        assert!(!r.wanted && r.asked_ms.is_none() && r.answered_ms.is_some());
        assert_eq!(a.reconcile().unwrap(), 0);
        assert_eq!(asked(&a), 1, "no second GetTask");
    }

    /// B keeps sending a shortened event after each answer: A asks once
    /// per state, once in all for an ended task, and never sooner than
    /// `REFETCH_SPACING_MS` after an answer.
    #[test]
    fn b_repeating_shortened_events_gets_a_bounded_number_of_get_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let states = [
            "TASK_STATE_WORKING",
            "TASK_STATE_INPUT_REQUIRED",
            "TASK_STATE_WORKING",
            "TASK_STATE_COMPLETED",
            "TASK_STATE_FAILED",
            "TASK_STATE_COMPLETED",
        ];
        for round in 0..30 {
            let state = states[round % states.len()];
            let env = b.envelope(&a, "a2a.event", short(state));
            accepted(&a.receive(&env).unwrap());
            // Even long after the last answer.
            if a.store.meta(&format!("{REFETCH}l")).unwrap().is_some() {
                answered_ago(&a, REFETCH_SPACING_MS + 1);
            }
            a.reconcile().unwrap();
            if row(&a).asked_ms.is_some() {
                let env = answer(
                    &mut b,
                    &a,
                    json!({"error": {"code": -32603, "message": "x"}}),
                );
                accepted(&a.receive(&env).unwrap());
            }
        }
        // WORKING, INPUT_REQUIRED and one ended state.
        assert_eq!(asked(&a), 3);

        // Spacing: a new state soon after an answer waits.
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_WORKING"));
        accepted(&a.receive(&env).unwrap());
        let env = answer(
            &mut b,
            &a,
            json!({"error": {"code": -32603, "message": "x"}}),
        );
        accepted(&a.receive(&env).unwrap());
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(asked(&a), 1, "waits");
        assert!(row(&a).wanted);
        assert_eq!(a.reconcile().unwrap(), 0);
        answered_ago(&a, REFETCH_SPACING_MS + 1);
        assert_eq!(a.reconcile().unwrap(), 1);
        assert_eq!(asked(&a), 2);
    }

    /// At most `PEER_REFETCHES` of one device per window; the rest wait.
    #[test]
    fn refetches_of_one_device_are_capped_per_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let mut base = a.store.task("l").unwrap().unwrap();
        for i in 0..=PEER_REFETCHES {
            base.local_id = format!("l{i}");
            base.task_id = Some(format!("u{i}"));
            base.touch();
            a.store.put_task(&base).unwrap();
            let env = b.envelope(
                &a,
                "a2a.event",
                status_of(
                    &format!("u{i}"),
                    "TASK_STATE_WORKING",
                    &json!({"refetch": true}),
                ),
            );
            accepted(&a.receive(&env).unwrap());
        }
        let queued = a.store.outbox_pending().unwrap().len();
        assert_eq!(queued, PEER_REFETCHES as usize);
        let waiting = a
            .store
            .meta_prefixed(REFETCH)
            .unwrap()
            .into_iter()
            .filter(|(_, v)| serde_json::from_str::<Row>(v).unwrap().wanted)
            .count();
        assert_eq!(waiting, 1);
    }

    /// A result file of B's, as an artifact of a task.
    fn file_artifact() -> Value {
        let (_, secret) = batonly_core::blob::seal(b"the file").unwrap();
        let blob = secret.to_ref(
            &"019a7a3e-6000-7000-8000-0000000000b1".parse().unwrap(),
            super::super::now().plus_seconds(3600),
        );
        let part = blob.to_part(Some("out.txt".into()), Some("text/plain".into()));
        json!({"artifactId": "f1", "name": "out.txt", "parts": [part]})
    }

    /// An answer about another task than the one B named is not taken:
    /// not its state, message or results, and not its result files. The
    /// same answer about the task asked about is taken, files and all.
    #[test]
    fn an_answer_about_another_task_is_not_taken() {
        for (named, taken) in [("other", false), ("t1", true)] {
            let dir = tempfile::tempdir().unwrap();
            let mut b = B::new();
            let mut a = a_paired_with(dir.path(), &b);
            let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
            accepted(&a.receive(&env).unwrap());
            let rpc = open_get_task(&a);
            let mut task = completed_task(named);
            task["artifacts"]
                .as_array_mut()
                .unwrap()
                .push(file_artifact());
            let env = answer(&mut b, &a, json!({ "result": task }));
            accepted(&a.receive(&env).unwrap());
            let t = a.store.task("l").unwrap().unwrap();
            assert_eq!(t.task_id.as_deref(), Some("t1"));
            assert_eq!(t.artifacts.len(), if taken { 2 } else { 0 }, "{named}");
            assert_eq!(t.status_message.is_some(), taken, "{named}");
            assert_eq!(
                a.result_files("l").unwrap().len(),
                usize::from(taken),
                "{named}: no file reference of another task is kept"
            );
            // Either way it was the answer: the request row goes and the
            // refetch is over.
            assert!(a.store.meta(&format!("{RPC}{rpc}")).unwrap().is_none());
            assert!(row(&a).asked_ms.is_none());
        }
    }

    /// "One in all once the task has ended" holds whatever ended it: after
    /// an ordinary final event, B's shortened events for five more states
    /// get one `GetTask`, however often B answers.
    #[test]
    fn an_ended_task_is_read_again_once_whatever_states_b_names() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        // Ended by an ordinary event, not a shortened one.
        let env = b.envelope(&a, "a2a.event", status("TASK_STATE_COMPLETED", &json!({})));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(
            a.store.task("l").unwrap().unwrap().state,
            Some(TaskState::Completed)
        );
        assert_eq!(asked(&a), 0);
        for state in [
            "TASK_STATE_SUBMITTED",
            "TASK_STATE_WORKING",
            "TASK_STATE_INPUT_REQUIRED",
            "TASK_STATE_AUTH_REQUIRED",
            "TASK_STATE_FAILED",
        ] {
            let env = b.envelope(&a, "a2a.event", short(state));
            accepted(&a.receive(&env).unwrap());
            // B answers at once, and the spacing is long over.
            for _ in 0..2 {
                if row(&a).asked_ms.is_some() {
                    let env = answer(
                        &mut b,
                        &a,
                        json!({"error": {"code": -32603, "message": "x"}}),
                    );
                    accepted(&a.receive(&env).unwrap());
                }
                answered_ago(&a, REFETCH_SPACING_MS + 1);
                a.reconcile().unwrap();
            }
        }
        assert_eq!(asked(&a), 1, "one GetTask for the ended task");
        assert!(row(&a).ended);
        assert_eq!(
            a.store.task("l").unwrap().unwrap().state,
            Some(TaskState::Completed)
        );
    }

    /// Whether queuing an envelope fails from now on (as a store that
    /// can't be written does).
    fn outbox_fails(a: &Requester, fails: bool) {
        let sql = if fails {
            "CREATE TRIGGER outbox_fails BEFORE INSERT ON outbox
             BEGIN SELECT RAISE(ABORT, 'outbox closed'); END;"
        } else {
            "DROP TRIGGER outbox_fails;"
        };
        a.store.lock_for_tests().execute_batch(sql).unwrap();
    }

    fn get_task_stamp(a: &Requester) -> Option<u64> {
        a.store
            .meta(&format!("{GET_TASK}l"))
            .unwrap()
            .and_then(|v| v.parse().ok())
    }

    /// A refetch of an ended task that could not be queued stays wanted:
    /// passes within the retry time leave it alone, the first one after it
    /// asks, and the answer brings the result.
    #[test]
    fn a_refetch_that_could_not_be_queued_is_kept_and_asked_later() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        outbox_fails(&a, true);
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(
            a.store.task("l").unwrap().unwrap().state,
            Some(TaskState::Completed)
        );
        assert_eq!(asked(&a), 0);
        let r = row(&a);
        assert!(r.wanted && r.failed_ms.is_some() && r.asked_ms.is_none());
        assert!(get_task_stamp(&a).is_some(), "counts as the task's GetTask");
        // Queuing works again, but the try is not repeated on every pass.
        outbox_fails(&a, false);
        for _ in 0..3 {
            assert_eq!(a.reconcile().unwrap(), 0);
        }
        assert_eq!(asked(&a), 0);
        assert!(row(&a).wanted, "kept");
        // After the retry time the next pass asks.
        let mut r = row(&a);
        r.failed_ms = Some(now_ms() - REFETCH_RETRY_MS - 1);
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&r))
            .unwrap();
        assert_eq!(a.reconcile().unwrap(), 1);
        assert_eq!(asked(&a), 1);
        let r = row(&a);
        assert!(!r.wanted && r.asked_ms.is_some() && r.failed_ms.is_none());
        let env = answer(&mut b, &a, json!({ "result": completed_task("t1") }));
        accepted(&a.receive(&env).unwrap());
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!(t.artifacts.len(), 1);
        assert_eq!(t.status_message.as_deref(), Some("All done."));
    }

    /// A refetch that can never be asked is dropped: the pair is gone, or
    /// B's ID for the task is longer than A takes.
    #[test]
    fn a_refetch_that_can_never_be_asked_is_dropped() {
        let wanted = Row {
            wanted: true,
            states: vec!["TASK_STATE_COMPLETED".into()],
            ended: true,
            ..Row::default()
        };
        // An ID longer than A takes (kept by an earlier build).
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let mut t = a.store.task("l").unwrap().unwrap();
        t.task_id = Some("x".repeat(crate::bounds::MAX_TASK_ID_BYTES + 1));
        t.touch();
        a.store.put_task(&t).unwrap();
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&wanted))
            .unwrap();
        assert_eq!(a.reconcile().unwrap(), 0, "nor does reconciliation ask");
        assert!(a.store.outbox_pending().unwrap().is_empty());
        assert!(!row(&a).wanted);
        // The task could never change again: ended here.
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!(t.state, Some(TaskState::Failed));
        assert_eq!(t.reason.as_deref(), Some("task_id_too_long"));
        // The pair is gone.
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&wanted))
            .unwrap();
        a.peers.remove(&b.id());
        assert_eq!(a.serve_refetches().unwrap(), 0);
        assert!(a.store.outbox_pending().unwrap().is_empty());
        assert!(!row(&a).wanted);
    }

    /// Reconciliation's own `GetTask` that could not be queued counts as
    /// asked: the next try is 10 minutes later, not on every pass.
    #[test]
    fn a_get_task_that_could_not_be_queued_is_tried_again_after_ten_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        outbox_fails(&a, true);
        assert_eq!(a.reconcile().unwrap(), 0);
        assert!(get_task_stamp(&a).is_some());
        outbox_fails(&a, false);
        for _ in 0..3 {
            assert_eq!(a.reconcile().unwrap(), 0, "not on every pass");
        }
        a.store
            .set_meta(
                &format!("{GET_TASK}l"),
                &(now_ms() - GET_TASK_EVERY_MS - 1).to_string(),
            )
            .unwrap();
        assert_eq!(a.reconcile().unwrap(), 1);
        assert_eq!(asked(&a), 1);
    }

    /// `a2a.response` to the request `rpc`, with `result`.
    fn response(b: &mut B, a: &Requester, rpc: &str, result: &Value) -> Value {
        b.envelope(
            a,
            "a2a.response",
            json!({"rpc": {"jsonrpc": "2.0", "id": rpc, "result": result}}),
        )
    }

    /// A task ID longer than A takes is not taken on receipt: not from an
    /// event (nothing is asked for it either), not from an answer, not
    /// from a key request. One of exactly the limit is.
    #[test]
    fn a_task_id_longer_than_a_takes_is_ignored_on_receipt() {
        let max = crate::bounds::MAX_TASK_ID_BYTES;
        let long = "x".repeat(max + 1);
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        // A's task has no ID from B yet: its SendMessage is unanswered.
        let mut t = a.store.task("l").unwrap().unwrap();
        t.task_id = None;
        t.state = None;
        t.touch();
        a.store.put_task(&t).unwrap();
        let open = |a: &Requester, rpc: &str| {
            a.store
                .set_meta(
                    &format!("{RPC}{rpc}"),
                    &json!({"local_id": "l", "method": "SendMessage"}).to_string(),
                )
                .unwrap();
        };
        let task_of = |id: &str| {
            json!({"task": {"id": id, "contextId": "c",
                "status": {"state": "TASK_STATE_WORKING"},
                "artifacts": [file_artifact()]}})
        };
        // An event that names it, shortened or not.
        for ext in [json!({"refetch": true}), json!({})] {
            let env = b.envelope(
                &a,
                "a2a.event",
                status_of(&long, "TASK_STATE_WORKING", &ext),
            );
            accepted(&a.receive(&env).unwrap());
        }
        assert_eq!(a.store.tasks().unwrap().len(), 1);
        assert!(a.store.meta_prefixed(REFETCH).unwrap().is_empty());
        assert!(a.store.outbox_pending().unwrap().is_empty());
        // An answer that names it.
        let rpc = super::super::new_uuid().unwrap();
        open(&a, &rpc);
        let env = response(&mut b, &a, &rpc, &task_of(&long));
        accepted(&a.receive(&env).unwrap());
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!((t.task_id, t.state), (None, None));
        assert!(a.result_files("l").unwrap().is_empty());
        // A key request that names it.
        let env = b.envelope(
            &a,
            "credential.request",
            json!({"task_id": long, "credential_id": "c1", "reason": "missing"}),
        );
        accepted(&a.receive(&env).unwrap());
        assert!(
            a.store
                .meta_prefixed(super::super::mode2::CREDREQ)
                .unwrap()
                .is_empty()
        );
        // One of exactly the limit is taken.
        let fits = "y".repeat(max);
        let rpc = super::super::new_uuid().unwrap();
        open(&a, &rpc);
        let env = response(&mut b, &a, &rpc, &task_of(&fits));
        accepted(&a.receive(&env).unwrap());
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!(t.task_id.as_deref(), Some(fits.as_str()));
        assert_eq!(t.state, Some(TaskState::Working));
        assert_eq!(a.result_files("l").unwrap().len(), 1);
    }

    /// A request row whose ID says it was made `age_ms` ago.
    fn request_row(a: &Requester, method: &str, age_ms: u64) -> String {
        let made = batonly_core::types::Timestamp::from_unix_seconds(
            i64::try_from((now_ms() - age_ms) / 1000).unwrap(),
        );
        let id = batonly_core::envelope::new_envelope_id(made).unwrap();
        let key = format!("{RPC}{}", id.as_str());
        a.store
            .set_meta(
                &key,
                &json!({"local_id": "l", "method": method}).to_string(),
            )
            .unwrap();
        key
    }

    /// Request rows B never answered go once their answer can no longer
    /// arrive: 9 days after a `GetTask` or `CancelTask`, 11 after a
    /// `SendMessage`. Reconciliation (which runs before the deliveries at
    /// the start of a session) removes none; the rows are gone through
    /// once the deliveries were taken, at most once an hour.
    #[test]
    fn unanswered_request_rows_expire_once_no_answer_can_come() {
        use super::super::{RPC_SWEEP_EVERY_MS, RPC_SWEPT, request_kept_ms};
        const HOUR: u64 = 60 * 60 * 1000;
        assert_eq!(request_kept_ms(false), 9 * 24 * HOUR);
        assert_eq!(request_kept_ms(true), 11 * 24 * HOUR);
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        // The open task was asked about just now: this test's passes ask
        // nothing.
        a.store
            .set_meta(&format!("{GET_TASK}l"), &now_ms().to_string())
            .unwrap();
        let has = |a: &Requester, key: &str| a.store.meta(key).unwrap().is_some();
        let day_old = request_row(&a, "GetTask", 25 * HOUR);
        let fresh = request_row(&a, "GetTask", request_kept_ms(false) - HOUR);
        let old = request_row(&a, "GetTask", request_kept_ms(false) + HOUR);
        let old_cancel = request_row(&a, "CancelTask", request_kept_ms(false) + HOUR);
        let send = request_row(&a, "SendMessage", request_kept_ms(true) - HOUR);
        let old_send = request_row(&a, "SendMessage", request_kept_ms(true) + HOUR);
        let odd = format!("{RPC}not-an-id-of-ours");
        a.store.set_meta(&odd, "{}").unwrap();
        // Reconciliation removes nothing, however old.
        assert_eq!(a.reconcile().unwrap(), 0);
        for key in [&day_old, &fresh, &old, &old_cancel, &send, &old_send, &odd] {
            assert!(has(&a, key), "{key}");
        }
        assert_eq!(a.expire_requests().unwrap(), 4);
        assert!(has(&a, &day_old) && has(&a, &fresh) && has(&a, &send));
        assert!(!has(&a, &old) && !has(&a, &old_cancel) && !has(&a, &old_send));
        assert!(!has(&a, &odd));
        // Not gone through again within the hour.
        let later = request_row(&a, "GetTask", request_kept_ms(false) + HOUR);
        assert_eq!(a.expire_requests().unwrap(), 0);
        assert!(has(&a, &later));
        a.store
            .set_meta(RPC_SWEPT, &(now_ms() - RPC_SWEEP_EVERY_MS - 1).to_string())
            .unwrap();
        assert_eq!(a.expire_requests().unwrap(), 1);
        assert!(!has(&a, &later));
        assert!(has(&a, &day_old) && has(&a, &fresh) && has(&a, &send));
    }

    /// As if the refetch of `l` was asked `ms` ago and never answered.
    fn asked_ago(a: &Requester, ms: u64) {
        let mut r = row(a);
        r.asked_ms = Some(now_ms() - ms);
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&r))
            .unwrap();
    }

    /// The refetch of an ended task was asked, and this device was away
    /// for more than a day before B's answer was delivered. Reconciliation
    /// runs first when the session starts, and the rows are gone through
    /// for old ones: the request's row is still there, so the answer is
    /// taken, and it ends the refetch.
    #[test]
    fn a_late_answer_to_the_refetch_of_an_ended_task_is_still_taken() {
        const DAY: u64 = 24 * 60 * 60 * 1000;
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(asked(&a), 1);
        // As if that was 25 hours ago: the request's ID says when it was
        // made, and so does the refetch row.
        let first = open_get_task(&a);
        a.store.delete_meta(&format!("{RPC}{first}")).unwrap();
        let old = request_row(&a, "GetTask", DAY + DAY / 24);
        asked_ago(&a, DAY + DAY / 24);
        // The session starts: reconciliation (the task has ended and got
        // no answer, so it is asked about again), then the old rows go.
        assert_eq!(a.reconcile().unwrap(), 1);
        assert_eq!(a.expire_requests().unwrap(), 0);
        assert!(a.store.meta(&old).unwrap().is_some());
        // B's answer to the first request, delivered only now.
        let env = response(&mut b, &a, &old[RPC.len()..], &completed_task("t1"));
        accepted(&a.receive(&env).unwrap());
        let t = a.store.task("l").unwrap().unwrap();
        assert_eq!(t.artifacts.len(), 1);
        assert_eq!(t.artifacts[0].text.as_deref(), Some("the result"));
        assert_eq!(t.status_message.as_deref(), Some("All done."));
        assert!(a.store.meta(&old).unwrap().is_none());
        // Answered: nothing more is asked, whatever time passes.
        let r = row(&a);
        assert!(!r.wanted && r.asked_ms.is_none() && r.answered_ms.is_some());
        answered_ago(&a, 2 * DAY);
        assert_eq!(a.reconcile().unwrap(), 0);
        assert_eq!(asked(&a), 2);
    }

    /// The refetch of an ended task that gets no answer is asked again
    /// after 10 minutes, then an hour, then a day, and then given up: four
    /// `GetTask`s in all. An answer in between ends it.
    #[test]
    fn an_unanswered_refetch_of_an_ended_task_is_asked_again_a_few_times() {
        const MINUTE: u64 = 60_000;
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(asked(&a), 1);
        for (n, after) in REASK_AFTER_MS.iter().enumerate() {
            // Not before its wait is over.
            asked_ago(&a, after - MINUTE);
            assert_eq!(a.reconcile().unwrap(), 0, "{n}");
            assert!(row(&a).asked_ms.is_some(), "{n}: still waiting");
            asked_ago(&a, after + 1);
            assert_eq!(a.reconcile().unwrap(), 1, "{n}");
            assert_eq!(asked(&a), n + 2);
            let r = row(&a);
            assert_eq!(r.reasks as usize, n + 1);
            assert!(!r.wanted && r.asked_ms.is_some());
        }
        // No answer to the last one either: given up.
        asked_ago(&a, 10 * REASK_AFTER_MS[2]);
        assert_eq!(a.reconcile().unwrap(), 0);
        assert_eq!(asked(&a), 1 + MAX_REASKS as usize);
        let r = row(&a);
        assert!(!r.wanted && r.asked_ms.is_none());
        assert_eq!(a.reconcile().unwrap(), 0);

        // Answered (here with an error): never asked again.
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_COMPLETED"));
        accepted(&a.receive(&env).unwrap());
        let env = answer(
            &mut b,
            &a,
            json!({"error": {"code": -32603, "message": "x"}}),
        );
        accepted(&a.receive(&env).unwrap());
        answered_ago(&a, 10 * REASK_AFTER_MS[2]);
        assert_eq!(a.reconcile().unwrap(), 0);
        assert_eq!(asked(&a), 1);
        assert_eq!(row(&a).reasks, 0);
    }

    /// Unpairing a device removes what A kept about refetches of its
    /// tasks and what was asked of it; another device's stay.
    #[test]
    fn unpairing_forgets_the_refetches_of_the_device() {
        use super::super::peer_tests::pin;
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let other = B::new();
        pin(dir.path(), &other);
        let mut a = a_paired_with(dir.path(), &b);
        let mut t = a.store.task("l").unwrap().unwrap();
        t.local_id = "l2".into();
        t.agent_key = format!("{}/research", other.id());
        t.task_id = Some("t2".into());
        t.touch();
        a.store.put_task(&t).unwrap();
        let env = b.envelope(&a, "a2a.event", short("TASK_STATE_WORKING"));
        accepted(&a.receive(&env).unwrap());
        let kept = Row {
            asked_ms: Some(now_ms()),
            states: vec!["TASK_STATE_WORKING".into()],
            ..Row::default()
        };
        a.store
            .set_meta(&format!("{REFETCH}l2"), &row_text(&kept))
            .unwrap();
        let rate = |d: &B| format!("{PEER_RATE}{}", d.id());
        a.store
            .set_meta(&rate(&other), r#"{"from_ms":1,"n":1}"#)
            .unwrap();
        assert!(a.store.meta(&format!("{REFETCH}l")).unwrap().is_some());
        assert!(a.store.meta(&rate(&b)).unwrap().is_some());
        a.unpair(&b.id()).unwrap();
        assert!(a.store.meta(&format!("{REFETCH}l")).unwrap().is_none());
        assert!(a.store.meta(&rate(&b)).unwrap().is_none());
        assert!(a.store.meta(&format!("{REFETCH}l2")).unwrap().is_some());
        assert!(a.store.meta(&rate(&other)).unwrap().is_some());
    }

    /// An ordinary status event asks nothing; a refetch asked and never
    /// answered is given up after the wait; one a crash left unasked is
    /// asked by the next reconciliation.
    #[test]
    fn refetch_rows_are_asked_once_and_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = a_paired_with(dir.path(), &b);
        let env = b.envelope(&a, "a2a.event", status("TASK_STATE_WORKING", &json!({})));
        accepted(&a.receive(&env).unwrap());
        assert_eq!(asked(&a), 0);
        // Wanted, not asked (as a crash after the commit leaves it).
        let wanted = Row {
            wanted: true,
            states: vec!["TASK_STATE_WORKING".into()],
            ..Row::default()
        };
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&wanted))
            .unwrap();
        assert_eq!(a.reconcile().unwrap(), 1);
        assert_eq!(asked(&a), 1);
        // Asked long ago with no answer: given up, not asked again.
        let mut r = row(&a);
        r.asked_ms = Some(now_ms() - REFETCH_WAIT_MS - 1);
        a.store
            .set_meta(&format!("{REFETCH}l"), &row_text(&r))
            .unwrap();
        assert_eq!(a.serve_refetches().unwrap(), 0);
        assert_eq!(row(&a).asked_ms, None);
        assert_eq!(asked(&a), 1);
    }
}
