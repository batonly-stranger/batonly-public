//! The inbox wired to the lane executor (#289 PR 3b).
//!
//! `process_inbox` no longer handles a row at a time. It starts a
//! [`LaneExecutor`] over the durable inbox ([`InboxQueue`]) with the
//! daemon's policy ([`InboxHandler`]):
//!
//! * **One source of the lane.** [`lane_of`] is the only place a row's lane
//!   is decided. The store writes [`lane_name`] of it into the `lane` column
//!   when the row is committed (and for older rows when it is migrated), so
//!   the SQL that skips the rows of a peer whose lane is full agrees with
//!   [`InboxHandler::classify`], which is `lane_of` again.
//! * **The policy is the old one.** An item runs the same `dispatch` the
//!   sequential loop ran. A panic is judged by the policy of PR 1
//!   ([`Shared::panic_verdict`]: a durable attempt count, set aside after
//!   three, a request answered `connector_fault`), mapped to the executor's
//!   retry / finish / leave.
//! * **The reaction budget is counted when the dispatcher first sees a row**
//!   ([`InboxHandler::first_seen`]), in row order, keyed by row number in
//!   `Shared` ([`Seen`]): the same `admit_request` call as before, taken
//!   once per row however often an executor is started in this process. A
//!   restart of the process forgets the budget too, so a replayed row is
//!   counted again, as it always was.
//! * **A refused row** (its peer's queue is full) gets the small busy answer
//!   a request over budget gets, and whatever the daemon holds in memory for
//!   it (a Mode 2 key, a Mode 3 stream secret) is dropped, on every path.
//! * **Durable re-check at item start**: the row must have arrived under the
//!   pairing on disk ([`pairing_holds`]: its arrival time is not before the
//!   pin's `paired_at`, both read from disk); a row of a device that was
//!   unpaired, or unpaired and paired again, while it queued is dropped, not
//!   acted on. Grants are re-read by the handlers
//!   themselves under the admission lock (a revoked grant answers
//!   `grant_revoked`), so a revoke needs no check here.
//!
//! Lanes (plan 5.1, as far as this PR goes):
//!
//! | Lane | Rows |
//! | --- | --- |
//! | fast | `a2a.request` with `CancelTask`, `GetTask`, `ListTasks`; `peer.ping`, `peer.pong`, `card.list`, `envelope.error`; kinds the connector does not act on |
//! | slow | every other `a2a.request` (`SendMessage`, and any method or body not known), `credential.provide`, `identity.update`, `pair.remove`, the re-verify kinds, `tunnel.offer`, `tunnel.close` |
//!
//! `pair.remove` and `tunnel.close` are slow for now because their handlers
//! still do all their work inline (the two-pass unpairing is PR 5b; the
//! teardown as a job is later): running them in the fast lane would make
//! the fast lane wait for `grant_ops` and a teardown. `tunnel.offer` and
//! `tunnel.close` share a lane, so a close never overtakes its offer.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;

use super::lanes::{
    Handler, Header, Lane, LaneExecutor, Limits, Outcome, PanicVerdict, PassView, Queue, Refusal,
};
use super::wire::InboxRow;
use super::{Admission, Shared, until_set};

/// The lane of an inbox row. The one place this is decided: the store's
/// `lane` column ([`lane_name`]) and the executor's `classify` both come
/// from here.
///
/// CHANGING THIS NEEDS A MIGRATION. Rows already stored keep the lane they
/// were written with, and the store skips a held peer's rows by that column
/// while `classify` uses this function: a row whose two answers differ is
/// read again on every pass and hides the rows behind it. A change here
/// (PR 5b moves `pair.remove` to the fast lane) comes with a new schema
/// step that runs `backfill_lanes` again for the unfinished rows.
#[must_use]
pub(super) fn lane_of(kind: &str, method: Option<&str>) -> Lane {
    use batonly_core::pairing::kind as k;
    match kind {
        "a2a.request" => match method {
            Some("CancelTask" | "GetTask" | "ListTasks") => Lane::Fast,
            // `SendMessage`, a method this build does not know, a body with
            // none: anything not known to be short is slow.
            _ => Lane::Slow,
        },
        "peer.ping" | "peer.pong" | "card.list" | "envelope.error" => Lane::Fast,
        "credential.provide"
        | "identity.update"
        | "pair.remove"
        | "tunnel.offer"
        | "tunnel.close"
        | k::VERIFY_REQUEST
        | k::VERIFY_NONCE
        | k::VERIFY_REVEAL
        | k::VERIFY_RESULT => Lane::Slow,
        // Types the connector never acts on: logged and finished.
        _ => Lane::Fast,
    }
}

/// [`lane_of`] as the text the store keeps.
#[must_use]
pub(super) fn lane_name(kind: &str, method: Option<&str>) -> &'static str {
    match lane_of(kind, method) {
        Lane::Fast => "fast",
        Lane::Slow => "slow",
    }
}

/// Rows that must never be dropped for want of room: their sender has no
/// way to say them again (an unpairing, a key change, a re-verification
/// step).
#[must_use]
pub(super) fn never_drop_kind(kind: &str) -> bool {
    use batonly_core::pairing::kind as k;
    matches!(
        kind,
        "identity.update"
            | "pair.remove"
            | "tunnel.close"
            | k::VERIFY_REQUEST
            | k::VERIFY_NONCE
            | k::VERIFY_REVEAL
            | k::VERIFY_RESULT
    )
}

/// What the dispatcher decided about a row when it first saw it.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Seen {
    /// The reaction budget's verdict, for the kinds that draw on it.
    pub admission: Option<Admission>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How much later than a row's arrival a pairing may begin and still be the
/// pairing the row came under (clock readings of one machine; a row never
/// arrives before its pairing, so this only absorbs rounding).
const PAIRING_SLACK_MS: i64 = 5_000;

/// Whether the pairing on disk is the pairing a row arrived under: the
/// row's `received_ms` is not before the pin's `paired_at`. A device paired
/// again since (a later `paired_at`) or unpaired (no pin) is not. Both sides
/// are read from disk, so a pairing made by `batonly pair` in another
/// process is seen at once. A pin file that cannot be read, or a row with no
/// arrival time, never counts as "not paired": the handler's own checks stand.
/// Nor does a `paired_at` later than `now_ms` (the clock moved back).
#[must_use]
pub(super) fn pairing_holds(
    received_ms: Option<i64>,
    paired_at: Result<Option<i64>, ()>,
    now_ms: i64,
) -> bool {
    match (received_ms, paired_at) {
        (None, _) | (_, Err(())) => true,
        (Some(_), Ok(None)) => false,
        // A pairing "in the future" means the clock moved back: nothing can
        // be said by comparing times, the handler's own checks stand.
        (_, Ok(Some(p))) if p > now_ms.saturating_add(PAIRING_SLACK_MS) => true,
        (Some(r), Ok(Some(p))) => r.saturating_add(PAIRING_SLACK_MS) >= p,
    }
}

/// How often the cancel marks of queued `SendMessage` rows are renewed by
/// the dispatcher's pass (a mark lives [`super::CANCEL_PENDING_MS`], ten
/// minutes), in clock milliseconds.
const RENEW_EVERY_MS: i64 = 10_000;

/// How long the executor waits for running items when the daemon stops, or
/// when one of its tasks died and the supervisor will start a new one.
const GRACE: Duration = Duration::from_secs(5);

/// The durable inbox, as the executor's queue.
pub(super) struct InboxQueue {
    shared: Arc<Shared>,
}

impl Queue for InboxQueue {
    fn pending(
        &self,
        exclude: &BTreeSet<i64>,
        held_slow: &BTreeSet<String>,
        held_fast: &BTreeSet<String>,
        limit: usize,
    ) -> Result<Vec<Header>, String> {
        self.shared
            .sealer
            .wire
            .pending_headers(exclude, held_slow, held_fast, limit)
            .map(|rows| {
                rows.into_iter()
                    .map(|h| Header {
                        n: h.n,
                        envelope_id: h.envelope_id,
                        kind: h.kind,
                        method: h.method,
                        peer: h.peer,
                    })
                    .collect()
            })
            .map_err(|e| e.to_string())
    }

    fn finish(&self, n: i64) -> bool {
        #[cfg(any(test, feature = "test-util"))]
        if self
            .shared
            .faults
            .as_ref()
            .is_some_and(|f| f.finish_skipped(n))
        {
            return true;
        }
        match self.shared.sealer.wire.finish_inbox(n, self.shared.now()) {
            Ok(()) => {
                lock(&self.shared.inbox_seen).remove(&n);
                true
            }
            Err(e) => {
                batonly_core::elog!("batonly-connector: {e}");
                false
            }
        }
    }
}

/// What an inbox item does, and the daemon's policy for the executor.
pub(super) struct InboxHandler {
    shared: Arc<Shared>,
    /// Rows whose handler panicked and are being tried again (the fault
    /// hook that holds a retry looks at it).
    retrying: Arc<Mutex<BTreeSet<i64>>>,
    /// When the pass last renewed cancel marks (clock ms).
    last_renew_ms: AtomicI64,
}

impl InboxHandler {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            retrying: Arc::new(Mutex::new(BTreeSet::new())),
            last_renew_ms: AtomicI64::new(i64::MIN),
        }
    }
}

impl Handler for InboxHandler {
    fn classify(&self, row: &Header) -> Lane {
        lane_of(&row.kind, row.method.as_deref())
    }

    fn never_drop(&self, row: &Header) -> bool {
        never_drop_kind(&row.kind)
    }

    fn first_seen(&self, row: &Header) {
        let s = &self.shared;
        if lock(&s.inbox_seen).contains_key(&row.n) {
            return;
        }
        let Ok(peer) = row.peer.parse::<batonly_core::types::DeviceId>() else {
            return; // the item sets the row aside
        };
        // A request that carries a Mode 2 key is counted when its item runs,
        // as before: its admission and the `credential.release` it draws
        // from the same budget come one after the other, so a request
        // acted on is always answered and its key released. Counting every
        // queued request first would spend the budget on admissions and
        // leave the releases of the last ones without any.
        let carries_key = s
            .held_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&row.envelope_id);
        let admission = match row.kind.as_str() {
            "a2a.request" | "credential.provide" if carries_key => None,
            "a2a.request" => Some(s.sealer.admit_request(
                &peer,
                &row.envelope_id,
                &row.kind,
                row.method.as_deref(),
            )),
            "credential.provide" => {
                Some(
                    s.sealer
                        .admit_request(&peer, &row.envelope_id, &row.kind, None),
                )
            }
            _ => None,
        };
        lock(&s.inbox_seen)
            .entry(row.n)
            .or_insert(Seen { admission });
    }

    fn on_pass(&self, view: &PassView) {
        let ns: Vec<i64> = view
            .queued
            .iter()
            .filter(|h| h.kind == "a2a.request" && h.method.as_deref() == Some("SendMessage"))
            .map(|h| h.n)
            .collect();
        if ns.is_empty() {
            return;
        }
        let now = self.shared.now().unix_millis();
        let last = self.last_renew_ms.load(Ordering::SeqCst);
        if now >= last && now.saturating_sub(last) < RENEW_EVERY_MS {
            return;
        }
        self.last_renew_ms.store(now, Ordering::SeqCst);
        if let Ok(rows) = self.shared.sealer.wire.inbox_rows(&ns) {
            let rows: Vec<InboxRow> = rows.into_iter().filter_map(Result::ok).collect();
            self.shared.renew_cancel_marks(&rows);
        }
    }

    fn run(&self, row: Header) -> BoxFuture<'static, Outcome> {
        let shared = Arc::clone(&self.shared);
        let retrying = Arc::clone(&self.retrying);
        let retry = lock(&retrying).contains(&row.n);
        Box::pin(async move {
            let outcome = shared.inbox_item(&row, retry).await;
            if outcome == Outcome::Done {
                lock(&retrying).remove(&row.n);
            }
            outcome
        })
    }

    fn refused(&self, row: &Header, _why: Refusal, kept: bool) {
        // Whatever the row is, nothing held in memory for it is needed by
        // a row that was not admitted: a kept row (a fast one, or one that
        // is never dropped) carries no key or secret it needs later.
        self.shared.drop_held(&row.envelope_id, true);
        if kept {
            // It runs later and answers then; it is not told "busy".
            return;
        }
        let seen = lock(&self.shared.inbox_seen).get(&row.n).copied();
        if row.kind == "a2a.request"
            && !matches!(seen.and_then(|s| s.admission), Some(Admission::NotServed))
            && let Ok(Some(Ok(r))) = self.shared.sealer.wire.inbox_row(row.n)
        {
            self.shared
                .sealer
                .answer_busy(&r.peer, &r.envelope_id, &r.body);
        }
    }

    fn on_panic(&self, row: &Header, panics: u32) -> PanicVerdict {
        lock(&self.retrying).insert(row.n);
        self.shared.panic_verdict(
            row.n,
            &row.kind,
            &row.peer,
            &row.envelope_id,
            u64::from(panics),
        )
    }
}

impl Shared {
    /// Run one inbox item: read its row, re-check the pairing, `dispatch`.
    /// `retry`: its handler panicked before and is being run again.
    async fn inbox_item(self: &Arc<Self>, h: &Header, retry: bool) -> Outcome {
        #[cfg(any(test, feature = "test-util"))]
        if retry {
            if let Some(f) = &self.faults {
                f.wait_for_retry_release(self).await;
            }
            if self.stopped() {
                return Outcome::Keep;
            }
        }
        #[cfg(not(any(test, feature = "test-util")))]
        let _ = retry;
        let row = {
            let mut failed = 0_u32;
            loop {
                match self.sealer.wire.inbox_row(h.n) {
                    Ok(Some(Ok(r))) => break r,
                    // As the sequential loop did: reported, set aside.
                    Ok(Some(Err(fault))) => {
                        batonly_core::elog!("batonly-connector: warning: {fault}; set aside");
                        return Outcome::Done;
                    }
                    // Finished meanwhile.
                    Ok(None) => return Outcome::Done,
                    Err(e) => {
                        failed += 1;
                        batonly_core::elog!("batonly-connector: reading inbox row {}: {e}", h.n);
                        // Not given up: a cancel or an unpairing waits for
                        // the store, as it did when the loop read every 5 s.
                        // Only a stop ends the wait (the row replays).
                        if self.stopped() {
                            return Outcome::Keep;
                        }
                        let wait = Duration::from_millis(100 * u64::from(failed.min(50)));
                        tokio::time::sleep(wait).await;
                    }
                }
            }
        };
        #[cfg(any(test, feature = "test-util"))]
        if let Some(f) = &self.faults {
            let slow = lane_of(&row.kind, body_method(&row)) == Lane::Slow;
            f.hold_item(&row.peer.to_string(), slow).await;
        }
        let seen = lock(&self.inbox_seen)
            .get(&h.n)
            .copied()
            .unwrap_or_default();
        // Just before the row is handled: a `SendMessage` that waited
        // behind slow rows still finds its cancel mark.
        self.renew_cancel_marks(std::slice::from_ref(&row));
        if !self.pairing_still_holds(&row) {
            batonly_core::elog!(
                "batonly-connector: dropped inbox row {} ({}) from {}: the device is no longer paired as it was when the row arrived",
                row.n,
                row.kind,
                row.peer
            );
            self.drop_held(&row.envelope_id, true);
            let _ = self
                .sealer
                .wire
                .delete_meta(&super::supervise::tries_meta_key(row.n));
            return Outcome::Done;
        }
        // A card waits while a restart for the owner's skills is decided
        // (`owner_skills_ops::ReloadGate`): it is never admitted only to be
        // cut off. If this run stops meanwhile, the row stays in the inbox
        // for the next run, and its Mode 2 key goes with it (`shutdown`).
        let starts_a_card = matches!(
            (row.kind.as_str(), body_method(&row)),
            ("a2a.request", Some("SendMessage")) | ("credential.provide", _)
        );
        let _admitting = if starts_a_card {
            let mut stop = self.stop.subscribe();
            let Some(a) = self.reload_gate.enter(&mut stop).await else {
                return Outcome::Keep;
            };
            Some(a)
        } else {
            None
        };
        let tries_key = super::supervise::tries_meta_key(row.n);
        self.dispatch(row, seen.admission).await;
        let _ = self.sealer.wire.delete_meta(&tries_key);
        Outcome::Done
    }

    /// The durable re-check at item start ([`pairing_holds`]). Not for a
    /// fast row (store-only, and a fast row of a forgotten device is
    /// answered by what the store says), nor for `pair.remove` (it checks
    /// its own seal time against the pin).
    fn pairing_still_holds(&self, row: &InboxRow) -> bool {
        if row.kind == "pair.remove" || lane_of(&row.kind, body_method(row)) == Lane::Fast {
            return true;
        }
        let now = match self.sealer.dir.load_peer(&row.peer) {
            Ok(p) => Ok(p.map(|p| p.record.paired_at.unix_millis())),
            Err(_) => Err(()),
        };
        let received = self.sealer.wire.inbox_received_ms(row.n).ok().flatten();
        pairing_holds(received, now, self.now().unix_millis())
    }
}

fn body_method(row: &InboxRow) -> Option<&str> {
    super::wire::body_method(&row.kind, &row.body)
}

/// Stops the executor when the inbox task ends or is dropped.
struct ExecutorGuard<Q: Queue, H: Handler> {
    ex: Arc<LaneExecutor<Q, H>>,
    armed: bool,
}

impl<Q: Queue, H: Handler> Drop for ExecutorGuard<Q, H> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if std::thread::panicking() {
            // A panic in the loop of a live process: items already
            // running are not aborted; no new one starts. The supervisor
            // starts a new executor (its rows were left durable).
            let ex = Arc::clone(&self.ex);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    ex.shutdown(GRACE).await;
                });
            }
        } else {
            // The task was dropped without ending: `Daemon::kill`, which
            // is "as if the process died".
            self.ex.abort_all();
        }
    }
}

/// Act on committed payloads, once reconciliation is done: the lane
/// executor over the durable inbox.
pub(super) async fn process_inbox(shared: Arc<Shared>) {
    let mut started = shared.started_rx();
    let mut stop = shared.stop.subscribe();
    // Every run waits for start-up (reconciliation), not for `ready`, which
    // is also false while another task is down.
    tokio::select! {
        () = until_set(&mut started) => {}
        () = until_set(&mut stop) => return,
    }
    if !shared.act_on_inbox {
        until_set(&mut stop).await;
        return;
    }
    let limits = Limits {
        poll: Duration::from_secs(1),
        ..Limits::default()
    };
    let ex = Arc::new(LaneExecutor::start(
        Arc::new(InboxQueue {
            shared: Arc::clone(&shared),
        }),
        Arc::new(InboxHandler::new(Arc::clone(&shared))),
        limits,
    ));
    let mut guard = ExecutorGuard {
        ex: Arc::clone(&ex),
        armed: true,
    };
    let mut wake = true;
    loop {
        if shared.stopped() {
            break;
        }
        #[cfg(any(test, feature = "test-util"))]
        {
            shared.fault_task("inbox");
            if shared
                .faults
                .as_ref()
                .is_some_and(|f| f.task_hit("inbox_lanes"))
            {
                ex.abort_workers();
            }
        }
        // Rows committed since the last look: read them now.
        if std::mem::take(&mut wake) {
            ex.wake();
        }
        let health = ex.health();
        if health.dispatcher_down || health.fast_down {
            batonly_core::elog!(
                "batonly-connector: the inbox lane executor's {} ended; restarting the inbox",
                if health.dispatcher_down {
                    "dispatcher"
                } else {
                    "fast worker"
                }
            );
            // Running items are not aborted; the supervisor starts a new
            // executor, which reads the rows left durable. The task ends
            // now, so the daemon is not ready at once; the executor winds
            // down beside it.
            let winding = Arc::clone(&ex);
            tokio::spawn(async move {
                winding.shutdown(GRACE).await;
            });
            guard.armed = false;
            return;
        }
        tokio::select! {
            () = shared.inbox.notified() => wake = true,
            () = until_set(&mut stop) => break,
            () = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    let report = ex.shutdown(GRACE).await;
    if report.still_running > 0 {
        batonly_core::elog!(
            "batonly-connector: stopping with {} inbox item(s) still running; their rows replay at the next start",
            report.still_running
        );
    }
    guard.armed = false;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use batonly_core::crypto::{DeviceKey, KeyId};
    use batonly_core::envelope::{Header as EnvHeader, Opened, Payload, ReceiverState};
    use batonly_core::types::{DeviceId, Timestamp, Uuid7};
    use serde_json::{Value, json};

    use super::*;
    use crate::daemon::wire::WireStore;

    fn device(seed: u8) -> DeviceId {
        DeviceKey::from_seed(&[seed; 32]).device_id()
    }

    fn opened(n: u64, from: &DeviceId, kind: &str, body: Value) -> Opened {
        let Value::Object(body) = body else {
            panic!("an object")
        };
        Opened {
            header: EnvHeader {
                v: 1,
                id: format!("01900000-0000-7000-8000-{n:012x}")
                    .parse::<Uuid7>()
                    .unwrap(),
                from: from.clone(),
                to: device(99),
                ts: 0,
                ttl: 60,
                alg: "x".into(),
                rkid: KeyId::of(&[0; 32]),
                epk: String::new(),
                nonce: String::new(),
            },
            payload: Payload::new(n, kind, body),
            via_pairing: false,
        }
    }

    fn rpc(method: &str) -> Value {
        json!({"rpc": {"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}})
    }

    /// Every payload type the daemon's `dispatch` knows, with the lane it
    /// is meant to take and whether it may be dropped for want of room.
    fn table() -> Vec<(&'static str, Option<&'static str>, Lane, bool)> {
        use batonly_core::pairing::kind as k;
        vec![
            ("a2a.request", Some("CancelTask"), Lane::Fast, false),
            ("a2a.request", Some("GetTask"), Lane::Fast, false),
            ("a2a.request", Some("ListTasks"), Lane::Fast, false),
            ("a2a.request", Some("SendMessage"), Lane::Slow, false),
            ("a2a.request", Some("SomethingNew"), Lane::Slow, false),
            ("a2a.request", None, Lane::Slow, false),
            ("peer.ping", None, Lane::Fast, false),
            ("peer.pong", None, Lane::Fast, false),
            ("card.list", None, Lane::Fast, false),
            ("envelope.error", None, Lane::Fast, false),
            ("credential.provide", None, Lane::Slow, false),
            ("identity.update", None, Lane::Slow, true),
            ("pair.remove", None, Lane::Slow, true),
            ("tunnel.offer", None, Lane::Slow, false),
            ("tunnel.close", None, Lane::Slow, true),
            (k::VERIFY_REQUEST, None, Lane::Slow, true),
            (k::VERIFY_NONCE, None, Lane::Slow, true),
            (k::VERIFY_REVEAL, None, Lane::Slow, true),
            (k::VERIFY_RESULT, None, Lane::Slow, true),
            ("some.future.type", None, Lane::Fast, false),
        ]
    }

    #[test]
    fn the_lane_table_is_pinned_and_a_row_that_must_not_be_dropped_is_slow() {
        for (kind, method, lane, never) in table() {
            assert_eq!(lane_of(kind, method), lane, "{kind} {method:?}");
            assert_eq!(never_drop_kind(kind), never, "{kind}");
            if never {
                assert_eq!(lane, Lane::Slow, "{kind}: a held head row waits in a queue");
            }
            assert_eq!(
                lane_name(kind, method),
                if lane == Lane::Fast { "fast" } else { "slow" }
            );
        }
        // A request is never fast unless its method is known to be short.
        assert_eq!(lane_of("a2a.request", Some("cancelTask")), Lane::Slow);
    }

    /// The store and the executor must agree on the lane of every row:
    /// rows are committed through the real store, read back through its
    /// SQL filter, and compared with `classify`.
    #[test]
    fn the_stored_lane_and_the_executors_classification_agree_for_every_kind() {
        let w = WireStore::open_in_memory().unwrap();
        let (a, b) = (device(1), device(2));
        let state = ReceiverState::default();
        let mut n = 0;
        for peer in [&a, &b] {
            for (kind, method, _, _) in table() {
                n += 1;
                let body = method.map_or_else(|| json!({}), rpc);
                w.commit_inbound(
                    &state,
                    &opened(n, peer, kind, body),
                    Timestamp::from_unix_millis(1),
                )
                .unwrap();
            }
        }
        let (no_n, none) = (BTreeSet::<i64>::new(), BTreeSet::<String>::new());
        let all = w.pending_headers(&no_n, &none, &none, 1000).unwrap();
        assert_eq!(all.len(), 2 * table().len());
        // The method is stored for a request and for nothing else.
        for h in &all {
            if h.kind != "a2a.request" {
                assert!(h.method.is_none(), "{}", h.kind);
            }
        }
        let held_a: BTreeSet<String> = [a.to_string()].into();
        let handler_lane =
            |h: &crate::daemon::wire::InboxHeader| lane_of(&h.kind, h.method.as_deref());
        // No slow row of the held peer, and every other row.
        let no_slow = w.pending_headers(&no_n, &held_a, &none, 1000).unwrap();
        let expect: Vec<i64> = all
            .iter()
            .filter(|h| !(h.peer == a.as_str() && handler_lane(h) == Lane::Slow))
            .map(|h| h.n)
            .collect();
        assert_eq!(no_slow.iter().map(|h| h.n).collect::<Vec<_>>(), expect);
        // No fast row of the held peer, and every other row.
        let no_fast = w.pending_headers(&no_n, &none, &held_a, 1000).unwrap();
        let expect: Vec<i64> = all
            .iter()
            .filter(|h| !(h.peer == a.as_str() && handler_lane(h) == Lane::Fast))
            .map(|h| h.n)
            .collect();
        assert_eq!(no_fast.iter().map(|h| h.n).collect::<Vec<_>>(), expect);
        // The column itself says what `lane_name` says.
        let stored: Vec<(i64, String)> = {
            let conn = w.lock_for_tests();
            let mut stmt = conn
                .prepare("SELECT n, lane FROM inbox ORDER BY n")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        for h in &all {
            let want = lane_name(&h.kind, h.method.as_deref());
            let got = &stored.iter().find(|(n, _)| *n == h.n).unwrap().1;
            assert_eq!(got, want, "row {} {}", h.n, h.kind);
        }
    }

    #[test]
    fn headers_come_in_row_order_skip_the_excluded_and_honour_the_limit() {
        let w = WireStore::open_in_memory().unwrap();
        let a = device(1);
        let state = ReceiverState::default();
        for n in 1..=10 {
            w.commit_inbound(
                &state,
                &opened(n, &a, "peer.ping", json!({})),
                Timestamp::from_unix_millis(1),
            )
            .unwrap();
        }
        let (no_n, none) = (BTreeSet::<i64>::new(), BTreeSet::<String>::new());
        let exclude: BTreeSet<i64> = [1, 2, 3, 5].into();
        let got = w.pending_headers(&exclude, &none, &none, 4).unwrap();
        assert_eq!(got.iter().map(|h| h.n).collect::<Vec<_>>(), [4, 6, 7, 8]);
        // A finished row is gone.
        w.finish_inbox(4, Timestamp::from_unix_millis(2)).unwrap();
        let got = w.pending_headers(&no_n, &none, &none, 3).unwrap();
        assert_eq!(got.iter().map(|h| h.n).collect::<Vec<_>>(), [1, 2, 3]);
        // Row bodies are read one at a time, only while unfinished.
        assert!(w.inbox_row(4).unwrap().is_none());
        let row = w.inbox_row(5).unwrap().unwrap().unwrap();
        assert_eq!((row.n, row.kind.as_str()), (5, "peer.ping"));
        // Many held peers do not need many parameters in a list: 700 peers.
        let held: BTreeSet<String> = (0..700).map(|i| format!("peer-{i}")).collect();
        assert_eq!(
            w.pending_headers(&no_n, &held, &held, 100).unwrap().len(),
            9
        );
    }

    #[test]
    fn a_pairing_begun_after_the_row_arrived_drops_it_and_an_unreadable_file_does_not() {
        let at = 1_000_000;
        let now = at + 120_000;
        // Arrived under the pairing on disk.
        assert!(pairing_holds(Some(at), Ok(Some(at - 60_000)), now));
        assert!(pairing_holds(Some(at), Ok(Some(at + 1_000)), now));
        // The pairing began well after it arrived: paired again since.
        assert!(!pairing_holds(Some(at), Ok(Some(at + 60_000)), now));
        // Unpaired since.
        assert!(!pairing_holds(Some(at), Ok(None), now));
        // A file that cannot be read is never "not paired".
        assert!(pairing_holds(Some(at), Err(()), now));
        // No arrival time: the handler's own checks.
        assert!(pairing_holds(None, Ok(None), now));
        // A pairing later than now: the clock moved back; not decided here.
        assert!(pairing_holds(Some(at), Ok(Some(now + 3_600_000)), now));
        // The edge: exactly now plus the slack still counts as a pairing
        // (and so drops the old row); one millisecond more is the clock.
        assert!(!pairing_holds(Some(at), Ok(Some(now + 5_000)), now));
        assert!(pairing_holds(Some(at), Ok(Some(now + 5_001)), now));
    }
}
