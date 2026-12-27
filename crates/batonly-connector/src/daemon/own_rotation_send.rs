//! B's own key change, steps 3a and 3b, and `identity discard` before "sent"
//! (#279, PR 3 of the plan; `docs/protocol/provider-key-rotation.md` § 4.2).
//!
//! * **3a, stop serving and settle** ([`Shared::rotation_send`]): the durable
//!   mark `serving_stopped` is written first, then admission refuses new
//!   tasks (`provider_rotating`) and every open task ends `CANCELED`
//!   `provider_key_rotated` through the cancel path (the runtime, the Mode 2
//!   proxy, Mode 3 attempts and their streams). The step then **waits** for
//!   the stop to be complete before anything is sent: no Mode 3 record is
//!   open and no task is open (R929-3: a stream is a connection of its own
//!   and signs in on its own, so it must be gone before the old ID's session
//!   is closed), and for up to [`SETTLE_WAIT`] for the relay to take the
//!   final events and usage records sealed under the old key (R2-4), so the
//!   notice that makes A forget the old key goes after them.
//! * **3b, send**: the key store's sent mark first, then the notices queued
//!   in the wire outbox, each with the core state's `Queued` event and the
//!   `notices` row in one transaction ([`Shared::rotation_queue_notices`]).
//! * **Discard** ([`Shared::rotation_discard`]): only while nothing was sent
//!   (the state and the key store's sent mark both say so); it reopens
//!   serving and the ended tasks stay ended.
//!
//! 3c (the start pass) is PR 1's: a start with `serving_stopped` set ends
//! every open task before the reconciliation. A start after a kill between
//! the key store's sent mark and the notices finds the core asking to queue
//! them again, and the same call finishes the step: marking sent again is
//! harmless and a peer already queued is not queued twice.
//!
//! No key material is logged or put in an error: IDs only.

use std::time::{Duration, Instant};

use batonly_core::crypto::DeviceIdentity;
use batonly_core::pairing::own_rotation::{NextStep, RotationEvent};
use serde_json::Value;

use super::own_rotation::{CORE_KEY, Stage, Wrapper, load, refused};
use super::{DaemonError, Shared, rotation_marks};

/// How many relay request timeouts step 3a waits for the relay to take the
/// final events and usage records the stop sealed under the old key (R2-4):
/// two, which is the plan's 60 s with the default 30 s request timeout.
pub const SETTLE_REQUESTS: u32 = 2;

/// How often step 3a looks again while it waits.
const SETTLE_POLL: Duration = Duration::from_millis(100);

/// The payload kind of a key change notice: the one row the settle wait
/// does not wait for (it is what the wait is ahead of).
const NOTICE_KIND: &str = "identity.update";

/// Whether a queued row is something the stop sealed that A should have
/// before the notice (a task's last event, a usage record, a credential
/// release, a tunnel close): not the notices themselves, grants, cards,
/// unpairings or key statements, which a peer that takes nothing would hold
/// up for the whole wait for no reason.
fn is_final_kind(kind: &str) -> bool {
    !matches!(
        kind,
        NOTICE_KIND | "grant.issue" | "grant.revoke" | "card.update" | "card.list" | "pair.remove"
    ) && !kind.starts_with("reverify")
        && !kind.starts_with("identity.")
}

/// `rotation_discarding` is cleared when the discard ends however it ends.
struct Discarding<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for Discarding<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How the wait of step 3a ended.
enum Settled {
    /// The stop is complete and the final events are with the relay (or the
    /// wait for them ran out: they are old-key rows, dropped at step 8).
    Yes,
    /// A task or a Mode 3 record is still open: nothing is sent.
    Open,
    /// A discard or a stop asked it to end.
    Interrupted,
}

/// What step 3a's wait decides from what it sees.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Everything is ended and with the relay.
    Settled,
    /// Not yet; look again.
    Wait,
    /// Time is up and a task or a Mode 3 record is still open: never sent
    /// on that (R929-3).
    Open,
    /// Time is up, nothing is open, and the relay has not taken every final
    /// event: they are old-key rows, dropped at promotion.
    SettledLate,
}

/// What one look at the connector shows.
#[derive(Debug, Clone, Copy)]
// One fact each, as seen.
struct Seen {
    /// A task is open.
    open_tasks: bool,
    /// A Mode 3 record is open.
    open_streams: bool,
    /// A final event the stop sealed is not with the relay yet.
    unsent: bool,
}

/// The decision of the wait. A task or a Mode 3 record that is open is a
/// hard condition (a stream signs in on its own and must be gone before the
/// old ID's session is closed); the final events are only waited for.
fn verdict(seen: Seen, expired: bool) -> Verdict {
    let Seen {
        open_tasks,
        open_streams,
        unsent,
    } = seen;
    if !open_tasks && !open_streams && !unsent {
        Verdict::Settled
    } else if !expired {
        Verdict::Wait
    } else if open_tasks || open_streams {
        Verdict::Open
    } else {
        Verdict::SettledLate
    }
}

impl Shared {
    /// Whether a discard is waiting for the step to let go.
    fn rotation_discard_wanted(&self) -> bool {
        self.rotation_discarding
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Steps 3a and 3b: stop serving, settle, then mark the key change sent
    /// and queue the notices. Called by the key change task when the core
    /// asks for the notices ([`Stage::NeedsSend`]); safe to call again after
    /// a failure or a kill, at any point of either step. With nothing to
    /// queue it does nothing and says where the key change stands.
    ///
    /// # Errors
    ///
    /// The rows or the key store cannot be read, or do not belong together,
    /// or the notices could not be queued (nothing is half-sent: the next
    /// call redoes what is missing).
    pub async fn rotation_send(&self) -> Result<Stage, DaemonError> {
        let _run = self.rotation_run.lock().await;
        let io = |e: String| refused("rotation_unreadable", e);
        let Some(st) = load(&self.sealer.wire).map_err(io)? else {
            return Ok(Stage::NoRotation);
        };
        if self
            .rotation_promoted_in_store(st.core.new_id())
            .map_err(io)?
        {
            return Ok(Stage::Promoted);
        }
        let ks = self.sealer.dir.key_store().map_err(|e| io(e.to_string()))?;
        let pending = DeviceIdentity::pending_rotation(&ks)
            .map_err(|e| io(format!("the key store cannot be read: {e}")))?;
        st.core
            .check_keys(&self.keys.device_id(), pending.as_ref())
            .map_err(|e| refused("rotation_mismatch", e.to_string()))?;
        // Only the step the core asks for now: with every peer allowlisted
        // and a notice still to queue. Anything else leaves serving as it is.
        self.reload_peers();
        let next = {
            let _g = super::lock(&self.rotation_state);
            let pins = self.rotation_pins().map_err(io)?;
            st.core.next(&pins)
        };
        match next {
            NextStep::Queue(_) => {}
            NextStep::Register | NextStep::Allow(_) => return Ok(Stage::Preparing),
            NextStep::Hold(_) => return Ok(Stage::Held),
            NextStep::AwaitAccepted(_) | NextStep::Promote => return Ok(Stage::AwaitingPush),
            NextStep::Done => {
                return Err(refused(
                    "rotation_mismatch",
                    "the rotation is recorded as promoted, but this connector holds the old key",
                ));
            }
        }
        if self.rotation_discard_wanted() {
            return Ok(Stage::NeedsSend);
        }

        // 3a. The durable mark first: a kill after it is a start that stops
        // serving before it reconciles anything (3c).
        self.rotation_update(|_c, w, _p| {
            let changed = !w.serving_stopped;
            w.serving_stopped = true;
            Ok(((), changed))
        })
        .map_err(io)?;
        self.rotation_point("rotation_serving_stopped").await;
        if let Err(e) = self.orch.stop_serving_for_rotation().await {
            batonly_core::elog!(
                "batonly-connector: key change: serving is stopped but not every task could be ended yet ({e}); trying again"
            );
            return Ok(Stage::Settling);
        }
        match self.rotation_settle().await {
            Settled::Yes => {}
            Settled::Open => return Ok(Stage::Settling),
            Settled::Interrupted => return Ok(Stage::NeedsSend),
        }
        self.rotation_point("rotation_settled").await;
        // Last look before the point of no return of this step: once the
        // sent mark is written the key change only goes forward.
        if self.rotation_discard_wanted() {
            return Ok(Stage::NeedsSend);
        }

        // 3b. The key store's sent mark first, then the notices.
        self.rotation_mark_sent().map_err(io)?;
        self.rotation_point("rotation_marked_sent").await;
        self.rotation_queue_notices().map_err(io)?;
        self.sealer.notify.notify_one();
        self.rotation_point("rotation_notices_queued").await;
        Ok(Stage::AwaitingPush)
    }

    /// Step 3a's wait: the stop is complete (no task and no Mode 3 record
    /// open: R929-3) and, for up to [`SETTLE_WAIT`], the relay has taken
    /// what was sealed under the old key.
    async fn rotation_settle(&self) -> Settled {
        let mut stop = self.stop.subscribe();
        let wait = self.relay_timing.request * SETTLE_REQUESTS;
        let deadline = Instant::now() + wait;
        let mut said = false;
        loop {
            if self.rotation_discard_wanted() || self.stopped() {
                return Settled::Interrupted;
            }
            let open_tasks = self
                .orch
                .store()
                .open_tasks()
                .map_or(true, |t| !t.is_empty());
            // A record that cannot be read counts as open: fail closed.
            let open_streams = self
                .mode3
                .try_open_records()
                .map_or(true, |r| !r.is_empty());
            // Unreadable rows count as not settled: the wait is bounded.
            let unsent = self
                .orch
                .store()
                .pending_outbound()
                .map_or(true, |m| !m.is_empty())
                || self
                    .sealer
                    .wire
                    .pending_outbox()
                    .map_or(true, |rows| rows.iter().any(|r| is_final_kind(&r.kind)));
            let seen = Seen {
                open_tasks,
                open_streams,
                unsent,
            };
            match verdict(seen, Instant::now() >= deadline) {
                Verdict::Settled => return Settled::Yes,
                Verdict::Open => {
                    batonly_core::elog!(
                        "batonly-connector: key change: a task or a stream is still ending; the notice is not sent until it has ended"
                    );
                    return Settled::Open;
                }
                Verdict::SettledLate => {
                    // The final events stay queued under the old key: they
                    // are dropped at promotion, never sealed again (#646
                    // deferred).
                    batonly_core::elog!(
                        "batonly-connector: key change: the relay has not taken every final event of the ended tasks within {:.0} s; sending the notice anyway",
                        wait.as_secs_f32()
                    );
                    return Settled::Yes;
                }
                Verdict::Wait => {}
            }
            if open_tasks {
                // A cancel left part way (a store failure, a stop job): the
                // same pass the tick runs.
                let _ = self.orch.stop_serving_for_rotation().await;
            }
            if !said {
                said = true;
                batonly_core::elog!(
                    "batonly-connector: key change: serving is stopped; waiting for the ended tasks' last events to reach the relay"
                );
            }
            self.orch.flush().await;
            tokio::select! {
                () = tokio::time::sleep(SETTLE_POLL) => {}
                () = super::until_set(&mut stop) => return Settled::Interrupted,
            }
        }
    }

    /// The key store's sent mark for this rotation (step 3b, first): from
    /// here the pending key is never discarded. Marking again is harmless.
    fn rotation_mark_sent(&self) -> Result<(), String> {
        let _guard = super::lock(&self.rotation_state);
        let Some(st) = load(&self.sealer.wire)? else {
            return Err("no rotation".into());
        };
        let ks = self.sealer.dir.key_store().map_err(|e| e.to_string())?;
        st.core.mark_sent(&ks).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Queue one `identity.update rotate` for every peer the core asks for,
    /// from the old key (step 3b). Each notice is sealed into the wire
    /// outbox in the **same transaction** as the core state's `Queued` event
    /// and the `notices` row that names its envelope, so a kill never leaves
    /// a notice queued and unrecorded, or the reverse. Returns how many were
    /// queued by this call (0 when the core asks for none).
    ///
    /// # Errors
    ///
    /// A text: the rows, the key store or the seal.
    pub(super) fn rotation_queue_notices(&self) -> Result<usize, String> {
        use super::{Cause, wire::SealWith};
        let _guard = super::lock(&self.rotation_state);
        let Some(mut st) = load(&self.sealer.wire)? else {
            return Err("no rotation".into());
        };
        let pins = self.rotation_pins()?;
        let NextStep::Queue(peers) = st.core.next(&pins) else {
            return Ok(0);
        };
        let ks = self.sealer.dir.key_store().map_err(|e| e.to_string())?;
        let pending = st.core.mark_sent(&ks).map_err(|e| e.to_string())?;
        let body = st
            .core
            .update_body(&self.keys.device(), &pending)
            .map_err(|e| e.to_string())?;
        let Value::Object(body) = body else {
            return Err("the body is not an object".into());
        };
        let mut n = 0;
        for peer in peers {
            let id =
                batonly_core::envelope::new_envelope_id(self.now()).map_err(|e| e.to_string())?;
            st.core
                .record(RotationEvent::Queued(peer.clone()), &pins)
                .map_err(|e| e.to_string())?;
            st.wrap.notices.insert(id.as_str().to_owned(), peer.clone());
            let rows = [
                (
                    CORE_KEY.to_owned(),
                    serde_json::to_string(&st.core).map_err(|e| e.to_string())?,
                ),
                (rotation_marks::META_KEY.to_owned(), st.wrap.text()?),
            ];
            let rec = self
                .sealer
                .peer(&peer)
                .ok_or_else(|| format!("{peer} is not loaded"))?;
            self.sealer
                .send_to_with(
                    &rec,
                    Some(id.as_str()),
                    NOTICE_KIND,
                    body.clone(),
                    Cause::Own,
                    SealWith {
                        meta: &rows,
                        ..SealWith::default()
                    },
                )
                .map_err(|e| format!("{e:?}"))?;
            n += 1;
        }
        Ok(n)
    }

    /// `identity discard`: throw the key change away, only while nothing was
    /// sent (the core state and the key store's sent mark both say so).
    /// Serving reopens when step 3a had stopped it; the tasks it ended stay
    /// ended. The pending key is removed from the key store last, so a kill
    /// in between leaves an unsent pending key that the next key change
    /// takes up again, never a record without its key.
    ///
    /// # Errors
    ///
    /// No key change; it was sent (it only goes forward) or is finished; the
    /// rows or the key store fail.
    pub async fn rotation_discard(&self) -> Result<(), DaemonError> {
        // Said first, so a step 3a that is waiting lets go of the lock.
        self.rotation_discarding
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _clear = Discarding(&self.rotation_discarding);
        let _run = self.rotation_run.lock().await;
        let io = |e: String| refused("rotation_unreadable", e);
        let st = load(&self.sealer.wire)
            .map_err(io)?
            .ok_or_else(|| refused("no_rotation", "no device key change is under way"))?;
        if self
            .rotation_promoted_in_store(st.core.new_id())
            .map_err(io)?
        {
            return Err(refused(
                "rotation_finished",
                "the device key change is finished; there is nothing to discard",
            ));
        }
        let ks = self.sealer.dir.key_store().map_err(|e| io(e.to_string()))?;
        let sent = || {
            refused(
                "rotation_sent",
                "the device key change was already sent to a paired device; it only goes forward",
            )
        };
        st.core.check_discard().map_err(|_| sent())?;
        if DeviceIdentity::pending_rotation(&ks)
            .map_err(|e| io(format!("the key store cannot be read: {e}")))?
            .is_some_and(|p| p.sent())
        {
            return Err(sent());
        }
        // Serving reopens under the admission lock, with the rows.
        let admission = self.orch.admission_lock().await;
        let kept = Wrapper {
            not_purged: st.wrap.not_purged.clone(),
            rest: st.wrap.rest.clone(),
            ..Wrapper::default()
        };
        let wire = &self.sealer.wire;
        wire.set_meta(rotation_marks::META_KEY, &kept.text().map_err(io)?)?;
        self.rotation_point("rotation_discard_rows").await;
        wire.delete_meta(CORE_KEY)?;
        self.orch.set_rotation_stopped(false);
        drop(admission);
        st.core
            .discard(&ks)
            .map_err(|e| refused("rotation_failed", e.to_string()))?;
        batonly_core::elog!(
            "batonly-connector: the device key change was discarded; serving is open again"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(open_tasks: bool, open_streams: bool, unsent: bool) -> Seen {
        Seen {
            open_tasks,
            open_streams,
            unsent,
        }
    }

    // R929-3: an open task or Mode 3 record is never settled, however long
    // the wait; only the final events may be given up on.
    #[test]
    fn an_open_task_or_stream_is_never_settled_but_unsent_events_are_given_up() {
        assert_eq!(verdict(seen(false, false, false), false), Verdict::Settled);
        assert_eq!(verdict(seen(true, false, false), false), Verdict::Wait);
        assert_eq!(verdict(seen(false, true, false), false), Verdict::Wait);
        assert_eq!(verdict(seen(false, false, true), false), Verdict::Wait);
        assert_eq!(verdict(seen(true, false, false), true), Verdict::Open);
        assert_eq!(verdict(seen(false, true, false), true), Verdict::Open);
        assert_eq!(verdict(seen(true, true, true), true), Verdict::Open);
        assert_eq!(
            verdict(seen(false, false, true), true),
            Verdict::SettledLate
        );
        // Expired with nothing owed is simply settled.
        assert_eq!(verdict(seen(false, false, false), true), Verdict::Settled);
    }

    #[test]
    fn only_what_the_stop_sealed_is_waited_for() {
        assert!(is_final_kind("usage.record"));
        assert!(is_final_kind("credential.release"));
        assert!(!is_final_kind("identity.update"));
        assert!(!is_final_kind("grant.issue"));
        assert!(!is_final_kind("card.update"));
    }

    #[test]
    fn the_settle_wait_is_the_plans_sixty_seconds_by_default() {
        assert_eq!(
            super::super::RelayTiming::default().request * SETTLE_REQUESTS,
            Duration::from_secs(60)
        );
    }
}
