//! B erases its relay data (#561): `batonly connector relay erase`.
//!
//! The running connector owns the relay connection, so the command goes
//! through it, as `batonly pair remove` does. In order, once the person
//! has confirmed one preview ([`Shared::erase_preview`]):
//!
//! 1. for every paired device: its unpairing is recorded, its grant is
//!    revoked (its open tasks end `CANCELED` with `peer_unpaired`) and
//!    `pair.remove` is queued, but nothing is forgotten;
//! 2. the connector waits up to [`TELL_WAIT`] for the relay to take those
//!    messages;
//! 3. `device.purge` is sent on the connector's own connection;
//! 4. only after the relay answered ok are the devices forgotten (as at an
//!    unpairing) and the allowlist changes still to be made dropped. If the
//!    relay did not answer ok, nothing is forgotten: the unpairing records
//!    are deleted, the pairs stay, and running the command again finishes
//!    it.
//!
//! Local task history, saved results, the identity and the runtime setup
//! stay. A connector that is not connected changes nothing. There is no
//! erase-later queue.

use std::time::{Duration, Instant};

use batonly_core::types::DeviceId;
use batonly_relay_client::blob::TransferError;
use serde_json::{Value, json};

use super::peers::{Delivery, Sealing, UnpairOutcome, delivery_after, drop_relay_removals};
use super::{Shared, relay_url};

/// The `relay.erase.preview` command op: what an erase would do. Changes
/// nothing.
pub const OP_PREVIEW: &str = "relay.erase.preview";
/// The `relay.erase` command op.
pub const OP_ERASE: &str = "relay.erase";
/// How long an erase command may wait in the queue before it lapses
/// unrun, ms: it is a decision about the pairs shown at that moment.
pub const ERASE_MAX_AGE_MS: i64 = 300_000;
/// How long the connector waits for the relay to take the `pair.remove`
/// messages before the purge.
const TELL_WAIT: Duration = Duration::from_secs(10);
/// How long an erase waits for the unpairing lock before it says `busy`.
/// The safety task takes the lock on every pass (to finish unpairings a
/// stop interrupted), each tick, and holds it while it reads the wire
/// store, whose one connection other tasks' writes may hold on a loaded
/// computer. A look or two can land on a pass (two looks a few hundred ms
/// apart can each land on a different one); waiting in the lock's queue
/// cannot be starved by passes. An unpairing or another erase holding it
/// longer than this is a real `busy`, answered only after this wait.
pub(super) const LOCK_WAIT: Duration = Duration::from_secs(10);

/// For tests: stops an erase between the relay's ok (the markers are
/// written) and the forgetting. [`Self::reached`] gets a permit when the
/// erase is there; [`Self::release`] lets it go on. A connector that stops
/// meanwhile leaves, as a crash would, the markers and the pins.
#[doc(hidden)]
#[derive(Debug)]
pub struct ErasePause {
    /// A permit: the erase is stopped there.
    pub reached: tokio::sync::Semaphore,
    /// Give a permit to let it go on.
    pub release: tokio::sync::Semaphore,
}

impl ErasePause {
    /// A pause nobody has reached or released yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            reached: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

impl Default for ErasePause {
    fn default() -> Self {
        Self::new()
    }
}

/// The queued command that previews an erase.
#[must_use]
pub fn preview_body() -> Value {
    json!({"op": OP_PREVIEW})
}

/// The queued command that erases, for the preview with `plan_id`.
/// `confirmed` is true only after the person said yes.
#[must_use]
pub fn erase_body(confirmed: bool, plan_id: &str) -> Value {
    json!({"op": OP_ERASE, "confirmed": confirmed, "plan_id": plan_id})
}

/// A refused erase: the shared refusal shape ([`super::command_refusal`]),
/// with `extra` also kept at the top level for the readers of this command
/// that predate `params`.
fn refused(code: &str, extra: &Value) -> Value {
    let error = match code {
        "busy" => "another erase or an unpairing is running; try again later",
        "preview_changed" => "what would be erased changed since the preview; preview again",
        "relay_unreachable" => "the relay could not be reached",
        "relay_refused" => "the relay refused or failed the erase",
        _ => extra
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("the erase failed"),
    };
    let mut v = super::command_refusal(code, error, extra.clone());
    if let (Some(v), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        v.extend(e.clone());
    }
    v
}

impl Shared {
    /// The paired devices, sorted, and the plan ID that names them: each
    /// device with the pin it is paired by (the pairing times), so a
    /// device paired again since changes the plan.
    fn erase_pairs(&self) -> (Vec<DeviceId>, String) {
        let mut ids = self.sealer.peer_ids();
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let plan = ids
            .iter()
            .map(|id| match self.sealer.dir.load_peer(id) {
                Ok(Some(s)) => format!(
                    "{id}@{}/{}",
                    s.record.paired_at,
                    s.peer_paired_at_ms.unwrap_or(0)
                ),
                Ok(None) => format!("{id}@none"),
                Err(_) => format!("{id}@unreadable"),
            })
            .collect::<Vec<_>>()
            .join(",");
        (ids, plan)
    }

    /// What an erase would do now. Nothing is changed.
    pub(super) fn erase_preview(&self) -> Value {
        let (ids, plan_id) = self.erase_pairs();
        let open = self.orch.store().open_tasks().map_or(0, |t| t.len());
        let queued = self.sealer.wire.pending_outbox().map_or(0, |r| r.len());
        let relay = self
            .relay_url()
            .map(|u| relay_url::origin(&u))
            .into_iter()
            .collect::<Vec<_>>();
        json!({
            "ok": true,
            "pairs": ids.len(),
            "open_tasks": open,
            "queued_messages": queued,
            "relays": relay,
            "plan_id": plan_id,
        })
    }

    /// Erase this device's relay data (see the module). `plan_id` must be
    /// the one [`Self::erase_preview`] gave. The command's `confirmed: true`
    /// is checked before this runs, by the executor (`not_confirmed`).
    #[allow(clippy::too_many_lines)] // one flow: end and tell, purge, forget
    pub(super) async fn relay_erase(&self, plan_id: &str) -> Value {
        // Held for the whole erase: the tick does not finish or cancel the
        // unpairings recorded here, and no other unpairing or erase runs.
        // The safety task's passes hold it too, briefly and often: waited
        // for in the queue, not looked for ([`LOCK_WAIT`]).
        let Ok(_unpairings) = tokio::time::timeout(LOCK_WAIT, self.unpairings.lock()).await else {
            return refused("busy", &json!({}));
        };
        // Pairing holds the data directory; the connector stays off the
        // relay meanwhile.
        if self.sealer.dir.pairing_in_progress() {
            return refused("busy", &json!({}));
        }
        // Nothing is changed unless the relay can be reached.
        if !*self.connected.borrow() {
            return refused("relay_unreachable", &json!({"purge_sent": false}));
        }
        let (ids, plan) = self.erase_pairs();
        if plan != plan_id {
            return refused("preview_changed", &json!({}));
        }
        // Every pairing record must read before anything is changed: an
        // unreadable one is never "not paired".
        for id in &ids {
            if let Err(e) = self.sealer.dir.load_peer(id) {
                return refused(
                    "error",
                    &json!({
                        "message": format!(
                            "the pairing record of {id} can't be read ({e}); nothing was changed. `batonly grant revoke {id}` stops sharing with it now"
                        ),
                        "tasks_ended": 0,
                        "pairs_kept": ids.len(),
                        "purge_sent": false,
                        "nothing_changed": true,
                    }),
                );
            }
        }
        let host = self
            .relay_url()
            .map(|u| relay_url::origin(&u))
            .unwrap_or_default();
        batonly_core::elog!(
            "batonly-connector: erasing this device's relay data (asked on this computer): ending tasks and telling {} device(s), then the relay purge",
            ids.len()
        );
        let open_before = self.orch.store().open_tasks().map_or(0, |t| t.len());
        // 1. End and tell; forget nothing.
        let mut rows = Vec::new();
        // Devices whose unpairing row was there before and is not this
        // erase's: never cancelled by it (#786, K6A-12), and no marker.
        let mut carried: Vec<DeviceId> = Vec::new();
        let mut envelopes = Vec::new();
        for id in &ids {
            match self.end_and_tell(id).await {
                Ok(Some((row, sealing, not_ours))) => {
                    if sealing == Sealing::Sealed {
                        envelopes.push(row.envelope.clone());
                    }
                    if not_ours {
                        carried.push(id.clone());
                    }
                    rows.push((id.clone(), row));
                }
                Ok(None) => {}
                Err(e) => {
                    // An unreadable pairing record is never "not paired":
                    // stop before anything is purged or forgotten.
                    let ended = open_before
                        .saturating_sub(self.orch.store().open_tasks().map_or(0, |t| t.len()));
                    for (id, _) in rows.iter().filter(|(id, _)| !carried.contains(id)) {
                        self.cancel_unpairing(id);
                    }
                    return refused(
                        "error",
                        &json!({
                            "message": e.to_string(),
                            "tasks_ended": ended,
                            "pairs_kept": ids.len(),
                            "purge_sent": false,
                        }),
                    );
                }
            }
        }
        let tasks_ended =
            open_before.saturating_sub(self.orch.store().open_tasks().map_or(0, |t| t.len()));
        // 2. Wait for the relay to take the messages.
        let peers_told = self.wait_told(&envelopes).await;
        self.rotation_point("erase_told").await;
        // 3. The purge. The relay closes the connection when it purges; the
        // relay loop must not dial again until the pairs are forgotten (the
        // flag clears when this function returns, however it returns).
        let _no_redial = NoRedial::set(&self.erasing);
        let injected = self.fail_purges.as_ref().is_some_and(|n| {
            n.try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |v| v.checked_sub(1),
            )
            .is_ok()
        });
        let purged = if injected {
            Err(TransferError::NotFound)
        } else {
            // Not dialled again meanwhile (the flag above): a connection
            // lost around the wait for the messages must end the purge now,
            // not after the slot's 60 s wait for one that is not coming.
            purge_or_disconnect(self.purge_slots.purge(), self.connected.subscribe()).await
        };
        match purged {
            Ok(()) => {
                // 4. Forget, now the relay has erased.
                // The relay's ok is recorded first: a stop from here on
                // finishes forgetting at the next start.
                let marks: Vec<(DeviceId, String)> = rows
                    .iter()
                    .filter(|(id, _)| !carried.contains(id))
                    .map(|(id, row)| (id.clone(), row.envelope.clone()))
                    .collect();
                if let Err(e) = self.mark_erase_ok(&marks) {
                    // Not recorded: a stop would cancel, so forget
                    // nothing now either.
                    for (id, _) in rows.iter().filter(|(id, _)| !carried.contains(id)) {
                        self.cancel_unpairing(id);
                    }
                    return refused(
                        "error",
                        &json!({
                            "message": format!("the relay erased, but this computer could not record it ({e}); nothing was forgotten here. Run this again"),
                            "tasks_ended": tasks_ended,
                            "pairs_kept": ids.len(),
                            "purge_sent": true,
                        }),
                    );
                }
                if let Some(p) = &self.erase_pause {
                    p.reached.add_permits(1);
                    let mut stop = self.stop.subscribe();
                    tokio::select! {
                        r = p.release.acquire() => {
                            if let Ok(r) = r {
                                r.forget();
                            }
                        }
                        () = super::until_set(&mut stop) => {
                            return refused("error", &json!({
                                "message": "the connector stopped",
                                "tasks_ended": tasks_ended,
                                "pairs_kept": ids.len(),
                                "purge_sent": true,
                            }));
                        }
                    }
                }
                let mut pairs_removed = 0_usize;
                // Pairs whose requester end failed (#786, K6A-11): named
                // in the reply, so the person is not led to erase again.
                let mut pending: Vec<String> = Vec::new();
                for (id, mut row) in rows {
                    let u = self.finish_unpairing(&id, &mut row).await;
                    // #425: a requester end that failed keeps the pin, the
                    // row and `erase_ok` for the tick to finish; the pair
                    // is not removed yet.
                    if self.unpairing_end_owed(&id) {
                        // Name and device ID, quoted as the doctor does. The
                        // name is the device's own text: whoever reads this
                        // reply (the CLI, the app) must still clean it.
                        pending.push(batonly_core::log::untrusted(&match row.peer_name() {
                            Some(n) => format!("{n} ({id})"),
                            None => id.to_string(),
                        }));
                        continue;
                    }
                    let _ = self.clear_erase_ok(&id);
                    if u.outcome == UnpairOutcome::Unpaired {
                        pairs_removed += 1;
                    }
                }
                drop_relay_removals(&self.sealer.wire);
                // The context tombstone key goes with the pairs it served
                // (a tombstone left over is then answered as "starts over").
                if let Err(e) = crate::instances::tombstone::erase_key(&super::connector_dir(
                    self.sealer.dir.root(),
                )) {
                    batonly_core::elog!(
                        "batonly-connector: the context tombstone key could not be deleted ({e})"
                    );
                }
                batonly_core::elog!("batonly-connector: the relay erased this device's data");
                json!({
                    "ok": true,
                    "code": "erased",
                    "pairs_removed": pairs_removed,
                    // Pairs still being finished: the relay erased, but
                    // their agent copies are not ended yet, so the pair is
                    // kept and the connector finishes it by itself.
                    "pairs_pending": pending.len(),
                    "pairs_pending_names": pending,
                    "tasks_ended": tasks_ended,
                    "peers_told": peers_told,
                    // A relay set in the config or `--relay` is dialled
                    // again at once, and the relay registers the device
                    // again.
                    "reconnects": self.relay_url.is_some(),
                    "relays_erased": if host.is_empty() { Vec::new() } else { vec![host] },
                })
            }
            Err(e) => {
                // Nothing is forgotten: the pairs stay, so running the
                // command again can finish it.
                for (id, _) in rows.iter().filter(|(id, _)| !carried.contains(id)) {
                    self.cancel_unpairing(id);
                }
                // The relay's own text never crosses: its code, or "the
                // connection failed". A request sent and not answered may
                // have erased.
                let (code, relay_code) = match e {
                    TransferError::Network(_) => ("relay_unreachable", None),
                    TransferError::Relay(c) => ("relay_refused", Some(c.as_str())),
                    _ => ("relay_refused", Some("relay.error")),
                };
                batonly_core::elog!(
                    "batonly-connector: the relay did not erase: {code}; nothing was forgotten here"
                );
                refused(
                    code,
                    &json!({
                        "relay_code": relay_code,
                        "peers_told": peers_told,
                        "peers_total": ids.len(),
                        "pairs_kept": ids.len(),
                        "tasks_ended": tasks_ended,
                        "purge_sent": true,
                    }),
                )
            }
        }
    }

    /// Wait up to [`TELL_WAIT`] for the relay to take each `pair.remove`;
    /// how many it took.
    async fn wait_told(&self, envelopes: &[String]) -> usize {
        let until = Instant::now() + TELL_WAIT;
        loop {
            let mut states: Vec<Delivery> = Vec::with_capacity(envelopes.len());
            for e in envelopes {
                // The outbox first, the notes after ([`delivery_after`]).
                let wire = &self.sealer.wire;
                let state = match wire.push_state(e) {
                    Ok(pushed) => {
                        self.rotation_point("erase_told_read").await;
                        delivery_after(wire, e, pushed).unwrap_or(Delivery::Waiting)
                    }
                    Err(_) => Delivery::Waiting,
                };
                states.push(state);
            }
            if !states.contains(&Delivery::Waiting) || Instant::now() >= until || self.stopped() {
                return states.iter().filter(|d| **d == Delivery::Taken).count();
            }
            self.sealer.notify.notify_one();
            self.sleep_or_stop(Duration::from_millis(100)).await;
        }
    }
}

/// `purge`, or an error as soon as the relay connection is down. The answer
/// wins when both are ready (the relay closes the connection right after it
/// answers ok).
async fn purge_or_disconnect<F>(
    purge: F,
    mut connected: tokio::sync::watch::Receiver<bool>,
) -> Result<(), TransferError>
where
    F: std::future::Future<Output = Result<(), TransferError>>,
{
    tokio::select! {
        biased;
        r = purge => r,
        _ = connected.wait_for(|up| !*up) => Err(TransferError::Network(
            "the connector's relay connection is closed".into(),
        )),
    }
}

/// While alive, the relay loop dials no new connection ([`Shared::erasing`]).
struct NoRedial<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> NoRedial<'a> {
    fn set(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for NoRedial<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use crate::clock::SystemClock;
    use crate::runtime::fake::{FakeAdapter, openclaw_like};

    use super::{TransferError, purge_or_disconnect};

    /// A connection that goes down while the purge waits ends it at once
    /// (the slot would wait 60 s for a connection the paused loop does not
    /// make); a purge already answered still wins; a connection that stays
    /// up lets the purge take its time.
    #[tokio::test(start_paused = true)]
    async fn a_purge_ends_at_once_when_the_connection_drops() {
        let (tx, rx) = tokio::sync::watch::channel(true);
        let slow = async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        };
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(purge_or_disconnect(slow, rx.clone()));
        tokio::time::sleep(Duration::from_secs(2)).await;
        tx.send_replace(false);
        let r = task.await.unwrap();
        assert!(matches!(r, Err(TransferError::Network(_))), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(5), "ended at once");
        // Answered and closed together: the answer wins.
        let r = purge_or_disconnect(async { Ok(()) }, rx.clone()).await;
        assert!(r.is_ok(), "{r:?}");
        // Still up: the purge runs to its answer.
        let (_tx2, rx2) = tokio::sync::watch::channel(true);
        let slow = async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        };
        assert!(purge_or_disconnect(slow, rx2).await.is_ok());
    }

    /// An erase asked while the tick holds the unpairing lock for longer
    /// than a moment (a pass waiting for the wire store on a loaded
    /// computer) waits for it, and then answers as it would have: here,
    /// with no relay connection, `relay_unreachable`, never `busy`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_erase_waits_out_a_tick_holding_the_unpairing_lock() {
        let d = tempfile::tempdir().unwrap();
        let fake = FakeAdapter::new(openclaw_like(), Arc::new(SystemClock));
        let mut o = super::super::DaemonOptions::new(
            d.path().to_path_buf(),
            vec![super::super::AgentSpec {
                id: "research".into(),
                name: None,
                description: None,
                skills: Vec::new(),
                mode3: None,
            }],
            Arc::new(fake),
        );
        o.tick = Duration::from_secs(3600);
        let daemon = super::super::Daemon::start(o).unwrap();
        assert!(daemon.wait_ready(Duration::from_secs(30)).await);
        let shared = Arc::clone(&daemon.shared);
        let held = shared.unpairings.lock().await;
        let erase = tokio::spawn({
            let shared = Arc::clone(&shared);
            async move { shared.relay_erase("").await }
        });
        // Longer than the old single look again after 300 ms.
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(!erase.is_finished(), "the erase did not wait for the lock");
        drop(held);
        let v = erase.await.unwrap();
        assert_eq!(v["code"], "relay_unreachable", "{v}");
        daemon.shutdown().await;
    }
}
