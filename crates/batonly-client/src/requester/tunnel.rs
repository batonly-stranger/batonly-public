//! A's side of the `tunnel.*` messages (mode3.md § 2.2; spec § 2 step 4).
//!
//! **Inbound** (`tunnel.request`, `tunnel.close` from B), checked in
//! this order by [`Requester::receive`] before its transaction, the inbox
//! row then committed with the envelope (a replay is refused before any of
//! this runs), and answered by nothing when a check fails (§ 2.2: a peer
//! outside the own-device pair learns nothing):
//!
//! 1. [`Requester::mode3_pair_allowed`]: this device holds the pair as an
//!    own device, now. Fail: dropped, logged.
//! 2. The body parses and validates (closed fields, `validate()`).
//! 3. The task is A's, from this provider, and a Mode 3 task. A request
//!    for a task A has not heard of yet waits in the inbox for its
//!    binding (Q3: B's request can overtake the first event), bounded.
//! 4. A request for a task that ended is refused with `tunnel.close
//!    task_ended` (no `tunnel_id`), once the transaction committed.
//!
//! What passes is one inbox row ([`record::INBOX_REQUEST`],
//! [`record::INBOX_CLOSE`]), committed with the envelope, before the relay
//! ack. The orchestrator takes it from there and checks everything again
//! before it makes a sandbox.
//!
//! **Outbound**: [`Requester::queue_tunnel_offer`] and
//! [`Requester::queue_tunnel_close`] are the only places a `tunnel.*`
//! envelope is sealed (the `Requester` stays the only sealer). An offer
//! holds `stream_secret`, sealed to B's key and nothing else: its outbox
//! note keeps no payload (`outbox::keeps_payload`), so it is never in the
//! clear beside the sealed row. A close is built from the typed reasons
//! and codes A sends ([`ACloseReason`]), so no backend text can reach it.

use batonly_core::mode3::{
    ACloseReason, CloseReason, TUNNEL_CLOSE, TUNNEL_OFFER, TUNNEL_REQUEST, TunnelClose,
    TunnelOffer, TunnelRequest,
};
use batonly_core::types::{DeviceId, Uuid7};
use serde_json::{Map, Value};

use super::{Out, Requester, Result, invalid, now, now_ms};
use crate::mode3::record::{INBOX_CLOSE, INBOX_REQUEST, InboundClose, InboundRequest, inbox_key};
use crate::model::TaskView;

/// A `tunnel.close` already sent to refuse a request: `<prefix><peer>/<task_id>`.
pub(super) const REFUSED: &str = "mode3/refused/";

/// Written with each queued offer, so an offer not yet pushed can be taken
/// back: `<prefix><task_id>/<envelope_id>`.
/// Reads of the pair in a row that may fail before a served connection is
/// stopped (the gate asks every few seconds: about a minute).
pub const KEEP_SERVING_UNREADABLE_MAX: u32 = 12;

const OFFER_ENV: &str = "mode3/offer-env/";

/// A task ID B sent: at most 128 bytes of ASCII, no control characters and
/// no `/` (it is part of store keys). B's own IDs
/// are opaque; this only bounds what A stores and looks up.
fn task_id_ok(id: &str) -> bool {
    id.len() <= 128 && id.is_ascii() && !id.contains('/') && !id.chars().any(char::is_control)
}

/// Requests for tasks A holds no binding for yet, kept per peer. Past it a
/// new one is dropped (a peer can't make A store more).
pub const MAX_UNBOUND_REQUESTS: usize = 16;

/// What the receive path does after the commit for a `tunnel.*` message.
#[derive(Debug, Default)]
pub(super) struct TunnelIn {
    /// The inbox row to commit with the envelope.
    pub row: Option<(String, String)>,
    /// `tunnel.close task_ended` to queue after the commit: B asked for a
    /// sandbox for a task that has ended.
    pub refuse: Option<String>,
}

impl Requester {
    /// B's Mode 3 task `task_id` as A holds it: A's own, from `peer`, mode
    /// 3. `None` for anything else (another device's task ID, a task of
    /// another mode, an unknown one).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn mode3_task(&self, peer: &DeviceId, task_id: &str) -> Result<Option<TaskView>> {
        Ok(self
            .store
            .tasks_with_task_id(task_id)?
            .into_iter()
            .find(|t| Self::task_peer(t).ok().as_ref() == Some(peer) && t.mode == 3))
    }

    /// Whether any task A holds has B's ID `task_id`, from any device.
    fn task_id_known(&self, task_id: &str) -> Result<bool> {
        Ok(!self.store.tasks_with_task_id(task_id)?.is_empty())
    }

    /// Whether a cancel for the task is owed (the user canceled it; the
    /// cancel may not have reached B yet): no sandbox is made for it.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn mode3_cancel_owed(&self, local_id: &str) -> Result<bool> {
        Ok(self
            .store
            .meta(&format!("{}{local_id}", super::own_device::CANCEL_OWED))?
            .is_some())
    }

    /// The refusal of a request for a task that must get no sandbox: a
    /// `tunnel.close task_ended` after the commit, once per task (F11).
    fn refusal(&self, peer: &DeviceId, task_id: String) -> TunnelIn {
        let marked = self
            .store
            .meta(&format!("{REFUSED}{peer}/{task_id}"))
            .ok()
            .flatten()
            .is_some();
        TunnelIn {
            row: None,
            refuse: (!marked).then_some(task_id),
        }
    }

    /// The receive-path part of a `tunnel.*` message (module docs).
    /// `sent_ms` is the envelope's own creation time (B's clock).
    pub(super) fn on_tunnel_message(
        &self,
        peer: &DeviceId,
        kind: &str,
        body: &Value,
        sent_ms: u64,
    ) -> TunnelIn {
        // 1. The own-device pair, first: nothing below runs, and nothing is
        // answered, for a pair this device doesn't hold.
        if let Err(e) = self.mode3_pair_allowed(peer) {
            batonly_core::elog!(
                "batonly: dropped {kind} from {peer}: not an own-device pair ({e})"
            );
            return TunnelIn::default();
        }
        let r = match kind {
            TUNNEL_REQUEST => self.on_tunnel_request(peer, body, sent_ms),
            _ => self.on_tunnel_close(peer, body),
        };
        r.unwrap_or_else(|e| {
            batonly_core::elog!("batonly: dropped {kind} from {peer}: {e}");
            TunnelIn::default()
        })
    }

    fn on_tunnel_request(&self, peer: &DeviceId, body: &Value, sent_ms: u64) -> Result<TunnelIn> {
        let Ok(req) = serde_json::from_value::<TunnelRequest>(body.clone()) else {
            batonly_core::elog!("batonly: dropped a tunnel.request from {peer}: not a valid body");
            return Ok(TunnelIn::default());
        };
        if let Err(e) = req.validate() {
            batonly_core::elog!("batonly: dropped a tunnel.request from {peer}: {e}");
            return Ok(TunnelIn::default());
        }
        if !task_id_ok(&req.task_id) {
            batonly_core::elog!("batonly: dropped a tunnel.request from {peer}: odd task ID");
            return Ok(TunnelIn::default());
        }
        let local_id = match self.mode3_task(peer, &req.task_id)? {
            Some(t) if t.has_ended() || self.mode3_cancel_owed(&t.local_id)? => {
                return Ok(self.refusal(peer, req.task_id));
            }
            Some(t) => {
                // One request, one sandbox: a task whose attempt is over
                // (ended, kept, being torn down) gets no second one, though
                // its inbox row is long gone. A live attempt's repeat is
                // the same request, answered with the same offer.
                let attempts =
                    crate::mode3::record::for_task(&self.store, peer.as_str(), &req.task_id)?;
                if attempts.iter().any(|r| {
                    !r.state.is_live()
                        && !matches!(
                            r.state,
                            crate::mode3::record::AttemptState::Requested
                                | crate::mode3::record::AttemptState::Preparing
                        )
                }) {
                    return Ok(self.refusal(peer, req.task_id));
                }
                t.local_id
            }
            // Not heard of: it may be B's own resubmission or a request
            // that overtook the first event (Q3), so it waits, bounded.
            // A task A holds under another device or another mode is not
            // this one's.
            None if self.task_id_known(&req.task_id)? => {
                batonly_core::elog!("batonly: dropped a tunnel.request from {peer}: not its task");
                return Ok(TunnelIn::default());
            }
            None => {
                let held = self
                    .store
                    .meta_prefixed(&format!("{INBOX_REQUEST}{peer}/"))?
                    .len();
                if held >= MAX_UNBOUND_REQUESTS {
                    batonly_core::elog!(
                        "batonly: dropped a tunnel.request from {peer}: too many waiting"
                    );
                    return Ok(TunnelIn::default());
                }
                String::new()
            }
        };
        let key = inbox_key(INBOX_REQUEST, peer.as_str(), &req.task_id);
        // The first request of a task stands: a repeat is the same
        // request, and a different key under the same task is not
        // honoured (one request per attempt).
        if let Some(old) = self.store.meta(&key)? {
            let same = serde_json::from_str::<InboundRequest>(&old)
                .is_ok_and(|o| o.client_key == req.client_key);
            if !same {
                batonly_core::elog!(
                    "batonly: dropped a second tunnel.request of one task from {peer}"
                );
            }
            return Ok(TunnelIn::default());
        }
        let row = InboundRequest {
            peer: peer.as_str().to_owned(),
            task_id: req.task_id,
            local_id,
            client_key: req.client_key,
            at_ms: now_ms(),
            sent_ms: Some(sent_ms),
        };
        Ok(TunnelIn {
            row: Some((
                key,
                serde_json::to_string(&row).map_err(|e| invalid(e.to_string()))?,
            )),
            refuse: None,
        })
    }

    fn on_tunnel_close(&self, peer: &DeviceId, body: &Value) -> Result<TunnelIn> {
        let Ok(close) = serde_json::from_value::<TunnelClose>(body.clone()) else {
            batonly_core::elog!("batonly: dropped a tunnel.close from {peer}: not a valid body");
            return Ok(TunnelIn::default());
        };
        if let Err(e) = close.validate() {
            batonly_core::elog!("batonly: dropped a tunnel.close from {peer}: {e}");
            return Ok(TunnelIn::default());
        }
        if !task_id_ok(&close.task_id) {
            batonly_core::elog!("batonly: dropped a tunnel.close from {peer}: odd task ID");
            return Ok(TunnelIn::default());
        }
        // Only B's own task, a Mode 3 one. (Ended is fine: B's close
        // follows its terminal event.) A close for a task not bound yet is
        // kept while its request waits (F13): the orchestrator drops both.
        let waiting = self
            .store
            .meta(&inbox_key(INBOX_REQUEST, peer.as_str(), &close.task_id))?
            .is_some();
        if self.mode3_task(peer, &close.task_id)?.is_none() && !waiting {
            batonly_core::elog!(
                "batonly: dropped a tunnel.close from {peer}: not a Mode 3 task of A's"
            );
            return Ok(TunnelIn::default());
        }
        // A reason only A sends, from B, is an error (mirror of B's
        // record). A detail code A doesn't know is never shown.
        let reason = match close.reason {
            CloseReason::SandboxLost => CloseReason::Error,
            r => r,
        };
        let row = InboundClose {
            peer: peer.as_str().to_owned(),
            task_id: close.task_id.clone(),
            tunnel_id: close.tunnel_id.as_ref().map(|t| t.as_str().to_owned()),
            reason,
            at_ms: now_ms(),
        };
        Ok(TunnelIn {
            row: Some((
                inbox_key(INBOX_CLOSE, peer.as_str(), &close.task_id),
                serde_json::to_string(&row).map_err(|e| invalid(e.to_string()))?,
            )),
            refuse: None,
        })
    }

    /// Queues A's `tunnel.offer` for B's Mode 3 task, sealed to B. The
    /// own-device pair is checked again here, and the task must be A's,
    /// from this provider and not ended. Returns the envelope ID.
    ///
    /// # Errors
    ///
    /// `mode3_needs_own_device`, `Invalid` (not that peer's open Mode 3
    /// task, or the offer is not valid), or the queue fails.
    pub fn queue_tunnel_offer(&self, peer: &DeviceId, offer: &TunnelOffer) -> Result<String> {
        self.mode3_pair_allowed(peer)?;
        offer.validate().map_err(|e| invalid(e.to_string()))?;
        let task = match self.mode3_task(peer, &offer.task_id)? {
            Some(t) if !t.has_ended() && !self.mode3_cancel_owed(&t.local_id)? => t,
            _ => return Err(invalid("no open Mode 3 task of that device has that ID")),
        };
        // Tied to the attempt it answers (F8): this peer's, this task's,
        // offered (or served: a repeated request gets the same offer
        // again), the tunnel A made, ending when its sandbox does.
        let attempt = crate::mode3::record::for_local(&self.store, &task.local_id)?
            .into_iter()
            .find(|r| r.tunnel_id == offer.tunnel_id.as_str())
            .filter(|r| {
                r.peer == peer.as_str()
                    && r.task_id == offer.task_id
                    && r.state.is_live()
                    && r.deadline
                        .as_deref()
                        .and_then(|d| d.parse::<batonly_core::types::Timestamp>().ok())
                        == Some(offer.expires_at)
            })
            .ok_or_else(|| invalid("no offered attempt of that task matches the offer"))?;
        let _ = attempt;
        let Value::Object(body) =
            serde_json::to_value(offer).map_err(|e| invalid(e.to_string()))?
        else {
            return Err(invalid("a tunnel.offer body is an object"));
        };
        // The envelope's ID is made here, so the row that lets a withdrawal
        // take the offer back goes in with it.
        let id =
            batonly_core::envelope::new_envelope_id(now()).map_err(|e| invalid(e.to_string()))?;
        let mut out = Out::new(peer, TUNNEL_OFFER, body);
        out.meta.push((
            format!("{OFFER_ENV}{peer}/{}/{}", offer.task_id, id.as_str()),
            String::new(),
        ));
        out.id = Some(id);
        self.queue(out)
    }

    /// Takes back the offers of `task_id` the relay has not confirmed yet
    /// (F9): after a withdrawal, an offer still in the outbox must not be
    /// pushed. Returns how many were taken back.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn drop_unpushed_offers(&self, peer: &DeviceId, task_id: &str) -> Result<usize> {
        let prefix = format!("{OFFER_ENV}{peer}/{task_id}/");
        let mut n = 0;
        for (key, _) in self.store.meta_prefixed(&prefix)? {
            let id = key.strip_prefix(&prefix).unwrap_or_default();
            if self.store.outbox_withdraw(id, &[])? {
                n += 1;
            }
            self.store.delete_meta(&key)?;
        }
        Ok(n)
    }

    /// Queues A's `tunnel.close` to B for `task_id`: a reason and code A
    /// sends ([`ACloseReason`]), nothing else. Not gated on the own-device
    /// mark: it is also how A tells B a withdrawal ended the attempt.
    /// Returns the envelope ID.
    ///
    /// # Errors
    ///
    /// `Invalid` (no `tunnel_id` for `SandboxLost`), or the queue fails.
    pub fn queue_tunnel_close(
        &self,
        peer: &DeviceId,
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        why: ACloseReason,
    ) -> Result<String> {
        let close =
            TunnelClose::from_a(task_id, tunnel_id, why).map_err(|e| invalid(e.to_string()))?;
        let Value::Object(body): Value =
            serde_json::to_value(&close).map_err(|e| invalid(e.to_string()))?
        else {
            return Err(invalid("a tunnel.close body is an object"));
        };
        let body: Map<String, Value> = body;
        self.queue(Out::new(peer, TUNNEL_CLOSE, body))
    }

    /// The peers with a Mode 3 attempt that still has work to do (a
    /// sandbox, a kept one included, or a teardown unfinished) whose pair
    /// this device no longer holds as own-device ([`Self::mode3_pair_allowed`]
    /// fails): the orchestrator withdraws them (closes the tunnel ends,
    /// copies out, destroys the sandboxes, kept ones too). A peer is
    /// listed again until its attempts are over. An attempt record that
    /// can't be read names no peer here; the orchestrator keeps its
    /// sandbox until it is repaired.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn withdrawn_mode3_peers(&self) -> Result<Vec<DeviceId>> {
        let mut peers: Vec<DeviceId> = Vec::new();
        for r in crate::mode3::record::all(&self.store)?.list {
            let work = r.holds_slot()
                || matches!(
                    r.state,
                    crate::mode3::record::AttemptState::Kept
                        | crate::mode3::record::AttemptState::KeptForInspection
                );
            if !work {
                continue;
            }
            if let Ok(p) = r.peer.parse::<DeviceId>()
                && !peers.contains(&p)
                && self.mode3_pair_allowed(&p).is_err()
            {
                peers.push(p);
            }
        }
        Ok(peers)
    }

    /// Where the pair with `peer` stands, from one read: held, not held, or
    /// not readable (an answer of its own: neither held nor withdrawn, so
    /// a step that would end something for it waits, H5).
    #[must_use]
    pub fn mode3_pair_standing(&self, peer: &DeviceId) -> crate::mode3::host::PairStanding {
        use super::own_device::OwnDeviceStanding as S;
        use crate::mode3::host::PairStanding as P;
        match self.own_device_standing(peer) {
            S::Held => P::Held,
            S::Unreadable => P::Unknown,
            _ => P::NotHeld,
        }
    }

    /// Removes the rows of offers whose envelope is no longer in the outbox
    /// (the relay took it, or it was taken back) and of refusals for tasks
    /// A no longer holds.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn tidy_mode3_rows(&self) -> Result<()> {
        let pending: std::collections::HashSet<String> = self
            .store
            .outbox_pending()?
            .into_iter()
            .map(|e| e.envelope_id)
            .collect();
        for (key, _) in self.store.meta_prefixed(OFFER_ENV)? {
            let id = key.rsplit('/').next().unwrap_or_default();
            if !pending.contains(id) {
                self.store.delete_meta(&key)?;
            }
        }
        for (key, _) in self.store.meta_prefixed(REFUSED)? {
            let rest = key.strip_prefix(REFUSED).unwrap_or_default();
            // A read that fails keeps the row (nothing is deleted on a guess).
            let known = rest.split_once('/').is_some_and(|(peer, task)| {
                peer.parse::<DeviceId>()
                    .is_ok_and(|p| self.mode3_task(&p, task).map_or(true, |t| t.is_some()))
            });
            if !known {
                self.store.delete_meta(&key)?;
            }
        }
        Ok(())
    }

    /// Where a pair stands, read from what is stored at each call and
    /// without this requester (so, on another thread, without the worker):
    /// for the orchestrator's own look at the pair.
    #[must_use]
    pub fn pair_reader(&self) -> crate::mode3::host::PairReader {
        use super::own_device::OwnDeviceStanding as S;
        use crate::mode3::host::PairStanding as P;
        let (dir, store) = (self.dir.clone(), self.store.clone());
        std::sync::Arc::new(move |peer| {
            match super::own_device::read_standing(&dir, &store, peer).0 {
                S::Held => P::Held,
                S::Unreadable => P::Unknown,
                _ => P::NotHeld,
            }
        })
    }

    /// The gates of one tunnel end ([`crate::mode3::tunnel_end::Gates`]): the
    /// attach gate below, and the one asked again for the connection being
    /// served, which stops it only when the pair reads *not held*: a standing
    /// that can't be read leaves a healthy session alone.
    #[must_use]
    pub fn tunnel_gates(
        &self,
        peer: &DeviceId,
        latch: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> crate::mode3::tunnel_end::Gates {
        let (dir, store, p) = (self.dir.clone(), self.store.clone(), peer.clone());
        let l = std::sync::Arc::clone(&latch);
        let late_latch = std::sync::Arc::clone(&latch);
        // One count for both: a read that fails and a look that has no
        // answer in time (N2, N5).
        let unreadable = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let late = std::sync::Arc::clone(&unreadable);
        crate::mode3::tunnel_end::Gates {
            allow_attach: self.attach_gate(peer, latch),
            keep_serving_late: std::sync::Arc::new(move || {
                use std::sync::atomic::Ordering::SeqCst;
                late_latch.load(SeqCst) && late.fetch_add(1, SeqCst) < KEEP_SERVING_UNREADABLE_MAX
            }),
            keep_serving: std::sync::Arc::new(move || {
                use super::own_device::OwnDeviceStanding as S;
                use std::sync::atomic::Ordering::SeqCst;
                if !l.load(SeqCst) {
                    return false;
                }
                match super::own_device::read_standing(&dir, &store, &p).0 {
                    S::Held => {
                        unreadable.store(0, SeqCst);
                        true
                    }
                    // A read that fails goes on for a while (a busy disk),
                    // not for ever (N2).
                    S::Unreadable => unreadable.fetch_add(1, SeqCst) < KEEP_SERVING_UNREADABLE_MAX,
                    // Every other reading, a missing pair file included,
                    // is a sure answer.
                    _ => false,
                }
            }),
        }
    }

    /// A check for the tunnel end's attach gate
    /// (`TunnelConfig::allow_attach`): whether the own-device pair with
    /// `peer` is still held, read fresh from what is stored on disk at
    /// every call, so it is right however long ago this process last
    /// looked, and false while [`Self::mode3_pair_allowed`] last failed
    /// for it (the flag `latch` the orchestrator sets). It never claims a
    /// pair is held that the stored state does not say is held.
    #[must_use]
    pub fn attach_gate(
        &self,
        peer: &DeviceId,
        latch: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> crate::mode3::tunnel_end::AllowAttach {
        let (dir, store, peer) = (self.dir.clone(), self.store.clone(), peer.clone());
        std::sync::Arc::new(move || {
            latch.load(std::sync::atomic::Ordering::SeqCst)
                && super::own_device::read_standing(&dir, &store, &peer)
                    .0
                    .held()
        })
    }
}

#[cfg(test)]
#[path = "tunnel_tests.rs"]
mod tests;
