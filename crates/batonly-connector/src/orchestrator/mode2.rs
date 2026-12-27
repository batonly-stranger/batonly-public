//! Mode 2 and caps (#17, #18): the kill switch, usage records, key renewal
//! (`credential.request` / `credential.provide`) and key expiry.
//! [usage.md](../../../docs/protocol/usage.md).

use batonly_core::a2a::{Credential, TaskState};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{DeviceId, Mode, Timestamp};
use serde_json::{Value, json};

use super::{Orchestrator, OrchestratorError, ProxyEvent, ProxyStart};
use crate::audit::AuditEvent;
use crate::outbox::{Outbound, OutboxMessage};
use crate::runtime::CancelOutcome;
use crate::store::TaskRecord;

/// A Mode 2 key is renewed when fewer than this many seconds are left
/// (usage.md § Mode 2 credential, O13).
pub const RENEW_BEFORE_S: i64 = 600;

/// Whether A may resubmit a task that ended with this cap or key reason
/// (usage.md § Kill switch).
#[must_use]
pub fn cap_resubmittable(reason: TaskReason) -> bool {
    matches!(
        reason,
        TaskReason::KeyExpired | TaskReason::KeyRevoked | TaskReason::UpstreamBudget
    )
}

fn cap_detail(reason: TaskReason) -> &'static str {
    match reason {
        TaskReason::CapSpend => "the task reached its spend cap",
        TaskReason::CapWallClock => "the task ran out of time",
        TaskReason::CapTurns => "the task reached its turn cap",
        TaskReason::KeyLimit => "the model key's own limit was reached",
        TaskReason::KeyExpired => "the model key expired and no new one arrived",
        TaskReason::KeyRevoked => "the model key was revoked",
        TaskReason::UpstreamBudget => "the model provider's budget is used up",
        _ => "the task was stopped",
    }
}

/// A usage record's `cap_hit`, as a task reason.
fn record_cap_hit(record: &Value) -> Option<TaskReason> {
    record
        .get("cap_hit")
        .filter(|v| !v.is_null())
        .cloned()
        .and_then(|v| serde_json::from_value::<TaskReason>(v).ok())
}

impl Orchestrator {
    /// Stop a task's Mode 2 proxy session and keep its final usage record
    /// with the task, so the record that goes to A is the session's own.
    pub(super) async fn stop_mode2(&self, task_id: &str) {
        let rec = self.inner.proxy.stop_with_record(task_id).await;
        self.forget_starter_session(task_id);
        if let Some(rec) = rec {
            self.note_usage(task_id, &rec, false, true);
        }
    }

    /// [`Self::stop_mode2`] for a task the runtime reported done. Returns
    /// the cap or key reason in the final record's `cap_hit`, if the proxy
    /// had already ended the task's model access: the agent may have
    /// answered after a refusal (with error text or a partial result)
    /// before the proxy's `CapHit` reached [`Self::on_proxy_event`].
    ///
    /// Only a refusal made before this call counts: from here the proxy
    /// answers new calls `task_ended` and records no reason, so a side call
    /// the agent makes after its answer (Hermes's title generation) can't
    /// turn a finished task into a failed one.
    pub(super) async fn complete_mode2(&self, task_id: &str) -> Option<TaskReason> {
        let rec = self.inner.proxy.complete_with_record(task_id).await;
        self.forget_starter_session(task_id);
        let rec = rec?;
        self.note_usage(task_id, &rec, false, true);
        record_cap_hit(&rec)
    }

    /// [`Self::stop_mode2`] for a task whose runtime reported its turn
    /// failed. Returns the final record's `cap_hit`, if any: an agent that
    /// fails its turn on the proxy's 403 failed because of the cap.
    ///
    /// Ends the session as [`Self::complete_mode2`] does: the runtime is
    /// done either way, so a call still in flight gets the completion grace
    /// (metered at its cost, not its reservation), and the session stays
    /// registered meanwhile, so a cancel or revocation in that window ends
    /// it and sends its own final record, not one signed from stale totals.
    pub(super) async fn fail_mode2(&self, task_id: &str) -> Option<TaskReason> {
        let rec = self.inner.proxy.complete_with_record(task_id).await;
        self.forget_starter_session(task_id);
        let rec = rec?;
        self.note_usage(task_id, &rec, false, true);
        record_cap_hit(&rec)
    }

    /// Keep a usage record with the task; with `send`, also queue it for A
    /// in the same transaction and audit it. `live`: the record is the live
    /// session's own (from its stop, completion or events), never one
    /// rebuilt from stored totals; for a starter task the record and its
    /// "live" mark are stored together ([`TaskRecord::note_usage_record`]).
    fn note_usage(&self, task_id: &str, record: &Value, send: bool, live: bool) {
        let updated = self.inner.store.update_task(task_id, |t| {
            if !t.note_usage_record(record, live) {
                return None;
            }
            let out = if send {
                vec![Self::message_to(
                    t,
                    Outbound::UsageRecord {
                        record: record.clone(),
                    },
                )]
            } else {
                Vec::new()
            };
            Some(out)
        });
        if send
            && let Ok(Some(t)) = updated
            && let Err(e) = self.audit(&t.grant_id, AuditEvent::usage(task_id, record))
        {
            batonly_core::elog!("batonly-connector: audit of a usage record for {task_id}: {e}");
        }
    }

    /// Turn a queued "final usage record due" marker into the signed
    /// record: the session's own if the task kept one, else one the proxy
    /// signs from the last known totals (a task that never ran, or whose
    /// session was lost). Without a record the marker passes unchanged.
    pub(super) fn resolve_usage_due(&self, m: OutboxMessage) -> OutboxMessage {
        let Outbound::UsageRecordDue { task_id, r#final } = &m.payload else {
            return m;
        };
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return m;
        };
        let record = if *r#final && t.consumption.has_final() {
            t.consumption.record.clone()
        } else if *r#final {
            let rec = self.inner.proxy.final_record(&t);
            if let Some(r) = &rec {
                self.note_usage(task_id, r, false, false);
            }
            // Re-read: a record kept meanwhile wins, so redelivery after a
            // crash sends the same document.
            self.inner
                .store
                .task(task_id)
                .ok()
                .flatten()
                .and_then(|t| t.consumption.has_final().then_some(t.consumption.record))
                .flatten()
                .or(rec)
        } else {
            None
        };
        let Some(record) = record else {
            return m;
        };
        if let Err(e) = self.audit(&t.grant_id, AuditEvent::usage(task_id, &record)) {
            batonly_core::elog!(
                "batonly-connector: audit of the final usage record of {task_id}: {e}"
            );
        }
        OutboxMessage {
            payload: Outbound::UsageRecord { record },
            ..m
        }
    }

    /// What the Mode 2 proxy reports about a task: a cap or key reason
    /// ends it (the kill switch), another end cause fails it, and usage
    /// records go to A (interim) or are kept for the final send.
    pub async fn on_proxy_event(&self, task_id: &str, ev: ProxyEvent) {
        match ev {
            ProxyEvent::CapHit(reason) => self.kill(task_id, reason).await,
            ProxyEvent::Ended {
                detail,
                log,
                resubmittable,
            } => {
                let Some(_claim) = self.claim_end(task_id) else {
                    return;
                };
                let Ok(Some(t)) = self.inner.store.task(task_id) else {
                    return;
                };
                if t.state.is_terminal() {
                    return;
                }
                self.stop_driver(task_id);
                let stopped = self.stop_everything(&t).await;
                let mut extra = super::control::outcome_fields(stopped);
                if let Some(d) = detail {
                    extra["detail"] = json!(d);
                }
                // The account of the failure, for B's log only.
                batonly_core::elog!(
                    "batonly-connector: task {task_id} stopped: {}",
                    batonly_core::log::untrusted(&log)
                );
                let _ = self
                    .fail(task_id, TaskReason::RuntimeError, resubmittable, extra)
                    .await;
                self.flush().await;
            }
            ProxyEvent::StarterKeyFailed { reason, status } => {
                self.note_starter_key_failed(task_id, reason, status);
            }
            ProxyEvent::FriendsKeyFailed { cause, status } => {
                self.note_friends_key_failed(task_id, cause, status);
            }
            ProxyEvent::FriendsServed => self.note_friends_served(task_id),
            ProxyEvent::Privacy { code, params } => self.note_privacy(task_id, &code, params),
            ProxyEvent::Usage(record) => {
                let is_final = record.get("final").and_then(Value::as_bool) == Some(true);
                // The final record is kept by `stop_mode2` and sent after
                // the terminal event; interim ones go now.
                self.note_usage(task_id, &record, !is_final, true);
                if !is_final {
                    self.flush().await;
                }
            }
        }
    }

    /// B's starter key was refused upstream (starter-tasks.md § 4.4, D7):
    /// starter tasks are unavailable until B acts (`starter.resume`) or the
    /// connector restarts and reads the key again. The turn itself fails
    /// `runtime_error` through the runtime, as any failed turn does; this
    /// does not end the task. The flag is in memory, on this task's own
    /// record (typed, for its settlement), in the audit log and on B's log:
    /// the status and a reason code, never the response and never the key.
    fn note_starter_key_failed(&self, task_id: &str, reason: TaskReason, status: u16) {
        // The flag is set only when this task's own mark was not yet set: a
        // task whose end already marked it (and set the flag) must not set
        // it again after B's `starter.resume` (12Q-B-13).
        let mut first = true;
        let _ = self.inner.store.update_task(task_id, |t| {
            let s = t.starter.as_mut()?;
            if s.key_failed {
                first = false;
                return None;
            }
            s.key_failed = true;
            Some(Vec::new())
        });
        if first {
            self.inner
                .starter_key_status
                .store(status, std::sync::atomic::Ordering::SeqCst);
            self.inner
                .starter_key_failed
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        batonly_core::elog!(
            "batonly-connector: starter_key_failed {status} ({}): B's starter key was refused; free tasks are off until B acts",
            reason.as_str()
        );
        // The audit line is written whenever this event is handled, whether
        // or not the task's end already marked its record (12Q-B-14).
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if let Err(e) = self.audit(
            &t.grant_id,
            AuditEvent::StarterKeyFailed {
                task_id: task_id.to_owned(),
                reason: reason.as_str().to_owned(),
                status,
            },
        ) {
            batonly_core::elog!("batonly-connector: audit of a starter key failure: {e}");
        }
    }

    /// Whether B's starter key is bound to the proxy (starter tasks can
    /// start): what the cards' starter status and rule 6s read.
    #[must_use]
    pub fn starter_bound(&self) -> bool {
        self.inner.config.starter_configured
    }

    /// B acted on a failed starter key (`starter.resume`): starter tasks are
    /// available again. A key that is still bad marks itself again on the
    /// first call and costs at most one task, refunded (Q4).
    pub fn starter_key_resume(&self) {
        self.inner
            .starter_key_failed
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.inner
            .starter_key_status
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// The owner's key on friends' cards: its last refusal's cause and
    /// status while no call on it was answered since (C16 part 4), read
    /// from the proxy whatever its route; `None` without one.
    #[must_use]
    pub fn owner_key_failed(&self) -> Option<(batonly_proxy::friends_key::FriendsKeyCause, u16)> {
        self.inner.proxy.owner_key_failed()
    }

    /// Whether B's starter key failed and B has not acted.
    #[must_use]
    pub fn starter_key_failed(&self) -> bool {
        self.inner
            .starter_key_failed
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A Mode 2 privacy event (#524): on B's log and in the grant's audit
    /// log, never to A. If the proxy ended the session for it, its
    /// [`ProxyEvent::Ended`] follows and ends the task.
    fn note_privacy(&self, task_id: &str, code: &str, params: Value) {
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            batonly_core::elog!(
                "batonly-connector: privacy event [{code}] for unknown task {task_id}"
            );
            return;
        };
        batonly_core::elog!(
            "{}",
            crate::notices::privacy_notice_line(
                task_id,
                &crate::notices::peer_label(self.inner.config.data_dir.as_deref(), &t.requester),
                code,
                &params,
            )
        );
        if let Err(e) = self.audit(
            &t.grant_id,
            AuditEvent::Mode2Privacy {
                task_id: task_id.to_owned(),
                code: code.to_owned(),
                params,
            },
        ) {
            batonly_core::elog!("batonly-connector: audit of a privacy event of {task_id}: {e}");
        }
    }

    /// A Mode 1 task the runtime still runs after a connector restart
    /// (#284) gets its session again before it is followed, as `h`:
    /// without one, its model calls would be charged to whichever session
    /// runs (the profile token names no task). One that can't get one
    /// (another task's session runs, which only tasks from before this
    /// build can cause) is not followed: its runtime task is stopped and it
    /// ends `interrupted`. Returns whether to follow it.
    pub(super) async fn resume_mode1(
        &self,
        t: &TaskRecord,
        h: &crate::runtime::RuntimeHandle,
    ) -> Result<bool, OrchestratorError> {
        // 12Q-A-15, decided: a plain Mode 1 record that the connector no
        // longer offers (B changed the setup to Mode 2 only, or removed the
        // agent) is stopped at the restart like the same record at its
        // start: it would otherwise keep running on the shared profile
        // outside the handover hold, beside a metered session. It ends
        // `interrupted`, resubmittable.
        if t.mode == Mode::BHosts && !self.metered(t) && self.mode1_not_offered(t) {
            batonly_core::elog!(
                "batonly-connector: warning: task {} is a Mode 1 task the connector no longer offers for its agent, and it still runs after the restart; stopping it",
                t.task_id
            );
            let mut running = t.clone();
            running.runtime.handle = Some(h.clone());
            let out = self.stop_runtime(&running).await;
            self.interrupt_because(
                &t.task_id,
                out.runtime_may_continue,
                Some("B's connector no longer offers this kind of task"),
            )
            .await?;
            return Ok(false);
        }
        if t.mode != Mode::BHosts || !self.metered(t) {
            return Ok(true);
        }
        let started = t.started_at.unwrap_or_else(|| self.now());
        // A starter task never reaches `resume`: its default is `start`,
        // whose default is `Created`, which would reattach the task with no
        // session, no cap and no hold (12Q-A-01). Until the proxy wiring
        // resumes it through `start_starter` under the restart order, it is
        // stopped and ends `interrupted`.
        let why = if t.starter.is_some() {
            ProxyStart::Refused("a starter task is not resumed after a restart".to_owned())
        } else {
            match self.inner.proxy.resume(t, started).await {
                ProxyStart::Created | ProxyStart::AlreadyRunning => return Ok(true),
                other => other,
            }
        };
        batonly_core::elog!(
            "batonly-connector: warning: task {} still runs after the restart, but its model proxy session can't be started again ({why:?}); stopping it",
            t.task_id
        );
        let mut running = t.clone();
        running.runtime.handle = Some(h.clone());
        let out = self.stop_runtime(&running).await;
        self.interrupt_because(
            &t.task_id,
            out.runtime_may_continue,
            Some("B's connector restarted and could not resume this task"),
        )
        .await?;
        Ok(false)
    }

    /// The kill switch (usage.md § Kill switch): end the task `FAILED` with
    /// a cap or key reason, after closing the proxy's upstream connections
    /// and canceling the runtime where it can be, with `runtime_stopped`
    /// and `runtime_may_continue` set truthfully. The final usage record
    /// and `credential.release` follow the event. B is told in the audit
    /// log and on the connector's log.
    pub(super) async fn kill(&self, task_id: &str, reason: TaskReason) {
        let Some(_claim) = self.claim_end(task_id) else {
            return;
        };
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if t.state.is_terminal() {
            return;
        }
        self.stop_driver(task_id);
        let stopped = self.stop_everything(&t).await;
        self.end_capped(task_id, reason, stopped).await;
    }

    /// The kill switch for a task whose runtime reported it done or failed
    /// after the proxy had already ended its model access (see
    /// [`Self::complete_mode2`], [`Self::fail_mode2`]). Called from the
    /// task's own driver, so the driver is not aborted and the finished
    /// runtime is not canceled.
    pub(super) async fn kill_finished(&self, task_id: &str, reason: TaskReason) {
        let stopped = CancelOutcome {
            runtime_stopped: true,
            runtime_may_continue: false,
        };
        self.kill_finished_with(task_id, reason, stopped).await;
    }

    /// [`Self::kill_finished`] for a turn whose stop achieved `stopped`.
    pub(super) async fn kill_finished_with(
        &self,
        task_id: &str,
        reason: TaskReason,
        stopped: CancelOutcome,
    ) {
        let Some(_claim) = self.claim_end(task_id) else {
            return;
        };
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if t.state.is_terminal() {
            return;
        }
        self.end_capped(task_id, reason, stopped).await;
    }

    async fn end_capped(&self, task_id: &str, reason: TaskReason, stopped: CancelOutcome) {
        let mut extra = super::control::outcome_fields(stopped);
        let detail = cap_detail(reason);
        extra["detail"] = json!(detail);
        let failed = self
            .fail(task_id, reason, cap_resubmittable(reason), extra)
            .await;
        if let Ok(Some(t)) = failed {
            // B's notice: on B's own log and in B's audit log, never to A.
            let cfg = &self.inner.config;
            // The caps as enforced: the wall clock with the ceiling applied.
            let enforced = batonly_core::grant::Caps {
                wall_clock_s: self.wall_clock_cap(&t),
                ..t.caps.clone()
            };
            let limit = crate::notices::cap_limit(reason, &enforced);
            batonly_core::elog!(
                "{}",
                crate::notices::cap_notice_line(
                    task_id,
                    &crate::notices::peer_label(cfg.data_dir.as_deref(), &t.requester),
                    reason,
                    limit.as_deref(),
                    stopped.runtime_stopped,
                    stopped.runtime_may_continue,
                )
            );
            if let Err(e) = self.audit(
                &t.grant_id,
                AuditEvent::CapHit {
                    task_id: task_id.to_owned(),
                    reason,
                    runtime_stopped: stopped.runtime_stopped,
                    runtime_may_continue: stopped.runtime_may_continue,
                    limit,
                },
            ) {
                batonly_core::elog!("batonly-connector: audit of the cap hit of {task_id}: {e}");
            }
        }
        self.flush().await;
    }

    /// Ask A for a new key for a Mode 2 task now (`credential.request`,
    /// `reason` `expiring` or `missing`), once per key. The timers in
    /// [`Self::tick`] do this by themselves; this is for B's own action and
    /// tests. Returns whether a request was queued.
    ///
    /// # Errors
    ///
    /// Store failures.
    pub fn ask_for_credential(
        &self,
        task_id: &str,
        reason: &str,
    ) -> Result<bool, OrchestratorError> {
        let Some(t) = self.inner.store.task(task_id)? else {
            return Ok(false);
        };
        let before = t.credential.as_ref().and_then(|c| c.requested_for.clone());
        self.request_credential(&t, reason);
        let after = self
            .inner
            .store
            .task(task_id)?
            .and_then(|t| t.credential.and_then(|c| c.requested_for));
        Ok(after.is_some() && after != before)
    }

    /// Queue `credential.request` for a task's key once per key.
    pub(super) fn request_credential(&self, t: &TaskRecord, reason: &str) {
        let Some(c) = &t.credential else {
            return;
        };
        if c.requested_for.as_deref() == Some(c.credential_id.as_str()) {
            return;
        }
        let cid = c.credential_id.clone();
        let needed_by = (reason == "expiring").then_some(c.expires_at);
        let reason = reason.to_owned();
        let _ = self.inner.store.update_task(&t.task_id, |r| {
            if r.state.is_terminal() {
                return None;
            }
            let cr = r.credential.as_mut()?;
            // Checked again under the store's lock: an approval and a tick
            // may both act on one snapshot, and the key may have changed.
            if cr.credential_id != cid || cr.requested_for.as_deref() == Some(cid.as_str()) {
                return None;
            }
            cr.requested_for = Some(cid.clone());
            Some(vec![Self::message_to(
                r,
                Outbound::CredentialRequest {
                    task_id: r.task_id.clone(),
                    credential_id: Some(cid.clone()),
                    reason: reason.clone(),
                    needed_by,
                },
            )])
        });
    }

    /// Timers of A's key for one open task of Mode 2 or Mode 3, from
    /// [`Self::tick`]: a key past `expires_at` ends the task `key_expired`;
    /// one with less than [`RENEW_BEFORE_S`] left is renewed with
    /// `credential.request`; a queued Mode 2 task whose key the proxy lost
    /// asks A for one. Returns whether the task ended.
    ///
    /// A Mode 3 task (#802) runs on A's key through its attempt's own proxy
    /// session (mode3.md § 9), so its key is renewed and ends it the same
    /// way, from admission on: while it waits for its attempt
    /// (`SUBMITTED`, the start window) as while its turn runs. It never
    /// asks `missing`: its key is registered at admission, B never starts
    /// a Mode 3 attempt by itself (so none waits for a first key), and a
    /// restart ends a waiting one (§ 6), so a proxy without its key means
    /// the attempt cannot run, and its start fails (`sandbox_unavailable`)
    /// rather than drawing a fresh key from A. The kill stops the proxy
    /// session and the turn (through the attempt's adapter) and ends the
    /// task; the attempt host then sees the task ended and tears the
    /// attempt down (§ 7.6: the tunnel closed before the proxy profile
    /// ends), and the key's `credential.release` follows the session's end.
    ///
    /// The tick's own kills (this one and the wall-clock cap in
    /// [`Self::tick`]) leave a task alone while its proxy session is in
    /// [`Mode2Proxy::complete_with_record`](super::Mode2Proxy::complete_with_record):
    /// the runtime has already reported it done or failed, the proxy
    /// refuses new model calls, and its driver only waits (bounded: the
    /// completion grace, then the proxy's `reconcile_wait`) for the last
    /// call's cost before it commits that outcome. Killing it then would
    /// stop nothing and spend nothing less (the proxy's own wall clock
    /// still aborts a call in its grace), and would turn a finished task
    /// into `cap_wall_clock` or `key_expired`. A cancel, a revocation and
    /// a pause still end such a task at once: only these timers wait, and
    /// the next tick ends the task if it is somehow still open.
    pub(super) async fn mode2_timers(&self, t: &TaskRecord, now: Timestamp) -> bool {
        let mode3 = match t.mode {
            Mode::APaysTokens => false,
            Mode::AHostsExecution => true,
            Mode::BHosts => return false,
        };
        // Waiting behind an earlier task in its context (#449): no first
        // key or lost key is asked for until it is about to run, and a key
        // that expires meanwhile does not end it (it asks for a new one
        // when it is about to run); a key about to expire is renewed.
        let waiting = t.state == TaskState::Submitted && t.waiting_since.is_some();
        let Some(c) = &t.credential else {
            // A Mode 3 task is admitted only with its key, and B never
            // resubmits one by itself: no key wait applies.
            if waiting || mode3 {
                return false;
            }
            return self.key_wait_timers(t, now).await;
        };
        if !c.replaced.is_empty() {
            self.release_replaced(&t.task_id).await;
        }
        let expiring = c.expires_at.unix_millis() - now.unix_millis() < RENEW_BEFORE_S * 1000;
        if waiting {
            if expiring && now < c.expires_at {
                self.request_credential(t, "expiring");
            }
            return false;
        }
        // Held back at its start for a renewal (`end_waiting`): until the
        // renewal's deadline.
        if t.state == TaskState::Submitted
            && let Some(d) = t.renewal_deadline
        {
            // Only if the key it waits on is still the short one: a renewal
            // that came meanwhile lets it start at the next tick.
            if now >= d && c.expires_at.unix_millis() - now.unix_millis() <= RENEW_BEFORE_S * 1000 {
                self.kill(&t.task_id, TaskReason::KeyExpired).await;
                return true;
            }
            return false;
        }
        if now >= c.expires_at {
            if self.mode2_completing(&t.task_id) {
                return false;
            }
            self.kill(&t.task_id, TaskReason::KeyExpired).await;
            return true;
        }
        // A Mode 3 key the proxy lost is not renewed either: the task fails
        // at its start (see `credential_provide`).
        if expiring && (!mode3 || self.inner.proxy.has_credential(&t.task_id)) {
            self.request_credential(t, "expiring");
        } else if !mode3
            && t.state == TaskState::Submitted
            && !self.inner.proxy.has_credential(&t.task_id)
        {
            self.request_credential(t, "missing");
        }
        false
    }

    /// An automatic resubmission waiting for its first key: past its
    /// deadline it ends `FAILED` (`credential_missing`, resubmittable, so
    /// A's user can still resubmit it); otherwise A is asked again every
    /// [`super::Config::key_request_every`]. Returns whether the task ended.
    async fn key_wait_timers(&self, t: &TaskRecord, now: Timestamp) -> bool {
        let (Some(w), TaskState::Submitted) = (t.key_wait, t.state) else {
            return false;
        };
        if now >= w.deadline {
            let _ = self
                .fail(
                    &t.task_id,
                    TaskReason::CredentialMissing,
                    true,
                    json!({ "detail": "A did not send a model key for this attempt in time" }),
                )
                .await;
            self.flush().await;
            return true;
        }
        let every = i64::try_from(self.inner.config.key_request_every.as_secs()).unwrap_or(60);
        if now >= w.last_request.plus_seconds(every) {
            // Checked inside the update, which holds the store: a key being
            // installed claims the task before it writes (#353).
            let _ = self.inner.store.update_task(&t.task_id, |r| {
                if r.state != TaskState::Submitted
                    || r.credential.is_some()
                    || self
                        .inner
                        .installing
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&r.task_id)
                {
                    return None;
                }
                r.key_wait.as_mut()?.last_request = now;
                Some(vec![Self::key_request(r)])
            });
        }
        false
    }

    /// [`Self::begin_mode2`] for a starter task. The unit must be live
    /// (`reserved`; a counted one is a resume, which PR B wires): a task with
    /// none fails closed, since nothing would cap or count it.
    ///
    /// The session marker ([`crate::store::TaskStore::starter_mark_opened`])
    /// is committed right before `start_starter` and cleared with
    /// `starter_clear_opened` only when the start created no session; a
    /// failed marker commit means no session may start. `start_starter` is
    /// refused by default and overridden only by the Mode 2 proxy that holds
    /// B's starter key.
    async fn begin_starter(&self, t: &TaskRecord) -> Option<bool> {
        let now = self.now();
        // B's key failed after this task was admitted: it ends
        // `runtime_unavailable` from `SUBMITTED`, its unit released (no
        // marker was set, so nothing was charged; 12Q-P-07c).
        if self.starter_key_failed() {
            batonly_core::elog!(
                "batonly-connector: starter task {} does not start: B's starter key failed",
                t.task_id
            );
            let _ = self
                .fail(
                    &t.task_id,
                    TaskReason::RuntimeUnavailable,
                    true,
                    json!({ "detail": "free tasks are not available now" }),
                )
                .await;
            self.flush().await;
            return None;
        }
        // Paused (the daily budget is "0"): it stays `SUBMITTED` until B
        // resumes, and the marker is not set.
        if self.starter_paused() {
            return None;
        }
        // The guard and the marker are one step: a unit that is not live
        // fails closed, one that is already marked (or counted) may have a
        // session, so no second one starts; a marker that cannot be
        // committed starts nothing (12Q-A-03).
        let mark = match self.inner.store.starter_mark_opened(&t.task_id, now) {
            Ok(crate::store::Mark::Marked(m)) => m,
            Ok(crate::store::Mark::AlreadyOpen | crate::store::Mark::NotLive) => {
                batonly_core::elog!(
                    "batonly-connector: starter task {} has no unit it may open a session for; it does not start",
                    t.task_id
                );
                let _ = self
                    .fail(&t.task_id, TaskReason::RuntimeUnavailable, false, json!({}))
                    .await;
                self.flush().await;
                return None;
            }
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: starter task {}: the session marker could not be stored ({e}); it stays queued",
                    t.task_id
                );
                return None;
            }
        };
        // Cleared only when the start created no session.
        let clear = || {
            if let Err(e) = self.inner.store.starter_clear_opened(&t.task_id, mark) {
                batonly_core::elog!(
                    "batonly-connector: starter task {}: the session marker was not cleared ({e}); the unit is counted if the task ends",
                    t.task_id
                );
            }
        };
        match self.inner.proxy.start_starter(t, now).await {
            ProxyStart::Created => {
                self.note_starter_session(&t.task_id);
                Some(true)
            }
            ProxyStart::AlreadyRunning => {
                self.note_starter_session(&t.task_id);
                Some(false)
            }
            ProxyStart::Busy | ProxyStart::NoCredential => {
                clear();
                None
            }
            ProxyStart::Refused(why) => {
                clear();
                batonly_core::elog!(
                    "batonly-connector: no starter session for task {}: {}",
                    t.task_id,
                    batonly_core::log::untrusted(&why)
                );
                let _ = self
                    .fail(
                        &t.task_id,
                        TaskReason::RuntimeUnavailable,
                        false,
                        json!({ "detail": "free tasks are not available now" }),
                    )
                    .await;
                self.flush().await;
                None
            }
        }
    }

    /// 12Q-P-14b: whether a starter task's `interrupted`, `runtime_not_ready`
    /// or `runtime_rate_limited` end is traced to its requester's own input
    /// or tasks, so the unit is used rather than given back. Typed codes
    /// only. Traced when
    ///
    /// - an earlier attempt of the same resubmission chain ended with the
    ///   same reason (a second such end in one chain), or
    /// - another task of this requester ended with the same reason within
    ///   [`super::Config::turn_end_grace`].
    ///
    /// The cost of a wrong call is bounded: a refund needs a cost of
    /// exactly 0, and the churn bound limits how often it can happen. Read
    /// before the terminal commit (the store cannot be read inside it) and
    /// kept for [`Self::apply`].
    pub(super) fn trace_starter_end_to_input(&self, task_id: &str, reason: TaskReason) {
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if t.starter.is_none() {
            return;
        }
        let code = reason.as_str();
        let mut traced = false;
        // The chain: each earlier attempt, newest first (bounded).
        let mut prev = t.resubmit_of.clone();
        for _ in 0..16 {
            let Some(id) = prev.take() else { break };
            match self.inner.store.task(&id) {
                Ok(Some(old)) => {
                    if old.meta.get("reason").and_then(Value::as_str) == Some(code) {
                        traced = true;
                        break;
                    }
                    prev.clone_from(&old.resubmit_of);
                }
                // A chain that cannot be read fails closed: the unit is used.
                Err(_) => {
                    traced = true;
                    break;
                }
                Ok(None) => break,
            }
        }
        if !traced {
            let since = self.now().plus_seconds(
                -i64::try_from(self.inner.config.turn_end_grace.as_secs()).unwrap_or(600),
            );
            traced = self
                .inner
                .store
                .requester_ended_with_since(&t.requester, code, since, task_id)
                .unwrap_or(true);
        }
        if traced {
            let mut set = self
                .inner
                .starter_traced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Read, not removed, by the commit: a few ids, bounded.
            if set.len() >= 256 {
                set.clear();
            }
            set.insert(task_id.to_owned());
        }
    }

    /// A starter task that ended and whose final usage record did not arrive
    /// in [`crate::starter::STARTER_FINAL_WAIT_S`] is settled at the full
    /// cap, counted, no refund, while the connector runs, not only at the
    /// next start (12Q-P-14c). Looked for at most every 30 s.
    pub(super) fn settle_overdue_starters(&self, now: Timestamp) {
        let at = now.unix_millis();
        let last = self
            .inner
            .starter_settle_at
            .load(std::sync::atomic::Ordering::Relaxed);
        if at.saturating_sub(last) < super::STARTER_SETTLE_SCAN_MS {
            return;
        }
        self.inner
            .starter_settle_at
            .store(at, std::sync::atomic::Ordering::Relaxed);
        match self
            .inner
            .store
            .starter_settle_overdue(now, crate::starter::STARTER_FINAL_WAIT_S)
        {
            Ok(0) => {}
            Ok(n) => batonly_core::elog!(
                "batonly-connector: {n} starter task(s) had no final usage record in time; each settled at its full cap"
            ),
            Err(e) => batonly_core::elog!("batonly-connector: settling overdue starter tasks: {e}"),
        }
    }

    /// Whether this process holds a running session for the metered task:
    /// a starter task's is the in-process set, any other's the proxy's own
    /// word.
    pub(super) fn holds_session(&self, t: &TaskRecord) -> bool {
        if t.starter.is_some() {
            self.starter_session_open(&t.task_id)
        } else {
            self.inner.proxy.session_alive(&t.task_id)
        }
    }

    /// The task's session is stopped: no turn may follow (12Q-A-17, A-18).
    /// The starter set follows the session, not the task. The stop is noted
    /// for the tick's orphan pass for every metered task (a starter task, or
    /// any other whose record reads and is metered: Mode 2, metered Mode 1),
    /// not only starter ones (#796 B-11).
    pub(super) fn forget_starter_session(&self, task_id: &str) {
        let had = self
            .inner
            .starter_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(task_id);
        // An unreadable record is not noted: the pass could not read it
        // either, and the entry would never leave.
        let metered =
            had || matches!(self.inner.store.task(task_id), Ok(Some(t)) if self.metered(&t));
        if metered {
            self.inner
                .starter_gone
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(task_id.to_owned(), self.now());
        }
    }

    /// A metered task still open [`super::STARTER_ORPHAN_AFTER_S`] after its
    /// session was stopped (the terminal commit that should have followed
    /// failed) has no session and may still have a turn that calls the model
    /// (12Q-B-09): the tick ends it `interrupted`, so it no longer holds the
    /// shared profile or runs on unmetered. Starter, Mode 2 and metered Mode 1
    /// tasks alike (#796 B-11). One that ended by itself left the list at its commit.
    pub(super) async fn end_starter_orphans(&self, now: Timestamp) {
        let due: Vec<String> = {
            let gone = self
                .inner
                .starter_gone
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            gone.iter()
                .filter(|(_, at)| now >= at.plus_seconds(super::STARTER_ORPHAN_AFTER_S))
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in due {
            let (open, holds) = match self.inner.store.task(&id) {
                Ok(Some(t)) => (!t.state.is_terminal(), self.holds_session(&t)),
                Ok(None) => (false, false),
                // Unreadable now: left for the next tick.
                Err(_) => continue,
            };
            // A task the connector is already ending (a cap kill still
            // stopping the runtime) is left to that end (12Q-B-12). So is
            // one whose driver is still running: a finished turn stops the
            // session and then uploads its result files, with no claim held,
            // for longer than the wait (#822 R-01). A real orphan's driver
            // has exited, with or without its commit.
            let driving = self.driver_running(&id);
            if open && !holds && !driving && !self.is_ending(&id) {
                batonly_core::elog!(
                    "batonly-connector: task {id} is open with its session stopped; ending it interrupted"
                );
                let _ = self
                    .interrupt_because(&id, true, Some("B's connector could not finish this task"))
                    .await;
            }
            // Kept for the next tick until the task is terminal (or gone): an
            // end that failed again is tried again (12Q-B-11).
            let done = match self.inner.store.task(&id) {
                Ok(Some(t)) => t.state.is_terminal(),
                Ok(None) => true,
                Err(_) => false,
            };
            if done {
                self.inner
                    .starter_gone
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
            }
        }
    }

    /// This process opened a session for the starter task: its later turns
    /// (after A's answer or B's approval) may be sent.
    fn note_starter_session(&self, task_id: &str) {
        self.inner
            .starter_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id.to_owned());
    }

    /// Whether this process opened a session for the starter task.
    pub(super) fn starter_session_open(&self, task_id: &str) -> bool {
        self.inner
            .starter_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(task_id)
    }

    /// Whether B's setup no longer offers the task's agent in Mode 1. A
    /// missing offer is an empty one, as admission reads it.
    fn mode1_not_offered(&self, t: &TaskRecord) -> bool {
        self.inner
            .offers
            .get(&t.agent_id)
            .is_none_or(|o| !o.modes.contains(&Mode::BHosts))
    }

    /// Start a Mode 2 task's proxy session before it first goes `WORKING`.
    /// `None`: the task waits. `Some(created)`: it may start, and `created`
    /// says whether this call started the session (and so may stop it if
    /// the start does not go through).
    pub(super) async fn begin_mode2(&self, t: &TaskRecord, now: Timestamp) -> Option<bool> {
        if !self.metered(t) {
            // Backstop (D22): a Mode 1 record with no `starter` that is not
            // metered runs on the shared profile outside the handover hold.
            // Where B's setup offers the agent no Mode 1 (a record stored
            // before the connector changed to Mode 2 only), it fails closed
            // instead of running unmetered.
            if t.mode == Mode::BHosts && self.mode1_not_offered(t) {
                batonly_core::elog!(
                    "batonly-connector: task {} is a Mode 1 task the connector no longer offers for its agent; it does not start",
                    t.task_id
                );
                let _ = self
                    .fail(&t.task_id, TaskReason::RuntimeUnavailable, true, json!({}))
                    .await;
                self.flush().await;
                return None;
            }
            return Some(false);
        }
        // M2-06: no session for this task while an earlier metered task's
        // turn may still call the model: it would be charged to this one.
        // The task stays SUBMITTED for the tick to retry.
        // A Mode 3 task's session is on its attempt's own profile, which no
        // earlier task's turn used.
        if t.mode != Mode::AHostsExecution && self.metered_turn_may_run(t).await {
            return None;
        }
        // A starter task (starter-tasks.md § 4.4): only through its own
        // start, on a live unit, never through `start` (12Q-P-02).
        if t.starter.is_some() {
            return self.begin_starter(t).await;
        }
        // Mode 1 (#284): a session on B's key; nothing to ask A for.
        if t.mode == Mode::BHosts {
            return match self.inner.proxy.start(t, now).await {
                ProxyStart::Created => Some(true),
                ProxyStart::AlreadyRunning => Some(false),
                ProxyStart::Busy | ProxyStart::NoCredential => None,
                ProxyStart::Refused(why) => {
                    batonly_core::elog!(
                        "batonly-connector: the Mode 1 model proxy refused task {}: {}",
                        t.task_id,
                        batonly_core::log::untrusted(&why)
                    );
                    // A friend's card refused because no model passed the
                    // start check (C16) carries its code, so the friend's
                    // slip and the owner's notice (C16 part 4) can tell it
                    // from any other failure. The reason stays the same.
                    let params = if why.contains(batonly_proxy::friends::FRIENDS_ROUTE_UNSET) {
                        json!({ "detail": "B's model proxy could not serve this task",
                            "code": batonly_proxy::friends::FRIENDS_ROUTE_UNSET })
                    } else {
                        json!({ "detail": "B's model proxy could not serve this task" })
                    };
                    let _ = self
                        .fail(&t.task_id, TaskReason::RuntimeError, false, params)
                        .await;
                    self.flush().await;
                    None
                }
            };
        }
        // No key: an automatic resubmission waiting for the one it asked A
        // for when it was created.
        t.credential.as_ref()?;
        match self.inner.proxy.start(t, now).await {
            ProxyStart::Created => Some(true),
            ProxyStart::AlreadyRunning => Some(false),
            ProxyStart::Busy => None,
            ProxyStart::NoCredential => {
                // A Mode 3 task never asks for a `missing` key (#802): it is
                // admitted with one and B never resubmits it, so its caller
                // fails the attempt instead.
                if t.mode != Mode::AHostsExecution {
                    self.request_credential(t, "missing");
                }
                None
            }
            ProxyStart::Refused(why) => {
                batonly_core::elog!(
                    "batonly-connector: the Mode 2 proxy refused task {}: {}",
                    t.task_id,
                    batonly_core::log::untrusted(&why)
                );
                let _ = self
                    .fail(
                        &t.task_id,
                        TaskReason::RuntimeError,
                        false,
                        json!({ "detail": "B's Mode 2 proxy could not serve this key" }),
                    )
                    .await;
                self.flush().await;
                None
            }
        }
    }

    /// A's `credential.provide`, carried in envelope `envelope_id`: a
    /// renewed key for one of its Mode 2 tasks, by task ID or by the
    /// `SendMessage` `messageId`. A key that is not needed (the task
    /// ended, the proxy cannot serve it) is released at once so A deletes
    /// it; that release answers the envelope (`reply_to`), so the outbox
    /// counts it against A (pairing-NEW-1). The key it replaces is released
    /// once no model call uses it ([`Self::release_replaced`]).
    ///
    /// # Errors
    ///
    /// Store failures.
    pub async fn credential_provide(
        &self,
        sender: &DeviceId,
        task_id: Option<&str>,
        message_id: Option<&str>,
        credential: Credential,
        envelope_id: Option<&str>,
    ) -> Result<(), OrchestratorError> {
        // Boxed: it holds task records across its awaits.
        Box::pin(self.provide_credential(sender, task_id, message_id, credential, envelope_id))
            .await
    }

    async fn provide_credential(
        &self,
        sender: &DeviceId,
        task_id: Option<&str>,
        message_id: Option<&str>,
        credential: Credential,
        envelope_id: Option<&str>,
    ) -> Result<(), OrchestratorError> {
        let t = match (task_id, message_id) {
            (Some(id), _) => self.inner.store.task(id)?,
            (None, Some(m)) => self.inner.store.task_by_message(sender, m)?,
            (None, None) => None,
        };
        // Mode 3 runs on A's key too (#802): a renewal of its key is taken
        // as for Mode 2.
        let Some(t) = t.filter(|t| {
            &t.requester == sender && matches!(t.mode, Mode::APaysTokens | Mode::AHostsExecution)
        }) else {
            batonly_core::elog!(
                "batonly-connector: credential.provide from {sender} for no task of theirs"
            );
            return Ok(());
        };
        if t.credential.is_none() && t.mode == Mode::AHostsExecution {
            // Never asked for: a Mode 3 task has its key from admission,
            // and B never resubmits one by itself. Let it go at once.
            let release = Self::answering(
                Self::message_to(
                    &t,
                    Outbound::CredentialRelease {
                        task_id: t.task_id.clone(),
                        credential_id: credential.credential_id.as_str().to_owned(),
                        reason: "not_needed".into(),
                    },
                ),
                envelope_id,
            );
            self.inner.store.enqueue(self.now(), &[release])?;
            self.flush().await;
            return Ok(());
        }
        if t.credential.is_none() {
            // The first key of an automatic resubmission.
            return self.first_credential(&t, credential, envelope_id).await;
        }
        let new_id = credential.credential_id.as_str().to_owned();
        if t.credential.as_ref().map(|c| c.credential_id.as_str()) == Some(new_id.as_str()) {
            // A repeat: the proxy already has it, or takes it again; but a
            // lost Mode 3 key stays lost (#802, below).
            if t.mode != Mode::AHostsExecution || self.inner.proxy.has_credential(&t.task_id) {
                self.inner.proxy.renew(&t.task_id, &credential).await;
            }
            return Ok(());
        }
        let now = self.now();
        // A Mode 3 task's renewal replaces only a key the proxy still holds
        // (#802): a key lost in a restart stays lost, and the task fails at
        // its start rather than drawing a fresh key from A.
        let usable = !t.state.is_terminal()
            && (t.mode != Mode::AHostsExecution || self.inner.proxy.has_credential(&t.task_id))
            && !credential.api_key.is_empty()
            && self.inner.proxy.accepts(&credential)
            && credential.expires_at > now.plus_seconds(crate::policy::CREDENTIAL_MIN_REMAINING_S);
        // The proxy may still refuse it: the task's session is ending or
        // has ended (the runtime reported it done or failed, and its last
        // call is in the completion grace; or it was stopped). Then the
        // task keeps its old key, which the task's end releases, and the
        // new one is not needed.
        let release_new = |t: &TaskRecord| {
            Self::answering(
                Self::message_to(
                    t,
                    Outbound::CredentialRelease {
                        task_id: t.task_id.clone(),
                        credential_id: new_id.clone(),
                        reason: "not_needed".into(),
                    },
                ),
                envelope_id,
            )
        };
        if !usable || !self.inner.proxy.renew(&t.task_id, &credential).await {
            self.inner.store.enqueue(now, &[release_new(&t)])?;
            self.flush().await;
            return Ok(());
        }
        // The old key is not released here: a model call admitted with it
        // may still be running, or its true cost still being fetched with
        // it, and A disables a released key at once (#195). It waits in
        // `replaced` until no call uses it ([`Self::release_replaced`]), or
        // the task's end releases it.
        let stored = self.inner.store.update_task(&t.task_id, |r| {
            if r.state.is_terminal() {
                return None;
            }
            let cr = r.credential.as_mut()?;
            let old = std::mem::replace(&mut cr.credential_id, new_id.clone());
            cr.expires_at = credential.expires_at;
            cr.requested_for = None;
            cr.replaced.push(old);
            Some(Vec::new())
        });
        let stored = match stored {
            Ok(s) => s,
            Err(e) => {
                // The proxy took the key but the task still names the old
                // one: go back to that, so what B uses is what it recorded
                // (no other provide for the task can run in between: the
                // daemon acts on its inbox one payload at a time,
                // `process_inbox`, and this is awaited there)
                // (and the task's end releases), and let the new one go.
                // The release is best effort: with the store failing it may
                // not be queued, and then A deletes the key at the task's
                // end or its deadline.
                self.inner.proxy.revert_renewal(&t.task_id, &new_id);
                if let Err(e2) = self.inner.store.enqueue(now, &[release_new(&t)]) {
                    batonly_core::elog!(
                        "batonly-connector: releasing an unrecorded key of {}: {e2}",
                        t.task_id
                    );
                }
                return Err(e.into());
            }
        };
        if stored.is_none() {
            // The task ended after the proxy took the key (a cancel or
            // revocation marks a task ended before it stops its session;
            // every other end stops the session first, and then the proxy
            // takes no key). Its end released the old key; the new one goes
            // now, and the session stop that follows drops it from the
            // proxy.
            self.inner.store.enqueue(now, &[release_new(&t)])?;
            self.flush().await;
            return Ok(());
        }
        self.release_replaced(&t.task_id).await;
        Ok(())
    }

    /// Release (`replaced`) the keys a renewal replaced once no model call
    /// uses them any more: none admitted with them is still running, and
    /// none's true cost is still being fetched with them (#195). Until
    /// then A keeps them live. Called on the renewal and on every tick; a
    /// restart loses the calls, so their keys go on the first tick.
    pub(super) async fn release_replaced(&self, task_id: &str) {
        let Ok(Some(t)) = self.inner.store.task(task_id) else {
            return;
        };
        if t.credential.as_ref().is_none_or(|c| c.replaced.is_empty()) {
            return;
        }
        let released = self.inner.store.update_task(task_id, |r| {
            // Checked in the same step as the keys are taken: a renewal
            // that adds one has already switched the session to its new
            // key, so a call still on the added key is seen here.
            if r.state.is_terminal()
                || r.credential.as_ref().is_none_or(|c| c.replaced.is_empty())
                || self.inner.proxy.replaced_key_in_use(task_id)
            {
                return None;
            }
            let old = std::mem::take(&mut r.credential.as_mut()?.replaced);
            Some(
                old.into_iter()
                    .map(|cid| {
                        Self::message_to(
                            r,
                            Outbound::CredentialRelease {
                                task_id: r.task_id.clone(),
                                credential_id: cid,
                                reason: "replaced".into(),
                            },
                        )
                    })
                    .collect(),
            )
        });
        match released {
            Ok(Some(_)) => self.flush().await,
            Ok(None) => {}
            Err(e) => batonly_core::elog!(
                "batonly-connector: releasing the replaced keys of {task_id}: {e}"
            ),
        }
    }

    /// The key A sent for an automatic resubmission, which asked for one
    /// with `credential.request` (`missing`) when it was created: checked
    /// as admission checks a key (the grant's providers and formats, the
    /// proxy, time left), registered with the proxy, then the task starts.
    /// A key that cannot be used is released at once, in answer to the
    /// envelope that carried it (`envelope_id`).
    pub(super) async fn first_credential(
        &self,
        t: &TaskRecord,
        credential: Credential,
        envelope_id: Option<&str>,
    ) -> Result<(), OrchestratorError> {
        // No key re-request for the task while this runs.
        let _installing = Installing::claim(self, &t.task_id);
        let now = self.now();
        let grant_ok = self
            .inner
            .store
            .grant(&t.grant_id)?
            .filter(|g| {
                g.status == batonly_core::grant::GrantStatus::Active && !g.is_expired_at(now)
            })
            .and_then(|g| g.mode2)
            .is_some_and(|m2| {
                m2.providers.contains(&credential.provider)
                    && m2.formats.contains(&credential.format)
            });
        let usable = t.state == TaskState::Submitted
            && grant_ok
            && !credential.api_key.is_empty()
            && self.inner.proxy.accepts(&credential)
            && credential.expires_at > now.plus_seconds(crate::policy::CREDENTIAL_MIN_REMAINING_S);
        let release = |task: &TaskRecord| {
            Self::answering(
                Self::message_to(
                    task,
                    Outbound::CredentialRelease {
                        task_id: task.task_id.clone(),
                        credential_id: credential.credential_id.as_str().to_owned(),
                        reason: "not_needed".into(),
                    },
                ),
                envelope_id,
            )
        };
        if !usable {
            self.inner.store.enqueue(now, &[release(t)])?;
            self.flush().await;
            return Ok(());
        }
        let keystore_ref = self
            .inner
            .proxy
            .register(&t.task_id, &credential, &t.caps)
            .await;
        let stored = self.inner.store.update_task(&t.task_id, |r| {
            if r.state != TaskState::Submitted || r.credential.is_some() {
                return None;
            }
            r.credential = Some(crate::store::CredentialRef {
                credential_id: credential.credential_id.as_str().to_owned(),
                provider: credential.provider,
                format: credential.format,
                expires_at: credential.expires_at,
                keystore_ref: keystore_ref.clone(),
                requested_for: None,
                replaced: Vec::new(),
            });
            r.key_wait = None;
            Some(Vec::new())
        })?;
        if stored.is_none() {
            // The task ended meanwhile (credential.provide is handled one at
            // a time, so not another key): the proxy lets this key go, and
            // A deletes it.
            if self
                .inner
                .store
                .task(&t.task_id)?
                .is_none_or(|r| r.state.is_terminal())
            {
                self.inner.proxy.stop(&t.task_id).await;
            }
            self.inner.store.enqueue(now, &[release(t)])?;
            self.flush().await;
            return Ok(());
        }
        self.flush().await;
        self.start_task(&t.task_id).await;
        Ok(())
    }
}

/// A first key being installed for a task; dropping it ends the claim.
struct Installing<'a> {
    orch: &'a Orchestrator,
    task_id: String,
}

impl<'a> Installing<'a> {
    fn claim(orch: &'a Orchestrator, task_id: &str) -> Self {
        orch.inner
            .installing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(task_id.to_owned());
        Self {
            orch,
            task_id: task_id.to_owned(),
        }
    }
}

impl Drop for Installing<'_> {
    fn drop(&mut self) {
        self.orch
            .inner
            .installing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.task_id);
    }
}
