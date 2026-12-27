//! The adapter of one Mode 3 attempt on OpenClaw ([mode3.md § 7.2]): its
//! turns go to the attempt's slot agent and nowhere else.
//!
//! The attempt host ([`crate::mode3::host`]) registers one [`SlotTurns`]
//! per attempt with the [`crate::runtime::mode3_router::Mode3Router`], after
//! [`OpenClawAdapter::assign_slot`] bound the slot. The router sends the
//! attempt's task to it and never to B's shared agent; the shared adapter
//! refuses a Mode 3 submission by itself too.
//!
//! - **Submit.** Only for the attempt's own task, in Mode 3. The turn is
//!   recorded first ([`OpenClawAdapter::submit_credentials`]: write-ahead,
//!   one in flight per slot), then sent as the slot's own A2A peer with the
//!   attempt's fresh `contextId` and a `messageId` the adapter derives. The
//!   slot's binding routes that peer to the slot agent, and only it.
//! - **Results.** What the agent said is passed on only once the turn's
//!   message is seen in the slot's own session, the gateway process is the
//!   one the turn was sent to (OC-07), the session's model provider (when
//!   OpenClaw names it) is the slot's own, and the session's effective
//!   tools are within the slot's allowlist ([`slots::SLOT_TOOLS`]). OpenClaw's
//!   A2A task does not say which agent or session ran it, so anything else
//!   fails the task without its result.
//! - **Resolved.** The dispatch counts as resolved
//!   ([`OpenClawAdapter::turn_resolved`]) only on a final A2A state or when
//!   OpenClaw clearly did not take the send. A send with no clear answer
//!   stays in flight: the slot is then quarantined at release until a new
//!   gateway process is seen. So is a slot whose attempt's session never
//!   showed after a submit, refused sends included (the pool's rule: a
//!   session that shows late must not run in the next attempt's slot).
//!   The one exception is a send that never left the connector (its own
//!   rate limiter or size limit, `Delivery::NotSent`): no session
//!   can show, so [`OpenClawAdapter::turn_not_sent`] takes the submit back
//!   and the slot is not held for it.
//! - **Stop.** `sessions.abort` on the slot's session, as for the shared
//!   agent's turns. After a stop, and again at the end of the attempt
//!   ([`RuntimeAdapter::stop`]), the A2A task is read until it is final or
//!   a short wait is over ([`SlotTurns::settle`]), so a stopped turn's
//!   dispatch is known resolved and its slot can be freed instead of
//!   waiting quarantined for a gateway restart.
//!
//! [mode3.md § 7.2]: ../../../../../docs/protocol/mode3.md

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use batonly_core::types::{Mode, Timestamp};
use serde_json::json;

use super::slots::{self, SubmitCredentials};
use super::{Delivery, OpenClawAdapter, rpc};
use crate::ids::new_id;
use crate::runtime::{
    AdapterCapabilities, AdapterError, CancelOutcome, Readiness, RuntimeAdapter, RuntimeFailure,
    RuntimeHandle, RuntimeInfo, RuntimeState, RuntimeSubmission, RuntimeUpdate,
};

/// One attempt's turns on its slot. See the module docs.
pub struct SlotTurns {
    adapter: Arc<OpenClawAdapter>,
    /// The slot, `rh-slot-<k>`: the agent and its A2A peer.
    slot: String,
    /// The A-facing task this attempt serves.
    task_id: String,
    /// The slot's session for this attempt.
    session_key: String,
    /// The OpenClaw task of the latest turn sent, until it is seen final.
    open_turn: Mutex<Option<String>>,
    /// Said once: the slot's session names no model provider, so the
    /// check that it runs the slot's own cannot be made.
    model_unnamed_warned: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for SlotTurns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotTurns")
            .field("slot", &self.slot)
            .field("task_id", &self.task_id)
            .finish_non_exhaustive()
    }
}

impl SlotTurns {
    /// The adapter for `lease`'s attempt on `adapter`'s gateway.
    #[must_use]
    pub fn new(adapter: Arc<OpenClawAdapter>, lease: &slots::SlotLease) -> Self {
        Self {
            adapter,
            slot: lease.slot.clone(),
            task_id: lease.task.clone(),
            session_key: lease.session_key.clone(),
            open_turn: Mutex::new(None),
            model_unnamed_warned: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn open_turn(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.open_turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The latest turn's A2A task is final: its dispatch is resolved.
    fn resolved(&self, task_id: &str) {
        let mut open = self.open_turn();
        if open.as_deref() == Some(task_id) {
            *open = None;
        }
        drop(open);
        self.adapter.turn_resolved(&self.session_key);
    }

    /// Read the latest turn's A2A task until it is final, for at most the
    /// adapter's stop wait: a turn that was stopped (or ended while nobody
    /// polled it) is then known resolved. Its answer is never read here.
    /// Without an answer, or with a task still working, the turn stays in
    /// flight and the slot is quarantined at release.
    pub async fn settle(&self) {
        let Some(task_id) = self.open_turn().clone() else {
            return;
        };
        let a = &self.adapter;
        let Some(token) = a.slot_token(&self.slot) else {
            return;
        };
        let deadline = tokio::time::Instant::now() + a.cfg.stop_wait;
        loop {
            let body = rpc::get_task(&new_id(), &task_id);
            let state = match a.read_call(&self.slot, &token, &body).await {
                Ok(v) => rpc::task_of_get(&v)
                    .ok()
                    .and_then(|t| rpc::map_state(&t.status.state).ok()),
                // Finished, with an answer too large to read: final.
                Err(AdapterError::ResponseTooLarge) => {
                    Some(RuntimeState::Failed(RuntimeFailure::ResponseTooLarge))
                }
                Err(_) => None,
            };
            if state.is_some_and(RuntimeState::is_final) {
                self.resolved(&task_id);
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(a.cfg.stop_poll).await;
        }
    }

    /// The slot.
    #[must_use]
    pub fn slot(&self) -> &str {
        &self.slot
    }

    /// `handle` must be one this attempt's submit returned: its session is
    /// the slot's session for this attempt.
    fn own(&self, handle: &RuntimeHandle) -> Result<(), AdapterError> {
        if handle.session_key.as_deref() == Some(self.session_key.as_str()) {
            Ok(())
        } else {
            Err(AdapterError::NotFound)
        }
    }

    /// Why a final answer of OpenClaw task `task_id` may not be passed on,
    /// `None` when it may (module docs, "Results").
    async fn result_problem(&self, task_id: &str) -> Result<Option<String>, AdapterError> {
        let a = &self.adapter;
        let key = &self.session_key;
        if let Some(why) = a.gateway_changed(key, task_id).await? {
            return Ok(Some(why));
        }
        if let Some(why) = a.ran_in_own_session(key, task_id).await? {
            return Ok(Some(why));
        }
        // The model the slot's session runs, when OpenClaw names it, must
        // be the slot's own provider (the attempt's token): a session moved
        // to another model would run on B's own key.
        let named = a.control.chat_history(key, 1).await?.and_then(|h| {
            h.pointer("/sessionInfo/modelProvider")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
        match named {
            Some(p) if slots::slot_provider_name(&self.slot).as_deref() != Some(p.as_str()) => {
                return Ok(Some(
                    "the slot's session runs another model provider than the slot's own".to_owned(),
                ));
            }
            Some(_) => {}
            // Not named: the check cannot be made. Said once per attempt,
            // so a release that never names it does not go unnoticed (the
            // slot's entry and provider are still read back before every
            // turn).
            None => {
                if !self
                    .model_unnamed_warned
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    batonly_core::elog!(
                        "batonly-connector: warning: Mode 3 slot {}: its session reports no model provider (chat.history sessionInfo.modelProvider), so a model switched off the slot's own provider at runtime cannot be detected",
                        self.slot
                    );
                }
            }
        }
        let eff = a.control.tools_effective(key).await?;
        let tools = match super::effective_tools(&eff) {
            Ok(t) => t,
            Err(e) => {
                return Ok(Some(format!(
                    "the slot session's tools cannot be read ({e})"
                )));
            }
        };
        let extra: Vec<&String> = tools
            .iter()
            .filter(|t| !slots::SLOT_TOOLS.contains(&t.as_str()))
            .collect();
        if !extra.is_empty() {
            return Ok(Some(format!(
                "the slot session was offered tools outside the sandbox allowlist ({} of them)",
                extra.len()
            )));
        }
        Ok(None)
    }
}

#[async_trait]
impl RuntimeAdapter for SlotTurns {
    fn info(&self) -> RuntimeInfo {
        self.adapter.info()
    }

    fn capabilities(&self) -> AdapterCapabilities {
        self.adapter.capabilities()
    }

    async fn readiness(&self) -> Readiness {
        self.adapter.readiness().await
    }

    fn one_turn_per_context(&self) -> bool {
        true
    }

    fn session_key(&self, submission: &RuntimeSubmission) -> Option<String> {
        (submission.task_id == self.task_id).then(|| self.session_key.clone())
    }

    async fn submit(&self, submission: RuntimeSubmission) -> Result<RuntimeHandle, AdapterError> {
        // Fail closed: this adapter serves one attempt's task, in Mode 3.
        if submission.mode != Mode::AHostsExecution || submission.task_id != self.task_id {
            return Err(AdapterError::Unsupported(
                "a submission this Mode 3 attempt does not serve",
            ));
        }
        let a = &self.adapter;
        // No file turns: A's files are in its sandbox (`in/`), and the
        // slot has one turn in flight at a time.
        let (mut message, _) = OpenClawAdapter::wire_message(&submission, false)?;
        // The gateway process the turn goes to, read before the send
        // (OC-07). No answer: nothing is sent.
        let gateway_pid = a.control.gateway_status().await?.pid;
        // The slot must still hold this attempt (its adapter can outlive
        // it by a moment): another attempt's slot is not touched at all.
        let holds = a
            .slots()
            .and_then(|p| p.lease(&self.slot))
            .is_some_and(|l| l.session_key == self.session_key);
        if !holds {
            return Err(AdapterError::Unavailable(
                "the Mode 3 slot no longer holds this attempt".to_owned(),
            ));
        }
        // Recorded before anything is sent; from here the slot has a turn
        // in flight until it is resolved.
        let SubmitCredentials {
            peer,
            token,
            context_id,
            session_key: key,
        } = a.submit_credentials(&self.slot)?;
        if key != self.session_key {
            // The slot changed hands since the look above: nothing of this
            // attempt is sent, and the other one's turn is not in flight.
            a.turn_resolved(&key);
            return Err(AdapterError::Unavailable(
                "the Mode 3 slot no longer holds this attempt".to_owned(),
            ));
        }
        // Never A's own messageId, and always the attempt's own context.
        let message_id = a.journal.wire_id(&key, &submission.message.message_id);
        message["messageId"] = json!(message_id);
        message["contextId"] = json!(context_id);
        if let Err(e) = a.journal.record(
            &key,
            &message_id,
            Timestamp::now().unix_millis(),
            gateway_pid,
        ) {
            a.turn_resolved(&key);
            return Err(e);
        }
        let body = rpc::send_message(&new_id(), &message);
        let mut tries = 0;
        // An earlier try of this send reached OpenClaw (which then said
        // "rate limited"): a later try the connector's own limiter stops
        // does not make the send "not sent".
        let mut left = false;
        let sent = loop {
            match a.call_delivered(&peer, &token, &body).await {
                (Err(AdapterError::RateLimited), d) if tries < 2 => {
                    tries += 1;
                    left |= d != Delivery::NotSent;
                }
                (r, d) => {
                    break (
                        r,
                        if left && d == Delivery::NotSent {
                            Delivery::Refused
                        } else {
                            d
                        },
                    );
                }
            }
        };
        let result = match sent {
            (Ok(v), _) => v,
            (Err(e), Delivery::NotSent) => {
                // Nothing left the connector (its own rate limiter or size
                // limit): no turn can exist, so it is as if none was
                // submitted and the slot is not held for a session that
                // cannot show. Whatever OpenClaw said to a send that did
                // leave is the next arm, not this one.
                a.journal.mark_done(&key, &message_id);
                a.turn_not_sent(&key);
                return Err(e);
            }
            (Err(e), Delivery::Refused) => {
                // OpenClaw did not take the message: no turn. Its session
                // may still show late, so the slot stays held until a new
                // gateway process is seen (the pool's rule).
                a.journal.mark_done(&key, &message_id);
                a.turn_resolved(&key);
                return Err(e);
            }
            // No clear answer: OpenClaw may run it. The turn stays in
            // flight, so the slot is not freed while it could still show.
            (Err(e), Delivery::Unclear) => {
                return Err(AdapterError::SubmitOutcomeUnknown(e.to_string()));
            }
        };
        let task = match rpc::task_of_send(&result) {
            Ok(t) => t,
            Err(e) => return Err(AdapterError::SubmitOutcomeUnknown(e.to_string())),
        };
        if task.context_id.as_deref().is_some_and(|c| c != context_id) {
            // Not the attempt's session: never followed there. The turn
            // exists somewhere, so it stays in flight.
            a.journal.mark_done(&key, &message_id);
            return Err(AdapterError::Protocol(
                "OpenClaw changed the contextId".into(),
            ));
        }
        a.journal.set_task(&key, &message_id, &task.id);
        a.backoff.observed(&task.id, &task.status.state);
        *self.open_turn() = Some(task.id.clone());
        Ok(RuntimeHandle {
            task_id: task.id,
            context_id,
            session_key: Some(key),
        })
    }

    async fn status(&self, handle: &RuntimeHandle) -> Result<RuntimeUpdate, AdapterError> {
        self.own(handle)?;
        let a = &self.adapter;
        let token = a
            .slot_token(&self.slot)
            .ok_or_else(|| AdapterError::Protocol("the slot has no peer token".into()))?;
        // OC-06: a refused live check (the slots are part of it) stops the
        // turn; its result is not read.
        if a.live_refusal().await {
            let stopped = self.cancel(handle).await.is_ok_and(|o| o.runtime_stopped);
            a.backoff.forget(&handle.task_id);
            batonly_core::elog!(
                "batonly-connector: warning: OpenClaw task {} (Mode 3 slot {}): the live check refuses what the gateway runs; the task fails ({})",
                handle.task_id,
                self.slot,
                if stopped {
                    "its turn stopped"
                } else {
                    "its turn may still run"
                }
            );
            return Ok(RuntimeUpdate::state(RuntimeState::Failed(
                RuntimeFailure::Refused {
                    runtime_may_continue: !stopped,
                },
            )));
        }
        a.backoff.wait(&handle.task_id).await;
        let body = rpc::get_task(&new_id(), &handle.task_id);
        let mut update = match a.read_call(&self.slot, &token, &body).await {
            Ok(v) => rpc::task_of_get(&v)?.update()?,
            Err(AdapterError::ResponseTooLarge) => {
                RuntimeUpdate::state(RuntimeState::Failed(RuntimeFailure::ResponseTooLarge))
            }
            Err(e) => {
                if e == AdapterError::NotFound {
                    a.backoff.forget(&handle.task_id);
                }
                return Err(e);
            }
        };
        if matches!(
            update.state,
            RuntimeState::Completed | RuntimeState::InputRequired
        ) && let Some(why) = self.result_problem(&handle.task_id).await?
        {
            batonly_core::elog!(
                "batonly-connector: warning: OpenClaw task {} (Mode 3 slot {}): {}; the task fails without its result",
                handle.task_id,
                self.slot,
                batonly_core::log::untrusted(&why)
            );
            update = RuntimeUpdate::state(RuntimeState::Failed(RuntimeFailure::Error));
        }
        a.mark_seen(&a.backoff, handle, update.state);
        if update.state.is_final() {
            // The A2A task is over: its dispatch can create nothing more.
            self.resolved(&handle.task_id);
        }
        Ok(update)
    }

    async fn cancel(&self, handle: &RuntimeHandle) -> Result<CancelOutcome, AdapterError> {
        self.own(handle)?;
        let out = self.adapter.stop_turn_of(&self.slot, handle).await;
        // A stopped turn's A2A task ends: see it final, so its dispatch
        // is known resolved.
        self.settle().await;
        out
    }

    async fn context_idle(
        &self,
        session_key: Option<&str>,
        handle: Option<&RuntimeHandle>,
    ) -> Option<bool> {
        let key = session_key.or_else(|| handle.and_then(|h| h.session_key.as_deref()))?;
        if key != self.session_key {
            return None;
        }
        super::idle_in_history(&self.adapter.control.chat_history(key, 1).await)
    }

    /// The end of the attempt (the host calls it once the adapter is
    /// unregistered, after the turn was stopped): one more look at the
    /// latest turn ([`Self::settle`]). The slot's sessions are stopped and
    /// deleted by [`OpenClawAdapter::release_slot`].
    async fn stop(&self) {
        self.settle().await;
    }
}
