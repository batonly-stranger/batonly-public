//! The seam between A's app and the network.
//!
//! The UI talks only to [`AppBackend`]. [`crate::relay_backend::RelayBackend`]
//! implements it over the relay (sealed envelopes and A2A JSON-RPC).
//! [`crate::mock::MockBackend`] implements it with simulated peers, for UI
//! work, demos and tests (`BATONLY_BACKEND=mock` in the app).
//!
//! Backends push every change to a task through an [`EventSink`] as a full
//! [`TaskView`], the way B's connector pushes an `a2a.event` for every state
//! change (`task-lifecycle.md § Methods`). The UI never polls.

use std::sync::Arc;

use crate::model::{AgentNotice, AgentSummary, PeerView, SendTaskRequest, TaskView};
use crate::pairing::{PairStart, PairingView};

/// What [`AppBackend::relay_status`] reports; re-read on `status_changed`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RelayStatus {
    /// The relay refuses this device's connection or what it sends because
    /// this device's clock is off from the relay's (by more than 5 minutes
    /// when connecting, 15 for an envelope); sending pauses until it is set
    /// right (`Requester::clock_off`).
    pub clock_off: bool,
}

/// Errors a backend returns to the UI. The message is shown to A as is.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("no such agent: {0}")]
    UnknownAgent(String),
    #[error("no such task: {0}")]
    UnknownTask(String),
    #[error("{0}")]
    Invalid(String),
    #[error("this task can't be {action} now: it is {status}")]
    WrongState {
        action: &'static str,
        status: String,
    },
    #[error("{0}")]
    Other(String),
    /// Refused for a reason the UI words itself: a stable `code`
    /// (ui-contract.md § 0.3), with the English kept for now.
    #[error("{message}")]
    Refused { code: &'static str, message: String },
    /// A failure the front end words from a code and its parameters
    /// (ui-contract.md § 2.12.1), such as `spend_cap_missing {mode}`.
    /// Shown (in logs and tests) as the code and its parameters.
    #[error("{code} {}", serde_json::Value::Object(params.clone()))]
    Coded {
        code: &'static str,
        params: serde_json::Map<String, serde_json::Value>,
    },
}

impl BackendError {
    /// The code of a [`Self::Refused`] or [`Self::Coded`] error, else the
    /// variant's name: for a log line that names the cause without the
    /// text, which may carry a name or a path (C53, #1454).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::UnknownAgent(_) => "unknown_agent",
            Self::UnknownTask(_) => "unknown_task",
            Self::Invalid(_) => "invalid",
            Self::WrongState { .. } => "wrong_state",
            Self::Other(_) => "other",
            Self::Refused { code, .. } | Self::Coded { code, .. } => code,
        }
    }

    /// The code of a [`Self::Refused`] or [`Self::Coded`] error.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Refused { code, .. } | Self::Coded { code, .. } => Some(code),
            _ => None,
        }
    }
}

pub type BackendResult<T> = Result<T, BackendError>;

/// Proof that this app's user confirmed, in the app's **system
/// confirmation dialog**, that a paired device is their own
/// (mode3.md § 14.3). [`AppBackend::mark_own_device`] takes nothing else.
///
/// Only the code that showed that dialog and got a yes builds one
/// ([`Self::from_system_dialog`]). The dialog is drawn by the system, from
/// the backend's own state, so nothing the web view shows or sends can
/// stand in for the user's answer. It names the pair as the dialog showed
/// it: a pair that changed since is refused (`confirmation_stale`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnDeviceConfirmation {
    device_id: String,
    verified_at: String,
}

impl OwnDeviceConfirmation {
    /// The user answered yes in the system confirmation dialog that was
    /// built from `shown` ([`AppBackend::peers`]) and said the five facts
    /// of mode3.md § 14.3. **For that dialog's code path only**: never
    /// from a command the web view can call with arguments of its own
    /// choosing, and never because of something the other device sent.
    ///
    /// Only the system confirmation dialog may call it. It is `pub` only
    /// because that dialog lives in the desktop app's crate; no other
    /// caller, in this workspace or out of it, may build one.
    #[must_use]
    pub fn from_system_dialog(shown: &PeerView) -> Self {
        Self {
            device_id: shown.device_id.clone(),
            verified_at: shown.verified_at.clone(),
        }
    }

    /// The device the user confirmed.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// When the pair's safety words were last compared, as the dialog
    /// showed it.
    #[must_use]
    pub fn verified_at(&self) -> &str {
        &self.verified_at
    }
}

/// Receives task updates from a backend. Implemented by the Tauri layer (UI
/// events plus desktop notifications) and by tests.
pub trait EventSink: Send + Sync {
    /// A task changed. `previous` is the view before the change, if any.
    fn task_updated(&self, previous: Option<&TaskView>, current: &TaskView);

    /// The agents shared with A may have changed (a grant or card arrived
    /// or was revoked, or a device was paired): fetch them again.
    fn agents_changed(&self) {}

    /// [`AppBackend::peers`] may have changed (a device was paired or
    /// unpaired, or its safety code changed): fetch them again.
    fn peers_changed(&self) {}

    /// [`AppBackend::warnings`] may have changed (e.g. the connection).
    fn status_changed(&self) {}

    /// The pairing session's view changed ([`AppBackend::pair_start`]).
    fn pairing_changed(&self, view: &PairingView) {
        let _ = view;
    }

    /// A re-verification changed: the full list
    /// ([`AppBackend::reverifications`]) as it is now.
    fn reverify_changed(&self, views: &[crate::model::ReverifyView]) {
        let _ = views;
    }
}

/// What A's app needs from the network side.
///
/// # Errors
///
/// Every method returns a [`BackendError`] whose message is shown to A: an
/// unknown agent or task, a request the card doesn't allow, or a task in a
/// state where the action isn't possible.
#[allow(clippy::missing_errors_doc)] // documented once, above
pub trait AppBackend: Send + Sync {
    /// Agents shared with A: one per verified Agent Card (`agent-card.md`).
    fn agents(&self) -> BackendResult<Vec<AgentSummary>>;

    /// The app-wide keep-awake state for Mode 3 turns (ui-contract.md §
    /// 2.6.4). An app that runs no Mode 3 reports it idle.
    fn power_status(&self) -> crate::mode3::view::PowerStatus {
        crate::mode3::view::PowerStatus::idle()
    }

    /// Every task A holds, newest first.
    fn tasks(&self) -> BackendResult<Vec<TaskView>>;

    fn task(&self, local_id: &str) -> BackendResult<TaskView>;

    /// Validate against the agent's card and send `SendMessage`. Returns the
    /// task as A first sees it (*Sending*); later states arrive as events.
    fn send(&self, request: SendTaskRequest) -> BackendResult<TaskView>;

    /// Answer an `INPUT_REQUIRED` task (`task-lifecycle.md § Input-required`).
    fn answer(&self, local_id: &str, text: &str) -> BackendResult<TaskView>;

    /// `CancelTask`, by task ID or, before B answered, by message ID.
    fn cancel(&self, local_id: &str) -> BackendResult<TaskView>;

    /// Send an interrupted task again as a new attempt (task-lifecycle.md
    /// § Resubmission); returns the new attempt.
    fn resubmit(&self, local_id: &str) -> BackendResult<TaskView> {
        let _ = local_id;
        Err(BackendError::Other(
            "Resubmitting isn't available here.".into(),
        ))
    }

    /// What a task to `agent_key` with `skill_id` is likely to cost, from
    /// A's earlier tasks of that agent and skill ([`crate::estimate`]).
    fn estimate(
        &self,
        agent_key: &str,
        skill_id: Option<&str>,
    ) -> BackendResult<Option<crate::estimate::Estimate>> {
        Ok(crate::estimate::from_tasks(
            &self.tasks()?,
            agent_key,
            skill_id,
        ))
    }

    /// Where to put the OpenRouter management key, if Mode 2 keys can't be
    /// minted for want of it; `None` when they can (or the backend needs
    /// none).
    fn missing_model_key(&self) -> Option<String> {
        None
    }

    /// The one of [`Self::warnings`] that says the management key can't be
    /// used, if it is among them, so a user interface can show that
    /// problem its own way (with a way to fix it) instead.
    fn model_key_warning(&self) -> Option<String> {
        None
    }

    /// The management key was just saved or removed: stop using the one in
    /// memory and look at the stored one now, not at the next housekeeping.
    fn model_key_changed(&self) {}

    /// A management key is being checked and saved (#417): until the
    /// returned guard is dropped, the backend's own housekeeping mints no
    /// key (a renewal included), so none is minted with the old key once
    /// the new one is saved. Waits for a housekeeping pass already under
    /// way: call it off the async runtime.
    fn hold_model_key_mints(&self) -> Box<dyn std::any::Any + Send> {
        Box::new(())
    }

    /// The handles (at the model key provider) of the per-task keys that
    /// may still spend: what a new management key must be able to see
    /// before it replaces the old one. Empty when the backend mints none.
    ///
    /// # Errors
    ///
    /// The local store fails.
    fn live_model_key_handles(&self) -> BackendResult<Vec<String>> {
        Ok(Vec::new())
    }

    /// Register where updates go. Called once at startup.
    fn set_sink(&self, sink: Arc<dyn EventSink>);

    /// The relay connection's state, as far as a user interface shows it.
    fn relay_status(&self) -> RelayStatus {
        RelayStatus::default()
    }

    /// Problems A should see that aren't about one task, such as the local
    /// store failing to save. Empty when all is well.
    fn warnings(&self) -> Vec<String> {
        Vec::new()
    }

    /// Start pairing with another device: show a link, or use one. Updates
    /// arrive through [`EventSink::pairing_changed`].
    fn pair_start(&self, start: PairStart) -> BackendResult<PairingView> {
        let _ = start;
        Err(BackendError::Other(
            "Pairing isn't available in this mode.".into(),
        ))
    }

    /// The running or last pairing session.
    fn pairing(&self) -> Option<PairingView> {
        None
    }

    /// Answer the safety-code question for `peer` in session `id`.
    fn pair_decide(&self, id: u64, peer: &str, matched: bool) -> BackendResult<()> {
        let _ = (id, peer, matched);
        Err(BackendError::Other("No pairing is running.".into()))
    }

    /// Stop pairing session `id`.
    fn pair_cancel(&self, id: u64) {
        let _ = id;
    }

    /// Open a friend's invite link in this app (C53, invite.md): start an
    /// attempt, which the next sync pushes, or say why not (the view is
    /// `ended` with a code from [`crate::requester::invite_refusal`]; a
    /// six-word link is `invite.six_word_link`, for [`Self::pair_start`]).
    /// How it goes reaches the UI through [`EventSink::peers_changed`].
    fn invite_join(&self, link: &str) -> BackendResult<crate::requester::InviteJoinView> {
        let _ = link;
        Err(BackendError::Other(
            "Invite links aren't available in this mode.".into(),
        ))
    }

    /// The invite attempts this app keeps, newest first.
    fn invite_joins(&self) -> BackendResult<Vec<crate::requester::InviteJoinView>> {
        Ok(Vec::new())
    }

    /// Forget an attempt that ended, once its end was shown.
    fn invite_dismiss(&self, owner: &str) -> BackendResult<()> {
        let _ = owner;
        Ok(())
    }

    /// "Remove" an owner's agent (C53): unpair it and erase the cards this
    /// computer passed it, with their saved results. Returns whether the
    /// erasing is unfinished (a file in use: "Finish removing").
    fn remove_owner(&self, owner: &str) -> BackendResult<bool> {
        let _ = owner;
        Err(BackendError::Other(
            "Removing isn't available in this mode.".into(),
        ))
    }

    /// "Finish removing": try the erasing left again. Returns whether some
    /// is still left.
    fn finish_removing(&self) -> BackendResult<bool> {
        Ok(false)
    }

    /// The owners being removed (an erasing that is unfinished).
    fn removals(&self) -> BackendResult<Vec<crate::requester::Removal>> {
        Ok(Vec::new())
    }

    /// Paired devices, devices whose safety code changed, and devices that
    /// unpaired this one (pairing.md § Unpairing, § Key rotation).
    fn peers(&self) -> BackendResult<Vec<PeerView>> {
        Ok(Vec::new())
    }

    /// Unpair `device_id`: tell it (`pair.remove`) and forget it. For a
    /// device whose new safety code A has not confirmed, this is "the codes
    /// don't match": the new key is discarded without a word to it.
    fn unpair(&self, device_id: &str) -> BackendResult<()> {
        let _ = device_id;
        Err(BackendError::Other(
            "Unpairing isn't available in this mode.".into(),
        ))
    }

    /// Mark a device as this user's own (pairing.md § Own devices;
    /// mode3.md § 14), which Mode 3 needs on both devices. `confirmation`
    /// is the proof that this app's user confirmed it in the system
    /// confirmation dialog ([`OwnDeviceConfirmation`]): no other caller
    /// has one, so the web view alone can't set the mark.
    ///
    /// # Errors
    ///
    /// [`BackendError::Coded`], with nothing changed: `confirmation_stale`
    /// when the pair changed since the dialog was shown, and, unless the
    /// pair is verified with the current safety code and can be read,
    /// `peer_unverified`, `peer_old_code`, `peer_key_unusable`,
    /// `peer_unpaired`, `pair_unreadable`.
    fn mark_own_device(&self, confirmation: &OwnDeviceConfirmation) -> BackendResult<()> {
        let _ = confirmation;
        Err(BackendError::Other(
            "Marking a device as your own isn't available in this mode.".into(),
        ))
    }

    /// Withdraw the own-device mark of `device_id`. Always allowed; Mode 3
    /// between the two devices ends at once.
    fn unmark_own_device(&self, device_id: &str) -> BackendResult<()> {
        let _ = device_id;
        Err(BackendError::Other(
            "Marking a device as your own isn't available in this mode.".into(),
        ))
    }

    /// What "Erase my relay data" would remove or end (#561), with nothing
    /// changed: the second press of the app's confirmation shows it. It
    /// names the relay hosts (`relays`; `relay_assumed` when no pair names
    /// one) and `plan_id` identifies it: the UI passes the one it showed to
    /// [`Self::relay_erase`], and if the pairs changed since, that fails
    /// with `preview_changed` and the UI asks again.
    fn relay_erase_preview(&self) -> BackendResult<crate::requester::RelayErasePreview> {
        Err(BackendError::Other(
            "Erasing relay data isn't available in this mode.".into(),
        ))
    }

    /// Erase this device's data on the relay and forget every pair here
    /// (#561). `confirmed` is whether the user confirmed; without it the
    /// answer is `not_confirmed`. The caller must derive it from a native
    /// dialog in its own process, never take it from the web view.
    /// `plan_id` is the [`crate::requester::RelayErasePreview::plan_id`] of the preview the
    /// user saw (not of a later one); an empty or stale one is
    /// `preview_changed`. Fails
    /// with `relay_unreachable`, `relay_refused` (params `relay_code`,
    /// `retry_after_ms`), `busy`, `not_confirmed` or `preview_changed`, and
    /// changes nothing here; the params `peers_told` and `purge_sent` say
    /// what had already happened. `partly_erased` (several relays) carries
    /// what was done and the relays that failed.
    fn relay_erase(
        &self,
        confirmed: bool,
        plan_id: &str,
    ) -> BackendResult<crate::requester::RelayEraseResult> {
        let _ = (confirmed, plan_id);
        Err(BackendError::Other(
            "Erasing relay data isn't available in this mode.".into(),
        ))
    }

    /// Re-check a device whose safety code changed (its key rotated):
    /// starts a re-verification with its new key, the same as
    /// [`Self::reverify_start`], and returns it likewise. The new key is
    /// trusted only when the fresh words match on both screens.
    fn confirm_peer(&self, device_id: &str) -> BackendResult<crate::model::ReverifyView> {
        let _ = device_id;
        Err(BackendError::Other(
            "Re-checking a safety code isn't available in this mode.".into(),
        ))
    }

    /// Running and last re-verifications, one per device
    /// (pairing.md § Re-verifying an existing pair).
    fn reverifications(&self) -> BackendResult<Vec<crate::model::ReverifyView>> {
        Ok(Vec::new())
    }

    /// Start re-verifying `device_id`, with the other user present or on a
    /// call. Returns the new re-verification; [`Self::reverifications`]
    /// holds it by the time this returns (as it holds the outcome of every
    /// re-verification call by the time that call returns).
    fn reverify_start(&self, device_id: &str) -> BackendResult<crate::model::ReverifyView> {
        let _ = device_id;
        Err(BackendError::Other(
            "Re-verification isn't available in this mode.".into(),
        ))
    }

    /// Answer `device_id`'s re-verification request `session` (the one the
    /// user was shown): `accept` when its user is with this one to compare
    /// safety words now.
    fn reverify_respond(&self, device_id: &str, session: &str, accept: bool) -> BackendResult<()> {
        let _ = (device_id, session, accept);
        Err(BackendError::Other(
            "Re-verification isn't available in this mode.".into(),
        ))
    }

    /// The user tapped *Match* (`matched`) or *Doesn't match* on the words
    /// of re-verification `session` with `device_id`.
    fn reverify_decide(&self, device_id: &str, session: &str, matched: bool) -> BackendResult<()> {
        let _ = (device_id, session, matched);
        Err(BackendError::Other(
            "Re-verification isn't available in this mode.".into(),
        ))
    }

    /// Cancel the running re-verification `session` with `device_id`:
    /// the one the user was shown. The session is checked and cancelled
    /// in one step.
    ///
    /// # Errors
    ///
    /// [`BackendError::Refused`], with nothing changed:
    /// `reverify_session_mismatch` when `session` is not the device's
    /// current one (another took its place, or there is none),
    /// `reverify_not_running` when it has already ended.
    fn reverify_cancel(&self, device_id: &str, session: &str) -> BackendResult<()> {
        let _ = (device_id, session);
        Err(no_such_reverification())
    }

    /// Take the finished re-verification `session` with `device_id` off
    /// [`Self::reverifications`] (the user dismissed it).
    ///
    /// # Errors
    ///
    /// [`BackendError::Refused`], with nothing changed:
    /// `reverify_session_mismatch` when `session` is not the device's
    /// current one, `reverify_running` when it has not ended (cancel it
    /// instead).
    fn reverify_dismiss(&self, device_id: &str, session: &str) -> BackendResult<()> {
        let _ = (device_id, session);
        Err(no_such_reverification())
    }

    /// Dismiss the notice that `device_id` unpaired this device.
    fn dismiss_peer_notice(&self, device_id: &str) -> BackendResult<()> {
        let _ = device_id;
        Ok(())
    }

    /// A's own ceiling on every model key it mints, and whether the stored
    /// one couldn't be read (the default is answered then, and sends refuse
    /// with `ceiling_unreadable` until it is set again).
    fn key_limits(&self) -> BackendResult<(crate::requester::KeyCeiling, bool)> {
        Ok((crate::requester::KeyCeiling::default(), false))
    }

    /// The grant notices: devices whose re-issued grant offers more (a mode
    /// A pays for added, a cap raised), until dismissed or sent to.
    fn grant_notices(&self) -> BackendResult<Vec<crate::requester::GrantNoticeView>> {
        Ok(Vec::new())
    }

    /// Set A's key ceiling ([`crate::requester::Requester::set_key_ceiling`]):
    /// stored tasks' spend caps above it are lowered, and live keys above it,
    /// and the live keys of those tasks, are brought within it (a running
    /// task's key gets a lower limit; one that can't is switched off). The
    /// caller checks it first ([`crate::requester::KeyCeiling::problem`]).
    /// Returns it as set, and how many running tasks will stop: those left
    /// no key that can still spend.
    fn set_key_limits(
        &self,
        ceiling: crate::requester::KeyCeiling,
    ) -> BackendResult<(crate::requester::KeyCeiling, usize)> {
        let _ = ceiling;
        Err(BackendError::Other(
            "Key limits can't be set in this mode.".into(),
        ))
    }

    /// What [`Self::set_key_limits`] would answer for `ceiling` now (the
    /// ceiling as it would be set, and how many running tasks would stop),
    /// with nothing written: no ceiling stored, no cap lowered, no key
    /// switched off. The caller checks it first, as for setting.
    fn preview_key_limits(
        &self,
        ceiling: crate::requester::KeyCeiling,
    ) -> BackendResult<(crate::requester::KeyCeiling, usize)> {
        let _ = ceiling;
        Err(BackendError::Other(
            "Key limits can't be set in this mode.".into(),
        ))
    }

    /// "Use my key automatically when free tasks run out" for `provider`
    /// (starter-tasks.md § 5): the spend cap, USD, that the user set with
    /// it, or `None` when it is off (the default).
    fn auto_pay(
        &self,
        provider: batonly_core::grant::Mode2Provider,
    ) -> BackendResult<Option<crate::requester::AutoPay>> {
        let _ = provider;
        Ok(None)
    }

    /// Turn "use my key automatically" on for `provider` with the spend
    /// cap of each task it sends, or off (`None`). The cap must be above
    /// $0 and within A's key ceiling.
    fn set_auto_pay(
        &self,
        provider: batonly_core::grant::Mode2Provider,
        spend_usd: Option<String>,
        daily_usd: Option<String>,
    ) -> BackendResult<()> {
        let _ = (provider, spend_usd, daily_usd);
        Err(BackendError::Other(
            "This setting isn't available in this mode.".into(),
        ))
    }

    /// "Send again, you pay": the free task `local_id` as a new Mode 2 task
    /// in the same conversation, with A's key and the `caps` the user
    /// gives. Only the user's own action calls it.
    fn send_again_you_pay(
        &self,
        local_id: &str,
        caps: crate::model::Caps,
    ) -> BackendResult<TaskView> {
        let _ = (local_id, caps);
        Err(BackendError::Other(
            "Sending again at your cost isn't available in this mode.".into(),
        ))
    }

    /// Dismiss the notice that `device_id` re-issued its grant with more
    /// (Mode 2 added, caps raised). With `shown_ms` (the `since_ms` of the
    /// notice as A's app showed it, or the time taken just before it
    /// fetched the notices; never the time it drew them), only if the
    /// notice has not changed since: one that grew after it stays, whole.
    /// Without it, the notice goes whatever it holds.
    fn dismiss_grant_notice(&self, device_id: &str, shown_ms: Option<u64>) -> BackendResult<()> {
        let _ = (device_id, shown_ms);
        Ok(())
    }

    /// Notices about B's agents that A hasn't dismissed, oldest first
    /// (ui-contract.md § 2.3, *Notices*): today `agent_became_shared`.
    /// They change with the agents: fetch them again on
    /// [`EventSink::agents_changed`].
    fn agent_notices(&self) -> BackendResult<Vec<AgentNotice>> {
        Ok(Vec::new())
    }

    /// Dismiss the notice `code` about `device_id`'s agent `agent_id`.
    /// Dismissing one that isn't there is no error.
    fn dismiss_agent_notice(
        &self,
        device_id: &str,
        agent_id: &str,
        code: &str,
    ) -> BackendResult<()> {
        let _ = (device_id, agent_id, code);
        Ok(())
    }

    /// This computer's own device key rotation, as the view the app shows
    /// (ui-contract.md § 2.9.3), or none. Read-only.
    fn rotation_status(&self) -> BackendResult<Option<crate::requester::OwnRotationView>> {
        Ok(None)
    }

    /// The notices about paired devices that may still trust this
    /// computer's old key, dismissed ones too (`dismissed`): a dismissal
    /// hides a note, it never deletes the record.
    fn old_key_notices(&self) -> BackendResult<Vec<crate::requester::OldKeyNotice>> {
        Ok(Vec::new())
    }

    /// The devices a key change would go to, as the question before it
    /// must show them: every paired device whose file reads now, and every
    /// one this app has loaded whose file does not read any more (listed,
    /// with `readable: false`), plus how many files in the pairing folder
    /// read as no device at all (`unreadable_files`).
    fn rotation_plan(&self) -> BackendResult<RotationPlan> {
        Ok(RotationPlan::default())
    }

    /// Start replacing this computer's device key and carry it on as far
    /// as it goes now, over a connection to the relay the paired devices
    /// use (never one the caller names). `confirmed` is whether the user
    /// confirmed; without it the answer is `not_confirmed` and nothing is
    /// changed. The caller must derive it from a native dialog in its own
    /// process, never take it from the web view. A rotation already under
    /// way is `rotation_under_way` (use [`Self::rotation_resume`]).
    /// `devices` are the paired devices the user was shown; if the rotation
    /// would go to a device that was not among them (one paired meanwhile),
    /// nothing is sent, the rotation is thrown away and the answer is
    /// `plan_changed`.
    fn rotation_start(
        &self,
        confirmed: bool,
        devices: &[String],
    ) -> BackendResult<crate::requester::OwnRotationView> {
        let _ = (confirmed, devices);
        Err(BackendError::Other(
            "Changing this computer's key isn't available in this mode.".into(),
        ))
    }

    /// Carry the rotation on as far as it can now, over a connection to
    /// the rotation's own relay (stored with it); after the switch, over a
    /// new connection as the new device ID. Safe to repeat. `no_rotation`
    /// when none is under way.
    fn rotation_resume(&self) -> BackendResult<crate::requester::OwnRotationView> {
        Err(BackendError::Other(
            "Changing this computer's key isn't available in this mode.".into(),
        ))
    }

    /// Stop waiting for `device_id`: the rotation goes on without it (it
    /// may be cut off and still trust the old key). `confirmed` as for
    /// [`Self::rotation_start`].
    fn rotation_exclude_peer(
        &self,
        confirmed: bool,
        device_id: &str,
    ) -> BackendResult<crate::requester::OwnRotationView> {
        let _ = (confirmed, device_id);
        Err(BackendError::Other(
            "Changing this computer's key isn't available in this mode.".into(),
        ))
    }

    /// Throw the rotation away. Only while nothing was sent
    /// (`OwnRotationView::discardable`); otherwise `not_discardable`.
    fn rotation_discard(&self) -> BackendResult<()> {
        Err(BackendError::Other(
            "Changing this computer's key isn't available in this mode.".into(),
        ))
    }

    /// Dismiss the old-key notice of `device_id`. It changes nothing on
    /// that device. Dismissing one that isn't there is no error.
    fn dismiss_old_key_notice(&self, device_id: &str) -> BackendResult<()> {
        let _ = device_id;
        Ok(())
    }
}

/// One paired device in a key change's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationDevice {
    pub device_id: String,
    /// The name it was pinned under (untrusted: the device chose it).
    pub name: Option<String>,
    /// Its pairing file reads now. When not, the app still has it loaded.
    pub readable: bool,
}

/// What [`AppBackend::rotation_plan`] answers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationPlan {
    pub devices: Vec<RotationDevice>,
    /// Files in the pairing folder that read as no paired device (and are
    /// not one this app has loaded): they hold the change.
    pub unreadable_files: usize,
}

/// A backend without re-verifications has none to cancel or dismiss.
fn no_such_reverification() -> BackendError {
    BackendError::Refused {
        code: "reverify_session_mismatch",
        message: "That re-verification is no longer the one with this device.".into(),
    }
}
