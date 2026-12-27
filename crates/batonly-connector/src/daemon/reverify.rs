//! Re-verifying a pair on B's side
//! ([pairing.md § Re-verifying an existing pair](../../../../docs/protocol/pairing.md#re-verifying-an-existing-pair)).
//!
//! The protocol is [`batonly_core::pairing::reverify`]; this module runs it
//! in the daemon over its ordinary messaging with the peer. Everything that
//! touches the core state machine or the data directory's re-verification
//! helpers is here.
//!
//! **A person answers, never the connector.** The daemon sends its nonce,
//! a `match` result, or marks a pin verified only when a command a person
//! gave reaches it through the command queue:
//!
//! - `reverify.respond {peer, session, accept}` (`batonly pair verify
//!   --respond <peer>`, after the person says the other user is with them);
//! - `reverify.decide {peer, session, matched, words}` (the person compared
//!   the six words the CLI showed).
//!
//! Each names the session it answers, and a *Match* also the words the
//! person saw: a command that outlived its session, or one about other
//! words, is refused, and one that waited in the queue longer than
//! [`COMMAND_MAX_AGE_MS`] is dropped. The CLI sends them only from a
//! terminal (its input and error output), after the person typed "y". Nothing else calls [`Reverifier::accept_prompt`] or
//! [`Reverifier::decide`], and there is no setting that answers on its
//! own. A request from the peer is only listed (`batonly pair list`) until
//! then, and ends as `timeout` after 15 minutes.
//!
//! What the CLI shows comes from a view per peer kept in the wire store's
//! meta table (`reverify_view/<peer>`), which `batonly pair` reads without
//! a command. The presented-requests count (3 per peer a day) is the data
//! directory's `reverify.json`, saved before a request is listed. While
//! this device's nonce is out, `reverify_nonce/<peer>` holds the session:
//! if the connector stops before the session ends, the next start ends it
//! as incomplete, flags the pair and tells the peer. Nonces are never
//! stored.

use std::collections::HashMap;
use std::path::Path;

use batonly_core::envelope::new_envelope_id;
use batonly_core::pairing::reverify::{
    LIMIT_PER_WINDOW, Notice, Outbound, PresentedLog, RecordChange, Reverifier, ReverifyError,
    Side, Step, VerifyOutcome, VerifyResult,
};
use batonly_core::pairing::{SAFETY_CODE_VERSION, kind};
use batonly_core::types::{DeviceId, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::check_record::Said;
use super::{
    Cause, DaemonError, Shared, cmd_code, command_refusal, command_refusal_of, connector_dir,
};
use crate::invites::six_words;

/// Command op: this device's user starts re-verifying `peer`.
pub const OP_START: &str = "reverify.start";
/// Command op: this device's user answers the peer's request `session`
/// (`accept`: the other user is with them).
pub const OP_RESPOND: &str = "reverify.respond";
/// Command op: this device's user compared the words of `session`
/// (`matched`, and the `words` shown).
pub const OP_DECIDE: &str = "reverify.decide";
/// Command op: this device's user cancels `session`.
pub const OP_CANCEL: &str = "reverify.cancel";
/// Command op: `batonly pair confirm` (re-verify a rotated key, or re-issue
/// the grant of one re-verified already).
pub const OP_CONFIRM: &str = "peer.confirm";

/// How long a re-verification command may wait in the queue before the
/// connector drops it (the CLI waits half of that for an answer).
pub const COMMAND_MAX_AGE_MS: i64 = 60_000;

/// Whether `op` is a re-verification command (a person's answer, which
/// expires in the queue: [`COMMAND_MAX_AGE_MS`]).
#[must_use]
pub fn is_interactive(op: &str) -> bool {
    [OP_START, OP_RESPOND, OP_DECIDE, OP_CANCEL, OP_CONFIRM].contains(&op)
}

/// Meta key prefix: this device sent its nonce in the peer's session (value:
/// the session ID).
const NONCE_OUT: &str = "reverify_nonce/";
/// Meta key prefix: what the CLI shows for a peer ([`ReverifyView`]).
const VIEW: &str = "reverify_view/";

/// Where one re-verification stands, as `batonly pair` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverifyView {
    /// The peer.
    pub peer: DeviceId,
    /// Its name, as pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The session.
    pub session: String,
    /// This device's side.
    pub side: Side,
    /// The stage.
    pub stage: Stage,
    /// The peer reported that the check failed on its side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_warning: Option<String>,
    /// When the view last changed.
    pub at: Timestamp,
    /// The six words were shown in this session (C49, part 4a): kept when
    /// it ends, so an end by the clock tells "never came" from "didn't
    /// answer in time".
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub words_shown: bool,
    /// When the running session ends by itself: its current step's
    /// deadline, read from the engine each time the view is saved (also
    /// when the relay takes this side's nonce and the reveal becomes due
    /// sooner); none once ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// A re-verification's stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum Stage {
    /// This device asked; waiting for the peer's user.
    WaitingForPeer,
    /// The peer asked: waiting for this device's user to accept or decline
    /// (`batonly pair verify --respond`).
    Prompt,
    /// This device's user accepted; waiting for the peer's reveal.
    WaitingForReveal,
    /// Compare these words with the other user.
    Compare {
        /// The six words.
        words: Vec<String>,
        /// The code version (2).
        code_version: u8,
    },
    /// The session ended.
    Done {
        /// The outcome (`pair.verify.result` values, or `error`).
        outcome: String,
        /// The peer ended it.
        by_peer: bool,
        /// What to tell the user.
        message: String,
        /// This device flagged the pair unverified.
        flagged: bool,
    },
}

impl ReverifyView {
    /// Whether the session is still running.
    #[must_use]
    pub fn running(&self) -> bool {
        !matches!(self.stage, Stage::Done { .. })
    }
}

/// A push whose acceptance by the relay moves a session on.
#[derive(Debug, Clone)]
struct WatchedPush {
    peer: DeviceId,
    session: Uuid7,
    reveal: bool,
}

/// The daemon's re-verification state: one engine per peer, and the
/// pushes they wait on.
#[derive(Debug, Default)]
pub(super) struct ReverifyState {
    engines: HashMap<DeviceId, Reverifier>,
    pushes: HashMap<String, WatchedPush>,
    /// Peers whose pair a failed check flagged on this device: their open
    /// tasks are to be canceled ([`Shared::cancel_flagged_tasks`]).
    cancel_due: std::collections::HashSet<DeviceId>,
    /// When finishing a re-verified rotation was last tried, by new key.
    rotation_tries: HashMap<DeviceId, std::time::Instant>,
}

/// How often the tick retries finishing a re-verified rotation whose grant
/// could not be re-issued.
const ROTATION_RETRY: std::time::Duration = std::time::Duration::from_secs(60);

impl ReverifyState {
    /// No try at finishing `new`'s rotation within [`ROTATION_RETRY`].
    fn retry_due(&self, new: &DeviceId, now: std::time::Instant) -> bool {
        self.rotation_tries
            .get(new)
            .is_none_or(|t| now.duration_since(*t) >= ROTATION_RETRY)
    }
}

/// What to tell B's user for an outcome: Dee's words (15 Dec 2026, C79),
/// the terminal's (the app builds its own from the codes). `flagged`: this
/// end flagged the pin, which pauses the person (`check_record::said_for`);
/// the other side's "no" pauses too, its failed check does not.
fn outcome_message(outcome: &VerifyOutcome, by_peer: bool, flagged: bool, name: &str) -> String {
    match (outcome, by_peer) {
        (VerifyOutcome::Match, false) => {
            format!("{name} is checked. You said the six words were the same.")
        }
        (VerifyOutcome::Mismatch, false) => format!(
            "{name} is paused. You said the six words were different. {name} can pass no cards until a check passes."
        ),
        (VerifyOutcome::BadCommitment, false) if flagged => format!(
            "The check failed. {name} is paused and can pass no cards until a check passes."
        ),
        (VerifyOutcome::BadCommitment, false) => {
            "The check failed. Nothing was confirmed.".to_owned()
        }
        (VerifyOutcome::Incomplete, false) if flagged => format!(
            "The check was cut off before it finished. {name} is paused and can pass no cards until a check passes. Try again when both devices are on."
        ),
        (VerifyOutcome::Incomplete, false) => {
            "The check was cut off before it finished. Nothing was confirmed.".to_owned()
        }
        (VerifyOutcome::Mismatch, true) => format!(
            "{name} is paused. Their side said the six words were different. {name} can pass no cards until a check passes."
        ),
        (VerifyOutcome::BadCommitment | VerifyOutcome::Incomplete, true) => format!(
            "{name}'s side could not finish its check. Nothing was confirmed, and nothing was changed."
        ),
        (VerifyOutcome::Declined, _) => {
            format!("{name} didn't accept the check. Nothing was changed.")
        }
        (VerifyOutcome::Timeout, _) => format!(
            "Nobody answered within {} minutes, so the check ended. Nothing was changed.",
            batonly_core::pairing::reverify::PROMPT_TIMEOUT_SECS / 60
        ),
        (VerifyOutcome::Busy | VerifyOutcome::RateLimited | VerifyOutcome::StaleKey, _) => {
            "The check couldn't be done just now. Nothing was changed.".to_owned()
        }
        _ => format!("The check with {name} was cancelled. Nothing was changed."),
    }
}

/// Added to what B's user is told when their *Doesn't match* took the
/// pair's own-device mark off (Dee, 15 Dec 2026). `{name}`, `{id}`.
const MARK_CLEARED: &str = "{name} was marked as your own device. The mark is taken off, and running tools between the two has stopped. After a check that passes you can mark it again: `batonly connector own {id}`";

fn rv_err(e: &ReverifyError) -> DaemonError {
    DaemonError::Peer(match e {
        ReverifyError::Busy => {
            "a re-verification with this device is already running; answer or cancel it first"
                .into()
        }
        ReverifyError::UnknownSession => {
            "that re-verification is no longer waiting for this (it ended, timed out or was replaced)"
                .into()
        }
        other => other.to_string(),
    })
}

/// A log that allows nothing more for `peer`: what counts when the real one
/// cannot be read (a reset count would lift the limit).
fn full_log(peer: &DeviceId, now: Timestamp) -> PresentedLog {
    let mut l = PresentedLog::default();
    for _ in 0..LIMIT_PER_WINDOW {
        l.record(peer, now);
    }
    l
}

impl Shared {
    fn rv(&self) -> std::sync::MutexGuard<'_, ReverifyState> {
        self.reverify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The engine for `peer`, with the key IDs as they are now.
    fn engine<'a>(
        &self,
        st: &'a mut ReverifyState,
        peer: &DeviceId,
    ) -> Result<&'a mut Reverifier, DaemonError> {
        let rec = self
            .sealer
            .peer(peer)
            .ok_or_else(|| DaemonError::UnknownPeer(peer.clone()))?;
        let my_kid = self
            .sealer
            .keys
            .ring()
            .enc_keys
            .current_statement()
            .kid
            .clone();
        let me = self.signing_device();
        let peer_kid = rec.enc_key.kid;
        let e = st
            .engines
            .entry(peer.clone())
            .or_insert_with(|| Reverifier::new(me, my_kid.clone(), peer.clone(), peer_kid.clone()));
        e.set_kids(my_kid, peer_kid);
        Ok(e)
    }

    fn peer_label(&self, peer: &DeviceId) -> (Option<String>, String) {
        let name = self.sealer.peer(peer).and_then(|r| r.name);
        let label = name.clone().unwrap_or_else(|| peer.to_string());
        (name, label)
    }

    /// Whether the tick's try at finishing `new`'s rotation is due (at most
    /// every [`ROTATION_RETRY`]). Only a hint, read before `grant_ops`: the
    /// try is counted by [`Self::claim_rotation_retry`], under it.
    pub(super) fn rotation_retry_due(&self, new: &DeviceId) -> bool {
        self.rv().retry_due(new, std::time::Instant::now())
    }

    /// Whether the tick's try at finishing `new`'s rotation is still due;
    /// counts this try. Called with `grant_ops` held, as every try is made
    /// and counted ([`Self::rotation_tried`]): a try B's user made while
    /// the tick waited for the lock is seen, so the tick does not try again
    /// right after it. (A dropped rotation's entry is removed without the
    /// lock, [`Self::rotation_retried`] from `drop_rotation`: harmless, as
    /// the tick then finds no rotation waiting and claims nothing.)
    pub(super) fn claim_rotation_retry(&self, new: &DeviceId) -> bool {
        let mut st = self.rv();
        let now = std::time::Instant::now();
        let due = st.retry_due(new, now);
        if due {
            st.rotation_tries.insert(new.clone(), now);
        }
        due
    }

    /// A try at finishing `new`'s rotation failed now.
    pub(super) fn rotation_tried(&self, new: &DeviceId) {
        self.rv()
            .rotation_tries
            .insert(new.clone(), std::time::Instant::now());
    }

    /// `new`'s rotation is finished.
    pub(super) fn rotation_retried(&self, new: &DeviceId) {
        self.rv().rotation_tries.remove(new);
    }

    /// The view of `peer`'s re-verification, if any.
    pub(super) fn reverify_view(&self, peer: &DeviceId) -> Option<ReverifyView> {
        let v = self.sealer.wire.meta(&format!("{VIEW}{peer}")).ok()??;
        serde_json::from_str(&v).ok()
    }

    fn save_view(&self, view: &ReverifyView) {
        let mut view = view.clone();
        view.expires_at = if view.running() {
            view.session
                .parse::<Uuid7>()
                .ok()
                .and_then(|session| self.rv().engines.get(&view.peer)?.deadline(&session))
        } else {
            None
        };
        let Ok(text) = serde_json::to_string(&view) else {
            return;
        };
        if let Err(e) = self
            .sealer
            .wire
            .set_meta(&format!("{VIEW}{}", view.peer), &text)
        {
            batonly_core::elog!(
                "batonly-connector: re-verification with {}: {}",
                view.peer,
                batonly_core::log::untrusted(&e.to_string())
            );
            return;
        }
        self.events.reverify_changed(view.peer.as_str());
    }

    fn new_view(&self, peer: &DeviceId, session: &Uuid7, side: Side, stage: Stage) -> ReverifyView {
        ReverifyView {
            peer: peer.clone(),
            name: self.peer_label(peer).0,
            session: session.as_str().to_owned(),
            side,
            stage,
            peer_warning: None,
            at: self.now(),
            words_shown: false,
            expires_at: None,
        }
    }

    fn set_stage(&self, peer: &DeviceId, session: &Uuid7, stage: Stage) {
        if let Some(mut v) = self.reverify_view(peer)
            && v.session == session.as_str()
        {
            v.stage = stage;
            v.at = self.now();
            self.save_view(&v);
        }
    }

    /// A `pair.verify.*` payload from the paired `peer`, committed already.
    ///
    /// The presented-requests log is read from disk for each payload and
    /// saved right after it is counted, so a count is never overwritten by
    /// an older copy kept in memory. One data directory is either A's or a
    /// connector's, never both at once, so no other process writes it.
    pub(super) async fn on_reverify(
        &self,
        peer: &DeviceId,
        kind_: &str,
        body: &Map<String, Value>,
    ) {
        // Nothing could be sealed back to it: ignored before the session
        // sees it (no prompt, no count against the limit, no flag).
        if self.sealer.key_invalid(peer) {
            batonly_core::elog!(
                "batonly-connector: ignored a re-verification message from {peer}: its encryption key can't be used; it needs pairing again"
            );
            return;
        }
        let now = self.now();
        let step = {
            let mut st = self.rv();
            let mut log = match self.sealer.dir.load_presented(now) {
                Ok(l) => l,
                Err(e) => {
                    // Presents nothing; the file is left as it is.
                    batonly_core::elog!(
                        "batonly-connector: re-verification limit unreadable ({}); refusing requests",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                    full_log(peer, now)
                }
            };
            let before = log.clone();
            let step = match self.engine(&mut st, peer) {
                Ok(engine) => engine.handle(kind_, body, now, &mut log),
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: re-verification from {peer}: {}",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                    return;
                }
            };
            let prompted = step
                .as_ref()
                .is_ok_and(|s| s.notices.iter().any(|n| matches!(n, Notice::Prompt { .. })));
            let save_failed = prompted
                && log != before
                && match self.sealer.dir.save_presented(&log) {
                    Ok(()) => false,
                    Err(e) => {
                        // Counted on disk before it is listed, or not listed.
                        batonly_core::elog!(
                            "batonly-connector: saving the re-verification limit: {}; request from {peer} declined",
                            batonly_core::log::untrusted(&e.to_string())
                        );
                        true
                    }
                };
            // C40: while no check is offered in a browser (the beta), a
            // request from a device an invite link let in is declined at
            // once and never shown, so nobody is offered an "Accept" that
            // could only be refused.
            let browser_off = prompted
                && !self.browser_check
                && self.sealer.peer(peer).is_some_and(|r| r.joined_by_link);
            if browser_off {
                batonly_core::elog!(
                    "batonly-connector: {peer} joined in a browser, where this build offers no six-word check; its request was declined"
                );
            }
            if save_failed || browser_off {
                let mut step = step.unwrap_or_default();
                step.notices.retain(|n| !matches!(n, Notice::Prompt { .. }));
                if let Some(engine) = st.engines.get_mut(peer)
                    && let Some(session) = engine.pending_prompt().cloned()
                    && let Ok(declined) = engine.decline_prompt(&session)
                {
                    step.send.extend(declined.send);
                }
                Ok(step)
            } else {
                step
            }
        };
        match step {
            Ok(step) => {
                if step
                    .notices
                    .iter()
                    .any(|n| matches!(n, Notice::Prompt { .. }))
                {
                    let (_, label) = self.peer_label(peer);
                    batonly_core::elog!(
                        "batonly-connector: {} ({peer}) asks to re-verify the pair. If its user is with you, run `batonly pair verify --respond {peer}` in a terminal; otherwise it ends in 15 minutes.",
                        batonly_core::log::untrusted(&label)
                    );
                }
                let _ = self.apply_reverify_step(peer, step, false);
                self.cancel_flagged_tasks().await;
                // A pair that stopped being verified is no longer held as
                // own-device, a failed or incomplete check included.
                self.sync_own_device().await;
            }
            Err(e) => batonly_core::elog!(
                "batonly-connector: ignored a re-verification message from {peer}: {}",
                batonly_core::log::untrusted(&e.to_string())
            ),
        }
    }

    /// Apply a record change to the pin on disk and in memory, under the
    /// peer files lock (a reload, a key update or a rotation cannot land in
    /// between). A flag that could not be saved still holds in memory,
    /// whatever a reload reads, until a re-verification matches.
    fn apply_record(
        &self,
        peer: &DeviceId,
        change: &RecordChange,
    ) -> Result<Option<batonly_core::pairing::PeerRecord>, String> {
        let _files = self
            .peer_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved = self.sealer.dir.apply_reverify(peer, change);
        let mut flagged = self
            .sealer
            .flagged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut peers = self
            .sealer
            .peers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match saved {
            Ok(Some(rec)) => {
                if rec.safety_code_verified {
                    flagged.remove(peer);
                }
                if peers.contains_key(peer) {
                    peers.insert(peer.clone(), rec.clone());
                }
                Ok(Some(rec))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                if *change == RecordChange::Unverified {
                    flagged.insert(peer.clone());
                    if let Some(mut r) = peers.get_mut(peer) {
                        change.apply(&mut r);
                    }
                }
                Err(e.to_string())
            }
        }
    }

    /// Cancel the open tasks of pairs a check paused on this device: a
    /// failed check, either side's "no", and (C49 part 2) a check cut off
    /// after this side's nonce, the deliberate exception that keeps the
    /// guard against grinding the words (`check_record.rs`).
    pub(super) async fn cancel_flagged_tasks(&self) {
        let due: Vec<DeviceId> = self.rv().cancel_due.drain().collect();
        for peer in due {
            match self.orch.cancel_open_tasks_of(&peer).await {
                Ok(c) if !c.is_empty() => batonly_core::elog!(
                    "batonly-connector: the check with {peer} failed; canceled its {} open task(s)",
                    c.len()
                ),
                Ok(_) => {}
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: canceling the tasks of {peer}: {}; will retry",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                    self.rv().cancel_due.insert(peer);
                }
            }
        }
    }

    /// Carry out a step: the record change first (persisted before anything
    /// is sent), then the nonce marker (before the nonce leaves), then the
    /// payloads and the view. Returns whether the step marked the pin
    /// verified. `by_owner`: this device's user took the step (start,
    /// respond, decide, cancel); otherwise the peer, the relay's answer to
    /// a push or a timer did.
    #[allow(clippy::too_many_lines)] // one dispatch over the notices
    fn apply_reverify_step(
        &self,
        peer: &DeviceId,
        mut step: Step,
        by_owner: bool,
    ) -> Result<bool, DaemonError> {
        // C49 (Steerer's ruling on Randy's review of #1665): a "no" from
        // either side ends that check as failed. The other side said no in
        // this very check before this side's *Match*: nothing is verified,
        // and the check ends as the other side's "no", as it does in the
        // other order.
        if matches!(step.record, RecordChange::Verified { .. }) {
            let matched_in = step.notices.iter().find_map(|n| match n {
                Notice::Ended {
                    session,
                    outcome: VerifyOutcome::Match,
                    ..
                } => Some(session.clone()),
                _ => None,
            });
            if matched_in.is_some_and(|s| self.friend_said_no_in(peer, &s)) {
                step.record = RecordChange::None;
                for n in &mut step.notices {
                    if let Notice::Ended {
                        outcome, by_peer, ..
                    } = n
                        && *outcome == VerifyOutcome::Match
                    {
                        *outcome = VerifyOutcome::Mismatch;
                        *by_peer = true;
                    }
                }
            }
        }
        let flagged = step.record == RecordChange::Unverified;
        // This device's user answered *Doesn't match* (the only way a
        // session ends as this device's own `mismatch`): that also clears
        // the pair's own-device mark (pairing.md § Re-verifying an
        // existing pair), noted in the store and saved before the flag is
        // applied, so neither a record that can't be saved nor a later
        // match brings the mark back. Every other way a pair is flagged (a
        // failed or incomplete check, which the peer can cause) and the
        // peer's own `mismatch` leave the mark in the record, without
        // effect until a re-verification matches.
        let said_mismatch = flagged
            && step.notices.iter().any(|n| {
                matches!(
                    n,
                    Notice::Ended {
                        outcome: VerifyOutcome::Mismatch,
                        by_peer: false,
                        ..
                    }
                )
            });
        let unmarked = said_mismatch
            && self
                .clear_own_device(peer, super::own_device::Why::Mismatch)
                .was_marked;
        let mut verified = false;
        if step.record != RecordChange::None {
            match self.apply_record(peer, &step.record) {
                Ok(Some(rec)) => {
                    verified = rec.safety_code_verified
                        && matches!(step.record, RecordChange::Verified { .. });
                }
                Ok(None) => {}
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: re-verification with {peer}: {}",
                        batonly_core::log::untrusted(&e)
                    );
                    if !flagged {
                        // A match that could not be saved is not sent.
                        if let Some(v) = step.notices.iter().find_map(|n| match n {
                            Notice::Ended { session, side, .. } => Some((session, *side)),
                            _ => None,
                        }) {
                            // The view as it was (whether the words were
                            // shown, the other side's warning), ended.
                            let mut ended = self
                                .reverify_view(peer)
                                .filter(|view| view.session == v.0.as_str())
                                .unwrap_or_else(|| {
                                    self.new_view(peer, v.0, v.1, Stage::WaitingForPeer)
                                });
                            ended.stage = Stage::Done {
                                outcome: "error".into(),
                                by_peer: false,
                                message: format!("The result could not be saved: {e}"),
                                flagged: false,
                            };
                            ended.at = self.now();
                            self.save_view(&ended);
                        }
                        return Err(DaemonError::Peer(e));
                    }
                }
            }
        }
        // C49 part 2 (`check_record`): a check that flagged the pair on this
        // device pauses the person: its open tasks end, and why is kept.
        // This includes a check cut off after this side's nonce (an
        // incomplete one), on purpose: it keeps the guard against grinding
        // the words (Bob, 15 Dec). The other side's "no" pauses as well.
        // A match lifts the pause.
        let own_end = step.notices.iter().find_map(|n| match n {
            Notice::Ended {
                outcome,
                by_peer: false,
                ..
            } => Some(outcome.clone()),
            _ => None,
        });
        let said = own_end.and_then(|o| super::check_record::said_for(&o, flagged));
        let friend_said_no = step.notices.iter().find_map(|n| match n {
            Notice::Ended {
                session,
                outcome: VerifyOutcome::Mismatch,
                by_peer: true,
                ..
            }
            | Notice::PeerReported {
                session,
                result: VerifyOutcome::Mismatch,
            } => Some(session.clone()),
            _ => None,
        });
        if let Some(said) = said {
            self.rv().cancel_due.insert(peer.clone());
            self.check_paused(peer, said);
        }
        if let Some(session) = friend_said_no {
            self.check_friend_no(peer, &session);
            if let Err(e) = self.apply_record(peer, &RecordChange::Unverified) {
                batonly_core::elog!(
                    "batonly-connector: re-verification with {peer}: {}",
                    batonly_core::log::untrusted(&e)
                );
            }
            self.rv().cancel_due.insert(peer.clone());
            self.check_paused(peer, Said::Friend);
        }
        if verified {
            self.check_matched(peer);
        }
        // The nonce marker is on disk before the nonce is sealed (a nonce
        // that left without it would not be flagged after a crash), and goes
        // when a valid reveal came or the session ends. Written under the engines' lock, so it
        // matches the engine's state.
        let sends_nonce = step.send.iter().any(|o| matches!(o, Outbound::Nonce(_)));
        let ends = step
            .notices
            .iter()
            .any(|n| matches!(n, Notice::Ended { .. } | Notice::Words { .. }));
        let mut result = Ok(verified);
        if sends_nonce || ends {
            let st = self.rv();
            let key = format!("{NONCE_OUT}{peer}");
            let marked = match st.engines.get(peer).and_then(|e| e.nonce_outstanding()) {
                Some(s) => self.sealer.wire.set_meta(&key, s.as_str()),
                None => self.sealer.wire.delete_meta(&key),
            };
            if let Err(e) = marked {
                batonly_core::elog!(
                    "batonly-connector: re-verification with {peer}: {}",
                    batonly_core::log::untrusted(&e.to_string())
                );
                result = Err(DaemonError::Wire(e));
            }
        }
        let now = self.now();
        for o in &step.send {
            let watched = match o {
                Outbound::Nonce(_) => Some(false),
                Outbound::Reveal(_) => Some(true),
                _ => None,
            };
            if watched == Some(false) && result.is_err() {
                // Not sent without its marker: the session ends as
                // incomplete on its timer.
                continue;
            }
            let id = match new_envelope_id(now) {
                Ok(id) => id.as_str().to_owned(),
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: re-verification with {peer}: {}",
                        batonly_core::log::untrusted(&e.to_string())
                    );
                    continue;
                }
            };
            if let Some(reveal) = watched {
                self.rv().pushes.insert(
                    id.clone(),
                    WatchedPush {
                        peer: peer.clone(),
                        session: o.session().clone(),
                        reveal,
                    },
                );
            }
            // A result this device's user did not ask for (a refused
            // request, a session the peer or a timer ended) is drawn by
            // the peer and comes out of its budget (pairing-NEW-1). The
            // nonce and the reveal are this device's own, whoever's step
            // drew them: one of each per session, in a session this
            // device's user takes part in.
            let cause = if matches!(o, Outbound::Result(_)) && !by_owner {
                Cause::Reaction(None)
            } else {
                Cause::Own
            };
            if let Err(e) = self
                .sealer
                .send(peer, Some(&id), o.kind(), o.to_body(), cause)
            {
                batonly_core::elog!(
                    "batonly-connector: re-verification {} to {peer}: {e:?}",
                    o.kind()
                );
                self.rv().pushes.remove(&id);
            }
        }
        let (name, label) = self.peer_label(peer);
        for n in step.notices {
            match n {
                Notice::Prompt { session } => {
                    self.save_view(&self.new_view(peer, &session, Side::Responder, Stage::Prompt));
                }
                Notice::PromptWithdrawn { session } => {
                    if let Some(v) = self.reverify_view(peer)
                        && v.session == session.as_str()
                        && v.stage == Stage::Prompt
                        && self
                            .sealer
                            .wire
                            .delete_meta(&format!("{VIEW}{peer}"))
                            .is_ok()
                    {
                        self.events.reverify_changed(peer.as_str());
                    }
                }
                Notice::Words {
                    session,
                    side,
                    code,
                } => {
                    let mut v = self
                        .reverify_view(peer)
                        .filter(|v| v.session == session.as_str())
                        .unwrap_or_else(|| {
                            self.new_view(peer, &session, side, Stage::WaitingForPeer)
                        });
                    v.name.clone_from(&name);
                    v.words_shown = true;
                    v.stage = Stage::Compare {
                        words: code.words().iter().map(|w| (*w).to_owned()).collect(),
                        code_version: SAFETY_CODE_VERSION,
                    };
                    v.at = self.now();
                    self.save_view(&v);
                    batonly_core::elog!(
                        "batonly-connector: re-verification with {}: compare the safety words (`batonly pair verify --respond {peer}` shows them)",
                        batonly_core::log::untrusted(&label)
                    );
                }
                Notice::Ended {
                    session,
                    side,
                    outcome,
                    by_peer,
                } => {
                    let mut v = self
                        .reverify_view(peer)
                        .filter(|v| v.session == session.as_str())
                        .unwrap_or_else(|| {
                            self.new_view(peer, &session, side, Stage::WaitingForPeer)
                        });
                    let mut message = outcome_message(&outcome, by_peer, flagged, &label);
                    if unmarked && !by_peer && matches!(outcome, VerifyOutcome::Mismatch) {
                        message.push(' ');
                        message.push_str(
                            // `{id}` first: a name holding "{id}" stays a name.
                            &MARK_CLEARED
                                .replace("{id}", peer.as_str())
                                .replace("{name}", &label),
                        );
                    }
                    batonly_core::elog!(
                        "batonly-connector: {}",
                        batonly_core::log::untrusted(&message)
                    );
                    v.stage = Stage::Done {
                        outcome: outcome.as_str().to_owned(),
                        by_peer,
                        message,
                        flagged: flagged && !by_peer,
                    };
                    v.at = self.now();
                    self.save_view(&v);
                }
                Notice::PeerReported { session, result } => {
                    if result.is_peer_warning()
                        && let Some(mut v) = self.reverify_view(peer)
                        && v.session == session.as_str()
                    {
                        // After this user's own *Match* in the same check,
                        // a failed or cut-off check there changes nothing
                        // here (a "no" pauses, and keeps its sentence).
                        let matched_here = matches!(
                            &v.stage,
                            Stage::Done { outcome, by_peer: false, .. } if outcome == "match"
                        );
                        let warning = if matched_here && !matches!(result, VerifyOutcome::Mismatch)
                        {
                            format!(
                                "You confirmed the six words on this computer. {label}'s side could not finish its check. Nothing was changed."
                            )
                        } else {
                            outcome_message(&result, true, false, &label)
                        };
                        batonly_core::elog!(
                            "batonly-connector: WARNING: {}",
                            batonly_core::log::untrusted(&warning)
                        );
                        v.peer_warning = Some(warning);
                        v.at = self.now();
                        self.save_view(&v);
                    }
                }
            }
        }
        result
    }

    /// The relay answered the push of outbox envelope `envelope_id`:
    /// accepted (`ok`), or refused for good.
    pub(super) fn reverify_pushed(&self, envelope_id: &str, ok: bool) {
        let step = {
            let mut st = self.rv();
            let Some(w) = st.pushes.remove(envelope_id) else {
                return;
            };
            let Some(engine) = st.engines.get_mut(&w.peer) else {
                return;
            };
            let mut nonce_taken = None;
            let step = if w.reveal {
                if ok {
                    engine
                        .reveal_pushed(&w.session, self.now())
                        .unwrap_or_default()
                } else {
                    engine.reveal_refused(&w.session)
                }
            } else {
                if ok {
                    engine.nonce_pushed(&w.session, self.now());
                    nonce_taken = Some(w.session.clone());
                }
                Step::default()
            };
            (w.peer, step, nonce_taken)
        };
        let (peer, step, nonce_taken) = step;
        // The relay took this side's nonce: the reveal is now due within
        // 2 minutes, an earlier deadline than the one the view was saved
        // with. Saved again, so `reverify.view` shows it (C49 part 4a).
        if let Some(session) = nonce_taken
            && let Some(v) = self.reverify_view(&peer)
            && v.session == session.as_str()
            && v.running()
        {
            self.save_view(&v);
        }
        let _ = self.apply_reverify_step(&peer, step, false);
    }

    /// Run the clocks: prompts and sessions nobody answered for 15 minutes,
    /// reveals overdue by 2 minutes; then finish key rotations whose
    /// re-verification matched but whose grant was not re-issued yet.
    pub(super) async fn reverify_tick(&self) {
        let now = self.now();
        let due: Vec<(DeviceId, Step)> = {
            let mut st = self.rv();
            st.engines
                .iter_mut()
                .filter(|(_, e)| e.next_deadline().is_some_and(|d| d <= now))
                .map(|(p, e)| (p.clone(), e.tick(now)))
                .collect()
        };
        for (peer, step) in due {
            let _ = self.apply_reverify_step(&peer, step, false);
        }
        {
            // Engines of peers no longer paired, with nothing running.
            let peers = self.sealer.peer_ids();
            self.rv()
                .engines
                .retain(|p, e| !e.is_idle() || peers.contains(p));
        }
        self.cancel_flagged_tasks().await;
        self.finish_verified_rotations().await;
    }

    /// End what a previous run left: a session in which this device's
    /// nonce was out ends as incomplete (the pair is flagged and the peer
    /// told); any other running session is gone with that run, and the
    /// peer is told it was cancelled. Run once at start, before anything
    /// is received.
    pub(super) fn recover_reverify(&self) {
        let wire = &self.sealer.wire;
        for (key, session) in wire.meta_prefixed(NONCE_OUT).unwrap_or_default() {
            let Ok(peer) = key[NONCE_OUT.len()..].parse::<DeviceId>() else {
                let _ = wire.delete_meta(&key);
                continue;
            };
            let Ok(session) = session.parse::<Uuid7>() else {
                let _ = wire.delete_meta(&key);
                continue;
            };
            // Flagged before the marker goes: a crash in between flags again.
            let flagged = match self.apply_record(&peer, &RecordChange::Unverified) {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(e) => {
                    batonly_core::elog!(
                        "batonly-connector: re-verification with {peer}: {}",
                        batonly_core::log::untrusted(&e)
                    );
                    continue;
                }
            };
            if flagged {
                // Cut off after this side's nonce: paused (C49 part 2),
                // kept before the marker goes, so a crash in between
                // pauses again rather than not at all.
                self.rv().cancel_due.insert(peer.clone());
                self.check_paused(&peer, Said::CutOff);
            }
            let _ = wire.delete_meta(&key);
            if flagged {
                self.tell_result(&peer, &session, VerifyOutcome::Incomplete);
                let (_, label) = self.peer_label(&peer);
                let message = outcome_message(&VerifyOutcome::Incomplete, false, true, &label);
                batonly_core::elog!(
                    "batonly-connector: {}",
                    batonly_core::log::untrusted(&message)
                );
                self.save_view(&self.new_view(
                    &peer,
                    &session,
                    Side::Responder,
                    Stage::Done {
                        outcome: VerifyOutcome::Incomplete.as_str().to_owned(),
                        by_peer: false,
                        message,
                        flagged: true,
                    },
                ));
            }
        }
        for (key, v) in wire.meta_prefixed(VIEW).unwrap_or_default() {
            let Ok(mut v) = serde_json::from_str::<ReverifyView>(&v) else {
                let _ = wire.delete_meta(&key);
                continue;
            };
            if !v.running() {
                continue;
            }
            if let Ok(session) = v.session.parse::<Uuid7>() {
                self.tell_result(&v.peer, &session, VerifyOutcome::Cancelled);
            }
            let label = v.name.clone().unwrap_or_else(|| v.peer.to_string());
            v.stage = Stage::Done {
                outcome: VerifyOutcome::Cancelled.as_str().to_owned(),
                by_peer: false,
                message: outcome_message(&VerifyOutcome::Cancelled, false, false, &label),
                flagged: false,
            };
            v.at = self.now();
            self.save_view(&v);
        }
    }

    fn tell_result(&self, peer: &DeviceId, session: &Uuid7, result: VerifyOutcome) {
        if self.sealer.peer(peer).is_none() {
            return;
        }
        let body = VerifyResult {
            session: session.clone(),
            result,
        }
        .to_body();
        // Not this device's user's doing (a session a restart ended): out
        // of the peer's budget, like any result it was not asked for.
        if let Err(e) =
            self.sealer
                .send(peer, None, kind::VERIFY_RESULT, body, Cause::Reaction(None))
        {
            batonly_core::elog!("batonly-connector: re-verification result to {peer}: {e:?}");
        }
    }

    /// This device's user starts re-verifying `peer`.
    pub(super) fn reverify_start(&self, peer: &DeviceId) -> Result<ReverifyView, DaemonError> {
        // Before a session is started or a view saved.
        self.reload_peers_for(peer);
        if self.sealer.key_invalid(peer) {
            return Err(self.key_invalid_error(peer));
        }
        self.browser_check_refusal(peer)?;
        let now = self.now();
        let session = new_envelope_id(now).map_err(|e| DaemonError::Peer(e.to_string()))?;
        let step = {
            let mut st = self.rv();
            self.engine(&mut st, peer)?
                .start(session.clone(), now)
                .map_err(|e| rv_err(&e))?
        };
        self.save_view(&self.new_view(peer, &session, Side::Initiator, Stage::WaitingForPeer));
        self.apply_reverify_step(peer, step, true)?;
        self.reverify_view(peer)
            .ok_or_else(|| DaemonError::Peer("the re-verification ended at once".into()))
    }

    /// Why no check may start with `peer` now, if it is a device an invite
    /// link let in (C40, #1441):
    /// - while the check is not offered in a browser
    ///   ([`six_words::BROWSER_SIX_WORD_CHECK`], off for the beta), it is
    ///   refused [`six_words::CHECK_NOT_IN_BROWSER`], from the app and the
    ///   terminal alike;
    /// - while its admission is not finished (no accept recorded), it is
    ///   refused too: a match would mark the pin checked, and the clean-up of
    ///   unfinished admissions takes only pins that are not
    ///   (`link_pin_unfinished`), so a check must never end one.
    fn browser_check_refusal(&self, peer: &DeviceId) -> Result<(), DaemonError> {
        let Some(rec) = self.sealer.peer(peer) else {
            return Ok(()); // the engine says it is not paired
        };
        if !rec.joined_by_link {
            return Ok(());
        }
        if !self.browser_check {
            return Err(DaemonError::Refused {
                code: six_words::CHECK_NOT_IN_BROWSER,
                // Dee's own sentence (C49 part 4c), true while this is off.
                message: "A six-word check isn't possible in a browser yet.".into(),
            });
        }
        if self.link_pin_unfinished(&rec) {
            return Err(DaemonError::Peer(
                "this device's admission by its invite link has not finished; a check can start once it has".into(),
            ));
        }
        Ok(())
    }

    /// This device's user answers the peer's request `session`.
    pub(super) fn reverify_respond(
        &self,
        peer: &DeviceId,
        session: &Uuid7,
        accept: bool,
    ) -> Result<ReverifyView, DaemonError> {
        // Never as an ID this device's own key change is about to replace
        // (#279, R2-1; the CLI refuses too, the daemon does not rely on it).
        if let Some(e) = self.rotation_sent_refusal() {
            return Err(e);
        }
        // Before the session moves on.
        self.reload_peers_for(peer);
        if self.sealer.key_invalid(peer) {
            return Err(self.key_invalid_error(peer));
        }
        // A request from a browser is never taken up while the check is not
        // offered there (C40); a decline still goes.
        if accept {
            self.browser_check_refusal(peer)?;
        }
        let now = self.now();
        let step = {
            let mut st = self.rv();
            let engine = self.engine(&mut st, peer)?;
            if engine.pending_prompt() != Some(session) {
                return Err(rv_err(&ReverifyError::UnknownSession));
            }
            if accept {
                engine.accept_prompt(session, now)
            } else {
                engine.decline_prompt(session)
            }
            .map_err(|e| rv_err(&e))?
        };
        if accept {
            self.set_stage(peer, session, Stage::WaitingForReveal);
        }
        self.apply_reverify_step(peer, step, true)?;
        self.reverify_view(peer)
            .ok_or_else(|| DaemonError::Peer("the re-verification ended".into()))
    }

    /// This device's user compared the words of `session`: `matched`, on
    /// the `words` they were shown. Returns the view, and whether the pin
    /// is now verified.
    pub(super) fn reverify_decide(
        &self,
        peer: &DeviceId,
        session: &Uuid7,
        matched: bool,
        words: &[String],
    ) -> Result<(ReverifyView, bool), DaemonError> {
        let shown = self
            .reverify_view(peer)
            .filter(|v| v.session == session.as_str());
        match shown.map(|v| v.stage) {
            Some(Stage::Compare { words: w, .. }) if w == words => {}
            Some(Stage::Compare { .. }) => {
                return Err(DaemonError::Peer(
                    "those are not the words of this re-verification".into(),
                ));
            }
            _ => return Err(rv_err(&ReverifyError::UnknownSession)),
        }
        let step = {
            let mut st = self.rv();
            self.engine(&mut st, peer)?
                .decide(session, matched, self.now())
                .map_err(|e| rv_err(&e))?
        };
        let verified = self.apply_reverify_step(peer, step, true)?;
        let view = self
            .reverify_view(peer)
            .ok_or_else(|| DaemonError::Peer("the re-verification ended".into()))?;
        Ok((view, verified))
    }

    /// This device's user cancels `session` with `peer`.
    pub(super) fn reverify_cancel(
        &self,
        peer: &DeviceId,
        session: &Uuid7,
    ) -> Result<ReverifyView, DaemonError> {
        let step = {
            let mut st = self.rv();
            self.engine(&mut st, peer)?
                .cancel(session)
                .map_err(|e| rv_err(&e))?
        };
        self.apply_reverify_step(peer, step, true)?;
        self.reverify_view(peer)
            .ok_or_else(|| DaemonError::Peer("the re-verification ended".into()))
    }

    /// The `reverify.*` commands, and `peer.confirm` (`batonly pair
    /// confirm`: re-verify a rotated key). `None` for another op.
    #[allow(clippy::too_many_lines)] // one match over the ops, a refusal for each
    pub(super) async fn reverify_command(&self, op: &str, body: &Value) -> Option<Value> {
        if ![OP_START, OP_RESPOND, OP_DECIDE, OP_CANCEL, OP_CONFIRM].contains(&op) {
            return None;
        }
        let peer = body
            .get("peer")
            .and_then(Value::as_str)
            .and_then(|p| p.parse::<DeviceId>().ok());
        if op == OP_CONFIRM {
            let Some(peer) = peer else {
                return Some(command_refusal(
                    cmd_code::NO_PEER_NAMED,
                    "no peer named",
                    json!({}),
                ));
            };
            // Re-verified already, but the grant was not re-issued (it
            // failed, say for one requester per agent): try it again. The
            // tick retries too, and may get there first: the answer is the
            // grant either way.
            if self.pending_rotation(&peer).is_some()
                && self
                    .sealer
                    .peer(&peer)
                    .is_some_and(|r| r.safety_code_verified)
            {
                return Some(match self.finish_confirmed_rotation(&peer, true).await {
                    Ok(g) => json!({"ok": true, "peer": peer, "grant": g.map(|g| g.to_value())}),
                    Err(e) => command_refusal_of(&e),
                });
            }
            // Starts a re-verification; nothing is trusted until B's user
            // confirms matching words (`reverify.decide`).
            return Some(match self.confirm_peer(&peer) {
                Ok(v) => json!({"ok": true, "peer": peer, "view": v}),
                Err(e) => command_refusal_of(&e),
            });
        }
        let session = body
            .get("session")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Uuid7>().ok());
        let Some(peer) = peer else {
            return Some(command_refusal(
                cmd_code::NO_PEER_NAMED,
                "no peer named",
                json!({}),
            ));
        };
        let view = |r: Result<ReverifyView, DaemonError>| match r {
            Ok(v) => json!({"ok": true, "view": v}),
            Err(e) => command_refusal_of(&e),
        };
        if op == OP_START {
            return Some(view(self.reverify_start(&peer)));
        }
        let Some(session) = session else {
            return Some(command_refusal(
                cmd_code::NO_SESSION_NAMED,
                "no session named",
                json!({}),
            ));
        };
        Some(match op {
            OP_RESPOND => {
                let accept = body.get("accept").and_then(Value::as_bool) == Some(true);
                view(self.reverify_respond(&peer, &session, accept))
            }
            OP_DECIDE => {
                let matched = body.get("matched").and_then(Value::as_bool) == Some(true);
                let words: Vec<String> = body
                    .get("words")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|w| w.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let rotating = self.pending_rotation(&peer).is_some();
                let decided = self.reverify_decide(&peer, &session, matched, &words);
                self.cancel_flagged_tasks().await;
                self.sync_own_device().await;
                match decided {
                    Ok((v, verified)) => {
                        let mut out = json!({"ok": true, "view": v});
                        if verified {
                            // A rotated key waiting for this re-check: its
                            // grant is re-issued now (the tick retries a
                            // failure).
                            match self.finish_decided_rotation(&peer, rotating).await {
                                Ok(Some(g)) => out["grant"] = g.to_value(),
                                Ok(None) => {}
                                Err(e) => {
                                    batonly_core::elog!(
                                        "batonly-connector: re-issuing the grant of {peer}: {}; will retry",
                                        batonly_core::log::untrusted(&e.to_string())
                                    );
                                    out["grant_error"] = json!(e.to_string());
                                }
                            }
                        }
                        out
                    }
                    Err(e) => command_refusal_of(&e),
                }
            }
            _ => view(self.reverify_cancel(&peer, &session)),
        })
    }
}

/// Read meta rows under `prefix` from the connector's wire store,
/// read-only (works whether or not the connector runs).
pub(super) fn read_meta_prefixed(
    data_dir: &Path,
    prefix: &str,
) -> Result<Vec<(String, String)>, DaemonError> {
    let path = connector_dir(data_dir).join("wire.sqlite");
    if !path.exists() {
        return Ok(Vec::new());
    }
    // Tried again for a moment when the first read can't open the `-wal`
    // or `-shm` file beside a running connector (#1337).
    let read = |conn: &rusqlite::Connection| -> Result<Vec<(String, String)>, rusqlite::Error> {
        let has_meta: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
            [],
            |r| r.get(0),
        )?;
        if !has_meta {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare("SELECT key, value FROM meta WHERE key >= ?1 AND key < ?2")?;
        let end = format!("{prefix}\u{10FFFF}");
        stmt.query_map([prefix, end.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    };
    crate::sqlite_open::read_only(&path, &crate::sqlite_open::DEFAULT, read)
        .map_err(|e| DaemonError::Setup(format!("reading {}: {e}", path.display())))
}

/// The re-verification views of the connector on `data_dir`, by peer.
///
/// # Errors
///
/// The wire store cannot be read.
pub fn views(data_dir: &Path) -> Result<Vec<ReverifyView>, DaemonError> {
    Ok(read_meta_prefixed(data_dir, VIEW)?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_str(&v).ok())
        .collect())
}

/// The view of `peer`'s re-verification on `data_dir`, if any.
///
/// # Errors
///
/// The wire store cannot be read.
pub fn view(data_dir: &Path, peer: &DeviceId) -> Result<Option<ReverifyView>, DaemonError> {
    Ok(views(data_dir)?.into_iter().find(|v| &v.peer == peer))
}

/// `reverify.view`'s `check` (C49, part 4a): where the six-word check with
/// a device stands, as codes for the app to build its own words from.
/// `stage` is `waiting_for_peer`, `prompt`, `waiting_for_reveal`,
/// `compare` (with the six `words`) or `done` (with `outcome`, `by_peer`
/// and `flagged`); a running check has `expires_at` when the engine gave
/// one. `words_shown` says the words were shown in it, and `peer_warned`
/// that the other side reported its check failed. No English: the log's
/// `message` and the pinned name stay out.
#[must_use]
pub(crate) fn check_value(v: &ReverifyView) -> Value {
    let mut m = Map::new();
    m.insert("session".into(), json!(v.session));
    m.insert("side".into(), json!(v.side));
    match &v.stage {
        Stage::WaitingForPeer => {
            m.insert("stage".into(), json!("waiting_for_peer"));
        }
        Stage::Prompt => {
            m.insert("stage".into(), json!("prompt"));
        }
        Stage::WaitingForReveal => {
            m.insert("stage".into(), json!("waiting_for_reveal"));
        }
        Stage::Compare { words, .. } => {
            m.insert("stage".into(), json!("compare"));
            m.insert("words".into(), json!(words));
        }
        Stage::Done {
            outcome,
            by_peer,
            flagged,
            ..
        } => {
            m.insert("stage".into(), json!("done"));
            m.insert("outcome".into(), json!(outcome));
            m.insert("by_peer".into(), json!(by_peer));
            m.insert("flagged".into(), json!(flagged));
        }
    }
    if v.running()
        && let Some(t) = v.expires_at
    {
        m.insert("expires_at".into(), json!(t));
    }
    m.insert("words_shown".into(), json!(v.words_shown));
    m.insert("peer_warned".into(), json!(v.peer_warning.is_some()));
    m.insert("at".into(), json!(v.at));
    Value::Object(m)
}

/// The devices whose rotated key waits for B's re-verification
/// (`batonly pair confirm`).
///
/// # Errors
///
/// The wire store cannot be read.
pub fn pending_rotations(data_dir: &Path) -> Result<Vec<DeviceId>, DaemonError> {
    Ok(read_meta_prefixed(data_dir, super::peers::ROTATION)?
        .into_iter()
        .filter_map(|(k, _)| k[super::peers::ROTATION.len()..].parse().ok())
        .collect())
}
