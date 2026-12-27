//! Re-verifying a pair from A's side
//! ([pairing.md § Re-verifying an existing pair](../../../../docs/protocol/pairing.md#re-verifying-an-existing-pair)).
//!
//! The protocol is [`batonly_core::pairing::reverify`]; this module runs it
//! over A's ordinary messaging with the peer: its `pair.verify.*` payloads
//! go through the outbox (so `seq` and the seen set stay A's), the relay
//! accepting a nonce or reveal push is what [`Requester::flush`] reports
//! back, and the record changes go to the peer file.
//!
//! - **Starting** ([`Requester::reverify_start`]): from the pair's
//!   settings, or `batonly pair verify <peer>`; also how a device whose key
//!   rotated is re-checked ([`Requester::confirm_peer`]).
//! - **Answering** ([`Requester::reverify_respond`]): a request from the
//!   peer is shown as a prompt and nothing is sent until A's user accepts
//!   it; at most 3 are presented per peer a day, counted in
//!   `<data dir>/reverify.json` so a restart does not reset the count.
//! - **Deciding** ([`Requester::reverify_decide`]): *Match* sets the record
//!   verified (version 2, now, the words); *Doesn't match* flags it. This
//!   is the only way a record becomes verified, a re-check of a rotated
//!   key is done, or a session ends as `match`: the peer's own `match` is
//!   a report once this device shows its words, and before that it ends
//!   the session as `out_of_order` with nothing changed.
//! - A failed or incomplete check on this device (as responder) flags the
//!   pair too. While this device's nonce is out, a marker in the store
//!   (`requester/reverify_nonce/<peer>`) holds the session: if the process
//!   ends before the session does, the next open ends it as incomplete and
//!   flags the pair (each such pair, whatever fails for another; one whose
//!   flag can't be saved counts as flagged while the process runs, and the
//!   next open tries again). Nonces themselves are never stored.
//!
//! A flagged pair keeps working for what is already running, but nothing
//! new is sent to it ([`Requester::refuse_unverified`]) and its agents are
//! shown as unverified until a re-verification matches.

use std::collections::{HashMap, HashSet};

use batonly_core::crypto::KeyId;
use batonly_core::envelope::new_envelope_id;
use batonly_core::pairing::reverify::{
    Notice, Outbound, PresentedLog, RecordChange, Reverifier, ReverifyError, Side, Step,
    VerifyOutcome, VerifyResult,
};
use batonly_core::pairing::{PeerRecord, kind};
use batonly_core::types::{DeviceId, Uuid7};
use serde_json::{Map, Value};

use super::{Out, Requester, RequesterError, Result, invalid, now};
use crate::model::{ReverifySide, ReverifyStage, ReverifyView};

/// Meta key prefix: this device sent its nonce in the peer's session
/// (value: the session ID, a space, and the nonce's envelope ID).
const NONCE_OUT: &str = "requester/reverify_nonce/";

/// Meta key prefix: a pair whose interrupted re-verification could not be
/// recorded in its peer file when the process started
/// ([`Requester::recover_reverify`]). While the row is there the pair
/// counts as flagged, in what is enforced and in what is shown, whatever
/// its file says. It goes once the pair's file is written again (flagged or
/// verified), or the pair is forgotten.
pub(super) const UNRECORDED: &str = "requester/reverify_unrecorded/";

/// The wait before the markers are read again after a failed read at the
/// start: the first, and the longest (each is twice the last).
const MARKERS_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(1);
const MARKERS_RETRY_MAX: std::time::Duration = std::time::Duration::from_mins(1);

/// The data directories whose requester, in this process, could not read
/// its markers when it opened, each with the pairs whose re-verification
/// matched in this process since. The requester itself goes by its own
/// state ([`ReverifyState::markers_unread`]); this copy is for what is
/// shown by code that has only the directory and a store connection (the
/// device list, the standing behind the actions on tasks), so that it
/// matches what the requester refuses. Process-wide, like the flag: a
/// requester that opens on the directory and reads its markers clears it.
static MARKERS_UNREAD: std::sync::LazyLock<
    std::sync::Mutex<HashMap<std::path::PathBuf, HashSet<String>>>,
> = std::sync::LazyLock::new(Default::default);

fn markers_unread() -> std::sync::MutexGuard<'static, HashMap<std::path::PathBuf, HashSet<String>>>
{
    MARKERS_UNREAD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The keys of data directory `dir` in [`MARKERS_UNREAD`]: its canonical
/// path, if that can be worked out now, and the path as given. A requester
/// works them out once, when it opens ([`ReverifyState::for_dir`]), and
/// keeps its entry under each; a lookup tries each of its own. So the two
/// meet on at least the path as given, even where working out the
/// canonical one fails on one side and not the other, or spells it another
/// way. Never called with the registry locked (it reads the file system).
fn dir_keys(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut keys = vec![dir.to_path_buf()];
    if let Ok(canonical) = std::fs::canonicalize(dir)
        && canonical != dir
    {
        keys.push(canonical);
    }
    keys
}

/// The pairs that count as flagged whatever their files say, as
/// [`Requester::reverify_unrecorded`] decides it, for code that has only
/// the data directory and a store connection.
pub(super) struct FlaggedApart {
    /// Marked in the store ([`UNRECORDED`]).
    unrecorded: HashSet<String>,
    /// The markers could not be read in this process: every pair but
    /// these, re-verified since.
    unread: Option<HashSet<String>>,
}

impl FlaggedApart {
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn load(dir: &std::path::Path, store: &crate::store::Store) -> Result<Self> {
        // The keys first: nothing of the file system under the lock.
        let keys = dir_keys(dir);
        let unread = {
            let registry = markers_unread();
            keys.iter().find_map(|k| registry.get(k).cloned())
        };
        Ok(Self {
            unrecorded: unrecorded_in(store)?,
            unread,
        })
    }

    /// Whether device `id` counts as flagged.
    pub(super) fn has(&self, id: &str) -> bool {
        self.unrecorded.contains(id) || self.unread.as_ref().is_some_and(|v| !v.contains(id))
    }
}

/// The devices (IDs) marked in `store` as flagged for a re-verification
/// that could not be recorded ([`UNRECORDED`]).
///
/// # Errors
///
/// The store fails.
pub(super) fn unrecorded_in(store: &crate::store::Store) -> Result<HashSet<String>> {
    Ok(store
        .meta_prefixed(UNRECORDED)?
        .into_iter()
        .map(|(k, _)| k[UNRECORDED.len()..].to_owned())
        .collect())
}

/// A push whose acceptance by the relay moves a session on.
#[derive(Debug, Clone)]
pub(super) struct WatchedPush {
    peer: DeviceId,
    session: Uuid7,
    reveal: bool,
}

/// A's re-verification state: one engine per peer, the pushes it waits
/// on, and what the UI shows.
#[derive(Debug, Default)]
pub(super) struct ReverifyState {
    engines: HashMap<DeviceId, Reverifier>,
    pushes: HashMap<String, WatchedPush>,
    /// This device's `pair.verify.request` envelopes, by envelope ID: an
    /// `envelope.unknown_type` must refer to one of them.
    requests: HashMap<String, (DeviceId, Uuid7)>,
    views: HashMap<DeviceId, ReverifyView>,
    /// The finished view of each peer's most recent session, once it was
    /// dismissed: a report of a failed check that the peer sends after
    /// that brings it back, so the warning is shown even though the dialog
    /// is gone. Forgotten as soon as a newer session with the peer starts:
    /// an older outcome never comes back over a newer one.
    gone: HashMap<DeviceId, ReverifyView>,
    presented: Option<PresentedLog>,
    /// Pairs whose interrupted re-verification could not be recorded when
    /// this process started ([`Requester::recover_reverify`]): flagged
    /// here, whatever their files say, until their file is written again.
    /// Also kept in the store ([`UNRECORDED`]), for what is shown; this
    /// set holds even if that row could not be written.
    unrecorded: HashSet<DeviceId>,
    /// The markers of sessions cut short could not be read when this
    /// process started, so which pairs had one isn't known: every pair,
    /// one loaded later too, counts as flagged until a re-verification
    /// with it matches in this process ([`Self::verified_here`]) or the
    /// markers are read after all ([`Requester::retry_unread_markers`]: a
    /// store that failed for a moment does not flag every pair for the
    /// life of the process). In memory only: nothing was found out about
    /// any one pair.
    markers_unread: bool,
    /// While [`Self::markers_unread`]: when the markers are read again
    /// (`None`: at the next tick), and the wait after the last failed read
    /// ([`Requester::retry_unread_markers`]).
    markers_retry_at: Option<std::time::Instant>,
    markers_retry_wait: std::time::Duration,
    /// The pairs whose marker in the store this process wrote (its nonce
    /// is out): any other marker is of a session cut short before the
    /// start.
    markers_own: HashSet<DeviceId>,
    /// Pairs whose re-verification matched in this process.
    verified_here: HashSet<DeviceId>,
    /// This requester's keys in [`MARKERS_UNREAD`] ([`dir_keys`]), worked
    /// out once, when it opened.
    registry_keys: Vec<std::path::PathBuf>,
    /// Bumped on every change, for the app to notice.
    pub(super) revision: u64,
}

/// What to tell the user for an outcome: Dee's words (15 Dec 2026, C79),
/// the terminal's (the app builds its own from the codes). `flagged`: this
/// end flagged the pair (a failed or cut-off check as the asked side).
fn outcome_message(outcome: &VerifyOutcome, by_peer: bool, flagged: bool, name: &str) -> String {
    match (outcome, by_peer) {
        (VerifyOutcome::Match, false) => {
            format!("{name} is checked. You said the six words were the same.")
        }
        (VerifyOutcome::Mismatch, false) => format!(
            "{name} is no longer checked. You said the six words were different. Check again when you are both there, or remove {name} and join again."
        ),
        (VerifyOutcome::BadCommitment, false) if flagged => format!(
            "The check failed. {name} is no longer checked, and nothing new is sent to it until a check passes."
        ),
        (VerifyOutcome::BadCommitment, false) => {
            "The check failed. Nothing was confirmed.".to_owned()
        }
        (VerifyOutcome::Incomplete, false) if flagged => format!(
            "The check was cut off before it finished. {name} is no longer checked, and nothing new is sent to it until a check passes. Try again when both devices are on."
        ),
        (VerifyOutcome::Incomplete, false) => {
            "The check was cut off before it finished. Nothing was confirmed.".to_owned()
        }
        // The other side's report never changes this device's record.
        (
            VerifyOutcome::Mismatch | VerifyOutcome::BadCommitment | VerifyOutcome::Incomplete,
            true,
        ) => format!(
            "{name}'s side said the six words were different, or its check failed. Nothing was confirmed."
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
        (VerifyOutcome::OutOfOrder, _) => format!(
            "{name}'s device answered before the six words were shown here, so nothing was compared. Nothing was changed. Try again when you are both there."
        ),
        _ => format!("The check with {name} was cancelled. Nothing was changed."),
    }
}

/// The other side's failed check, reported after this user's own *Match*
/// in the same check (Dee, 15 Dec 2026): the match stands here.
fn report_after_match(name: &str) -> String {
    format!(
        "You confirmed the six words on this computer. {name}'s side said they were different, or its check failed. To be sure, do the check again with {name}."
    )
}

/// The view's `outcome` code. A result this build doesn't know is the
/// peer's own text: it is shown as `other`, never passed on, so nothing a
/// peer sends can stand in for one of this app's codes.
fn outcome_code(outcome: &VerifyOutcome) -> String {
    match outcome {
        VerifyOutcome::Other(_) => "other".into(),
        known => known.as_str().to_owned(),
    }
}

/// Why a cancel or a dismiss of one session did nothing
/// ([`Requester::reverify_cancel_session`],
/// [`Requester::reverify_dismiss_session`]).
#[derive(Debug, thiserror::Error)]
pub enum ReverifyRefused {
    /// The session named is not the device's current one: another has
    /// taken its place, or there is none.
    #[error("that re-verification is no longer the one with this device")]
    SessionMismatch,
    /// Cancel: the session named has already ended (dismiss it instead).
    #[error("that re-verification has already ended")]
    NotRunning,
    /// Dismiss: the session named is still running (cancel it instead).
    #[error("that re-verification is still running")]
    Running,
    /// The cancel itself failed.
    #[error(transparent)]
    Failed(#[from] RequesterError),
}

impl ReverifyRefused {
    /// The code the app's commands refuse with; `None` for a failure.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::SessionMismatch => Some("reverify_session_mismatch"),
            Self::NotRunning => Some("reverify_not_running"),
            Self::Running => Some("reverify_running"),
            Self::Failed(_) => None,
        }
    }
}

impl ReverifyState {
    /// The state of a requester that opens on data directory `dir`.
    pub(super) fn for_dir(dir: &std::path::Path) -> Self {
        Self {
            registry_keys: dir_keys(dir),
            ..Self::default()
        }
    }

    fn bump(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    /// Put a new session's `view` on the list. From here on it is the
    /// peer's most recent session: nothing older comes back.
    fn show(&mut self, peer: &DeviceId, view: ReverifyView) {
        self.gone.remove(peer);
        self.views.insert(peer.clone(), view);
    }

    /// Take the peer's view off the list (the user dismissed it), keeping
    /// a finished one aside for a late report from the peer.
    fn take_off(&mut self, peer: &DeviceId) {
        if let Some(old) = self.views.remove(peer)
            && matches!(old.stage, ReverifyStage::Done { .. })
        {
            self.gone.insert(peer.clone(), old);
        }
    }

    /// Whether `session` with `peer` ended here as this user's *Match*
    /// (on the list or set aside).
    fn matched_here(&self, peer: &DeviceId, session: &str) -> bool {
        self.views
            .get(peer)
            .or_else(|| self.gone.get(peer))
            .is_some_and(|v| {
                v.session == session
                    && matches!(&v.stage, ReverifyStage::Done { outcome, by_peer: false, .. } if outcome == "match")
            })
    }

    /// The peer reported that its check in `session` failed: put the
    /// warning on that session's view. If that view was dismissed it
    /// comes back with the warning, but only while it is still the last
    /// word on the pair: `session` is the peer's most recent session, and
    /// what the view says still agrees with the record (`verified`: the
    /// pair's `safety_code_verified` now). Returns whether the warning has
    /// a view to be shown on; otherwise the caller logs it.
    fn warn(&mut self, peer: &DeviceId, session: &str, warning: String, verified: bool) -> bool {
        if let Some(v) = self.views.get_mut(peer) {
            // The session on the list, or a newer one: the older
            // session's report is not put on the newer one's view.
            if v.session != session {
                return false;
            }
            v.peer_warning = Some(warning);
            return true;
        }
        if self.gone.get(peer).is_none_or(|v| v.session != session) {
            return false;
        }
        let Some(mut back) = self.gone.remove(peer) else {
            return false;
        };
        if back.peer_warning.is_some() {
            // Shown with the warning before it left: not again.
            self.gone.insert(peer.clone(), back);
            return true;
        }
        if !agrees(&back, verified) {
            return false;
        }
        back.peer_warning = Some(warning);
        self.views.insert(peer.clone(), back);
        true
    }
}

/// Whether a finished view still says what the record says: one that
/// ended as this user's match needs a verified pair, one that flagged the
/// pair an unverified one.
fn agrees(view: &ReverifyView, verified: bool) -> bool {
    match &view.stage {
        ReverifyStage::Done {
            outcome, flagged, ..
        } => {
            if verified {
                !*flagged
            } else {
                outcome != "match"
            }
        }
        _ => false,
    }
}

/// The store key of `peer`'s "flagged apart from its file" mark.
pub(super) fn unrecorded_key(peer: &DeviceId) -> String {
    format!("{UNRECORDED}{peer}")
}

impl Requester {
    /// Whether `peer` counts as flagged because its interrupted
    /// re-verification could not be recorded in its file: noted in this
    /// process, or marked in the store. A mark that can't be read counts
    /// as set.
    #[must_use]
    pub fn reverify_unrecorded(&self, peer: &DeviceId) -> bool {
        self.reverify_flagged_here(peer)
            || self
                .store
                .meta(&unrecorded_key(peer))
                .map_or(true, |row| row.is_some())
    }

    /// The part of [`Self::reverify_unrecorded`] this process holds in
    /// memory (no store read): the markers could not be read at startup
    /// and the pair was not verified here since, or its flag could not be
    /// written down.
    pub(super) fn reverify_flagged_here(&self, peer: &DeviceId) -> bool {
        (self.reverify.markers_unread && !self.reverify.verified_here.contains(peer))
            || self.reverify.unrecorded.contains(peer)
    }

    /// [`Self::reverify_unrecorded`] where a store that can't be read is
    /// told apart: `None` then (not "flagged": nothing is known).
    #[cfg(test)]
    pub(super) fn reverify_unrecorded_read(&self, peer: &DeviceId) -> Option<bool> {
        if self.reverify_flagged_here(peer) {
            return Some(true);
        }
        self.store
            .meta(&unrecorded_key(peer))
            .ok()
            .map(|row| row.is_some())
    }

    /// For tests (feature `test-support`): `peer` counts as flagged in
    /// this process only (no file, no store row): a fact only the worker
    /// holds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn flag_unrecorded_in_memory_only(&mut self, peer: &DeviceId) {
        self.reverify.unrecorded.insert(peer.clone());
    }

    /// `peer`'s file says what holds again (it was written, or the pair is
    /// forgotten): it no longer counts as flagged apart from its file.
    pub(super) fn reverify_recorded(&mut self, peer: &DeviceId) -> Result<()> {
        self.reverify.unrecorded.remove(peer);
        self.store.delete_meta(&format!("{UNRECORDED}{peer}"))?;
        Ok(())
    }

    /// Re-verification views, one per device with a running or last
    /// session, for the pair settings and prompts.
    #[must_use]
    pub fn reverify_views(&self) -> Vec<ReverifyView> {
        let mut v: Vec<ReverifyView> = self.reverify.views.values().cloned().collect();
        v.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        v
    }

    /// Changes with every re-verification update, so a caller can tell
    /// whether to publish [`Self::reverify_views`] again.
    #[must_use]
    pub fn reverify_revision(&self) -> u64 {
        self.reverify.revision
    }

    /// The view for one device, if any.
    #[must_use]
    pub fn reverify_view(&self, peer: &DeviceId) -> Option<ReverifyView> {
        self.reverify.views.get(peer).cloned()
    }

    /// `peer` is forgotten: its re-verification state goes (session,
    /// views, requests). The mark of a nonce sent is the caller's
    /// (`recover_reverify` reads it at the start).
    pub(super) fn forget_reverify(&mut self, peer: &DeviceId) {
        self.reverify.engines.remove(peer);
        self.reverify.views.remove(peer);
        self.reverify.gone.remove(peer);
        self.reverify.requests.retain(|_, (p, _)| p != peer);
        self.reverify.bump();
    }

    /// This device's user starts re-verifying `peer`: the request is queued
    /// (it goes out with the next flush).
    ///
    /// # Errors
    ///
    /// `peer` is not paired, or its pinned encryption key can't be used
    /// (nothing is started or shown for it); a session with it is running
    /// (answer its prompt instead); the store fails.
    pub fn reverify_start(&mut self, peer: &DeviceId) -> Result<ReverifyView> {
        // The request could not be sealed to it: refused before a session
        // is started or a view shown.
        self.reverify_key_usable(peer)?;
        let session = new_envelope_id(now()).map_err(|e| RequesterError::Seal(e.to_string()))?;
        let engine = self.engine(peer)?;
        let step = engine.start(session.clone(), now()).map_err(|e| match e {
            ReverifyError::Busy => invalid(
                "a re-verification with this device is already running; answer or cancel it first",
            ),
            other => invalid(other.to_string()),
        })?;
        let name = self.peer_name(peer);
        self.reverify.show(
            peer,
            ReverifyView {
                device_id: peer.as_str().to_owned(),
                name,
                session: session.as_str().to_owned(),
                side: ReverifySide::Initiator,
                stage: ReverifyStage::WaitingForPeer,
                peer_warning: None,
                expires_at: None,
            },
        );
        // A key whose allowlist entry this device's own key change held
        // back (#958) must reach the new ID for the re-check: allowed
        // there now (once the new ID is current).
        self.held_allow_released(Some(peer))?;
        self.apply_reverify_step(peer, step)?;
        self.reverify_view(peer)
            .ok_or_else(|| invalid("re-verification ended at once"))
    }

    /// This device's user answers the peer's pending request `session`
    /// (the one the user was shown): `accept` (the other user is with them)
    /// sends this device's nonce; otherwise it is declined. This is the
    /// only way a nonce is ever sent: a headless device never answers on
    /// its own, and a request that replaced the one shown needs its own
    /// answer.
    ///
    /// # Errors
    ///
    /// No request `session` from `peer` is waiting; `peer`'s pinned
    /// encryption key can't be used (nothing is answered, and no nonce is
    /// noted as out); the store fails.
    pub fn reverify_respond(
        &mut self,
        peer: &DeviceId,
        session: &str,
        accept: bool,
    ) -> Result<ReverifyView> {
        // No answer could be sealed to it: refused before the session
        // moves on and before the nonce marker is written (a marker left
        // behind would flag the pair at the next start).
        self.reverify_key_usable(peer)?;
        let engine = self.engine(peer)?;
        let session = engine
            .pending_prompt()
            .filter(|s| s.as_str() == session)
            .cloned()
            .ok_or_else(|| {
                invalid(format!(
                    "that re-verification request from {peer} is no longer waiting"
                ))
            })?;
        let step = if accept {
            engine.accept_prompt(&session, now())
        } else {
            engine.decline_prompt(&session)
        }
        .map_err(|e| invalid(e.to_string()))?;
        // Accepted only if the nonce goes out: an accept after the
        // prompt's deadline ends the session instead (the step says so).
        let accepted = step.send.iter().any(|o| matches!(o, Outbound::Nonce(_)));
        if accepted {
            self.set_stage(peer, ReverifyStage::WaitingForReveal);
        }
        // A's user takes part now: a key held back from this device's new
        // ID is allowed there, so the reveal can reach it (#958).
        if accepted {
            self.held_allow_released(Some(peer))?;
        }
        self.apply_reverify_step(peer, step)?;
        self.reverify_view(peer)
            .ok_or_else(|| invalid("re-verification ended"))
    }

    /// This device's user tapped *Match* (`matched`) or *Doesn't match* on
    /// the words shown for `peer` in `session`.
    ///
    /// # Errors
    ///
    /// No words of `session` are on screen for `peer`; the store or data
    /// directory fails.
    pub fn reverify_decide(
        &mut self,
        peer: &DeviceId,
        session: &str,
        matched: bool,
    ) -> Result<ReverifyView> {
        let session = self
            .reverify
            .views
            .get(peer)
            .filter(|v| v.session == session && matches!(v.stage, ReverifyStage::Compare { .. }))
            .and_then(|v| v.session.parse::<Uuid7>().ok())
            .ok_or_else(|| invalid(format!("no safety words are shown for {peer}")))?;
        let engine = self.engine(peer)?;
        let step = engine
            .decide(&session, matched, now())
            .map_err(|e| invalid(e.to_string()))?;
        if !matched && step.record == RecordChange::Unverified {
            // *Doesn't match* also clears the pair's own-device mark
            // (pairing.md § Own devices), before the flag is written: a
            // match later never brings it back. Not an answer that came
            // past the deadline: that changes nothing in the record.
            self.clear_mark_no_match(peer);
        }
        self.apply_reverify_step(peer, step)?;
        self.reverify_view(peer)
            .ok_or_else(|| invalid("re-verification ended"))
    }

    /// This device's user cancels the running session with `peer`.
    ///
    /// # Errors
    ///
    /// None is running; the store fails.
    pub fn reverify_cancel(&mut self, peer: &DeviceId) -> Result<()> {
        let engine = self.engine(peer)?;
        let session = engine
            .outgoing_session()
            .or(engine.incoming_session())
            .cloned()
            .ok_or_else(|| invalid(format!("no re-verification with {peer} is running")))?;
        let step = engine
            .cancel(&session)
            .map_err(|e| invalid(e.to_string()))?;
        self.apply_reverify_step(peer, step)
    }

    /// This device's user cancels `session` with `peer`: the one they
    /// were shown. The session is looked up and cancelled in one step, on
    /// the one thread that changes re-verifications, so a session that
    /// took its place in the meantime is never the one cancelled.
    ///
    /// # Errors
    ///
    /// [`ReverifyRefused::SessionMismatch`] when `session` is not the
    /// current one with `peer`, [`ReverifyRefused::NotRunning`] when it
    /// has ended already; nothing is changed then. The store fails.
    pub fn reverify_cancel_session(
        &mut self,
        peer: &DeviceId,
        session: &str,
    ) -> std::result::Result<(), ReverifyRefused> {
        let running = self.reverify.engines.get(peer).and_then(|e| {
            [e.outgoing_session(), e.incoming_session()]
                .into_iter()
                .flatten()
                .find(|s| s.as_str() == session)
                .cloned()
        });
        let Some(running) = running else {
            return Err(self.not_running(peer, session));
        };
        let step = self
            .reverify
            .engines
            .get_mut(peer)
            .ok_or(ReverifyRefused::SessionMismatch)?
            .cancel(&running)
            .map_err(|_| ReverifyRefused::SessionMismatch)?;
        Ok(self.apply_reverify_step(peer, step)?)
    }

    /// Why `session` with `peer` can't be cancelled: it ended, or it is
    /// not the current one.
    fn not_running(&self, peer: &DeviceId, session: &str) -> ReverifyRefused {
        match self.reverify.views.get(peer) {
            Some(v) if v.session == session && matches!(v.stage, ReverifyStage::Done { .. }) => {
                ReverifyRefused::NotRunning
            }
            _ => ReverifyRefused::SessionMismatch,
        }
    }

    /// Forget the finished `session` with `peer` (the UI dismissed it):
    /// only that one, and only once it has ended.
    ///
    /// # Errors
    ///
    /// [`ReverifyRefused::SessionMismatch`] when `session` is not the
    /// current one with `peer`, [`ReverifyRefused::Running`] when it has
    /// not ended; nothing is changed then.
    pub fn reverify_dismiss_session(
        &mut self,
        peer: &DeviceId,
        session: &str,
    ) -> std::result::Result<(), ReverifyRefused> {
        match self.reverify.views.get(peer) {
            Some(v) if v.session == session => {
                if !matches!(v.stage, ReverifyStage::Done { .. }) {
                    return Err(ReverifyRefused::Running);
                }
            }
            _ => return Err(ReverifyRefused::SessionMismatch),
        }
        // Kept aside: a failed check the peer reports after this is still
        // shown ([`ReverifyState::warn`]).
        self.reverify.take_off(peer);
        self.reverify.bump();
        Ok(())
    }

    /// How long until the next re-verification deadline (zero when one is
    /// due), for a host that waits: it calls [`Self::reverify_tick`] then.
    /// `None` when no session runs.
    #[must_use]
    pub fn reverify_due_in(&self) -> Option<std::time::Duration> {
        let next = self
            .reverify
            .engines
            .values()
            .filter_map(Reverifier::next_deadline)
            .min()?;
        let ms = next.unix_millis().saturating_sub(now().unix_millis());
        Some(std::time::Duration::from_millis(
            u64::try_from(ms).unwrap_or(0),
        ))
    }

    /// Run the re-verification clocks: prompts and sessions nobody
    /// answered for 15 minutes, reveals overdue by 2 minutes.
    ///
    /// # Errors
    ///
    /// The store or data directory fails.
    pub fn reverify_tick(&mut self) -> Result<()> {
        self.retry_unread_markers();
        let now = now();
        let peers: Vec<DeviceId> = self.reverify.engines.keys().cloned().collect();
        for peer in peers {
            let step = match self.reverify.engines.get_mut(&peer) {
                Some(e) if e.next_deadline().is_some_and(|d| d <= now) => e.tick(now),
                _ => continue,
            };
            self.apply_reverify_step(&peer, step)?;
        }
        Ok(())
    }

    /// End sessions whose nonce went out before this process started: the
    /// session is gone with the old process, so the check is incomplete
    /// and the pair is flagged (and the peer told, best effort).
    ///
    /// Every such pair is gone through, whatever fails for another. One
    /// that can't be recorded (its file can't be written, the store fails)
    /// counts as flagged all the same, so nothing is sent to it and it
    /// gets no key ([`Requester::refuse_unverified`]), and it is shown as
    /// unverified ([`Requester::reverify_unrecorded`]); its marker stays,
    /// and the next start tries again.
    ///
    /// When the markers themselves can't be read, which pairs had a session
    /// cut short isn't known: every pair then counts as flagged while this
    /// process runs, one paired or loaded later too, each until a
    /// re-verification with it matches in this process. That is kept in
    /// memory only (no mark in the store: nothing is known about any one
    /// pair, and the next start reads the markers again), process-wide, so
    /// that the device list and the standing behind task actions show it
    /// too ([`FlaggedApart`]).
    ///
    /// The markers are read again from the tick
    /// ([`Self::retry_unread_markers`]); once they are read, only the
    /// pairs they name stay flagged.
    ///
    /// # Errors
    ///
    /// The markers can't be read.
    pub(super) fn recover_reverify(&mut self) -> Result<()> {
        let markers = match self.store.meta_prefixed(NONCE_OUT) {
            Ok(m) => m,
            Err(e) => {
                let first = !std::mem::replace(&mut self.reverify.markers_unread, true);
                // Read again later, each wait twice the last, up to
                // [`MARKERS_RETRY_MAX`].
                let wait = (self.reverify.markers_retry_wait * 2)
                    .clamp(MARKERS_RETRY_FIRST, MARKERS_RETRY_MAX);
                self.reverify.markers_retry_wait = wait;
                self.reverify.markers_retry_at = Some(std::time::Instant::now() + wait);
                let mut registry = markers_unread();
                for key in &self.reverify.registry_keys {
                    // A read that fails again keeps the pairs verified
                    // here since the first.
                    registry.entry(key.clone()).or_default();
                }
                drop(registry);
                // A key still queued for any of them is not sent. Once, at
                // the first failed read: a read that fails again takes
                // nothing back from a pair re-verified since.
                if first {
                    self.reverify.bump();
                    let peers: Vec<DeviceId> = self.peers.keys().cloned().collect();
                    for peer in peers {
                        self.withhold_keys_logged(&peer);
                    }
                }
                return Err(e.into());
            }
        };
        // Read: what this requester, or an earlier one on this directory,
        // could not in this process no longer holds. Which pairs had a
        // session cut short is known now: they are flagged below, one by
        // one, and no other.
        let retried = std::mem::take(&mut self.reverify.markers_unread);
        self.reverify.markers_retry_at = None;
        self.reverify.markers_retry_wait = std::time::Duration::ZERO;
        {
            let mut registry = markers_unread();
            for key in &self.reverify.registry_keys {
                registry.remove(key);
            }
        }
        if retried {
            self.reverify.bump();
        }
        for (key, value) in markers {
            let Ok(peer) = key[NONCE_OUT.len()..].parse::<DeviceId>() else {
                if let Err(e) = self.store.delete_meta(&key) {
                    batonly_core::elog!("batonly: dropping a re-verification marker: {e}");
                }
                continue;
            };
            // A marker this process wrote, for a session it still runs (a
            // read made again after the start): not one cut short. One it
            // did not write was flagged when this process first touched it
            // (`apply_reverify_step`).
            let session = value.split_once(' ').map_or(value.as_str(), |(s, _)| s);
            let live =
                self.reverify.markers_own.contains(&peer)
                    && self.reverify.engines.get(&peer).is_some_and(|e| {
                        e.nonce_outstanding().is_some_and(|s| s.as_str() == session)
                    });
            if live {
                continue;
            }
            if let Err(e) = self.recover_reverify_of(&peer, &key, &value) {
                batonly_core::elog!(
                    "batonly: ending an interrupted re-verification with {peer}: {e}; nothing is sent to it until a re-verification matches"
                );
                self.count_as_flagged(&peer);
            }
            // Flagged either way: a key still queued for it is not sent.
            self.withhold_keys_logged(&peer);
        }
        Ok(())
    }

    /// Reads the markers again when the read at the start failed, no
    /// oftener than the wait that doubles from [`MARKERS_RETRY_FIRST`] to
    /// [`MARKERS_RETRY_MAX`]. Until a read succeeds every pair stays
    /// flagged; a key held back meanwhile stays held back (it is provided
    /// again the usual way).
    pub(super) fn retry_unread_markers(&mut self) {
        if !self.reverify.markers_unread
            || self
                .reverify
                .markers_retry_at
                .is_some_and(|at| std::time::Instant::now() < at)
        {
            return;
        }
        match self.recover_reverify() {
            Ok(()) => batonly_core::elog!(
                "batonly: the re-verification markers are read again; only the pairs they name stay flagged"
            ),
            Err(e) => {
                batonly_core::elog!("batonly: reading the re-verification markers again: {e}");
            }
        }
    }

    /// `peer` counts as flagged from now on, whatever its file says: in
    /// memory, and marked in the store for what is shown (the device list
    /// and the agents read the files).
    pub(super) fn count_as_flagged(&mut self, peer: &DeviceId) {
        self.reverify.unrecorded.insert(peer.clone());
        if let Some(rec) = self.peers.get_mut(peer) {
            rec.safety_code_verified = false;
            rec.joined_by_link = false;
        }
        // A mark for deliveries dropped is the stronger one (a first load
        // of the pin doesn't clear it): never replaced by this one.
        let key = format!("{UNRECORDED}{peer}");
        let dropped = self
            .store
            .meta(&key)
            .is_ok_and(|v| v.as_deref() == Some(super::pin_hold::DROPPED));
        if !dropped && let Err(e) = self.store.set_meta(&key, "1") {
            batonly_core::elog!("batonly: marking {peer} as unverified: {e}");
        }
        self.reverify.bump();
    }

    /// [`Self::withhold_queued_keys`] for a pair that was just flagged; a
    /// failure is logged, and doesn't undo the flag.
    pub(super) fn withhold_keys_logged(&self, peer: &DeviceId) {
        if let Err(e) = self.withhold_queued_keys(peer) {
            batonly_core::elog!("batonly: holding back a model key queued for {peer}: {e}");
        }
    }

    /// [`Self::recover_reverify`] for one pair, whose marker is `key`.
    fn recover_reverify_of(&mut self, peer: &DeviceId, key: &str, value: &str) -> Result<()> {
        // The flag is saved before the marker goes: a crash in between
        // finds the marker again and flags again (no harm).
        let saved = self.change_pin(peer, &RecordChange::Unverified)?;
        // The record as saved is what this process goes by from here on
        // (not a second read of the file, which could fail).
        match saved {
            Some(rec) => {
                if self.peers.contains_key(peer) {
                    self.peers.insert(peer.clone(), rec);
                }
                // Recorded: a mark left by an earlier start that could not
                // is done.
                self.reverify_recorded(peer)?;
            }
            // A peer here whose file is gone: nothing was recorded for it.
            None if self.peers.contains_key(peer) => {
                return Err(invalid(
                    "its peer file is gone, so the flag could not be saved",
                ));
            }
            // No pin at all: nothing was recorded either, and a mark stays
            // (or is left), so a pin put back later is still flagged.
            None => self.count_as_flagged(peer),
        }
        let (session, nonce_id) = value.split_once(' ').unwrap_or((value, ""));
        // A nonce still unsent goes: the session it belonged to is over.
        if !nonce_id.is_empty() {
            self.store.outbox_done(nonce_id)?;
        }
        let Ok(session) = session.parse::<Uuid7>() else {
            self.store.delete_meta(key)?;
            return Ok(());
        };
        if self.peers.contains_key(peer) {
            let body = VerifyResult {
                session: session.clone(),
                result: VerifyOutcome::Incomplete,
            }
            .to_body();
            let _ = self.queue(Out::new(peer, kind::VERIFY_RESULT, body));
        }
        self.store.delete_meta(key)?;
        let name = self.peer_name(peer);
        let label = name.clone().unwrap_or_else(|| "the other device".into());
        self.reverify.views.insert(
            peer.clone(),
            ReverifyView {
                device_id: peer.as_str().to_owned(),
                name,
                session: session.as_str().to_owned(),
                side: ReverifySide::Responder,
                stage: ReverifyStage::Done {
                    outcome: "incomplete".into(),
                    by_peer: false,
                    message: outcome_message(&VerifyOutcome::Incomplete, false, true, &label),
                    flagged: true,
                },
                peer_warning: None,
                expires_at: None,
            },
        );
        self.reverify.bump();
        Ok(())
    }

    /// Refuse when `peer`'s pinned encryption key can't be used: no
    /// re-verification message could be sealed to it.
    fn reverify_key_usable(&self, peer: &DeviceId) -> Result<()> {
        match self.peers.get(peer) {
            Some(rec) if rec.enc_key_invalid() => Err(super::peers::key_unusable(rec)),
            _ => Ok(()),
        }
    }

    /// A `pair.verify.*` payload from `peer`, committed already.
    pub(super) fn on_reverify(&mut self, peer: &DeviceId, kind_: &str, body: &Map<String, Value>) {
        // From a device whose pinned encryption key can't be used: ignored
        // before the session sees it. No prompt is shown or counted (the
        // answer could not be sealed, not even a decline), no session
        // starts, and the pair is not flagged.
        if self.reverify_key_usable(peer).is_err() {
            batonly_core::elog!(
                "batonly: ignored a re-verification message from {peer}: its pinned encryption key can't be used"
            );
            return;
        }
        // The count is read from disk each time it isn't cached. A damaged
        // one is set aside and the limit counts as reached for a day
        // (`DataDir::load_presented`); one that can't be read at all fails
        // closed: nothing is presented, and the file is never overwritten.
        let mut unreadable = false;
        let mut log = match self.reverify.presented.take() {
            Some(l) => l,
            None => match self.dir.load_presented(now()) {
                Ok(l) => l,
                Err(e) => {
                    batonly_core::elog!(
                        "batonly: re-verification limit unreadable ({e}); refusing requests"
                    );
                    unreadable = true;
                    let mut full = PresentedLog::default();
                    for _ in 0..batonly_core::pairing::reverify::LIMIT_PER_WINDOW {
                        full.record(peer, now());
                    }
                    full
                }
            },
        };
        let before = log.clone();
        let step = match self.engine(peer) {
            Ok(engine) => engine.handle(kind_, body, now(), &mut log),
            Err(e) => {
                batonly_core::elog!("batonly: re-verification from {peer}: {e}");
                return;
            }
        };
        let prompted = step
            .as_ref()
            .is_ok_and(|s| s.notices.iter().any(|n| matches!(n, Notice::Prompt { .. })));
        if prompted && log != before && !unreadable {
            // Counted on disk before it is shown.
            if let Err(e) = self.dir.save_presented(&log) {
                batonly_core::elog!("batonly: saving the re-verification limit: {e}; not shown");
                self.reverify.presented = Some(before);
                // Not shown, so not counted: declined instead (whatever
                // else the step sent, such as a tie-break withdrawal, goes
                // out too).
                let mut step = step.unwrap_or_default();
                step.notices.retain(|n| !matches!(n, Notice::Prompt { .. }));
                if let Some(engine) = self.reverify.engines.get_mut(peer)
                    && let Some(session) = engine.pending_prompt().cloned()
                    && let Ok(declined) = engine.decline_prompt(&session)
                {
                    step.send.extend(declined.send);
                }
                if let Err(e) = self.apply_reverify_step(peer, step) {
                    batonly_core::elog!("batonly: re-verification with {peer}: {e}");
                }
                return;
            }
        }
        if !unreadable {
            self.reverify.presented = Some(log);
        }
        match step {
            Ok(step) => {
                if let Err(e) = self.apply_reverify_step(peer, step) {
                    batonly_core::elog!("batonly: re-verification with {peer}: {e}");
                }
            }
            Err(e) => {
                batonly_core::elog!("batonly: ignored a re-verification message from {peer}: {e}");
            }
        }
    }

    /// The relay answered the push of outbox envelope `envelope_id`:
    /// accepted (`ok`), or refused for good.
    pub(super) fn reverify_pushed(&mut self, envelope_id: &str, ok: bool) {
        let Some(w) = self.reverify.pushes.remove(envelope_id) else {
            return;
        };
        let Some(engine) = self.reverify.engines.get_mut(&w.peer) else {
            return;
        };
        let step = if w.reveal {
            if ok {
                engine.reveal_pushed(&w.session, now()).unwrap_or_default()
            } else {
                engine.reveal_refused(&w.session)
            }
        } else {
            if ok {
                engine.nonce_pushed(&w.session, now());
            }
            Step::default()
        };
        if let Err(e) = self.apply_reverify_step(&w.peer, step) {
            batonly_core::elog!("batonly: re-verification with {}: {e}", w.peer);
        }
    }

    /// Watch outbox envelope `envelope_id` as a re-verification reveal to
    /// `peer` (for tests of the pass over the outbox).
    #[cfg(test)]
    pub(super) fn watch_as_reveal(&mut self, envelope_id: &str, peer: &DeviceId) {
        self.reverify.pushes.insert(
            envelope_id.to_owned(),
            WatchedPush {
                peer: peer.clone(),
                session: "019a7a3e-4000-7000-8000-0000000000aa".parse().unwrap(),
                reveal: true,
            },
        );
    }

    /// Whether outbox envelope `envelope_id` is a re-verification reveal
    /// (a refusal of it ends the session rather than waiting).
    pub(super) fn is_reverify_reveal(&self, envelope_id: &str) -> bool {
        self.reverify
            .pushes
            .get(envelope_id)
            .is_some_and(|w| w.reveal)
    }

    /// The peer answered `pair.verify.request` with
    /// `envelope.unknown_type`: it runs a release without re-verification.
    pub(super) fn reverify_unsupported(&mut self, peer: &DeviceId, refers_to: &str) {
        // Only an error about this device's own running request counts.
        let Some((to, session)) = self.reverify.requests.get(refers_to).cloned() else {
            return;
        };
        if &to != peer {
            return;
        }
        let Some(engine) = self.reverify.engines.get_mut(peer) else {
            return;
        };
        if engine.outgoing_session() != Some(&session) {
            return;
        }
        if let Ok(step) = engine.cancel(&session) {
            let _ = self.apply_reverify_step(
                peer,
                Step {
                    send: Vec::new(),
                    ..step
                },
            );
        }
        let name = self.peer_name(peer);
        let label = name.clone().unwrap_or_else(|| "The other device".into());
        if let Some(v) = self.reverify.views.get_mut(peer) {
            v.stage = ReverifyStage::Done {
                outcome: "unsupported".into(),
                by_peer: true,
                message: format!("{label} needs to update Batonly before you can re-verify."),
                flagged: false,
            };
            self.reverify.bump();
        }
        self.refresh_expiry(peer);
    }

    fn peer_name(&self, peer: &DeviceId) -> Option<String> {
        self.peers
            .get(peer)
            .and_then(|r| r.name.as_deref().and_then(crate::cards::clean_device_name))
    }

    /// The engine for `peer`, with the key IDs as they are now.
    fn engine(&mut self, peer: &DeviceId) -> Result<&mut Reverifier> {
        let rec: &PeerRecord = self.peers.get(peer).ok_or_else(|| self.not_loaded(peer))?;
        let peer_kid = rec.enc_key.kid.clone();
        let my_kid: KeyId = self.identity.enc_keys.current_statement().kid.clone();
        let me = self.device_id();
        let e = self
            .reverify
            .engines
            .entry(peer.clone())
            .or_insert_with(|| Reverifier::new(me, my_kid.clone(), peer.clone(), peer_kid.clone()));
        e.set_kids(my_kid, peer_kid);
        Ok(e)
    }

    fn set_stage(&mut self, peer: &DeviceId, stage: ReverifyStage) {
        if let Some(v) = self.reverify.views.get_mut(peer) {
            v.stage = stage;
            self.reverify.bump();
        }
    }

    /// Set the view's `expires_at` to the deadline the engine holds for
    /// the view's session: the moment [`Self::reverify_tick`] ends it at
    /// ([`Reverifier::deadline`]), so what the user is shown and what is
    /// enforced are one clock. None for an ended session.
    fn refresh_expiry(&mut self, peer: &DeviceId) {
        let state = &mut self.reverify;
        let Some(v) = state.views.get_mut(peer) else {
            return;
        };
        let due = if matches!(v.stage, ReverifyStage::Done { .. }) {
            None
        } else {
            v.session
                .parse::<Uuid7>()
                .ok()
                .and_then(|s| state.engines.get(peer)?.deadline(&s))
                .map(|t| t.to_string())
        };
        if v.expires_at != due {
            v.expires_at = due;
            state.bump();
        }
    }

    /// Carry out a step: the record change first (persisted before
    /// anything is sent), then the payloads, then the nonce marker and the
    /// views.
    #[allow(clippy::too_many_lines)] // one dispatch over the notices
    fn apply_reverify_step(&mut self, peer: &DeviceId, step: Step) -> Result<()> {
        let flagged = step.record == RecordChange::Unverified;
        // The nonce marker is written before the nonce is queued, and
        // removed only after any flag is saved: a crash at any point leaves
        // either no nonce out or a marker that flags the pair on restart.
        let outstanding = self
            .reverify
            .engines
            .get(peer)
            .and_then(|e| e.nonce_outstanding().cloned());
        let key = format!("{NONCE_OUT}{peer}");
        // While the markers of the start are unread, this step is about to
        // write or remove the pair's marker without it having been looked
        // at: one this process did not write is of a session cut short, and
        // the pair is flagged for it now, so the read made again later
        // (which no longer finds it) can't take the flag away. A marker
        // that can't be read counts the same.
        if self.reverify.markers_unread && !self.reverify.markers_own.contains(peer) {
            let cut_short = match self.store.meta(&key) {
                Ok(None) => false,
                Ok(Some(old)) => {
                    // Its nonce, if still unsent, goes with its session.
                    if let Some((_, nonce_id)) = old.split_once(' ')
                        && let Err(e) = self.store.outbox_done(nonce_id)
                    {
                        batonly_core::elog!("batonly: dropping an old re-verification nonce: {e}");
                    }
                    true
                }
                Err(_) => true,
            };
            if cut_short {
                batonly_core::elog!(
                    "batonly: {peer} had a re-verification cut short before this start; nothing is sent to it until a re-verification matches"
                );
                self.count_as_flagged(peer);
                self.withhold_keys_logged(peer);
            }
        }
        // The nonce's envelope ID is fixed now, so the marker names it: a
        // restart drops it if it is still unsent.
        let nonce_id = if step.send.iter().any(|o| matches!(o, Outbound::Nonce(_))) {
            Some(new_envelope_id(now()).map_err(|e| RequesterError::Seal(e.to_string()))?)
        } else {
            None
        };
        if let (Some(s), Some(id)) = (&outstanding, &nonce_id) {
            self.store
                .set_meta(&key, &format!("{} {}", s.as_str(), id.as_str()))?;
            self.reverify.markers_own.insert(peer.clone());
        }
        if flagged {
            // Owed first: flagged in memory and in what is shown even if the
            // pin can't be written now, and a key still queued for it is
            // not sent; the flag is written to the pin as soon as it can be.
            self.owe_recheck(peer)?;
            // A flagged pair is not held as own-device: its Mode 3 tasks
            // end.
            if let Err(e) = self.end_mode3_unheld() {
                batonly_core::elog!("batonly: ending the Mode 3 tasks of {peer}: {e}");
            }
        } else if step.record != RecordChange::None {
            if let Some(rec) = self.change_pin(peer, &step.record)? {
                self.peers.insert(peer.clone(), rec);
            }
            // Its file says what holds again: no longer flagged apart from
            // it, for a check that was cut short before.
            self.reverify_recorded(peer)?;
            if matches!(step.record, RecordChange::Verified { .. }) {
                self.reverify.verified_here.insert(peer.clone());
                let mut registry = markers_unread();
                for key in &self.reverify.registry_keys {
                    if let Some(verified) = registry.get_mut(key) {
                        verified.insert(peer.as_str().to_owned());
                    }
                }
                drop(registry);
                // A device key rotation waiting for this re-check is done
                // (the mark apart from its file went above, before the
                // reload this makes).
                self.rotation_reverified(peer)?;
            }
        }
        for o in &step.send {
            let watched = match o {
                Outbound::Nonce(_) => Some(false),
                Outbound::Reveal(_) => Some(true),
                _ => None,
            };
            let mut out = Out::new(peer, o.kind(), o.to_body());
            if matches!(o, Outbound::Nonce(_)) {
                out.id.clone_from(&nonce_id);
            }
            let id = self.queue(out)?;
            if let Outbound::Request(r) = o {
                self.reverify.requests.retain(|_, (p, _)| p != peer);
                self.reverify
                    .requests
                    .insert(id.clone(), (peer.clone(), r.session.clone()));
            }
            if let Some(reveal) = watched {
                self.reverify.pushes.insert(
                    id,
                    WatchedPush {
                        peer: peer.clone(),
                        session: o.session().clone(),
                        reveal,
                    },
                );
            }
        }
        if outstanding.is_none() {
            self.store.delete_meta(&key)?;
            self.reverify.markers_own.remove(peer);
        }
        let name = self.peer_name(peer);
        let label = name.clone().unwrap_or_else(|| "the other device".into());
        for n in step.notices {
            self.reverify.bump();
            match n {
                Notice::Prompt { session } => {
                    self.reverify.show(
                        peer,
                        ReverifyView {
                            device_id: peer.as_str().to_owned(),
                            name: name.clone(),
                            session: session.as_str().to_owned(),
                            side: ReverifySide::Responder,
                            stage: ReverifyStage::Prompt,
                            peer_warning: None,
                            expires_at: None,
                        },
                    );
                }
                Notice::PromptWithdrawn { session } => {
                    if self.reverify.views.get(peer).is_some_and(|v| {
                        v.session == session.as_str() && v.stage == ReverifyStage::Prompt
                    }) {
                        self.reverify.views.remove(peer);
                    }
                }
                Notice::Words {
                    session,
                    side,
                    code,
                } => {
                    if !self.reverify.views.contains_key(peer) {
                        self.reverify.show(
                            peer,
                            ReverifyView {
                                device_id: peer.as_str().to_owned(),
                                name: name.clone(),
                                session: session.as_str().to_owned(),
                                side: match side {
                                    Side::Initiator => ReverifySide::Initiator,
                                    Side::Responder => ReverifySide::Responder,
                                },
                                stage: ReverifyStage::WaitingForPeer,
                                peer_warning: None,
                                expires_at: None,
                            },
                        );
                    }
                    if let Some(v) = self.reverify.views.get_mut(peer)
                        && v.session == session.as_str()
                    {
                        v.stage = ReverifyStage::Compare {
                            words: code.words().iter().map(|w| (*w).to_owned()).collect(),
                            code_version: batonly_core::pairing::SAFETY_CODE_VERSION,
                        };
                    }
                }
                Notice::Ended {
                    session,
                    outcome,
                    by_peer,
                    ..
                } => {
                    // No match: an allowlist entry released for this
                    // re-check under this device's new ID goes again
                    // (#958). A match was handled with the record above.
                    if let Err(e) = self.held_allow_ended(peer) {
                        eprintln!("batonly: taking {peer} off the allowlist again: {e}");
                    }
                    if let Some(v) = self.reverify.views.get_mut(peer)
                        && v.session == session.as_str()
                    {
                        v.stage = ReverifyStage::Done {
                            outcome: outcome_code(&outcome),
                            by_peer,
                            message: outcome_message(&outcome, by_peer, flagged, &label),
                            flagged: flagged && !by_peer,
                        };
                    }
                }
                // A warning only: the peer's report never changes this
                // device's record (pairing.md § What changes). It is shown
                // also when the session's view was dismissed, unless a
                // newer session or the record has overtaken it.
                Notice::PeerReported { session, result } => {
                    // As what is enforced: not one flagged apart from
                    // its file.
                    let verified = self.peers.get(peer).is_some_and(|r| r.safety_code_verified)
                        && !self.reverify_unrecorded(peer);
                    let warning = if self.reverify.matched_here(peer, session.as_str()) {
                        report_after_match(&label)
                    } else {
                        outcome_message(&result, true, false, &label)
                    };
                    if result.is_peer_warning()
                        && !self
                            .reverify
                            .warn(peer, session.as_str(), warning, verified)
                    {
                        batonly_core::elog!(
                            "batonly: {peer} reports that re-verification {} failed there ({})",
                            session.as_str(),
                            outcome_code(&result)
                        );
                    }
                }
            }
        }
        // Whatever moved (also the relay taking a nonce, which shows
        // nothing new but starts the reveal's 2 minutes).
        self.refresh_expiry(peer);
        Ok(())
    }
}

#[cfg(test)]
#[path = "reverify_tests.rs"]
pub(crate) mod tests;
