//! The own-device mark on B's side (Mode 3A;
//! [pairing.md § Own devices](../../../../docs/protocol/pairing.md#own-devices),
//! [mode3.md § 14](../../../../docs/protocol/mode3.md#14-mode-3a-own-devices-and-mode-3b-reserved)).
//!
//! The mark is `own_device` in the pair record: B's user has said that the
//! peer is their own device. Mode 3 runs only for a pair B **holds as
//! own-device**: the record has the mark, the connector's store has the
//! confirmation of it for this pin ([`CONFIRMED`]), and B treats the pair
//! as verified with the version 2 safety code
//! ([`Sealer::holds_own_device`], the one place that decides it).
//!
//! **Only B's user sets it.** [`OP_SET`] is the only thing that writes the
//! mark and its confirmation, and the CLI sends it only after a person
//! confirmed at a terminal (`batonly connector own <peer>`). It names the
//! record the person was shown; one that changed since, or a command that
//! waited in the queue longer than [`SET_MAX_AGE_MS`] (or whose time is
//! later than the connector's clock), is refused. Nothing a peer sends
//! reaches this module. A record that has the mark without a confirmation
//! for its pin in the store (written to the file by something else, or
//! restored from a backup after the mark was withdrawn) is not held: the
//! connector saves it without the mark when it loads it, and logs that.
//!
//! **Cleared** by B's user ([`OP_CLEAR`], `batonly connector own <peer>
//! --clear`; [`clear_offline`] while no connector runs), by an accepted
//! device key rotation (`peers`) and by B's user answering *Doesn't match*
//! (`reverify`), and with the pin when the pair is unpaired or forgotten.
//! Every clear first deletes the confirmation and leaves a note in the
//! connector's store ([`CLEARED`]), and only then saves the record without
//! the mark; the note goes once the record is saved. Without its
//! confirmation, or while a note is there, the pair is not held, whatever
//! its record says: a record that could not be saved, and a connector that
//! stopped in between, still leave the pair unmarked. The notes are read
//! at start, and the tick saves the records once it can. A clear by a key
//! change or a *Doesn't match* also leaves [`CLEARED_BY`], which `batonly
//! pair list` shows until B's user marks the pair again or dismisses it
//! with `--clear`.
//!
//! **When a pair stops being held** ([`Shared::sync_own_device`], run
//! after each of those and on every tick, so a change found in the peer
//! files counts too): every open Mode 3 task of that device ends
//! `CANCELED`, and the Agent Cards are sent again when the last ones sent
//! say otherwise. A pair that is not held only because its record or the
//! store could not be read is refused new tasks at once, but its running
//! tasks and its cards wait for a second read that fails too. No Mode 3
//! task exists yet and no card has a Mode 3 entry (Mode 3 is not served):
//! both are in place for when it is.

use std::path::Path;

use batonly_core::pairing::{PeerRecord, SAFETY_CODE_VERSION};
use batonly_core::protocol::TaskReason;
use batonly_core::types::{DeviceId, Timestamp};
use batonly_relay_client::device_dir::{self, DataDir, StoredPeer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::wire::WireStore;
use super::{DaemonError, Sealer, Shared, cmd_code, command_refusal, connector_dir, peers};

/// Command op: B's user marks `peer` as their own device. The body names
/// the record the confirmation showed (`shown`, a [`Shown`]).
pub const OP_SET: &str = "peer.own.set";
/// Command op: B's user withdraws the mark for `peer`.
pub const OP_CLEAR: &str = "peer.own.clear";

/// How long an [`OP_SET`] may wait in the command queue before the
/// connector drops it: it is a person's confirmation at that moment.
pub const SET_MAX_AGE_MS: i64 = 60_000;

/// Meta key prefix: the last Agent Cards sent to this device were built
/// while B held the pair as own-device (value `1`). Written before such a
/// card is built, deleted once cards built without it were sent.
const CARD_SAID: &str = "own_device_card/";
/// Meta key prefix: the own-device mark of this device was cleared, and
/// its record is not known to be saved without it yet (value: when). The
/// pair is not held while the row is there.
const CLEARED: &str = "own_device_cleared/";
/// Meta key prefix: a mark cleared with [`clear_offline`], for the
/// connector's log (value: when).
const CLEARED_OFFLINE: &str = "own_device_cleared_offline/";
/// Meta key prefix: B's user confirmed the mark of this device at a
/// terminal (value: a [`Confirmed`], JSON). Written only by
/// [`Shared::set_own_device`]; the pair is held only while it is there and
/// names the current pin's `paired_at`. Every clear deletes it.
const CONFIRMED: &str = "own_device_confirmed/";
/// Meta key prefix: the mark of this device was cleared by a device key
/// change or by B's user answering *Doesn't match* (value: a
/// [`ClearedBy`] code). Shown by `batonly pair list` until B's user marks
/// the pair again or dismisses it with `batonly connector own --clear`.
const CLEARED_BY: &str = "own_device_cleared_by/";

pub(super) fn card_key(peer: &DeviceId) -> String {
    format!("{CARD_SAID}{peer}")
}

fn confirmed_key(peer: &DeviceId) -> String {
    format!("{CONFIRMED}{peer}")
}

fn cleared_by_key(peer: &DeviceId) -> String {
    format!("{CLEARED_BY}{peer}")
}

/// The confirmation of a mark, kept in the connector's store: for which
/// pin B's user confirmed it. Only `paired_at` is compared with the
/// current pin (with the device ID, which is the row's key): a
/// re-verification that matches, or a routine encryption key update,
/// keeps the hold. The rest is for the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmed {
    /// The pin's `paired_at` when the mark was confirmed.
    pub paired_at: Timestamp,
    /// When its safety words were last compared then.
    pub verified_at: Timestamp,
    /// The peer's encryption key ID then.
    pub kid: String,
    /// When the mark was confirmed, for the log only: a row without it
    /// still reads (and holds as any other).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Timestamp>,
}

impl Confirmed {
    /// Whether this confirmation is for the pin `record`.
    #[must_use]
    pub fn is_for(&self, record: &PeerRecord) -> bool {
        self.paired_at == record.paired_at
    }
}

/// What cleared a mark, when B's user is told about it in `batonly pair
/// list` ([`CLEARED_BY`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearedBy {
    /// A device key change of the peer (an accepted rotation).
    KeyChange,
    /// B's user answered *Doesn't match* in a re-verification.
    DoesntMatch,
}

impl ClearedBy {
    /// The stable code, in the store and in `pair list --json`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::KeyChange => "key_change",
            Self::DoesntMatch => "doesnt_match",
        }
    }

    /// The code's value, if it is one.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "key_change" => Some(Self::KeyChange),
            "doesnt_match" => Some(Self::DoesntMatch),
            _ => None,
        }
    }

    /// What B's user is told (`pair list`, and the connector's log).
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            Self::KeyChange => {
                "own-device mark cleared by a key change; compare the safety words, then mark it again if it is yours"
            }
            Self::DoesntMatch => {
                "own-device mark cleared when you said the safety words don't match; re-verify, then mark it again if it is yours"
            }
        }
    }
}

/// The marks cleared by a key change or *Doesn't match* that B's user has
/// not marked again or dismissed, by device, from the connector's store
/// on `data_dir` (read only; `batonly pair list`).
///
/// # Errors
///
/// The store can't be read.
pub fn cleared_by_notes(data_dir: &Path) -> Result<Vec<(DeviceId, ClearedBy)>, DaemonError> {
    Ok(super::reverify::read_meta_prefixed(data_dir, CLEARED_BY)?
        .into_iter()
        .filter_map(|(k, v)| {
            Some((
                k[CLEARED_BY.len()..].parse().ok()?,
                ClearedBy::from_code(&v)?,
            ))
        })
        .collect())
}

/// What [`Sealer::check_mark`] found in a record read from its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MarkCheck {
    /// The record has no mark.
    NotMarked,
    /// A clear of the mark is under way: unmarked in memory, and the tick
    /// saves the record.
    Clearing,
    /// The mark, with its confirmation for this pin.
    Confirmed,
    /// The mark, with its confirmation, where this connector had the pair
    /// unmarked: logged.
    GainedConfirmed,
    /// The mark without a confirmation for this pin: unmarked, saved so
    /// if it could be, and logged.
    Unconfirmed,
    /// The store could not be read: left as it is, and not held.
    Unknown,
}

/// How a pair stands, for [`Shared::sync_own_device`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Standing {
    /// Held as own-device.
    Held,
    /// Not held.
    NotHeld,
    /// Not held because the pair's record or the connector's store could
    /// not be read: its open Mode 3 tasks end with this reason once a
    /// second read fails too.
    Unreadable(TaskReason),
}

/// The record a confirmation showed B's user: which pin, and when its
/// safety words were last compared. A mark is set only on that record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shown {
    /// The record's `paired_at`.
    pub paired_at: Timestamp,
    /// When its safety words were last compared
    /// ([`PeerRecord::verified_at`]).
    pub verified_at: Timestamp,
}

impl Shown {
    /// What a confirmation for `record` shows.
    #[must_use]
    pub fn of(record: &PeerRecord) -> Self {
        Self {
            paired_at: record.paired_at,
            verified_at: record.verified_at(),
        }
    }
}

/// Why a pair can't be marked as an own device, or is not held as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No pin of the device is loaded: it is not paired, or its record
    /// could not be read.
    NotPaired,
    /// The pair is being forgotten: its `pair.remove` or device key
    /// rotation was accepted.
    Ending,
    /// The pinned encryption key can't be used.
    KeyUnusable,
    /// B does not treat the pair as verified: a check failed or did not
    /// finish, or a rotated key waits for its re-check.
    Unverified,
    /// The pair was verified with the old (version 1) code.
    OldCode,
    /// The pair's record or the connector's store could not be read.
    Unreadable(String),
    /// The record is not the one the confirmation showed.
    Changed,
    /// No confirmation came with the request.
    NoConfirmation,
    /// The record could not be saved with the mark.
    NotSaved(String),
}

impl Refusal {
    /// A stable code for views and scripts.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotPaired => "own_device_not_paired",
            Self::Ending => "own_device_pair_ending",
            Self::KeyUnusable => "peer_key_unusable",
            Self::Unverified => "own_device_pair_unverified",
            Self::OldCode => "own_device_old_safety_code",
            Self::Unreadable(_) => "own_device_record_unreadable",
            Self::Changed => "own_device_pair_changed",
            Self::NoConfirmation => "own_device_no_confirmation",
            Self::NotSaved(_) => "own_device_not_saved",
        }
    }

    /// The refusal for a record as it is read from its file, if it is not
    /// verified with the version 2 code. The same order as
    /// [`Sealer::verified_v2`].
    #[must_use]
    pub fn of_record(record: &PeerRecord) -> Option<Self> {
        if record.enc_key_invalid() {
            Some(Self::KeyUnusable)
        } else if !record.safety_code_verified {
            Some(Self::Unverified)
        } else if record.safety_code_version < SAFETY_CODE_VERSION {
            Some(Self::OldCode)
        } else {
            None
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPaired => f.write_str(
                "this device is not paired here, or its record could not be read; see `batonly pair list`",
            ),
            Self::Ending => f.write_str("this pair is being removed (it was unpaired, or its device key changed)"),
            Self::KeyUnusable => f.write_str(
                "this device's encryption key can't be used, so the pair can't be marked; it needs pairing again",
            ),
            Self::Unverified => f.write_str(
                "this pair is not verified, so it can't be marked; compare the safety words first (`batonly pair verify`, or `batonly pair confirm` after a device key change)",
            ),
            Self::OldCode => f.write_str(
                "this pair was verified with the old safety code, so it can't be marked; re-verify it first (`batonly pair verify`)",
            ),
            Self::Unreadable(e) => write!(
                f,
                "the pair's record or the connector's store could not be read, so nothing was marked: {e}"
            ),
            Self::Changed => f.write_str(
                "the pair changed after the confirmation was shown, so nothing was marked; run the command again",
            ),
            Self::NoConfirmation => {
                f.write_str("the request names no confirmation, so nothing was marked")
            }
            Self::NotSaved(e) => write!(f, "the mark could not be saved, so nothing was marked: {e}"),
        }
    }
}

impl Sealer {
    /// The record of the pair with `id`, if this device treats the pair as
    /// verified with the version 2 code: a pin is loaded, not being
    /// forgotten and read at the last reload of the peer files, its
    /// encryption key can be used, the pair is not unverified
    /// ([`Self::unverified`]: flagged, or a rotated key waiting for its
    /// re-check) and its code is version 2. Otherwise why not.
    ///
    /// Marking a pair and holding one both go through here.
    pub(super) fn verified_v2(&self, id: &DeviceId) -> Result<PeerRecord, Refusal> {
        if self.retiring_reason(id).is_some() {
            return Err(Refusal::Ending);
        }
        let Some(record) = self.peer(id) else {
            return Err(Refusal::NotPaired);
        };
        // What is in memory is from an earlier read: the record itself
        // could not be read when the peer files were last loaded.
        if self
            .unread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(id)
        {
            return Err(Refusal::Unreadable(
                "its record was not readable when the paired devices were last loaded".into(),
            ));
        }
        // The key first, as for a task (`Orchestrator::peer_refusal`).
        if self.key_invalid(id) {
            return Err(Refusal::KeyUnusable);
        }
        if self.unverified(id) {
            return Err(Refusal::Unverified);
        }
        match Refusal::of_record(&record) {
            Some(r) => Err(r),
            None => Ok(record),
        }
    }

    /// Whether this device **holds the pair with `id` as own-device**
    /// (pairing.md § Own devices): its record has the mark, the mark was
    /// not cleared since ([`Self::unmarked`]), the connector's store has
    /// B's user's confirmation of it for this pin ([`CONFIRMED`]), and this
    /// device treats the pair as verified with the version 2 code
    /// ([`Self::verified_v2`]). False for anything else, a pin that is not
    /// loaded and a store that can't be read included.
    pub(super) fn holds_own_device(&self, id: &DeviceId) -> bool {
        self.own_device_standing(id) == Standing::Held
    }

    /// [`Self::holds_own_device`], and when not, whether only a read
    /// failed.
    pub(super) fn own_device_standing(&self, id: &DeviceId) -> Standing {
        let record = match self.verified_v2(id) {
            Ok(r) => r,
            // B can't tell whether it treats the pair as verified.
            Err(Refusal::Unreadable(_)) => return Standing::Unreadable(TaskReason::PeerUnverified),
            Err(_) => return Standing::NotHeld,
        };
        if !record.own_device || self.is_unmarked(id) {
            return Standing::NotHeld;
        }
        match self.confirmed(id) {
            Ok(Some(c)) if c.is_for(&record) => Standing::Held,
            Ok(_) => Standing::NotHeld,
            // A verified pair whose mark B can't confirm.
            Err(_) => Standing::Unreadable(TaskReason::Mode3NotOwnDevice),
        }
    }

    /// B's user's confirmation of the mark of `id`, if the store has one
    /// (a row that can't be parsed is none).
    fn confirmed(&self, id: &DeviceId) -> Result<Option<Confirmed>, super::wire::WireError> {
        Ok(self
            .wire
            .meta(&confirmed_key(id))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// A record read from its file (`stored`) that has the mark without a
    /// confirmation for its pin in the store is not marked: saved without
    /// it, and logged. `before` is whether this connector had the pair
    /// marked in memory (`None`: not loaded yet); a record that gained the
    /// mark with a confirmation, which only [`OP_SET`] writes, is logged
    /// too. A store that can't be read leaves the file as it is (the pair
    /// is not held meanwhile). Called under `peer_files`, or at start.
    /// Returns what it found, as logged.
    pub(super) fn check_mark(&self, stored: &mut StoredPeer, before: Option<bool>) -> MarkCheck {
        let id = stored.record.device_id.clone();
        if !stored.record.own_device {
            self.unconfirmed_unsaved
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            return MarkCheck::NotMarked;
        }
        // A clear whose record is not saved yet: the tick saves it.
        if self.is_unmarked(&id) {
            stored.record.own_device = false;
            return MarkCheck::Clearing;
        }
        match self.confirmed(&id) {
            Ok(Some(c)) if c.is_for(&stored.record) => {
                if before == Some(false) {
                    batonly_core::elog!(
                        "batonly-connector: the record of {id} gained the own-device mark without `batonly connector own` on this connector; it is in effect, since this device's user confirmed the mark for this pair on {}",
                        c.at.map_or_else(|| "a date not recorded".to_owned(), |at| at.to_string())
                    );
                    MarkCheck::GainedConfirmed
                } else {
                    MarkCheck::Confirmed
                }
            }
            Ok(stale) => {
                stored.record.own_device = false;
                if stale.is_some() {
                    // A confirmation for an earlier pin says nothing now.
                    let _ = self.wire.delete_meta(&confirmed_key(&id));
                }
                let saved = self.dir.save_peer(stored);
                let mut unsaved = self
                    .unconfirmed_unsaved
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Logged once, not on every reload while the save fails.
                let first = unsaved.insert(id.clone());
                match saved {
                    Ok(_) => {
                        unsaved.remove(&id);
                        batonly_core::elog!(
                            "batonly-connector: the record of {id} says it is marked as an own device, but the mark had no confirmation on this device: it is not marked, and its record was saved without the mark (mark it with `batonly connector own {id}`)"
                        );
                    }
                    Err(e) if first => batonly_core::elog!(
                        "batonly-connector: the record of {id} says it is marked as an own device, but the mark had no confirmation on this device: it is not marked (its record could not be saved without the mark: {})",
                        batonly_core::log::untrusted(&e.0)
                    ),
                    Err(_) => {}
                }
                MarkCheck::Unconfirmed
            }
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: reading the confirmation of the own-device mark of {id}: {e}; not held until it can be read"
                );
                MarkCheck::Unknown
            }
        }
    }

    /// [`Self::check_mark`] for every pin loaded at start, after
    /// [`Self::load_cleared`].
    pub(super) fn check_marks_at_start(&self) {
        for id in self.peer_ids() {
            if !self.peer(&id).is_some_and(|r| r.own_device) {
                continue;
            }
            let Ok(Some(mut stored)) = self.dir.load_peer(&id) else {
                continue;
            };
            self.check_mark(&mut stored, None);
            if !stored.record.own_device
                && let Some(mut r) = self
                    .peers
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_mut(&id)
            {
                r.own_device = false;
            }
        }
    }

    fn is_unmarked(&self, id: &DeviceId) -> bool {
        self.unmarked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(id)
    }

    fn set_unmarked(&self, id: &DeviceId, unmarked: bool) {
        let mut set = self
            .unmarked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if unmarked {
            set.insert(id.clone());
        } else {
            set.remove(id);
        }
    }

    /// The mark of `id` is being cleared: from now on the pair is not
    /// held, in memory, and after a restart through its confirmation,
    /// deleted here, and the [`CLEARED`] note, until its record is saved
    /// without the mark ([`Self::cleared_saved`]). Called before the
    /// record is touched.
    fn note_cleared(&self, id: &DeviceId) {
        self.set_unmarked(id, true);
        if let Err(e) = self.wire.delete_meta(&confirmed_key(id)) {
            batonly_core::elog!(
                "batonly-connector: deleting the confirmation of the own-device mark of {id}: {e}; the mark stays cleared while this connector runs, and deleting it is retried"
            );
        }
        let at = self.clock.now().to_string();
        if let Err(e) = self.wire.set_meta(&format!("{CLEARED}{id}"), &at) {
            batonly_core::elog!(
                "batonly-connector: noting the cleared own-device mark of {id}: {e}; it stays cleared while this connector runs"
            );
        }
    }

    /// The record of `id` is saved without the mark (or is gone): the
    /// note is dropped, and with it the hold on what the record says, once
    /// the confirmation is known to be gone too. A confirmation or a note
    /// that can't be deleted keeps the pair unmarked.
    fn cleared_saved(&self, id: &DeviceId) {
        if self.wire.delete_meta(&confirmed_key(id)).is_ok()
            && self.wire.delete_meta(&format!("{CLEARED}{id}")).is_ok()
        {
            self.set_unmarked(id, false);
        }
    }

    /// Note that a key change or *Doesn't match* cleared the mark of `id`,
    /// for B's user ([`CLEARED_BY`]).
    pub(super) fn note_cleared_by(&self, id: &DeviceId, by: ClearedBy) {
        if let Err(e) = self.wire.set_meta(&cleared_by_key(id), by.code()) {
            batonly_core::elog!(
                "batonly-connector: noting why the own-device mark of {id} was cleared: {e}"
            );
        }
    }

    /// Read the [`CLEARED`] notes a previous run left: those pairs are not
    /// held, whatever their records say. Run at start, before anything is
    /// admitted.
    ///
    /// # Errors
    ///
    /// The notes can't be read: the connector does not start without them.
    pub(super) fn load_cleared(&self) -> Result<(), super::wire::WireError> {
        for (key, _) in self.wire.meta_prefixed(CLEARED)? {
            if let Ok(id) = key[CLEARED.len()..].parse::<DeviceId>() {
                self.set_unmarked(&id, true);
            } else {
                let _ = self.wire.delete_meta(&key);
            }
        }
        Ok(())
    }

    /// The reason the tasks of `id` end with, while its pair is being
    /// forgotten ([`Self::retire`]).
    pub(super) fn retiring_reason(&self, id: &DeviceId) -> Option<TaskReason> {
        self.retiring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .copied()
    }

    /// The pair with `id` is being forgotten from now on (its
    /// `pair.remove` or device key rotation was accepted): it is no longer
    /// held as own-device. `reason` is what its tasks end with.
    pub(super) fn retire(&self, id: &DeviceId, reason: TaskReason) {
        self.retiring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(id.clone())
            .or_insert(reason);
        // In the store too, at once: a connector stopped before the pin is
        // gone ([`Self::retired`], which deletes it again) does not hold
        // the pair when it starts.
        if let Err(e) = self.wire.delete_meta(&confirmed_key(id)) {
            batonly_core::elog!(
                "batonly-connector: deleting the confirmation of the own-device mark of {id}: {e}; it goes with the pin"
            );
        }
    }

    /// The pin of `id` is gone (or a new pair's pin took its place).
    pub(super) fn retired(&self, id: &DeviceId) {
        self.retiring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
        // The confirmation and the notes of the pin that is gone say
        // nothing about a later one (a confirmation left behind names the
        // old pin's `paired_at`, so it can't hold a new one either).
        let _ = self.wire.delete_meta(&confirmed_key(id));
        let _ = self.wire.delete_meta(&cleared_by_key(id));
        let _ = self.wire.delete_meta(&format!("{CLEARED}{id}"));
        self.set_unmarked(id, false);
    }
}

/// What clearing a mark did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cleared {
    /// Whether the pair was marked (in its file or in memory).
    pub was_marked: bool,
    /// Why the record could not be saved without the mark, if it could
    /// not: the mark is cleared in memory, and the tick saves the record
    /// once it can.
    pub save_error: Option<String>,
}

/// Why a mark is cleared, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Why {
    /// B's user withdrew it.
    Withdrawn,
    /// B's user answered *Doesn't match*.
    Mismatch,
    /// A device key rotation named this already paired key as the new one.
    KeyChange,
}

impl Why {
    /// What `pair list` tells B's user about it, if anything.
    fn cleared_by(self) -> Option<ClearedBy> {
        match self {
            Self::Withdrawn => None,
            Self::Mismatch => Some(ClearedBy::DoesntMatch),
            Self::KeyChange => Some(ClearedBy::KeyChange),
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Withdrawn => "this device's user withdrew it",
            Self::Mismatch => "this device's user said the safety words don't match",
            Self::KeyChange => "a device key change named it as the new key",
        }
    }
}

impl Shared {
    /// Whether this device holds the pair with `peer` as own-device.
    pub(super) fn holds_own_device(&self, peer: &DeviceId) -> bool {
        self.sealer.holds_own_device(peer)
    }

    /// B's user marks `peer` as their own device, having confirmed it for
    /// the record `shown`. Returns whether the pair was marked already.
    /// The confirmation is written to the store ([`CONFIRMED`]) before the
    /// record: this is the only place that writes it.
    ///
    /// Refused unless this device treats the pair as verified with the
    /// version 2 code, in memory and in its file, and unless the file is
    /// the record the confirmation showed. Nothing is changed on a refusal.
    pub(super) fn set_own_device(&self, peer: &DeviceId, shown: &Shown) -> Result<bool, Refusal> {
        // A pairing or a re-verification made moments ago may be only in
        // the files yet.
        self.reload_peers();
        // The connector's store answers, or nothing is marked.
        self.sealer
            .wire
            .meta(&card_key(peer))
            .map_err(|e| Refusal::Unreadable(e.to_string()))?;
        let _files = self
            .peer_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.sealer.verified_v2(peer)?;
        // An earlier clear whose record is not saved yet is finished
        // first: the new mark is set on a record known to be unmarked, so
        // a save that fails below can't bring the old mark back.
        if self.sealer.is_unmarked(peer) {
            self.clear_in_file(peer).map_err(Refusal::NotSaved)?;
            self.sealer.cleared_saved(peer);
            if self.sealer.is_unmarked(peer) {
                return Err(Refusal::NotSaved(
                    "an earlier withdrawal of the mark could not be recorded as finished".into(),
                ));
            }
        }
        let mut stored = match self.sealer.dir.load_peer(peer) {
            Ok(Some(s)) if !peers::forgotten_on_disk(&self.sealer.wire, &s) => s,
            Ok(_) => return Err(Refusal::NotPaired),
            Err(e) => return Err(Refusal::Unreadable(e.0)),
        };
        // The file is what is written back: it says so too.
        if let Some(r) = Refusal::of_record(&stored.record) {
            return Err(r);
        }
        if Shown::of(&stored.record) != *shown {
            return Err(Refusal::Changed);
        }
        let already = stored.record.own_device
            && self
                .sealer
                .confirmed(peer)
                .is_ok_and(|c| c.is_some_and(|c| c.is_for(&stored.record)));
        let confirmed = Confirmed {
            paired_at: stored.record.paired_at,
            verified_at: stored.record.verified_at(),
            kid: stored.record.enc_key.kid.as_str().to_owned(),
            at: Some(self.now()),
        };
        let row =
            serde_json::to_string(&confirmed).map_err(|e| Refusal::NotSaved(e.to_string()))?;
        self.sealer
            .wire
            .set_meta(&confirmed_key(peer), &row)
            .map_err(|e| Refusal::NotSaved(e.to_string()))?;
        // Marked again: what cleared it earlier is no longer news.
        let _ = self.sealer.wire.delete_meta(&cleared_by_key(peer));
        if !stored.record.own_device {
            stored.record.own_device = true;
            if let Err(e) = self.sealer.dir.save_peer(&stored) {
                // Not marked: the confirmation goes too.
                let _ = self.sealer.wire.delete_meta(&confirmed_key(peer));
                return Err(Refusal::NotSaved(e.0));
            }
        }
        if !already {
            batonly_core::elog!(
                "batonly-connector: {peer} is now marked as an own device of this device's user (Mode 3A), confirmed at a terminal for the pair made {}; withdraw with `batonly connector own {peer} --clear`",
                confirmed.paired_at
            );
        }
        if let Some(mut r) = self
            .sealer
            .peers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(peer)
        {
            *r = stored.record;
        }
        Ok(already)
    }

    /// Clear the own-device mark of `peer`: noted in the store first
    /// ([`Sealer::note_cleared`]), then in its file and in memory. A file
    /// that can't be read or saved leaves the note, so the pair stays
    /// unmarked, across a restart too, and the record is saved later
    /// ([`Self::retry_unmarked`]).
    pub(super) fn clear_own_device(&self, peer: &DeviceId, why: Why) -> Cleared {
        let _files = self
            .peer_files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let confirmed = matches!(self.sealer.confirmed(peer), Ok(Some(_)));
        self.sealer.note_cleared(peer);
        let on_disk = self.clear_in_file(peer);
        let in_memory = self
            .sealer
            .peers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(peer)
            .is_some_and(|mut r| std::mem::take(&mut r.own_device));
        if on_disk.is_ok() {
            self.sealer.cleared_saved(peer);
        }
        let was_marked = in_memory || on_disk == Ok(true) || confirmed;
        if was_marked {
            batonly_core::elog!(
                "batonly-connector: the own-device mark of {peer} was cleared: {}. Mode 3 with it is off until this device's user marks it again (`batonly connector own {peer}`)",
                why.text()
            );
        }
        match why.cleared_by() {
            // B's user is told in `pair list` until they mark it again or
            // dismiss it.
            Some(by) if was_marked => self.sealer.note_cleared_by(peer, by),
            Some(_) => {}
            // B's user withdrew it, which also dismisses an earlier note.
            None => {
                let _ = self.sealer.wire.delete_meta(&cleared_by_key(peer));
            }
        }
        if let Err(e) = &on_disk {
            batonly_core::elog!(
                "batonly-connector: the record of {peer} could not be saved without its own-device mark ({}); the mark stays cleared here and saving is retried",
                batonly_core::log::untrusted(e)
            );
        }
        Cleared {
            was_marked,
            save_error: on_disk.err(),
        }
    }

    /// Save `peer`'s record without the mark (under `peer_files`). Returns
    /// whether the file had it.
    fn clear_in_file(&self, peer: &DeviceId) -> Result<bool, String> {
        match self.sealer.dir.load_peer(peer) {
            Ok(Some(mut s)) if s.record.own_device => {
                s.record.own_device = false;
                self.sealer.dir.save_peer(&s).map(|_| true).map_err(|e| e.0)
            }
            Ok(_) => Ok(false),
            Err(e) => Err(e.0),
        }
    }

    /// Save the records whose mark was cleared but is not known to be
    /// saved that way: those noted in the store (a previous run's too) and
    /// those this run could not note (each tick).
    fn retry_unmarked(&self) {
        let mut waiting: Vec<DeviceId> = self
            .sealer
            .unmarked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        for (key, _) in self.sealer.wire.meta_prefixed(CLEARED).unwrap_or_default() {
            if let Ok(id) = key[CLEARED.len()..].parse::<DeviceId>()
                && !waiting.contains(&id)
            {
                // Noted by `batonly connector own --clear` while this run was
                // starting, say: in effect from now.
                self.sealer.set_unmarked(&id, true);
                waiting.push(id);
            }
        }
        for peer in waiting {
            let _files = self
                .peer_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Marked again meanwhile (which finishes the clear first).
            if !self.sealer.is_unmarked(&peer) {
                continue;
            }
            if self.clear_in_file(&peer).is_ok() {
                if let Some(mut r) = self
                    .sealer
                    .peers
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_mut(&peer)
                {
                    r.own_device = false;
                }
                self.sealer.cleared_saved(&peer);
            }
        }
    }

    /// Bring what follows from holding a pair as own-device in line with
    /// the pairs as they are now: the records still to be saved without
    /// their mark, the open Mode 3 tasks of pairs no longer held, and the
    /// Agent Cards. Run after every change made here and on every tick.
    pub(super) async fn sync_own_device(&self) {
        // One pass at a time: a second one waits and finds the first
        // one's work done.
        let _one = self.own_device_sync.lock().await;
        self.log_offline_clears();
        self.retry_unmarked();
        let requesters = match self.orch.open_mode3_requesters() {
            Ok(r) => Some(r),
            Err(e) => {
                batonly_core::elog!("batonly-connector: reading the open Mode 3 tasks: {e}");
                None
            }
        };
        let said = match self.sealer.wire.meta_prefixed(CARD_SAID) {
            Ok(rows) => Some(
                rows.into_iter()
                    .filter_map(|(k, _)| k[CARD_SAID.len()..].parse().ok())
                    .collect::<Vec<DeviceId>>(),
            ),
            Err(e) => {
                batonly_core::elog!("batonly-connector: reading what the cards say: {e}");
                None
            }
        };
        let mut peers = self.sealer.peer_ids();
        for p in requesters.iter().flatten().chain(said.iter().flatten()) {
            if !peers.contains(p) {
                peers.push(p.clone());
            }
        }
        let settled = self.settle_standings(&peers);
        if let Some(requesters) = requesters {
            self.end_unheld_mode3_tasks(&requesters, &settled).await;
        }
        if let Some(said) = said {
            self.reissue_changed_cards(&peers, &said, &settled);
        }
    }

    /// How each of `peers` stands now. A pair not held only because a
    /// read failed is [`Settled::Waiting`] the first time; the next pass
    /// that finds it so reads the peer files again, and if that read fails
    /// too, it is not held for its running tasks and its cards either.
    fn settle_standings(&self, peers: &[DeviceId]) -> Vec<(DeviceId, Settled)> {
        let mut reloaded = false;
        let mut misses = self
            .own_device_misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        peers
            .iter()
            .map(|peer| {
                let mut standing = self.sealer.own_device_standing(peer);
                if matches!(standing, Standing::Unreadable(_)) && misses.contains(peer) {
                    // The second miss in a row: read again before acting.
                    if !reloaded {
                        self.reload_peers();
                        reloaded = true;
                    }
                    standing = self.sealer.own_device_standing(peer);
                }
                let settled = Settled::of(standing, misses.contains(peer));
                if matches!(standing, Standing::Unreadable(_)) {
                    misses.insert(peer.clone());
                } else {
                    misses.remove(peer);
                }
                (peer.clone(), settled)
            })
            .collect()
    }

    /// End the open Mode 3 tasks of every device whose pair is not held as
    /// own-device (mode3.md § 14.2, Withdrawing).
    async fn end_unheld_mode3_tasks(
        &self,
        requesters: &[DeviceId],
        settled: &[(DeviceId, Settled)],
    ) {
        for peer in requesters {
            if let Some((_, Settled::NotHeld(fallback))) = settled.iter().find(|(p, _)| p == peer) {
                self.end_mode3_tasks_with(peer, None, *fallback).await;
            }
        }
    }

    /// End `peer`'s open Mode 3 tasks, which B no longer serves. The
    /// reason is the event's own when there is one: an unpairing or a
    /// device key rotation (`event`, or one under way for the pair), else
    /// an unusable key or an unverified pair. It is `mode3_not_own_device`
    /// otherwise: the mark was withdrawn from a pair that is still
    /// verified. Returns the tasks canceled.
    pub(super) async fn end_mode3_tasks_of(
        &self,
        peer: &DeviceId,
        event: Option<TaskReason>,
    ) -> Vec<String> {
        self.end_mode3_tasks_with(peer, event, None).await
    }

    /// [`Self::end_mode3_tasks_of`], with `fallback` before
    /// `mode3_not_own_device`: the reason for a pair not held because its
    /// record or the store could not be read.
    async fn end_mode3_tasks_with(
        &self,
        peer: &DeviceId,
        event: Option<TaskReason>,
        fallback: Option<TaskReason>,
    ) -> Vec<String> {
        let reason = event
            .or_else(|| self.sealer.retiring_reason(peer))
            .or_else(|| self.orch.peer_refusal(peer))
            .or(fallback)
            .unwrap_or(TaskReason::Mode3NotOwnDevice);
        match self.orch.cancel_open_mode3_tasks_of(peer, reason).await {
            Ok(canceled) => {
                if !canceled.is_empty() {
                    batonly_core::elog!(
                        "batonly-connector: {peer} is not held as an own device; canceled its {} open Mode 3 task(s) ({reason})",
                        canceled.len()
                    );
                }
                canceled
            }
            Err(e) => {
                batonly_core::elog!(
                    "batonly-connector: canceling the Mode 3 tasks of {peer}: {e}; will retry"
                );
                Vec::new()
            }
        }
    }

    /// Whether the cards about to be built for `peer` say that B holds the
    /// pair as own-device. Recorded before a card says so: a claim that
    /// could not be recorded is not made, since its withdrawal could not
    /// be sent later.
    pub(super) fn card_claim(&self, peer: &DeviceId) -> CardClaim {
        let key = card_key(peer);
        let wire = &self.sealer.wire;
        let said = matches!(wire.meta(&key), Ok(Some(_)));
        let own_device = self.holds_own_device(peer) && (said || wire.set_meta(&key, "1").is_ok());
        CardClaim { own_device, said }
    }

    /// The cards built under `claim` were sent to `peer` (`sent`), or not.
    /// Cards that claimed the mark leave the claim recorded whatever
    /// happened since they were built: a clear whose sync took the record
    /// away meanwhile is then followed by cards without it at the next
    /// sync.
    pub(super) fn cards_sent(&self, peer: &DeviceId, claim: CardClaim, sent: bool) {
        let key = card_key(peer);
        if sent && claim.own_device {
            if let Err(e) = self.sealer.wire.set_meta(&key, "1") {
                batonly_core::elog!(
                    "batonly-connector: recording that the cards sent to {peer} say it is an own device: {e}"
                );
            }
            return;
        }
        let withdrawn = sent && !claim.own_device;
        let never_made = !sent && claim.own_device && !claim.said;
        if withdrawn || never_made {
            let _ = self.sealer.wire.delete_meta(&key);
        }
    }

    /// Send the Agent Cards again to every device whose last cards (`said`:
    /// those that claimed the mark) say something else about the mark
    /// than holds now. A pair [`Settled::Waiting`] keeps its cards for now.
    fn reissue_changed_cards(
        &self,
        peers: &[DeviceId],
        said: &[DeviceId],
        settled: &[(DeviceId, Settled)],
    ) {
        for peer in peers {
            let held = match settled.iter().find(|(p, _)| p == peer) {
                Some((_, Settled::Held)) => true,
                Some((_, Settled::NotHeld(_))) => false,
                Some((_, Settled::Waiting)) | None => continue,
            };
            if held == said.contains(peer) {
                continue;
            }
            // Cards the relay's refusals dropped go again, with what
            // holds then, once it takes this peer's envelopes
            // (`Shared::resend_state`): not tried on every tick meanwhile.
            if self.cards_wait_to_resend(peer) {
                continue;
            }
            // Held, with no grant in force: no card to send, and nothing
            // to write until there is one (the grant's cards say it then).
            if held
                && !matches!(
                    self.grant_for(peer),
                    Ok(Some(g)) if g.status == batonly_core::grant::GrantStatus::Active
                )
            {
                continue;
            }
            // No card of this device is in force for it: nothing to take
            // back, and the next grant's cards say what holds then. Any
            // other failure is tried again on the next tick.
            if let Err(DaemonError::NoGrant(_) | DaemonError::UnknownPeer(_)) =
                self.send_cards(peer, super::Cause::Own, &[])
                && !held
            {
                let _ = self.sealer.wire.delete_meta(&card_key(peer));
            }
        }
    }

    /// Whether a `card.update` for `peer` was dropped while the relay
    /// refused its envelopes and waits to be sent again
    /// (`Shared::resend_state`, which builds the cards with what holds
    /// then).
    fn cards_wait_to_resend(&self, peer: &DeviceId) -> bool {
        matches!(
            self.sealer.wire.meta(&format!("{}{peer}", super::RESEND)),
            Ok(Some(v)) if super::LostState::parse(&v).lost("card.update")
        )
    }

    /// Log the marks cleared while no connector ran ([`clear_offline`]).
    fn log_offline_clears(&self) {
        let wire = &self.sealer.wire;
        for (key, at) in wire.meta_prefixed(CLEARED_OFFLINE).unwrap_or_default() {
            batonly_core::elog!(
                "batonly-connector: the own-device mark of {} was cleared while the connector was stopped ({}): this device's user withdrew it",
                batonly_core::log::untrusted(&key[CLEARED_OFFLINE.len()..]),
                batonly_core::log::untrusted(&at)
            );
            let _ = wire.delete_meta(&key);
        }
    }

    /// The [`OP_SET`] and [`OP_CLEAR`] commands. `None` for another op.
    pub(super) async fn own_device_command(&self, op: &str, body: &Value) -> Option<Value> {
        if ![OP_SET, OP_CLEAR].contains(&op) {
            return None;
        }
        let Some(peer) = body
            .get("peer")
            .and_then(Value::as_str)
            .and_then(|p| p.parse::<DeviceId>().ok())
        else {
            return Some(command_refusal(
                cmd_code::NO_PEER_NAMED,
                "no peer named",
                json!({}),
            ));
        };
        let refused = |r: &Refusal| command_refusal(r.code(), r.to_string(), json!({}));
        if op == OP_SET {
            let Some(shown) = body
                .get("shown")
                .and_then(|s| serde_json::from_value::<Shown>(s.clone()).ok())
            else {
                return Some(refused(&Refusal::NoConfirmation));
            };
            return Some(match self.set_own_device(&peer, &shown) {
                Ok(already) => {
                    self.sync_own_device().await;
                    json!({"ok": true, "peer": peer, "own_device": true, "already": already})
                }
                Err(r) => refused(&r),
            });
        }
        // Clearing needs no pin to be loaded: whatever is there is cleared.
        let cleared = self.clear_own_device(&peer, Why::Withdrawn);
        let canceled = self.end_mode3_tasks_of(&peer, None).await;
        self.sync_own_device().await;
        let mut out = json!({
            "ok": true, "peer": peer, "own_device": false,
            "was_marked": cleared.was_marked, "canceled": canceled,
        });
        if let Some(e) = cleared.save_error {
            out["save_error"] = json!(e);
        }
        Some(out)
    }
}

/// How a pair stands for its running Mode 3 tasks and its cards
/// ([`Shared::settle_standings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settled {
    /// Held as own-device.
    Held,
    /// Not held; with the reason for its tasks when only reads failed
    /// (twice in a row).
    NotHeld(Option<TaskReason>),
    /// Not held for now, because one read failed: new tasks are refused,
    /// and the running ones and the cards wait for the next read.
    Waiting,
}

impl Settled {
    /// How a pair that stands so settles, when the pass before found it
    /// unreadable too (`missed_before`) or not.
    fn of(standing: Standing, missed_before: bool) -> Self {
        match standing {
            Standing::Held => Self::Held,
            Standing::NotHeld => Self::NotHeld(None),
            Standing::Unreadable(reason) if missed_before => Self::NotHeld(Some(reason)),
            Standing::Unreadable(_) => Self::Waiting,
        }
    }
}

/// What the cards of one `card.update` say about the mark
/// ([`Shared::card_claim`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CardClaim {
    /// The cards are built with `own_device`.
    pub(super) own_device: bool,
    /// The cards before them were too.
    said: bool,
}

/// Withdraw the mark for `peer` while no connector runs on `data_dir`:
/// the record is saved without it, under the connector's own lock, so
/// none can start and load the old record meanwhile. Returns whether the
/// record had the mark; `None` when a connector runs (the caller sends it
/// [`OP_CLEAR`] instead) and nothing was done.
///
/// # Errors
///
/// A pairing session is running, or the record can't be read or saved.
pub fn clear_offline(data_dir: &Path, peer: &DeviceId) -> Result<Option<bool>, DaemonError> {
    let dir = DataDir::new(data_dir);
    let Some(_lock) = device_dir::lock_file(&dir.daemon_lock_path()).map_err(super::setup)? else {
        return Ok(None);
    };
    // A pairing writes peer files too.
    if dir.pairing_in_progress() {
        return Err(DaemonError::Peer(
            "a pairing is running on this device; try again once it has finished".into(),
        ));
    }
    // The confirmation goes first, as the connector does it: without it
    // the pair is not held, whatever its record says, and a connector that
    // starts later saves the record without the mark itself. Withdrawing
    // also dismisses why an earlier mark was cleared.
    let wire = WireStore::open(&connector_dir(data_dir).join("wire.sqlite"));
    let unconfirmed = wire
        .as_ref()
        .is_ok_and(|w| w.delete_meta(&confirmed_key(peer)).is_ok());
    if let Ok(w) = &wire {
        let _ = w.delete_meta(&cleared_by_key(peer));
    }
    let mut stored = match dir.load_peer(peer) {
        Ok(Some(s)) => s,
        Ok(None) => return Err(DaemonError::UnknownPeer(peer.clone())),
        Err(e) if unconfirmed => {
            if let Ok(w) = &wire {
                // For the connector's log, once one runs.
                let _ = w.set_meta(
                    &format!("{CLEARED_OFFLINE}{peer}"),
                    &Timestamp::now().to_string(),
                );
            }
            return Err(DaemonError::Peer(format!(
                "its record could not be read ({e}); the mark's confirmation is removed from the connector's store, so the device is not held as your own device, and the connector saves its record without the mark once it can read it"
            )));
        }
        Err(e) => return Err(super::setup(e)),
    };
    // The confirmation could not be removed (the store could not be
    // opened, or the row deleted): the withdrawal is not complete.
    let unfinished = |saved: &str| {
        let why = match &wire {
            Ok(_) => "its row could not be deleted".to_owned(),
            Err(e) => format!("the store could not be opened: {e}"),
        };
        DaemonError::Peer(format!(
            "{saved}, but the mark's confirmation could not be removed from the connector's store ({why}), so the withdrawal is not complete; run this again, or start the connector, which finishes it"
        ))
    };
    if !stored.record.own_device {
        return if unconfirmed {
            Ok(Some(false))
        } else {
            Err(unfinished("the record has no mark"))
        };
    }
    // Noted in the connector's store first, as the connector does: if the
    // record can't be saved, a connector that starts later still holds
    // the pair unmarked and saves the record itself.
    let now = Timestamp::now().to_string();
    let note = wire
        .as_ref()
        .is_ok_and(|w| w.set_meta(&format!("{CLEARED}{peer}"), &now).is_ok());
    let noted = unconfirmed || note;
    stored.record.own_device = false;
    if let Err(e) = dir.save_peer(&stored) {
        return Err(DaemonError::Peer(if noted {
            format!(
                "the record could not be saved without the mark ({e}); the withdrawal is noted, and the connector applies it when it starts"
            )
        } else {
            format!(
                "the record could not be saved without the mark, so the device is still marked: {e}"
            )
        }));
    }
    if let Ok(w) = &wire {
        // The note stays while the confirmation may still be there: the
        // connector finishes the withdrawal when it starts.
        if unconfirmed {
            let _ = w.delete_meta(&format!("{CLEARED}{peer}"));
        }
        // For the connector's log, once one runs.
        let _ = w.set_meta(&format!("{CLEARED_OFFLINE}{peer}"), &now);
    }
    if !unconfirmed {
        return Err(unfinished("the record is saved without the mark"));
    }
    Ok(Some(true))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use batonly_core::crypto::{DeviceIdentity, DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{Role, SafetyCode};

    use super::*;
    use crate::clock::SystemClock;

    /// A pair verified with the version 2 code and marked.
    fn marked(seed: u8) -> PeerRecord {
        let key = DeviceKey::from_seed(&[seed; 32]);
        let now = Timestamp::now();
        PeerRecord {
            device_id: key.device_id(),
            name: None,
            enc_key: EncKeyStatement::sign(
                &key,
                &EncryptionSecret::generate().unwrap().public_key(),
                now,
            ),
            relay: "wss://relay.example".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: now,
            safety_code: SafetyCode::from_hash(&[0; 64]),
            safety_code_verified: true,
            safety_code_version: SAFETY_CODE_VERSION,
            safety_code_verified_at: Some(now),
            role: Role::Inviter,
            own_device: true,
            joined_by_link: false,
        }
    }

    /// B's user's confirmation of `record`'s mark, in `s`'s store.
    fn confirm(s: &Sealer, record: &PeerRecord) {
        let c = Confirmed {
            paired_at: record.paired_at,
            verified_at: record.verified_at(),
            kid: record.enc_key.kid.as_str().to_owned(),
            at: Some(Timestamp::now()),
        };
        s.wire
            .set_meta(
                &confirmed_key(&record.device_id),
                &serde_json::to_string(&c).unwrap(),
            )
            .unwrap();
    }

    fn sealer(dir: &Path, peers: &[PeerRecord]) -> Sealer {
        Sealer::new(
            WireStore::open_in_memory().unwrap(),
            DataDir::new(dir),
            DeviceIdentity::generate(Timestamp::now()).unwrap(),
            peers
                .iter()
                .map(|p| (p.device_id.clone(), p.clone()))
                .collect::<HashMap<_, _>>(),
            Arc::new(SystemClock),
        )
    }

    /// Holding a pair as own-device needs all of: the mark in the record,
    /// a pair verified with the version 2 code, and a usable key. Every
    /// other state is not held, and says why it could not be marked.
    #[test]
    fn a_pair_is_held_only_while_marked_and_verified_with_the_version_2_code() {
        let dir = tempfile::tempdir().unwrap();
        let held = marked(1);
        let mut not_marked = marked(2);
        not_marked.own_device = false;
        let mut unverified = marked(3);
        unverified.safety_code_verified = false;
        let mut old_code = marked(4);
        old_code.safety_code_version = 1;
        let mut bad_key = marked(5);
        bad_key.enc_key = EncKeyStatement::sign(
            &DeviceKey::from_seed(&[5; 32]),
            &[0u8; 32],
            Timestamp::now(),
        );
        let mut both = marked(6);
        both.safety_code_verified = false;
        both.enc_key = bad_key.enc_key.clone();
        both.device_id = DeviceKey::from_seed(&[6; 32]).device_id();
        let s = sealer(
            dir.path(),
            &[
                held.clone(),
                not_marked.clone(),
                unverified.clone(),
                old_code.clone(),
                bad_key.clone(),
                both.clone(),
            ],
        );
        for r in [&held, &not_marked, &unverified, &old_code, &bad_key, &both] {
            confirm(&s, r);
        }
        assert!(s.holds_own_device(&held.device_id));
        assert_eq!(s.verified_v2(&held.device_id), Ok(held.clone()));
        // Verified, so it could be marked; not held without the mark.
        assert_eq!(s.verified_v2(&not_marked.device_id), Ok(not_marked.clone()));
        assert!(!s.holds_own_device(&not_marked.device_id));
        for (record, why) in [
            (&unverified, Refusal::Unverified),
            (&old_code, Refusal::OldCode),
            (&bad_key, Refusal::KeyUnusable),
            // The key comes first, as for a task.
            (&both, Refusal::KeyUnusable),
        ] {
            assert_eq!(
                s.verified_v2(&record.device_id),
                Err(why.clone()),
                "{why:?}"
            );
            assert_eq!(Refusal::of_record(record), Some(why));
            assert!(record.own_device && !s.holds_own_device(&record.device_id));
        }
        // No pin loaded: not paired, or a record that could not be read.
        let stranger = DeviceKey::from_seed(&[9; 32]).device_id();
        assert_eq!(s.verified_v2(&stranger), Err(Refusal::NotPaired));
        assert!(!s.holds_own_device(&stranger));
    }

    /// What this device keeps in memory about a pair also ends the hold:
    /// a failed check whose flag could not be saved, a mark cleared whose
    /// record could not be saved, a record the last reload could not read,
    /// and an unpairing or a device key rotation that was accepted.
    #[test]
    fn a_hold_ends_with_what_only_memory_knows() {
        let dir = tempfile::tempdir().unwrap();
        let p = marked(1);
        let id = p.device_id.clone();
        let s = sealer(dir.path(), std::slice::from_ref(&p));
        confirm(&s, &p);
        assert!(s.holds_own_device(&id));

        s.flagged.lock().unwrap().insert(id.clone());
        assert_eq!(s.verified_v2(&id), Err(Refusal::Unverified));
        assert!(!s.holds_own_device(&id));
        s.flagged.lock().unwrap().clear();
        assert!(s.holds_own_device(&id));

        // Cleared in memory only: it could be marked again, and is not held.
        s.set_unmarked(&id, true);
        assert!(s.verified_v2(&id).is_ok());
        assert!(!s.holds_own_device(&id));
        s.set_unmarked(&id, false);
        assert!(s.holds_own_device(&id));

        s.unread.lock().unwrap().insert(id.clone());
        assert!(matches!(s.verified_v2(&id), Err(Refusal::Unreadable(_))));
        assert!(!s.holds_own_device(&id));
        s.unread.lock().unwrap().clear();
        assert!(s.holds_own_device(&id));

        // From the moment a `pair.remove` or a rotation is accepted, with
        // the reason its tasks end with; the first one stands.
        s.retire(&id, TaskReason::PeerUnpaired);
        s.retire(&id, TaskReason::PeerKeyRotated);
        assert_eq!(s.retiring_reason(&id), Some(TaskReason::PeerUnpaired));
        assert_eq!(s.verified_v2(&id), Err(Refusal::Ending));
        assert!(!s.holds_own_device(&id));
        s.retired(&id);
        assert_eq!(s.retiring_reason(&id), None);
    }

    /// A cleared mark is noted in the store before its record is touched:
    /// the pair is not held from then on, in a later run too, until the
    /// record is known to be saved without the mark.
    #[test]
    fn a_cleared_mark_is_noted_in_the_store_until_its_record_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let p = marked(1);
        let id = p.device_id.clone();
        let open = || {
            Sealer::new(
                WireStore::open(&dir.path().join("wire.sqlite")).unwrap(),
                DataDir::new(dir.path()),
                DeviceIdentity::generate(Timestamp::now()).unwrap(),
                HashMap::from([(id.clone(), p.clone())]),
                Arc::new(SystemClock),
            )
        };
        let s = open();
        confirm(&s, &p);
        assert!(s.holds_own_device(&id));
        s.note_cleared(&id);
        assert!(!s.holds_own_device(&id));
        // The confirmation is gone at once.
        assert_eq!(s.wire.meta(&confirmed_key(&id)).unwrap(), None);
        // Even one written back (a store restored from a backup, say) does
        // not hold the pair while the note is there.
        confirm(&s, &p);
        drop(s);

        // The next run reads the note before anything is admitted.
        let s = open();
        s.load_cleared().unwrap();
        assert!(!s.holds_own_device(&id), "the record still has the mark");
        // The record saved without the mark: the note goes, and so does
        // the confirmation.
        s.cleared_saved(&id);
        assert_eq!(s.wire.meta_prefixed(CLEARED).unwrap(), Vec::new());
        assert_eq!(s.wire.meta(&confirmed_key(&id)).unwrap(), None);
        drop(s);
        let s = open();
        s.load_cleared().unwrap();
        assert!(
            !s.holds_own_device(&id),
            "the record's mark alone holds nothing"
        );
        // Marked again (a new confirmation): held.
        confirm(&s, &p);
        assert!(s.holds_own_device(&id));

        // A pin that is gone takes its note and its confirmation with it.
        s.note_cleared_by(&id, ClearedBy::KeyChange);
        s.note_cleared(&id);
        confirm(&s, &p);
        s.retired(&id);
        assert_eq!(s.wire.meta_prefixed(CLEARED).unwrap(), Vec::new());
        assert_eq!(s.wire.meta_prefixed(CONFIRMED).unwrap(), Vec::new());
    }

    /// From the moment an unpairing or a device key rotation is accepted,
    /// the confirmation is gone from the store too: a connector stopped
    /// before the pin is gone does not hold the pair when it starts.
    #[test]
    fn an_accepted_unpairing_or_rotation_deletes_the_confirmation_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = marked(1);
        let id = p.device_id.clone();
        let open = || {
            Sealer::new(
                WireStore::open(&dir.path().join("wire.sqlite")).unwrap(),
                DataDir::new(dir.path()),
                DeviceIdentity::generate(Timestamp::now()).unwrap(),
                HashMap::from([(id.clone(), p.clone())]),
                Arc::new(SystemClock),
            )
        };
        for reason in [TaskReason::PeerUnpaired, TaskReason::PeerKeyRotated] {
            let s = open();
            confirm(&s, &p);
            assert!(s.holds_own_device(&id));
            s.retire(&id, reason);
            assert_eq!(s.wire.meta(&confirmed_key(&id)).unwrap(), None, "{reason}");
            // Stopped before the pin was gone: the next run loads it.
            drop(s);
            let s = open();
            s.load_cleared().unwrap();
            assert!(!s.holds_own_device(&id), "{reason}");
        }
    }

    /// A pair is held only with B's user's confirmation in the store for
    /// its current pin: none, one for an earlier pin (`paired_at`), or
    /// one that does not parse holds nothing. When the words were last
    /// compared and the encryption key ID are not compared: a
    /// re-verification that matches and a routine encryption key update
    /// keep the hold.
    #[test]
    fn a_mark_is_held_only_with_its_confirmation_for_this_pin() {
        let dir = tempfile::tempdir().unwrap();
        let p = marked(1);
        let id = p.device_id.clone();
        let s = sealer(dir.path(), std::slice::from_ref(&p));
        assert_eq!(s.verified_v2(&id), Ok(p.clone()));
        assert!(!s.holds_own_device(&id), "no confirmation");

        let mut earlier = p.clone();
        earlier.paired_at = p.paired_at.plus_seconds(-60);
        confirm(&s, &earlier);
        assert!(
            !s.holds_own_device(&id),
            "a confirmation for an earlier pin"
        );

        s.wire.set_meta(&confirmed_key(&id), "{").unwrap();
        assert!(
            !s.holds_own_device(&id),
            "a confirmation that does not parse"
        );

        confirm(&s, &p);
        assert!(s.holds_own_device(&id));

        // A row without `at` (when it was confirmed, for the log only)
        // still reads, and holds the same.
        let row = Confirmed {
            at: None,
            ..s.confirmed(&id).unwrap().unwrap()
        };
        let text = serde_json::to_string(&row).unwrap();
        assert!(!text.contains("\"at\""), "{text}");
        s.wire.set_meta(&confirmed_key(&id), &text).unwrap();
        assert_eq!(s.confirmed(&id).unwrap(), Some(row));
        assert!(s.holds_own_device(&id));
        confirm(&s, &p);
        assert!(s.confirmed(&id).unwrap().unwrap().at.is_some());

        // Re-verified since, and its encryption key rotated: still held.
        let mut later = p.clone();
        later.safety_code_verified_at = Some(p.verified_at().plus_seconds(3600));
        later.enc_key = EncKeyStatement::sign(
            &DeviceKey::from_seed(&[1; 32]),
            &EncryptionSecret::generate().unwrap().public_key(),
            Timestamp::now(),
        );
        assert_ne!(later.enc_key.kid, p.enc_key.kid);
        s.peers.write().unwrap().insert(id.clone(), later);
        assert!(s.holds_own_device(&id));

        // Another device's confirmation holds nothing for this one.
        let other = marked(2);
        confirm(&s, &other);
        s.peers
            .write()
            .unwrap()
            .insert(other.device_id.clone(), other.clone());
        s.wire.delete_meta(&confirmed_key(&id)).unwrap();
        assert!(!s.holds_own_device(&id));
        assert!(s.holds_own_device(&other.device_id));
    }

    /// A record read from its file with the mark but without a
    /// confirmation for its pin is unmarked and saved so; with one, it is
    /// left alone, and a record that gained it is noted. A clear under way
    /// unmarks it in memory only (the tick saves the file).
    #[test]
    fn a_record_marked_without_its_confirmation_is_saved_unmarked() {
        let dir = tempfile::tempdir().unwrap();
        let p = marked(1);
        let id = p.device_id.clone();
        let s = sealer(dir.path(), std::slice::from_ref(&p));
        let stored = |record: &PeerRecord| StoredPeer {
            record: record.clone(),
            last_seq_sent: 0,
            last_seq_received: 0,
            seen: Vec::new(),
            peer_paired_at_ms: None,
        };
        let on_disk = || s.dir.load_peer(&id).unwrap().unwrap().record.own_device;
        s.dir.save_peer(&stored(&p)).unwrap();

        // No confirmation: unmarked, in the file too.
        let mut read = stored(&p);
        assert_eq!(s.check_mark(&mut read, Some(true)), MarkCheck::Unconfirmed);
        assert!(!read.record.own_device && !on_disk());

        // One for an earlier pin: the same, and that confirmation goes.
        s.dir.save_peer(&stored(&p)).unwrap();
        let mut earlier = p.clone();
        earlier.paired_at = p.paired_at.plus_seconds(-60);
        confirm(&s, &earlier);
        let mut read = stored(&p);
        assert_eq!(s.check_mark(&mut read, None), MarkCheck::Unconfirmed);
        assert!(!read.record.own_device && !on_disk());
        assert_eq!(s.wire.meta(&confirmed_key(&id)).unwrap(), None);

        // With its confirmation: left alone; noted when it is new here.
        s.dir.save_peer(&stored(&p)).unwrap();
        confirm(&s, &p);
        let mut read = stored(&p);
        assert_eq!(s.check_mark(&mut read, Some(true)), MarkCheck::Confirmed);
        assert_eq!(s.check_mark(&mut read, None), MarkCheck::Confirmed);
        assert_eq!(
            s.check_mark(&mut read, Some(false)),
            MarkCheck::GainedConfirmed
        );
        assert!(read.record.own_device && on_disk());

        // A clear under way.
        s.set_unmarked(&id, true);
        let mut read = stored(&p);
        assert_eq!(s.check_mark(&mut read, Some(true)), MarkCheck::Clearing);
        assert!(!read.record.own_device);
        s.set_unmarked(&id, false);

        let mut not_marked = stored(&p);
        not_marked.record.own_device = false;
        assert_eq!(
            s.check_mark(&mut not_marked, Some(true)),
            MarkCheck::NotMarked
        );
    }

    /// A pair not held only because a read failed waits for the next pass:
    /// its running tasks and cards are left alone the first time, and end
    /// with the read's reason when the next read fails too.
    #[test]
    fn one_failed_read_waits_for_a_second() {
        let unread = Standing::Unreadable(TaskReason::PeerUnverified);
        assert_eq!(Settled::of(unread, false), Settled::Waiting);
        assert_eq!(
            Settled::of(unread, true),
            Settled::NotHeld(Some(TaskReason::PeerUnverified))
        );
        for missed in [false, true] {
            assert_eq!(Settled::of(Standing::Held, missed), Settled::Held);
            assert_eq!(
                Settled::of(Standing::NotHeld, missed),
                Settled::NotHeld(None)
            );
        }
        // A record the last reload could not read.
        let dir = tempfile::tempdir().unwrap();
        let p = marked(1);
        let s = sealer(dir.path(), std::slice::from_ref(&p));
        s.unread.lock().unwrap().insert(p.device_id.clone());
        assert_eq!(s.own_device_standing(&p.device_id), unread);
    }

    /// What `pair list` is told about a mark a key change or *Doesn't
    /// match* cleared: stable codes, and the wording.
    #[test]
    fn cleared_by_notes_have_codes_and_wording() {
        for by in [ClearedBy::KeyChange, ClearedBy::DoesntMatch] {
            assert_eq!(ClearedBy::from_code(by.code()), Some(by));
        }
        assert_eq!(ClearedBy::from_code("other"), None);
        assert_eq!(
            ClearedBy::KeyChange.text(),
            "own-device mark cleared by a key change; compare the safety words, then mark it again if it is yours"
        );
    }

    /// Each refusal has its own code, and the one for an unusable key is
    /// the task reason's.
    #[test]
    fn refusals_have_stable_codes() {
        let all = [
            Refusal::NotPaired,
            Refusal::Ending,
            Refusal::KeyUnusable,
            Refusal::Unverified,
            Refusal::OldCode,
            Refusal::Unreadable("x".into()),
            Refusal::Changed,
            Refusal::NoConfirmation,
            Refusal::NotSaved("x".into()),
        ];
        let codes: std::collections::BTreeSet<&str> = all.iter().map(Refusal::code).collect();
        assert_eq!(codes.len(), all.len());
        assert_eq!(
            Refusal::KeyUnusable.code(),
            TaskReason::PeerKeyUnusable.as_str()
        );
        for r in &all {
            assert_ne!(r.to_string(), "");
        }
    }
}
