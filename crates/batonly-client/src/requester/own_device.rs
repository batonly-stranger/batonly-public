//! The own-device mark on A's side
//! ([pairing.md § Own devices](../../../../docs/protocol/pairing.md#own-devices),
//! [mode3.md § 14](../../../../docs/protocol/mode3.md#14-mode-3a-own-devices-and-mode-3b-reserved)).
//!
//! Mode 3 runs only between a person's own devices. Batonly has no
//! accounts, so that two paired devices belong to one person is something
//! only that person can say, on each device, about the other. This
//! device's answer is `own_device` in the pair's record.
//!
//! - **Set and cleared by this device's user only**
//!   ([`Requester::mark_own_device`], [`Requester::unmark_own_device`]).
//!   Nothing received sets it: no message, grant, Agent Card or pairing
//!   link, and not the other device having marked this one.
//! - **Held** ([`Requester::own_device_standing`], the one rule every
//!   Mode 3 check goes through): the record has the mark, and this device
//!   treats the pair as verified with the current safety code: not
//!   flagged (in its file, or apart from it), no re-check owed for a
//!   rotated key, not being unpaired, and a pinned key that can be used.
//!   A record or store that can't be read counts as not held.
//! - **Cleared for the user** when this device accepts a device key
//!   rotation for the pair (`peers.rs`: the new pin starts unmarked) and
//!   when its user answers *Doesn't match* in a re-verification
//!   (`reverify.rs`). A note says so until the user marks the pair again,
//!   withdraws the mark or unpairs; while the note is there the pair
//!   counts as unmarked whatever its file says, so a clearing that could
//!   not be written to the file still holds. A failed or incomplete
//!   re-verification leaves the mark in the record, without effect until
//!   a re-verification matches.
//! - **Mode 3 is offered and sent** only while this device holds the pair
//!   **and** the agent's latest verified card has `own_device: true` in
//!   its Mode 3 entry ([`Requester::mode3_send_allowed`]). B's card can
//!   hold A back and never moves it forward: it never sets the mark and
//!   never raises a notice.
//! - **When either stops being true** ([`Requester::end_mode3_unheld`]): a
//!   Mode 3 task still queued here ends as A's own outcome
//!   `mode3_needs_own_device`, nothing sent; an open one is canceled as
//!   the user's cancel when this device stopped holding the pair. Tasks
//!   that A's unpairing or the peer's key rotation ends keep those
//!   reasons (`peers.rs`).
//!
//! **For the Mode 3 orchestration** (not on this branch):
//! [`Requester::mode3_pair_allowed`] is the check to make at every
//! `tunnel.request`, at every stream attach and at startup before a
//! sandbox is re-attached or resumed; a failed check is handled as a
//! withdrawal (close the tunnel ends, destroy the sandboxes after the
//! copy-out), and a late `tunnel.request` from a pair that is not held is
//! dropped with no answer (mode3.md § 2.2).

use std::collections::{HashMap, HashSet};

use batonly_core::grant::Grant;
use batonly_core::pairing::{PeerRecord, SAFETY_CODE_VERSION};
use batonly_core::types::DeviceId;
use batonly_relay_client::device_dir::{DataDir, DataDirError, StoredPeer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::peers::{RETIRE, pending_rotations};
use super::{ENV, Requester, RequesterError, Result, now, now_ms};
use crate::model::{
    DeliveryState, Mode3OwnDevice, Speaker, TaskState, TaskView, TimelineEntry, reason,
};
use crate::store::{OutboxEntry, Store};

/// Meta key prefix: the own-device mark of this pair was cleared for the
/// user, by device ID; the value is `{"by", "at"}` (`by`:
/// [`CLEARED_BY_KEY_ROTATION`] or [`CLEARED_BY_NO_MATCH`]). Kept until
/// the user marks the pair again, withdraws the mark, or the pair is
/// forgotten. While it is there the pair counts as unmarked.
pub(super) const CLEARED: &str = "requester/own_device_cleared/";
/// Meta key prefix: this device's user confirmed, here, that the peer is
/// their own device, by the peer's device ID: `{"paired_at",
/// "verified_at", "kid"}` of the pin it was confirmed for. Written only by
/// [`Requester::mark_own_device`], after the confirmation; deleted when
/// the mark is withdrawn or cleared, and when the pair is forgotten. The
/// mark in the pair's file counts only with a record for its device ID
/// whose `paired_at` is the pin's ([`Confirmation::binds`]): a mark written
/// straight into the file, or a file restored from an old backup, is not
/// one. `verified_at` and `kid` are kept for the record, never compared
/// (a re-verification that matches, or a routine encryption key rotation,
/// changes nothing).
pub(super) const CONFIRMED: &str = "own_device_confirmed/";
/// Meta key prefix: a Mode 3 request whose push was started and not
/// answered by the relay, by envelope ID. The relay may hold it, so its
/// task is no longer "never sent" ([`Requester::end_mode3_unheld`]).
pub(super) const PUSHING: &str = "requester/mode3_pushing/";
/// Meta key prefix: a Mode 3 task whose request was taken back after a
/// push with no answer ([`PUSHING`]), and which still owes B a cancel by
/// its message ID and its own ending, by local ID: `{"why", "params",
/// "request"}`. Written in the same transaction as the taking back, and
/// deleted once the task has ended, so a crash in between is finished by
/// the next pass ([`Requester::end_mode3_unheld`]).
pub(super) const CANCEL_OWED: &str = "requester/mode3_cancel_owed/";
/// Meta key prefix: the history of a pair's own-device mark, by device
/// ID: a JSON array of [`OwnDeviceEvent`]s, oldest first, the newest
/// [`HISTORY_MAX`] kept. A's durable record of when the mark was set and
/// cleared, and why (A's side keeps no log file of its own). A key that a
/// rotation replaces hands its history on to the new key, and its own row
/// goes; when a pair is forgotten otherwise (unpaired, or a refused
/// rotation), its history moves to [`HISTORY_GONE`].
pub(super) const HISTORY: &str = "requester/own_device_history/";
/// Meta key: the own-device history of pairs that are gone, as one JSON
/// array of [`GoneOwnDeviceEvent`]s, oldest first, the newest
/// [`HISTORY_GONE_MAX`] kept, so what devices that were paired once leave
/// behind stays bounded.
pub(super) const HISTORY_GONE: &str = "requester/own_device_history_gone";
/// How many events of pairs that are gone are kept, all pairs together.
const HISTORY_GONE_MAX: usize = 100;
/// How many events a pair's history keeps.
const HISTORY_MAX: usize = 32;
/// [`OwnDeviceEvent::change`]: the mark was set.
pub const CHANGE_SET: &str = "set";
/// [`OwnDeviceEvent::change`]: the mark was cleared.
pub const CHANGE_CLEARED: &str = "cleared";
/// [`OwnDeviceEvent::by`]: this device's user, with the confirmation
/// (set) or by withdrawing it (cleared).
pub const BY_USER: &str = "user";
/// [`OwnDeviceEvent::by`]: the mark could not be saved after all.
pub const BY_NOT_SAVED: &str = "not_saved";
/// [`OwnDeviceEvent::by`]: the pair was unpaired (by either device), and
/// the mark went with its record.
pub const BY_UNPAIRED: &str = "unpaired";
/// The mark was cleared because the device moved to a new device key.
pub const CLEARED_BY_KEY_ROTATION: &str = "key_rotation";
/// The mark was cleared because this device's user said the safety words
/// don't match.
pub const CLEARED_BY_NO_MATCH: &str = "no_match";

/// Refusal code: the pair's record or this app's store can't be read, so
/// the mark can't be set (it fails closed).
pub const PAIR_UNREADABLE: &str = "pair_unreadable";
/// Refusal code: the pair was verified with the old safety code;
/// re-verify it first.
pub const PEER_OLD_CODE: &str = "peer_old_code";
/// Refusal code: the device is not paired (or is being unpaired).
pub const PEER_UNPAIRED: &str = "peer_unpaired";
/// Refusal code: the pair is not verified (flagged, or a re-check is
/// owed).
pub const PEER_UNVERIFIED: &str = "peer_unverified";
/// Refusal code: the pinned encryption key can't be used.
pub const PEER_KEY_UNUSABLE: &str = "peer_key_unusable";

/// Refusal code: the pair changed since the confirmation was shown (it
/// was re-verified, or is another record now): show it again.
pub const CONFIRMATION_STALE: &str = "confirmation_stale";

/// One entry of a pair's own-device history ([`HISTORY`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDeviceEvent {
    /// When (RFC 3339 UTC).
    pub at: String,
    /// [`CHANGE_SET`] or [`CHANGE_CLEARED`].
    pub change: String,
    /// Why: [`BY_USER`], [`CLEARED_BY_KEY_ROTATION`],
    /// [`CLEARED_BY_NO_MATCH`], [`BY_NOT_SAVED`] or [`BY_UNPAIRED`].
    pub by: String,
}

/// One entry of the own-device history of a pair that is gone
/// ([`HISTORY_GONE`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoneOwnDeviceEvent {
    /// The device ID the pair had.
    pub device: String,
    #[serde(flatten)]
    pub event: OwnDeviceEvent,
}

/// One entry of [`own_device_events`]: an own-device history event, the
/// device ID it is about, and where it came from. As JSON it is
/// `{device, at, change, by}`, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnDeviceHistoryEntry {
    /// The device ID.
    pub device: String,
    #[serde(flatten)]
    pub event: OwnDeviceEvent,
    /// From the list of pairs that are gone ([`HISTORY_GONE`]): an
    /// earlier pairing with this device ID, whether or not it is paired
    /// again now.
    #[serde(skip)]
    pub earlier_pairing: bool,
    /// How its stamp reads as a time, as used for the order.
    #[serde(skip)]
    pub time: StampTime,
}

/// How an own-device history stamp reads as a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampTime {
    /// A time: it places the entry among other pairs' entries.
    Readable,
    /// Not a stamp in the stored form: not used for the order.
    Unreadable,
    /// A stamp more than a day past this computer's clock: not used for
    /// the order.
    Ahead,
}

impl StampTime {
    /// How `at` reads, by this computer's clock now.
    #[must_use]
    pub fn of(at: &str) -> Self {
        read_stamp(at, now().unix_millis()).0
    }
}

/// How far past this computer's clock a history stamp may be and still be
/// used for the order: a day. One further ahead (`9999-12-31T23:59:59Z`)
/// would always look like the latest event.
const HISTORY_AHEAD_MAX_MS: i64 = 24 * 60 * 60 * 1000;

/// How `at` reads ([`StampTime`]), and as milliseconds since the Unix
/// epoch when it is [`StampTime::Readable`].
fn read_stamp(at: &str, now_ms: i64) -> (StampTime, Option<i64>) {
    match at.parse::<batonly_core::types::Timestamp>() {
        Err(_) => (StampTime::Unreadable, None),
        Ok(t) if t.unix_millis() > now_ms.saturating_add(HISTORY_AHEAD_MAX_MS) => {
            (StampTime::Ahead, None)
        }
        Ok(t) => (StampTime::Readable, Some(t.unix_millis())),
    }
}

/// Every own-device event this device holds, oldest first: those of the
/// pairs it has ([`own_device_history`]), and those of pairs that are gone
/// ([`HISTORY_GONE`], `earlier_pairing`), each with its device ID. Rows
/// that can't be read count as empty.
///
/// Each device's events keep the order they were stored in, which is the
/// order they happened in, so the last one listed for a paired device is
/// the last change `pair list` shows (unless the store changes between the
/// two reads). The entries of an earlier pairing of a device ID that is
/// paired again come before the current pairing's, whatever their stamps
/// say. Time only interleaves the events of different devices (see
/// [`interleave`]).
///
/// # Errors
///
/// The store fails.
pub fn own_device_events(store: &Store) -> Result<Vec<OwnDeviceHistoryEntry>> {
    let entry =
        |device: String, event: OwnDeviceEvent, earlier_pairing: bool| OwnDeviceHistoryEntry {
            device,
            event,
            earlier_pairing,
            time: StampTime::Readable,
        };
    let mut rows: Vec<Vec<OwnDeviceHistoryEntry>> = Vec::new();
    // Pairs that are gone share one stored list: one row per device,
    // each in the list's order.
    for e in gone_history(store)? {
        let e = entry(e.device, e.event, true);
        match rows
            .iter_mut()
            .find(|r| r.first().is_some_and(|f| f.device == e.device))
        {
            Some(row) => row.push(e),
            None => rows.push(vec![e]),
        }
    }
    for (k, v) in store.meta_prefixed(HISTORY)? {
        let device = k[HISTORY.len()..].to_owned();
        let events: Vec<OwnDeviceEvent> = serde_json::from_str(&v).unwrap_or_default();
        let live = events
            .into_iter()
            .map(|event| entry(device.clone(), event, false));
        // A device ID paired again: its earlier pairing's events, then
        // this pairing's, in one row.
        match rows
            .iter_mut()
            .find(|r| r.first().is_some_and(|f| f.device == device))
        {
            Some(row) => row.extend(live),
            None => rows.push(live.collect()),
        }
    }
    Ok(interleave(rows))
}

/// The entries of `rows` (each one device's, in stored order) in one
/// list, oldest first, each row's order kept, each entry's
/// [`OwnDeviceHistoryEntry::time`] set.
///
/// Each entry gets a key: its parsed time (in milliseconds, so a
/// whole-second stamp, "...:12Z", comes before "...:12.050Z" of the same
/// second, which as text it would follow), but never less than the key
/// of the entry before it in its row, so a clock that stepped back
/// cannot reorder a device's events. A stamp that is not
/// [`StampTime::Readable`] takes the key of the entry before it (the
/// first of a row: the oldest possible). Rows are then merged by key; on
/// equal keys the earlier row first, and within a row the stored order.
fn interleave(rows: Vec<Vec<OwnDeviceHistoryEntry>>) -> Vec<OwnDeviceHistoryEntry> {
    let now_ms = now().unix_millis();
    let mut keyed: Vec<(i64, usize, usize, OwnDeviceHistoryEntry)> = Vec::new();
    for (r, row) in rows.into_iter().enumerate() {
        let mut prev = i64::MIN;
        for (i, mut e) in row.into_iter().enumerate() {
            let (time, ms) = read_stamp(&e.event.at, now_ms);
            e.time = time;
            if let Some(t) = ms {
                prev = prev.max(t);
            }
            keyed.push((prev, r, i, e));
        }
    }
    keyed.sort_by_key(|&(key, r, i, _)| (key, r, i));
    keyed.into_iter().map(|(.., e)| e).collect()
}

/// The stored history of pairs that are gone, oldest first.
fn gone_history(store: &Store) -> Result<Vec<GoneOwnDeviceEvent>> {
    Ok(store
        .meta(HISTORY_GONE)?
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default())
}

/// The stored history of `peer`'s own-device mark, oldest first. A row
/// that can't be read counts as empty.
///
/// # Errors
///
/// The store fails.
pub fn own_device_history(store: &Store, peer: &DeviceId) -> Result<Vec<OwnDeviceEvent>> {
    Ok(store
        .meta(&format!("{HISTORY}{peer}"))?
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default())
}

/// The history row of `to` with one more event, on top of `from`'s
/// history (`from` is `to`, except for a key a rotation replaces).
fn history_row(
    store: &Store,
    from: &DeviceId,
    to: &DeviceId,
    change: &str,
    by: &str,
) -> Result<(String, String)> {
    let mut events = own_device_history(store, from)?;
    events.push(OwnDeviceEvent {
        at: now().to_string(),
        change: change.to_owned(),
        by: by.to_owned(),
    });
    let keep = events.len().saturating_sub(HISTORY_MAX);
    let row = serde_json::to_string(&events[keep..])
        .map_err(|e| RequesterError::Invalid(e.to_string()))?;
    Ok((format!("{HISTORY}{to}"), row))
}

/// One [`CONFIRMED`] record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Confirmation {
    paired_at: String,
    verified_at: String,
    kid: String,
}

impl Confirmation {
    /// The record for a confirmation given for the pin `r`.
    fn of(r: &PeerRecord) -> Self {
        Self {
            paired_at: r.paired_at.to_string(),
            verified_at: r.verified_at().to_string(),
            kid: r.enc_key.kid.to_string(),
        }
    }

    /// Whether it was given for the pin `r` (whose device ID is the
    /// record's key): the same pairing, by `paired_at`. A device key
    /// rotation or a new pairing is another pin.
    fn binds(&self, r: &PeerRecord) -> bool {
        self.paired_at == r.paired_at.to_string()
    }
}

/// The [`CONFIRMED`] record of `peer`, if there is one that can be read.
fn confirmation(store: &Store, peer: &DeviceId) -> Result<Option<Confirmation>> {
    Ok(store
        .meta(&format!("{CONFIRMED}{peer}"))?
        .and_then(|v| serde_json::from_str(&v).ok()))
}

/// How this device stands on the own-device mark for one pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnDeviceStanding {
    /// Marked, and the pair counts as verified with the current code:
    /// this device holds the pair as own-device.
    Held,
    /// Verified with the current code, but not marked (never, withdrawn,
    /// or cleared for the user and not set again).
    NotMarked,
    /// Flagged unverified, or a re-check is owed (a rotated key).
    Unverified,
    /// Verified with the old (version 1) code: re-verified first.
    OldCode,
    /// The pinned encryption key can't be used.
    KeyUnusable,
    /// No record, or the pair is being forgotten (`pair.remove` sent or
    /// accepted, a rotated-away key).
    NotPaired,
    /// The pair's record or the store could not be read.
    Unreadable,
}

impl OwnDeviceStanding {
    /// Whether this device holds the pair as own-device.
    #[must_use]
    pub fn held(self) -> bool {
        self == Self::Held
    }

    /// Why the pair can't be marked now, as a code; `None` when it can be
    /// (or already is).
    #[must_use]
    pub fn blocked(self) -> Option<&'static str> {
        match self {
            Self::Held | Self::NotMarked => None,
            Self::Unverified => Some(PEER_UNVERIFIED),
            Self::OldCode => Some(PEER_OLD_CODE),
            Self::KeyUnusable => Some(PEER_KEY_UNUSABLE),
            Self::NotPaired => Some(PEER_UNPAIRED),
            Self::Unreadable => Some(PAIR_UNREADABLE),
        }
    }
}

/// What decides the standing of every pair beyond its own record, read
/// once: the pairs being forgotten, the rotations waiting for a re-check,
/// the pairs flagged apart from their files, and the marks cleared for
/// the user.
pub(super) struct MarkWorld {
    retiring: HashSet<String>,
    /// Old and new device IDs of the rotations waiting for A's re-check.
    rotating: HashSet<String>,
    flagged: super::reverify::FlaggedApart,
    /// Why each cleared mark was cleared, by device ID.
    cleared: HashMap<String, String>,
    /// When each pair whose history ends in a "set" was marked, by device
    /// ID.
    since: HashMap<String, String>,
    /// The user's confirmations, by device ID ([`CONFIRMED`]).
    confirmed: HashMap<String, Confirmation>,
}

impl MarkWorld {
    /// # Errors
    ///
    /// The store fails: no pair's standing is known then.
    pub(super) fn load(dir: &std::path::Path, store: &Store) -> Result<Self> {
        let retiring = store
            .meta_prefixed(RETIRE)?
            .into_iter()
            .map(|(k, _)| k[RETIRE.len()..].to_owned())
            .collect();
        let rotating = pending_rotations(store)?
            .into_iter()
            .flat_map(|p| [p.old.as_str().to_owned(), p.new.as_str().to_owned()])
            .collect();
        let cleared = store
            .meta_prefixed(CLEARED)?
            .into_iter()
            .map(|(k, v)| {
                let by = serde_json::from_str::<Value>(&v)
                    .ok()
                    .and_then(|v| v.get("by").and_then(Value::as_str).map(str::to_owned))
                    // A row that can't be read still says "cleared".
                    .unwrap_or_default();
                (k[CLEARED.len()..].to_owned(), by)
            })
            .collect();
        let since = store
            .meta_prefixed(HISTORY)?
            .into_iter()
            .filter_map(|(k, v)| {
                let last = serde_json::from_str::<Vec<OwnDeviceEvent>>(&v)
                    .ok()?
                    .pop()
                    .filter(|e| e.change == CHANGE_SET)?;
                Some((k[HISTORY.len()..].to_owned(), last.at))
            })
            .collect();
        let confirmed = store
            .meta_prefixed(CONFIRMED)?
            .into_iter()
            .filter_map(|(k, v)| {
                let c = serde_json::from_str::<Confirmation>(&v).ok()?;
                Some((k[CONFIRMED.len()..].to_owned(), c))
            })
            .collect();
        Ok(Self {
            retiring,
            rotating,
            flagged: super::reverify::FlaggedApart::load(dir, store)?,
            cleared,
            since,
            confirmed,
        })
    }

    /// Whether the pair whose record is `r` is marked: its file says so,
    /// no clearing is noted, and this user's confirmation is recorded for
    /// this pin ([`CONFIRMED`]). Verified or not.
    pub(super) fn marked(&self, r: &PeerRecord) -> bool {
        let id = r.device_id.as_str();
        r.own_device
            && !self.cleared.contains_key(id)
            && self.confirmed.get(id).is_some_and(|c| c.binds(r))
    }

    /// Whether `r`'s file says marked with no confirmation of this user's
    /// for it (and no clearing noted): written by something else, or an
    /// old file put back. Not honoured.
    pub(super) fn unconfirmed(&self, r: &PeerRecord) -> bool {
        r.own_device && !self.cleared.contains_key(r.device_id.as_str()) && !self.marked(r)
    }

    /// **The rule** (pairing.md § Own devices): how this device stands on
    /// the mark for the pair whose record, as its file holds it, is `r`.
    pub(super) fn standing(&self, r: &PeerRecord) -> OwnDeviceStanding {
        let id = r.device_id.as_str();
        // From the moment `pair.remove` is sent or accepted, and for a key
        // a rotation replaced.
        if self.retiring.contains(id) {
            return OwnDeviceStanding::NotPaired;
        }
        // A re-check is owed from the moment a rotation is accepted until
        // a re-verification of the new key matches; a flag counts whether
        // the file holds it or not.
        if self.rotating.contains(id) || !r.safety_code_verified || self.flagged.has(id) {
            return OwnDeviceStanding::Unverified;
        }
        if r.safety_code_version < SAFETY_CODE_VERSION {
            return OwnDeviceStanding::OldCode;
        }
        if r.enc_key_invalid() {
            return OwnDeviceStanding::KeyUnusable;
        }
        if !self.marked(r) {
            return OwnDeviceStanding::NotMarked;
        }
        OwnDeviceStanding::Held
    }

    /// Why the mark of device `id` was cleared for the user, if it was
    /// and they have not set it again.
    pub(super) fn cleared_by(&self, id: &str) -> Option<&str> {
        self.cleared.get(id).map(String::as_str)
    }

    /// Since when device `id` has been marked, by its history: when the
    /// mark was last set, if nothing cleared it since.
    pub(super) fn marked_since(&self, id: &str) -> Option<&str> {
        self.since.get(id).map(String::as_str)
    }
}

/// The standing of the pair with `peer`, from its file in `dir` and from
/// `store` ([`MarkWorld::standing`]), with the record it was read from: the
/// one a caller that goes on to change the pair's file writes back, so
/// what was checked is what is saved. The requester adds what this process
/// knows ([`Requester::own_device_standing`]).
pub(super) fn read_standing(
    dir: &DataDir,
    store: &Store,
    peer: &DeviceId,
) -> (OwnDeviceStanding, Option<StoredPeer>) {
    let Ok(world) = MarkWorld::load(dir.root(), store) else {
        return (OwnDeviceStanding::Unreadable, None);
    };
    match dir.load_peer(peer) {
        Ok(Some(mut stored)) if stored.record.device_id == *peer => {
            if world.unconfirmed(&stored.record) {
                drop_unconfirmed(dir, &mut stored);
            }
            // Unmarked in the file: a confirmation still recorded (its
            // removal failed, or was cut short) goes, so a marked file put
            // back later is not taken for one the user confirmed.
            if !stored.record.own_device
                && world.confirmed.contains_key(peer.as_str())
                && let Err(e) = store.delete_meta(&format!("{CONFIRMED}{peer}"))
            {
                batonly_core::elog!("batonly: removing the own-device confirmation of {peer}: {e}");
            }
            (world.standing(&stored.record), Some(stored))
        }
        Ok(Some(_)) | Err(_) => (OwnDeviceStanding::Unreadable, None),
        Ok(None) => (OwnDeviceStanding::NotPaired, None),
    }
}

/// A pair file that says marked with no confirmation of this user's
/// behind it ([`MarkWorld::unconfirmed`]): the mark is taken out of the
/// file, and that is logged. It counts as unmarked whether or not the file
/// can be written.
fn drop_unconfirmed(dir: &DataDir, stored: &mut StoredPeer) {
    let peer = stored.record.device_id.clone();
    let name = stored
        .record
        .name
        .as_deref()
        .map_or_else(|| "no name".to_owned(), batonly_core::log::untrusted);
    stored.record.own_device = false;
    let saved = dir.save_peer(stored);
    batonly_core::elog!(
        "batonly: the pair file of {peer} ({name}) said it is marked as your own device, but you never confirmed that on this computer: not honoured{}",
        match saved {
            Ok(_) => ", and taken out of the file".to_owned(),
            Err(e) => format!(" (the file could not be written: {e})"),
        }
    );
}

/// Whether the latest verified card `peer` sent for `agent` under `grant`
/// has `own_device: true` in its Mode 3 entry (agent-card.md): what B's
/// connector says while it holds the pair as own-device. Read from the
/// card A holds for the agent, the newest revision that verified (kept
/// even when it offers no mode A's app can use, so an older one never
/// stands in for it), and verified again here
/// ([`crate::cards::verified_mode3_own_device`]). No such card, a card
/// that no longer verifies against the grant, or a store that can't be
/// read: false.
///
/// It can hold Mode 3 back and nothing else: it is never written to the
/// pair's record and never raises a notice.
pub(super) fn card_marks_in(store: &Store, grant: &Grant, peer: &DeviceId, agent: &str) -> bool {
    let key = format!(
        "{}{agent}",
        super::card_prefix(peer, grant.grant_id.as_str())
    );
    store
        .meta(&key)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .filter(|card| {
            crate::cards::verified_agent_id(card, grant, peer, now()).as_deref() == Ok(agent)
        })
        .is_some_and(|card| crate::cards::verified_mode3_own_device(&card, grant, peer, now()))
}

/// The refusal for a Mode 3 send, resubmission or tunnel to a pair that is
/// not own-device on both devices: `mode3_needs_own_device {missing}`.
fn needs_own_device(own: Mode3OwnDevice) -> RequesterError {
    // This device learns of the other mark only from a card with a Mode 3
    // entry, so "not marked" there can also be "not shared yet".
    let unseen = if own.other_device {
        ""
    } else {
        " If it is marked there already: this computer learns of that mark only once the other one shares Mode 3 with it (there `batonly grant issue <this computer>`, naming each mode to keep with its own `--mode` before `--mode 3`, because naming any replaces the grant's list and the first is the default; then `batonly task sync` here)."
    };
    RequesterError::Coded {
        code: reason::MODE3_NEEDS_OWN_DEVICE,
        params: own.params(),
        message: reason::explain_for(reason::MODE3_NEEDS_OWN_DEVICE, &own.params())
            .unwrap_or("Mode 3 only works between your own devices.")
            .replace("B's computer", "the other device")
            + unseen
            + " See `batonly pair own --help`.",
    }
}

/// The refusal for marking a pair that can't be marked now.
fn mark_refused(standing: OwnDeviceStanding, peer: &DeviceId) -> RequesterError {
    let message = match standing {
        OwnDeviceStanding::Unverified => format!(
            "this pair is not verified, so it can't be marked as your own device. Compare the safety words first (`batonly pair verify {peer}`, or `batonly pair confirm {peer}` after a key change), then mark it"
        ),
        OwnDeviceStanding::OldCode => format!(
            "this pair was verified with the old safety code. Re-verify it first (`batonly pair verify {peer}`), then mark it"
        ),
        OwnDeviceStanding::KeyUnusable => format!(
            "this device's encryption key can't be used, so it can't be marked as your own device; pair again (remove this pair first: `batonly pair remove {peer}`)"
        ),
        OwnDeviceStanding::NotPaired => format!("{peer} is not paired"),
        OwnDeviceStanding::Unreadable | OwnDeviceStanding::Held | OwnDeviceStanding::NotMarked => {
            "this pair's record or Batonly's own store can't be read right now, so nothing was marked. Try again; if this stays, check the data directory".to_owned()
        }
    };
    RequesterError::Coded {
        code: standing.blocked().unwrap_or(PAIR_UNREADABLE),
        params: Map::new(),
        message,
    }
}

/// The agent ID of a task (`<device id>/<agent id>`).
fn agent_of(t: &TaskView) -> &str {
    t.agent_key.split_once('/').map_or("", |(_, a)| a)
}

impl Requester {
    /// How this device stands on the own-device mark for the pair with
    /// `peer`: **the one helper every Mode 3 check uses.** The pair's
    /// record is read from its file each time, with the store's record of
    /// unpairings, rotations and flags ([`MarkWorld::standing`]), and with
    /// what this process knows beyond them: a peer it has not loaded, a
    /// flag it could not write down, and everything
    /// [`Self::refuse_unverified`] refuses. Anything that can't be read
    /// counts against the pair.
    #[must_use]
    pub fn own_device_standing(&self, peer: &DeviceId) -> OwnDeviceStanding {
        self.read_own_device(peer).0
    }

    /// [`Self::own_device_standing`], with the record it was read from
    /// (when the pair's file could be read and names `peer`).
    fn read_own_device(&self, peer: &DeviceId) -> (OwnDeviceStanding, Option<StoredPeer>) {
        let (standing, stored) = read_standing(&self.dir, &self.store, peer);
        if !matches!(
            standing,
            OwnDeviceStanding::Held | OwnDeviceStanding::NotMarked
        ) {
            return (standing, stored);
        }
        let Some(rec) = self.peers.get(peer) else {
            return (OwnDeviceStanding::NotPaired, stored);
        };
        // What this process holds says so at once, whatever the store
        // answers: the pin it loaded (the checks of
        // [`Self::refuse_unverified`] that read nothing), and a flag it
        // could not write down.
        if !rec.safety_code_verified || rec.enc_key_invalid() || self.reverify_flagged_here(peer) {
            return (OwnDeviceStanding::Unverified, stored);
        }
        // The store, read once per fact. One that can't be read says
        // nothing about the pair: not "flagged", not held either (P1: a
        // read error is not a withdrawal). Nothing below reads it again
        // in a way that takes an error for a flag.
        let Ok(flag_row) = self.store.meta(&super::reverify::unrecorded_key(peer)) else {
            return (OwnDeviceStanding::Unreadable, None);
        };
        let Ok(rotations) = super::peers::pending_rotations(&self.store) else {
            return (OwnDeviceStanding::Unreadable, None);
        };
        if flag_row.is_some() || rotations.iter().any(|p| &p.new == peer || &p.old == peer) {
            return (OwnDeviceStanding::Unverified, stored);
        }
        (standing, stored)
    }

    /// Whether the pair's record carries this user's own-device mark, in
    /// effect or not: what a *Doesn't match* in a re-verification clears,
    /// so its prompt and its safety words can say so (mode3.md § 14.3). A
    /// mark cleared for the user (its note) is not; a file that can't be
    /// read counts as marked if this process read it marked.
    #[must_use]
    pub fn own_device_marked(&self, peer: &DeviceId) -> bool {
        let Ok(world) = MarkWorld::load(self.dir.root(), &self.store) else {
            return false;
        };
        let filed = self.dir.load_peer(peer).ok().flatten();
        match filed {
            Some(s) if s.record.device_id == *peer => world.marked(&s.record),
            _ => self.peers.get(peer).is_some_and(|r| world.marked(r)),
        }
    }

    /// Whether this device holds the pair with `peer` as own-device
    /// ([`Self::own_device_standing`]).
    #[must_use]
    pub fn holds_own_device(&self, peer: &DeviceId) -> bool {
        self.own_device_standing(peer).held()
    }

    /// **The check for the Mode 3 orchestration** (module docs): `Ok` only
    /// while this device holds the pair with `peer` as own-device. To be
    /// called at every `tunnel.request`, at every stream attach, and at
    /// startup before a sandbox is re-attached or resumed.
    ///
    /// # Errors
    ///
    /// `mode3_needs_own_device {missing: "this_device"}`.
    pub fn mode3_pair_allowed(&self, peer: &DeviceId) -> Result<()> {
        if self.holds_own_device(peer) {
            return Ok(());
        }
        Err(needs_own_device(Mode3OwnDevice {
            this_device: false,
            // Not looked at here: this device's own half decides.
            other_device: true,
        }))
    }

    /// [`card_marks_in`] for the grant `peer` issued to this device. No
    /// grant, or one that can't be read: false.
    fn card_marks_own_device(&self, peer: &DeviceId, agent: &str) -> bool {
        let Ok(Some(grant)) = self.grant(peer) else {
            return false;
        };
        card_marks_in(&self.store, &grant, peer, agent)
    }

    /// Both halves of Mode 3's own-device rule for `agent` on `peer`:
    /// whether this device holds the pair, and whether B's latest verified
    /// card says B does.
    #[must_use]
    pub fn mode3_own_device(&self, peer: &DeviceId, agent: &str) -> Mode3OwnDevice {
        Mode3OwnDevice {
            this_device: self.holds_own_device(peer),
            other_device: self.card_marks_own_device(peer, agent),
        }
    }

    /// The check before a Mode 3 task or resubmission to `agent` on
    /// `peer` is sent, and before a key is minted for one: this device
    /// holds the pair as own-device, and B's latest verified card says B
    /// does.
    ///
    /// # Errors
    ///
    /// `mode3_needs_own_device {missing}`.
    pub fn mode3_send_allowed(&self, peer: &DeviceId, agent: &str) -> Result<()> {
        let own = self.mode3_own_device(peer, agent);
        if own.both() {
            Ok(())
        } else {
            Err(needs_own_device(own))
        }
    }

    /// [`Self::mode3_send_allowed`] for a key about to be minted for the
    /// stored task `local_id`, if that is a Mode 3 task (a renewal, or the
    /// first key of an attempt B started by itself). A task not stored yet
    /// is a send, which made the check already.
    pub(super) fn mode3_key_allowed(&self, local_id: &str, peer: &DeviceId) -> Result<()> {
        match self.store.task(local_id)? {
            Some(t) if t.mode == 3 => self.mode3_send_allowed(peer, agent_of(&t)),
            _ => Ok(()),
        }
    }

    /// Whether the pair with `peer` can be marked now: asked before the
    /// confirmation is shown, which is not offered for a pair that can't
    /// be (mode3.md § 14.3).
    ///
    /// # Errors
    ///
    /// As [`Self::mark_own_device`] refuses.
    pub fn can_mark_own_device(&self, peer: &DeviceId) -> Result<()> {
        let standing = self.own_device_standing(peer);
        if standing.blocked().is_some() {
            return Err(mark_refused(standing, peer));
        }
        Ok(())
    }

    /// Mark the pair with `peer` as this user's own device. Only ever
    /// called for this device's user, after the confirmation of
    /// mode3.md § 14.3 (the CLI's prompt, the app's dialog): nothing
    /// received leads here.
    ///
    /// # Errors
    ///
    /// Refused with a code, and nothing changed, unless the pair counts as
    /// verified with the current safety code and its record and the store
    /// can be read: `peer_unverified`, `peer_old_code`,
    /// `peer_key_unusable`, `peer_unpaired`, `pair_unreadable`.
    pub fn mark_own_device(&mut self, peer: &DeviceId) -> Result<()> {
        let unreadable = || mark_refused(OwnDeviceStanding::Unreadable, peer);
        // An unpairing or rotation recorded but not carried out yet.
        self.finish_retirements().map_err(|_| unreadable())?;
        // One read of the pair's file: the record that is checked is the
        // record that is written back.
        let (standing, stored) = self.read_own_device(peer);
        if standing.blocked().is_some() {
            return Err(mark_refused(standing, peer));
        }
        let mut stored = stored.ok_or_else(unreadable)?;
        if standing == OwnDeviceStanding::Held {
            return Ok(());
        }
        // The history and this user's confirmation first: no mark without
        // its entry, and none that counts without the confirmation.
        let (key, row) =
            history_row(&self.store, peer, peer, CHANGE_SET, BY_USER).map_err(|_| unreadable())?;
        let confirmed =
            serde_json::to_string(&Confirmation::of(&stored.record)).map_err(|_| unreadable())?;
        self.store
            .write_meta(
                &[(key, row), (format!("{CONFIRMED}{peer}"), confirmed)],
                &[],
            )
            .map_err(|_| unreadable())?;
        let saved = if stored.record.own_device {
            Ok(())
        } else {
            stored.record.own_device = true;
            self.dir.save_peer(&stored).map(|_| ())
        };
        // The note that it was cleared goes last: while it is there the
        // pair counts as unmarked, so a failure here leaves it unmarked.
        let saved = saved
            .map_err(RequesterError::from)
            .and_then(|()| Ok(self.store.delete_meta(&format!("{CLEARED}{peer}"))?));
        if let Err(e) = saved {
            batonly_core::elog!("batonly: marking {peer} as an own device: {e}");
            // Not marked after all: the file says so again, and so does
            // the history.
            let _ = self.drop_mark(peer, Some(BY_NOT_SAVED));
            self.log_cleared(peer, BY_NOT_SAVED);
            return Err(unreadable());
        }
        self.peers.insert(peer.clone(), stored.record);
        batonly_core::elog!("batonly: {peer} is now marked as this user's own device");
        Ok(())
    }

    /// [`Self::mark_own_device`] for a confirmation shown from this app's
    /// own state: `verified_at` is the pair's `PeerView.verified_at` as the
    /// confirmation showed it. Refused when the pair's record has changed
    /// since (it was re-verified, or pinned anew): what the user confirmed
    /// is no longer what would be marked.
    ///
    /// # Errors
    ///
    /// `confirmation_stale`, or as [`Self::mark_own_device`] refuses.
    pub fn mark_own_device_as_shown(&mut self, peer: &DeviceId, verified_at: &str) -> Result<()> {
        self.can_mark_own_device(peer)?;
        let current = self
            .dir
            .load_peer(peer)
            .ok()
            .flatten()
            .filter(|s| s.record.device_id == *peer)
            .map(|s| s.record.verified_at().to_string());
        if current.as_deref() != Some(verified_at) {
            return Err(RequesterError::Coded {
                code: CONFIRMATION_STALE,
                params: Map::new(),
                message: "this pair changed since the confirmation was shown; nothing was marked"
                    .into(),
            });
        }
        self.mark_own_device(peer)
    }

    /// Withdraw the own-device mark of the pair with `peer`. Always
    /// allowed, whatever the pair's state, and it needs nothing from the
    /// other device. Mode 3 between the two ends at once
    /// ([`Self::end_mode3_unheld`]). Returns whether the pair was marked.
    ///
    /// # Errors
    ///
    /// The mark could not be withdrawn in the pair's file **and** could
    /// not be noted in the store: it may still be set. (One of the two is
    /// enough for the pair to count as unmarked.)
    pub fn unmark_own_device(&mut self, peer: &DeviceId) -> Result<bool> {
        let was = self.drop_mark(peer, None)?;
        if was {
            self.log_cleared(peer, BY_USER);
            batonly_core::elog!("batonly: the own-device mark of {peer} was withdrawn");
        }
        if let Err(e) = self.end_mode3_unheld() {
            batonly_core::elog!("batonly: ending the Mode 3 tasks of {peer}: {e}");
        }
        Ok(was)
    }

    /// Clear the mark of `peer` for the user: this device's user said the
    /// safety words don't match (pairing.md § Own devices). A note keeps
    /// it cleared until they mark the pair again.
    pub(super) fn clear_mark_no_match(&mut self, peer: &DeviceId) {
        match self.drop_mark(peer, Some(CLEARED_BY_NO_MATCH)) {
            Ok(true) => self.log_cleared(peer, CLEARED_BY_NO_MATCH),
            Ok(false) => {}
            Err(e) => batonly_core::elog!("batonly: clearing the own-device mark of {peer}: {e}"),
        }
    }

    /// Add "cleared, `by`" to `peer`'s own-device history. A failure is
    /// logged: clearing never waits for its record.
    fn log_cleared(&self, peer: &DeviceId, by: &str) {
        let logged = history_row(&self.store, peer, peer, CHANGE_CLEARED, by)
            .and_then(|(key, row)| Ok(self.store.set_meta(&key, &row)?));
        if let Err(e) = logged {
            batonly_core::elog!(
                "batonly: recording that the own-device mark of {peer} was cleared: {e}"
            );
        }
    }

    /// Take the mark out of `peer`'s record. With `by`, it was cleared
    /// for the user: a note says so, and only if the pair was marked.
    /// Without, the user withdrew it: an earlier note goes. Returns
    /// whether the record was marked (the caller writes the history).
    fn drop_mark(&mut self, peer: &DeviceId, by: Option<&str>) -> Result<bool> {
        let key = format!("{CLEARED}{peer}");
        let marked_here = self.peers.get(peer).is_some_and(|r| r.own_device);
        // This user's confirmation goes first, however the rest goes: a
        // crash after it leaves a file that says marked with nothing
        // behind it, which counts as unmarked (it fails closed).
        if let Err(e) = self.store.delete_meta(&format!("{CONFIRMED}{peer}")) {
            batonly_core::elog!("batonly: removing the own-device confirmation of {peer}: {e}");
        }
        // In the file: what the next start reads. A file that names
        // another device is not this pair's: nothing is written to it.
        let filed = self.dir.load_peer(peer).and_then(|stored| match stored {
            Some(stored) if stored.record.device_id != *peer => Err(DataDirError(format!(
                "the peer file of {peer} names another device"
            ))),
            Some(mut stored) if stored.record.own_device => {
                stored.record.own_device = false;
                self.dir.save_peer(&stored).map(|_| true)
            }
            _ => Ok(false),
        });
        if let Some(r) = self.peers.get_mut(peer) {
            r.own_device = false;
        }
        let was = marked_here || matches!(filed, Ok(true));
        // The note: while it is there the pair counts as unmarked, so it
        // stands in for a file that could not be written.
        let noted = if (by.is_some() && was) || filed.is_err() {
            let by = by.unwrap_or_default();
            self.store
                .set_meta(&key, &json!({"by": by, "at": now()}).to_string())
        } else if by.is_none() {
            self.store.delete_meta(&key)
        } else {
            Ok(())
        };
        match (filed, noted) {
            (_, Ok(())) => Ok(was),
            // The file is right; only the note is off (kept, or not
            // written): the pair is unmarked either way.
            (Ok(_), Err(e)) => {
                batonly_core::elog!("batonly: noting the own-device mark of {peer}: {e}");
                Ok(was)
            }
            (Err(e), Err(_)) => Err(e.into()),
        }
    }

    /// The meta rows that record a mark cleared by an accepted device key
    /// rotation from `old` to `new`: the note for the user, and the
    /// history (handed on to the new key, with the clearing). None if
    /// `old` was not marked. It was if its file says so, or the record
    /// this process holds does (the file is what another process, such as
    /// the CLI, changed), or its own note of a clearing was still there
    /// (a key that rotates again before the user marked it anew).
    pub(super) fn plan_cleared_by_rotation(
        &self,
        old: &PeerRecord,
        new: &DeviceId,
    ) -> std::result::Result<Vec<(String, String)>, String> {
        let peer = &old.device_id;
        let noted = self
            .store
            .meta(&format!("{CLEARED}{peer}"))
            .map_err(|e| e.to_string())?
            .is_some();
        // A mark counts only with this user's confirmation for the pin.
        let confirmed = confirmation(&self.store, peer)
            .map_err(|e| e.to_string())?
            .is_some_and(|c| c.binds(old));
        let filed = confirmed
            && self
                .dir
                .load_peer(peer)
                .ok()
                .flatten()
                .is_some_and(|s| s.record.device_id == *peer && s.record.own_device);
        let marked = confirmed && old.own_device;
        if !(marked || filed || noted) {
            // Never marked now: its history (if any) still goes on with
            // the device, as it is.
            return Ok(self
                .store
                .meta(&format!("{HISTORY}{peer}"))
                .map_err(|e| e.to_string())?
                .map(|row| vec![(format!("{HISTORY}{new}"), row)])
                .unwrap_or_default());
        }
        let mut rows = vec![(
            format!("{CLEARED}{new}"),
            json!({"by": CLEARED_BY_KEY_ROTATION, "at": now()}).to_string(),
        )];
        // A key that was itself never marked (only its note stood) has
        // nothing new to record.
        if marked || filed {
            rows.push(
                history_row(
                    &self.store,
                    peer,
                    new,
                    CHANGE_CLEARED,
                    CLEARED_BY_KEY_ROTATION,
                )
                .map_err(|e| e.to_string())?,
            );
        } else if let Some(row) = self
            .store
            .meta(&format!("{HISTORY}{peer}"))
            .map_err(|e| e.to_string())?
        {
            rows.push((format!("{HISTORY}{new}"), row));
        }
        Ok(rows)
    }

    /// The pair with `peer` is forgotten (`finish_retirements`): so is the
    /// note about its mark, and its own-device history leaves its row.
    /// `handed_on`: a key an accepted rotation replaced, whose history the
    /// new key took on (`plan_cleared_by_rotation`): its row just goes.
    /// Otherwise the history moves to [`HISTORY_GONE`], with one more
    /// event if the pair was still marked: cleared by `by`
    /// ([`BY_UNPAIRED`], or [`CLEARED_BY_KEY_ROTATION`] for a refused
    /// rotation). Safe to run again: a row that has moved is not there.
    pub(super) fn forget_mark(&self, peer: &DeviceId, handed_on: bool, by: &str) -> Result<()> {
        let note = format!("{CLEARED}{peer}");
        let row = format!("{HISTORY}{peer}");
        let confirmed = format!("{CONFIRMED}{peer}");
        if handed_on {
            return Ok(self.store.write_meta(&[], &[note, row, confirmed])?);
        }
        let noted = self.store.meta(&note)?.is_some();
        let confirmation = confirmation(&self.store, peer)?;
        // Its file is still there until the pin goes, right after this.
        let marked = self.dir.load_peer(peer).ok().flatten().is_some_and(|s| {
            s.record.device_id == *peer
                && s.record.own_device
                && confirmation.as_ref().is_some_and(|c| c.binds(&s.record))
        });
        let mut events = own_device_history(&self.store, peer)?;
        if marked && !noted {
            events.push(OwnDeviceEvent {
                at: now().to_string(),
                change: CHANGE_CLEARED.to_owned(),
                by: by.to_owned(),
            });
        }
        if events.is_empty() {
            return Ok(self.store.write_meta(&[], &[note, row, confirmed])?);
        }
        let mut gone = gone_history(&self.store)?;
        gone.extend(events.into_iter().map(|event| GoneOwnDeviceEvent {
            device: peer.as_str().to_owned(),
            event,
        }));
        let keep = gone.len().saturating_sub(HISTORY_GONE_MAX);
        let gone = serde_json::to_string(&gone[keep..])
            .map_err(|e| RequesterError::Invalid(e.to_string()))?;
        // One transaction: the history is in one place or the other.
        Ok(self
            .store
            .write_meta(&[(HISTORY_GONE.to_owned(), gone)], &[note, row, confirmed])?)
    }

    /// End the Mode 3 tasks that may no longer run (mode3.md § 14.2,
    /// *Withdrawing*). For each Mode 3 task that has not ended, to a pair
    /// that is not own-device on both devices:
    ///
    /// - **still queued here** (its request has not left the outbox): the
    ///   request is taken back and the task ends as A's own outcome
    ///   `mode3_needs_own_device {missing}`, with no state. Nothing is
    ///   sent for it, and a key minted for it is released unsent. A grant
    ///   that can no longer be used is looked at first: the task then ends
    ///   with the grant's own reason ([`Self::grant_unusable`]);
    /// - **open** (sent), and this device stopped holding the pair: it is
    ///   canceled as the user's cancel (`CancelTask`, where A can still
    ///   send to the device), and ends here `CANCELED` with
    ///   `mode3_needs_own_device` as A's own outcome;
    /// - open, this device holds the pair, and only B's card stopped
    ///   saying B does: left to B, which ends it.
    ///
    /// A pair being unpaired, or a key a rotation replaced, is skipped:
    /// its tasks end with `peer_unpaired` or `peer_key_rotated`
    /// (`finish_retirements`). A pair whose record or the store can't be
    /// read is not held: its Mode 3 tasks end like any other's. Safe to
    /// run again at any point.
    ///
    /// The Mode 3 orchestration adds its part here: closing the tunnel
    /// ends and destroying the sandboxes of the tasks this ends, and the
    /// tasks waiting for A's sandbox approval.
    ///
    /// # Errors
    ///
    /// The store fails; what is left is done next time.
    pub fn end_mode3_unheld(&mut self) -> Result<()> {
        let open: Vec<TaskView> = self
            .store
            .open_tasks()?
            .into_iter()
            .filter(|t| t.mode == 3 && !t.has_ended())
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let retiring = self.retiring()?;
        for t in open {
            self.end_if_unheld(t, &retiring)?;
        }
        Ok(())
    }

    /// The check [`Self::flush`] makes before it pushes anything about the
    /// stored task `local_id`: [`Mode3Push::Skip`] for a Mode 3 task still
    /// queued here that may no longer be sent. That task is ended
    /// ([`Self::end_mode3_unheld`]), and nothing about it is pushed.
    ///
    /// # Errors
    ///
    /// The store fails: nothing about the task is pushed in this pass.
    pub(super) fn mode3_still_sendable(&mut self, local_id: &str) -> Result<Mode3Push> {
        let Some(t) = self.store.task(local_id)? else {
            return Ok(Mode3Push::Other);
        };
        if t.mode != 3 || t.has_ended() || !is_unsent(&t) {
            return Ok(Mode3Push::Other);
        }
        let retiring = self.retiring()?;
        Ok(match self.end_if_unheld(t, &retiring)? {
            Unheld::Allowed => Mode3Push::Queued,
            Unheld::Ended | Unheld::Held => Mode3Push::Skip,
        })
    }

    /// [`Self::end_mode3_unheld`] for one task.
    fn end_if_unheld(&mut self, t: TaskView, retiring: &[DeviceId]) -> Result<Unheld> {
        let Ok(peer) = Self::task_peer(&t) else {
            return Ok(Unheld::Allowed);
        };
        if retiring.contains(&peer) {
            // Its own reason comes with the unpairing or rotation; nothing
            // is pushed to it meanwhile (`finish_retirements`). That
            // includes a cancel owed by a request given up maybe sent
            // (`finish_owed_cancels`, "A device being forgotten").
            return Ok(Unheld::Allowed);
        }
        // A record or a store that can't be read: not held.
        let standing = self.own_device_standing(&peer);
        let own = Mode3OwnDevice {
            this_device: standing.held(),
            other_device: self.card_marks_own_device(&peer, agent_of(&t)),
        };
        // A grant that can no longer be used: the task still queued ends
        // with the grant's reason, whatever the cards say under it.
        let grant = if is_unsent(&t) {
            self.grant_unusable(&peer)
        } else {
            None
        };
        // Taken back after a push with no answer, and not ended yet (a
        // crash, or a failure, in between): finished now, whatever the
        // pair's standing is today.
        if is_unsent(&t)
            && let Some(owed) = self.store.meta(&format!("{CANCEL_OWED}{}", t.local_id))?
        {
            // Ending it is a give-up decision: not before a sync on this
            // connection has read what waits at the relay, where B's
            // answer to the request may be (`OutboxState::may_drop`).
            if !self.outbox.may_drop() {
                return Ok(Unheld::Held);
            }
            return self.cancel_maybe_sent(t, &peer, &owed);
        }
        if own.both() && grant.is_none() {
            return Ok(Unheld::Allowed);
        }
        let (why, params) = grant
            .clone()
            .unwrap_or((reason::MODE3_NEEDS_OWN_DEVICE, own.params()));
        let owed = json!({"why": why, "params": params}).to_string();
        match self.take_back_unsent(&t, &owed)? {
            TakenBack::Unsent => {
                match grant {
                    Some((why, params)) => {
                        self.end_with(t, Some(TaskState::Rejected), why, params)?;
                    }
                    None => self.end_for_own_device(t, None, own)?,
                }
                return Ok(Unheld::Ended);
            }
            TakenBack::MaybeSent => {
                let owed = self
                    .store
                    .meta(&format!("{CANCEL_OWED}{}", t.local_id))?
                    .unwrap_or(owed);
                return self.cancel_maybe_sent(t, &peer, &owed);
            }
            TakenBack::NotThere => {}
        }
        if !own.this_device && !is_unsent(&t) {
            // The user's cancel, where it can still be sent.
            if t.can_cancel()
                && let Err(e) = self.cancel_task(&t.local_id)
            {
                batonly_core::elog!(
                    "batonly: canceling Mode 3 task {} on {peer}: {}",
                    t.local_id,
                    batonly_core::log::untrusted(&e.to_string())
                );
            }
            self.end_for_own_device(t, Some(TaskState::Canceled), own)?;
            return Ok(Unheld::Ended);
        }
        if is_unsent(&t) {
            // Not sendable, and its request could not be taken back (the
            // store, or it is no longer there): never pushed.
            return Ok(Unheld::Held);
        }
        Ok(Unheld::Allowed)
    }

    /// A Mode 3 task whose request was taken back after a push with no
    /// answer (`owed`, its [`CANCEL_OWED`] row): the relay may hold the
    /// request, so B is told to cancel it by its message ID, and it ends
    /// `CANCELED` with the reason in `owed`, not as never sent. The row
    /// goes last; until then the next pass does this again.
    ///
    /// The cancel is queued once: a cancel already queued for the task
    /// (the user's own, or one an earlier try of this queued before the
    /// ending failed) is the one that goes, so retrying never piles up
    /// cancels. One that is no longer queued because it was pushed is
    /// queued again by a retry, which B takes as a second cancel by the
    /// same ID (harmless).
    ///
    /// If the cancel can't be queued (the peer can't be sealed to now), the
    /// task is **not** ended: the reasons say B was told to cancel it, so
    /// the row stays, and the next pass tries again ([`Unheld::Held`]).
    /// Unpairing the device ends the task meanwhile (`peer_unpaired`), as
    /// it ends every task to it.
    fn cancel_maybe_sent(&mut self, t: TaskView, peer: &DeviceId, owed: &str) -> Result<Unheld> {
        let owed: Value = serde_json::from_str(owed).unwrap_or_else(|_| json!({}));
        if !self.cancel_queued(&t.local_id)?
            && let Err(e) = self.cancel_task(&t.local_id)
        {
            // Said once per task, not on every pass.
            if super::outbox::first_time(&mut self.outbox.owed_stuck_logged, t.local_id.clone()) {
                batonly_core::elog!(
                    "batonly: can't queue the cancel of Mode 3 task {} on {peer}, the task stays as it is until it can: {}",
                    t.local_id,
                    batonly_core::log::untrusted(&e.to_string())
                );
            }
            return Ok(Unheld::Held);
        }
        let why = owed["why"]
            .as_str()
            .filter(|w| reason::is_code(w))
            .unwrap_or(reason::MODE3_NEEDS_OWN_DEVICE)
            .to_owned();
        let params = owed["params"].as_object().cloned().unwrap_or_default();
        let local_id = t.local_id.clone();
        self.end_with(t, Some(TaskState::Canceled), &why, params)?;
        let mut done = vec![format!("{CANCEL_OWED}{local_id}")];
        if let Some(request) = owed["request"].as_str() {
            done.push(format!("{PUSHING}{request}"));
        }
        self.store.write_meta(&[], &done)?;
        Ok(Unheld::Ended)
    }

    /// Whether a `CancelTask` for the task `local_id` waits in the outbox
    /// (the user's cancel of a task still unsent, or one queued by
    /// [`Self::cancel_maybe_sent`]). A row with no note (an earlier build's)
    /// does not count: a second cancel is harmless, a missing one is not.
    fn cancel_queued(&self, local_id: &str) -> Result<bool> {
        for e in self.store.outbox_pending()? {
            if e.local_id.as_deref() == Some(local_id) && self.row_is_cancel(&e)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether outbox row `e` is a `CancelTask` (by its note; a row with
    /// none is not known to be one).
    pub(super) fn row_is_cancel(&self, e: &OutboxEntry) -> Result<bool> {
        Ok(self
            .outbox_note(&e.envelope_id)?
            .and_then(|n| n.payload)
            .is_some_and(|(_, body)| {
                body.get("rpc")
                    .and_then(|r| r.get("method"))
                    .and_then(Value::as_str)
                    == Some("CancelTask")
            }))
    }

    /// Queue a `CancelTask` for the task `local_id` again, whatever its
    /// state (`cancel_task` refuses an ended one): a cancel the outbox
    /// dropped that the task's ending relied on. Not queued (and logged)
    /// when it can't be sealed now.
    pub(super) fn requeue_cancel(&mut self, local_id: &str) -> Result<()> {
        let Some(view) = self.store.task(local_id)? else {
            return Ok(());
        };
        let peer = Self::task_peer(&view)?;
        if let Err(e) = self.a2a_with_meta(
            &peer,
            "CancelTask",
            super::cancel_params(&view),
            None,
            local_id,
            None,
            Vec::new(),
        ) {
            batonly_core::elog!(
                "batonly: can't queue the cancel of Mode 3 task {local_id} on {peer} again: {}",
                batonly_core::log::untrusted(&e.to_string())
            );
        }
        Ok(())
    }

    /// Finish what a crash left owed ([`CANCEL_OWED`]): a Mode 3 request
    /// taken back, or given up, after a push with no answer, whose task did
    /// not end before the process stopped. Nothing else about such a task
    /// may be queued (the request row went with the owed row), so the pass
    /// over the outbox would never come to it. Run at the start of each
    /// pass ([`Self::mode3_still_sendable`] ends it as owed), and on a new
    /// connection not before a sync has read what waits at the relay, as
    /// for any give-up (B may already have answered the request).
    ///
    /// A row whose task is gone or ended already (the crash came after the
    /// ending) only goes, with the marker it names.
    ///
    /// So does one whose task B has answered for since (`answered_by_b`:
    /// B's task ID, a state, or B's answer to the request): B has the
    /// request, so nothing is owed, and the task goes on as B's (as for the
    /// `undelivered` rows), **but only while this device still holds the
    /// pair**: it is checked like any open Mode 3 task first
    /// ([`Self::end_if_unheld`]), so B's answer does not bring back a task
    /// whose own-device mark was withdrawn: it is canceled by its task ID
    /// and ends `mode3_needs_own_device`. A lingering row would hold the
    /// task out of a key rotation's ending (`own_rotation`). A task whose
    /// request the relay has accepted but B has not answered keeps its row
    /// as before: nothing finishes it here.
    ///
    /// **A device being forgotten** (unpairing, a key rotation's old key)
    /// gets no owed cancel: nothing is pushed to it but its own
    /// `pair.remove` (`push_queued`), its pin is going and a new cancel
    /// could not be sealed, and the tasks to it end `peer_unpaired` /
    /// `peer_key_rotated` (`finish_retirements`); the row then only goes.
    /// What ends B's side is that `pair.remove`, when one is sent (B
    /// revokes the grant and ends A's tasks). None is sent when the
    /// device's key is unusable (`enc_key_invalid`), and none reaches a
    /// peer that moved to a new key; nothing more can be sealed to that
    /// key either. A ends the task locally, and for a Mode 3 task closes
    /// the tunnel and destroys the sandbox, so B's running turn has no
    /// tools left on A's machine: the safe direction is A's host, not a
    /// message. (Likewise when B never takes the `pair.remove`,
    /// `unpairing_refused`.) That is the chosen rule for 3A (own devices);
    /// a sealed cancel before the pin goes is not built.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn finish_owed_cancels(&mut self) -> Result<()> {
        for (k, v) in self.store.meta_prefixed(CANCEL_OWED)? {
            let local_id = &k[CANCEL_OWED.len()..];
            match self.store.task(local_id)? {
                Some(t) if !t.has_ended() && !super::answered_by_b(&t) => {
                    self.mode3_still_sendable(local_id)?;
                    continue;
                }
                // B answered: it goes on as B's while the pair is held.
                Some(t) if !t.has_ended() => {
                    let retiring = self.retiring()?;
                    self.end_if_unheld(t, &retiring)?;
                }
                _ => {}
            }
            let mut done = vec![k.clone()];
            if let Some(request) = serde_json::from_str::<Value>(&v)
                .ok()
                .and_then(|o| o["request"].as_str().map(str::to_owned))
            {
                done.push(format!("{PUSHING}{request}"));
            }
            self.store.write_meta(&[], &done)?;
        }
        Ok(())
    }

    /// The outbox gives up on row `e` (`cause`: why, as the reason's
    /// params) while it carries the [`PUSHING`] marker and is the request
    /// (named in [`ENV`]) of a Mode 3 task still queued here: a push of it
    /// got no answer, and the relay may hold it. The task is not marked
    /// `undelivered` (B may run it, and A would offer it again): the row is
    /// withdrawn with its [`CANCEL_OWED`] row in one transaction, as
    /// [`Self::take_back_unsent`] does, and the task ends `CANCELED` with
    /// A's own `send_abandoned {cause}` and a cancel by its message ID
    /// ([`Self::cancel_maybe_sent`]). Returns the task's local ID then (or
    /// an empty string when the row was already gone), and `None`
    /// otherwise, after removing a marker the row may carry: the row is
    /// then given up as usual. (Any other row of the task, a cancel the
    /// user queued for it say, is never this: giving it up says nothing
    /// about the request, which stays queued.)
    ///
    /// If the user had canceled the task while it was unsent (a cancel of
    /// it is queued), it ends `canceled_by_requester`, not
    /// `send_abandoned`: it was not given up, the user canceled it, and
    /// that cancel is the one sent.
    ///
    /// The task is stored as it is ([`Self::end_with`]): the predecessor
    /// of a resubmission stays `resubmitted`, since a canceled attempt is
    /// not one that never reached B (`resubmit::all_rejected`), so neither
    /// is offered again.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn give_up_maybe_sent(
        &mut self,
        e: &OutboxEntry,
        cause: &Map<String, Value>,
    ) -> Result<Option<String>> {
        let marker = format!("{PUSHING}{}", e.envelope_id);
        if self.store.meta(&marker)?.is_none() {
            return Ok(None);
        }
        // Only the task's request: the first `SendMessage`, named in `ENV`.
        let named = self.store.meta(&format!("{ENV}{}", e.envelope_id))?;
        let task = match &e.local_id {
            Some(l) if named.as_deref() == Some(l.as_str()) => self.store.task(l)?,
            _ => None,
        };
        let target = task
            .filter(|t| t.mode == 3 && !t.has_ended() && is_unsent(t))
            .and_then(|t| Self::task_peer(&t).ok().map(|p| (t, p)));
        let Some((t, peer)) = target else {
            self.store.delete_meta(&marker)?;
            return Ok(None);
        };
        // The user canceled it while it was unsent (a cancel is queued
        // for it): that is why it ends, and what it says. Its cancel is the
        // one that goes (`cancel_maybe_sent`), not a second.
        let owed = if self.cancel_queued(&t.local_id)? {
            // If a sweep drops that cancel too, it is queued again
            // (`drop_row`).
            self.outbox.relied_cancels.insert(t.local_id.clone());
            json!({
                "why": reason::CANCELED_BY_REQUESTER,
                "params": {},
                "request": e.envelope_id,
            })
        } else {
            json!({
                "why": reason::SEND_ABANDONED,
                "params": cause,
                "request": e.envelope_id,
            })
        }
        .to_string();
        let row = (format!("{CANCEL_OWED}{}", t.local_id), owed.clone());
        if !self.store.outbox_withdraw(&e.envelope_id, &[row])? {
            return Ok(Some(String::new()));
        }
        let local_id = t.local_id.clone();
        self.cancel_maybe_sent(t, &peer, &owed)?;
        Ok(Some(local_id))
    }

    /// Why the grant `peer` issued to this device can no longer be used
    /// for a new task, as the reason a task still queued here ends with:
    /// `grant_unknown` (none), `grant_revoked`, or `grant_expired` (with
    /// `expired_at`). `None` while it can be used, or when it can't be
    /// read (the own-device check refuses then).
    fn grant_unusable(&self, peer: &DeviceId) -> Option<(&'static str, Map<String, Value>)> {
        let grant = match self.grant(peer) {
            Ok(Some(g)) => g,
            Ok(None) => return Some((reason::GRANT_UNKNOWN, Map::new())),
            Err(_) => return None,
        };
        if grant.status == batonly_core::grant::GrantStatus::Revoked {
            return Some((reason::GRANT_REVOKED, Map::new()));
        }
        if grant.is_expired_at(now()) {
            let mut params = Map::new();
            if let Some(at) = grant
                .expires_at
                .as_ref()
                .and_then(|t| u64::try_from(t.unix_millis()).ok())
            {
                params.insert("expired_at".into(), json!(crate::clock::rfc3339(at)));
            }
            return Some((reason::GRANT_EXPIRED, params));
        }
        None
    }

    /// Take the request of the unsent task `t` back out of the outbox. If
    /// a push of it was never started ([`PUSHING`]), it was never sent: a
    /// key minted for it is released as unsent, in the same transaction,
    /// and what else was queued about it goes too ([`TakenBack::Unsent`]).
    /// If a push was started and not answered, the relay may hold it: it
    /// is taken back so it is not pushed again, and nothing else changes
    /// ([`TakenBack::MaybeSent`]). [`TakenBack::NotThere`] for a task
    /// whose request the relay confirmed, or that is gone.
    ///
    /// `owed` is what the task ends with if it may have been sent: kept in
    /// [`CANCEL_OWED`], written with the taking back.
    fn take_back_unsent(&self, t: &TaskView, owed: &str) -> Result<TakenBack> {
        if !is_unsent(t) {
            return Ok(TakenBack::NotThere);
        }
        let mut request = None;
        let mut others = Vec::new();
        for e in self.store.outbox_pending()? {
            if e.local_id.as_deref() != Some(t.local_id.as_str()) {
                continue;
            }
            // The first `SendMessage` of a task names it in `ENV`.
            if self
                .store
                .meta(&format!("{ENV}{}", e.envelope_id))?
                .as_deref()
                == Some(t.local_id.as_str())
            {
                request = Some(e.envelope_id);
            } else {
                others.push(e.envelope_id);
            }
        }
        let Some(request) = request else {
            return Ok(TakenBack::NotThere);
        };
        let marker = format!("{PUSHING}{request}");
        if self.store.meta(&marker)?.is_some() {
            // What is owed goes in with the taking back: a crash after it
            // is finished by the next pass.
            let mut owed: Value = serde_json::from_str(owed).unwrap_or_else(|_| json!({}));
            owed["request"] = json!(request);
            let row = (format!("{CANCEL_OWED}{}", t.local_id), owed.to_string());
            if !self.store.outbox_withdraw(&request, &[row])? {
                return Ok(TakenBack::NotThere);
            }
            return Ok(TakenBack::MaybeSent);
        }
        // Its keys never reached B: released as unsent, with the request.
        let mut rows = Vec::new();
        for mut l in self.ledger()? {
            if l.local_id == t.local_id && l.state != "released" && l.state != "deleted" {
                l.state = "released".into();
                l.unsent = true;
                rows.push(super::mode2::ledger_meta(&l)?);
            }
        }
        if !self.store.outbox_withdraw(&request, &rows)? {
            return Ok(TakenBack::NotThere);
        }
        // What else was queued about it (a cancel by message ID).
        for id in others {
            self.store.outbox_withdraw(&id, &[])?;
        }
        if !rows.is_empty() {
            self.keys_wanted
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(TakenBack::Unsent)
    }

    /// Record A's own outcome `mode3_needs_own_device` on `t`: with no
    /// state for a task that was never sent, `CANCELED` for one A
    /// canceled.
    fn end_for_own_device(
        &self,
        t: TaskView,
        state: Option<TaskState>,
        own: Mode3OwnDevice,
    ) -> Result<()> {
        self.end_with(t, state, reason::MODE3_NEEDS_OWN_DEVICE, own.params())
    }

    /// End `t` here with `state` and A's own reason `why`.
    fn end_with(
        &self,
        mut t: TaskView,
        state: Option<TaskState>,
        why: &str,
        params: Map<String, Value>,
    ) -> Result<()> {
        t.state = state;
        t.waiting_on = None;
        t.waiting_until = None;
        t.timeline.push(TimelineEntry {
            at: crate::clock::rfc3339(now_ms()),
            speaker: Speaker::System,
            text: reason::explain_for(why, &params)
                .unwrap_or("Ended.")
                .to_owned(),
        });
        t.set_reason(Some(why.to_owned()), params);
        t.touch();
        self.store.put_task(&t)?;
        // Its keys are no longer needed: housekeeping is due.
        self.keys_wanted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// What [`Requester::take_back_unsent`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TakenBack {
    /// Taken back: it was never pushed.
    Unsent,
    /// Taken back, but a push of it was started and not answered.
    MaybeSent,
    /// Not in the outbox (or not this task's to take back).
    NotThere,
}

/// What [`Requester::mode3_still_sendable`] says about pushing what is
/// queued for one task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode3Push {
    /// Not a Mode 3 task still queued here: not this check's.
    Other,
    /// A Mode 3 task still queued here that may be sent.
    Queued,
    /// Not to be pushed: the task was ended, or may not be sent.
    Skip,
}

/// What [`Requester::end_if_unheld`] decided for one task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unheld {
    /// It may go on (or is not this check's to end).
    Allowed,
    /// It was ended here.
    Ended,
    /// It may not be sent, and could not be ended in this pass.
    Held,
}

/// Whether `t` is still only in A's outbox: no state, no task ID, and
/// not confirmed by the relay.
fn is_unsent(t: &TaskView) -> bool {
    t.state.is_none() && t.task_id.is_none() && t.delivery == DeliveryState::Sending
}

#[cfg(test)]
#[path = "own_device_tests.rs"]
pub(in crate::requester) mod tests;
