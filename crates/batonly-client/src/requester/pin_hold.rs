//! Deliveries from a paired device whose pin is there but can't be read
//! (a permission error, a damaged file), names another device, or reads
//! but wasn't loaded (its folder can't be listed, or it became readable
//! just now); and the re-check owed for a pair whose flag couldn't be
//! saved.
//!
//! Such a device is not loaded, so `envelope::open` drops what it sends as
//! from an unknown sender. Acked, a `pair.remove` or a key rotation from
//! it would be lost and the pair kept, so instead:
//!
//! - **Held** ([`Received::Held`](super::Received::Held)): the delivery is
//!   not acked and the connection goes on with the others. The relay sends
//!   an unacked delivery again only on the next connection (relay.md §
//!   Deliveries), so nothing else waits for it; each one held takes a
//!   slot of the relay's push window (32) until then, so at most
//!   [`MAX_HELD_PER_DEVICE`] per device and [`MAX_HELD_PER_CONNECTION`] in
//!   all are held on one connection.
//! - **For a while, per device**: from the first delivery held, for
//!   [`PIN_HOLD_MS`] (by this computer's clock, stored in the device's
//!   `PIN_HELD` row, so it holds across restarts).
//! - **Then dropped, with a re-check owed**: past that time, or with the
//!   connection's slots used up, deliveries from the device are dropped
//!   (acked) and the pair is marked flagged apart from its pin (the
//!   `UNRECORDED` row of `reverify`, valued [`DROPPED`]): what was dropped
//!   may have been an unpairing or a rotation.
//! - **The pin loads again** while deliveries from the device are held on
//!   this connection: they are still at the relay, in order. Nothing more
//!   is taken on this connection (every delivery is held), and
//!   [`Requester::sync`] ends it
//!   ([`RequesterError::Redeliver`](super::RequesterError::Redeliver)), so
//!   the next connection brings them all again. Held on an earlier
//!   connection only, they come on this one.
//! - **The pin goes away during a hold** (deleted by hand): no pin is
//!   "not paired" only for a device nothing is held for. While the
//!   device's `PIN_HELD` row is there, what it sends is dropped with the
//!   re-check owed, as past the hold's time, so a pin put back later
//!   loads flagged. The row outlives the missing pin: it goes when the
//!   device loads again, is forgotten, or is unpaired by the user. No
//!   clock decides any of this. The price is that a pin deleted by hand
//!   and paired again, with deliveries dropped in between, starts flagged
//!   and is re-verified once: a pin put back and a new pairing can't be
//!   told apart without trusting times written in the pin.
//!
//! **A re-check owed** is that same mark, also left when a re-verification
//! that failed or was cut short couldn't flag the pin
//! ([`Requester::owe_recheck`]): the pair counts as flagged in what is
//! enforced and shown ([`Requester::reverify_unrecorded`], `FlaggedApart`),
//! a model key queued for it is held back, and the flag is written to its
//! pin at every load until that works ([`RecordChange::Unverified`]). The
//! mark goes once the flag is on the pin, when a re-verification matches,
//! when the device is forgotten, or when the pin is first loaded after a
//! new pairing (one not made after deliveries were dropped:
//! [`DROPPED`]); never because the pin is missing for a while.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use batonly_core::log::untrusted;
use batonly_core::pairing::reverify::RecordChange;
use batonly_core::types::DeviceId;

use batonly_core::crypto::EncKeyStatement;
use batonly_core::pairing::PeerRecord;
use batonly_relay_client::device_dir::{DataDir, StoredPeer};
use serde_json::Value;

use super::reverify::UNRECORDED;
use super::{Requester, Result, invalid, now_ms};

/// Meta key prefix: deliveries from this device are held (or, past
/// [`PIN_HOLD_MS`], dropped); the value is since when (ms).
pub(super) const PIN_HELD: &str = "requester/pin_held/";
/// The value of a pair's `UNRECORDED` row when deliveries from it were
/// dropped while its pin couldn't be read: a first load of its pin does
/// not clear it (the pin may be the one from before).
pub(super) const DROPPED: &str = "dropped";
/// How long deliveries from one device are held, from the first.
pub(super) const PIN_HOLD_MS: u64 = 15 * 60 * 1000;
/// The most deliveries held from one device on one connection.
pub(super) const MAX_HELD_PER_DEVICE: u32 = 8;
/// The most deliveries held on one connection (the relay's push window
/// is 32).
pub(super) const MAX_HELD_PER_CONNECTION: u32 = 16;

/// What holding is going on on the current connection.
#[derive(Debug, Default)]
pub(super) struct ConnHolds {
    /// Deliveries held on it, by device.
    held: Mutex<HashMap<DeviceId, u32>>,
    /// Deliveries dropped on it, by device: the first is logged, the rest
    /// are counted, and the count is logged when the connection is over.
    dropped: Mutex<HashMap<DeviceId, u32>>,
    /// A device whose deliveries were held loaded again: end the
    /// connection, so they come again.
    redeliver: AtomicBool,
}

impl ConnHolds {
    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<DeviceId, u32>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn dropped(&self) -> std::sync::MutexGuard<'_, HashMap<DeviceId, u32>> {
        self.dropped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// What is wrong with a pin that is there but can't be used, in words for
/// the user ([`pin_trouble`]).
pub(crate) struct PinTrouble {
    /// What is wrong, as the start of a sentence's clause (no full stop).
    pub(crate) what: String,
    /// What the user can do about it, in full sentences.
    pub(crate) way_out: String,
}

/// What is wrong with the pin of `peer` in `dir`, when it is there but
/// can't be used: it can't be read, or it names another device (a copy,
/// or renamed by hand). `None` when it reads as `peer`'s, or there is
/// none.
///
/// The way out it names is the only one for a pin that will never read
/// again: deleting the file, after which the device is not paired here
/// and pairs again. Nothing here deletes it.
pub(crate) fn pin_trouble(dir: &DataDir, peer: &DeviceId) -> Option<PinTrouble> {
    match dir.load_peer(peer) {
        Ok(None) => None,
        Ok(Some(s)) if s.record.device_id == *peer => None,
        Ok(Some(s)) => {
            let path = dir.root().join("peers").join(format!("{peer}.json"));
            Some(PinTrouble {
                what: format!(
                    "the pairing record {} names another device ({}), not {peer} as its file name says, so it is not used",
                    path.display(),
                    s.record.device_id
                ),
                way_out: format!(
                    "If that file is a copy or was renamed by hand, delete it. To work with {peer} again, pair again."
                ),
            })
        }
        // The error names the file.
        Err(e) => Some(PinTrouble {
            what: format!("the pairing record of {peer} can't be read ({e})"),
            way_out: "Make that file readable again and try again. If it can't be repaired, delete the file: this computer then no longer has that device paired, and it needs pairing again.".to_owned(),
        }),
    }
}

impl Requester {
    /// A new connection: nothing is held on it yet. What the last one
    /// dropped after each device's first, logged delivery is summed up.
    pub(super) fn new_connection(&self) {
        self.pin_holds.held().clear();
        for (id, n) in self.pin_holds.dropped().drain() {
            if n > 1 {
                batonly_core::elog!(
                    "batonly: pin unreadable for {}: {n} deliveries from it were dropped on the last connection",
                    untrusted(id.as_str())
                );
            }
        }
        self.pin_holds.redeliver.store(false, Ordering::SeqCst);
    }

    /// Whether deliveries are held on the current connection: not all
    /// that waited at the relay has been taken on it.
    pub(super) fn holding(&self) -> bool {
        !self.pin_holds.held().is_empty()
    }

    /// Whether the connection is to end so that held deliveries come again.
    pub(super) fn redeliver_held(&self) -> bool {
        self.pin_holds.redeliver.load(Ordering::SeqCst)
    }

    /// A delivery from `from`, which is not a loaded peer: whether to hold
    /// it (module docs).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn pin_hold(&self, from: &DeviceId) -> Result<bool> {
        let held_key = format!("{PIN_HELD}{from}");
        let row = self.store.meta(&held_key)?;
        let why = match self.dir.load_peer(from) {
            // No pin, and nothing held for it: not paired. (A re-check
            // owed stays: a pin put back later is still flagged.)
            Ok(None) if row.is_none() => return Ok(false),
            // No pin, but deliveries from it were held: its pin went away
            // during the hold (module docs).
            Ok(None) => None,
            // Readable, but not loaded: its folder can't be listed, or it
            // became readable just now (the next delivery from it loads
            // it, and this one comes again).
            Ok(Some(s)) if s.record.device_id == *from => {
                Some("it reads, but wasn't loaded".to_owned())
            }
            Ok(Some(_)) => Some("it names another device".to_owned()),
            Err(e) => Some(e.to_string()),
        };
        // Being forgotten: its pin is on its way out, and its hold goes
        // with it (`finish_forgetting`).
        if self.retiring()?.contains(from) {
            return Ok(false);
        }
        let Some(why) = why else {
            // The row stays: what comes later is dropped the same way,
            // until the device loads again, is forgotten, or is unpaired
            // by the user.
            self.drop_owing(
                from,
                "its pairing record was deleted while what it sent was held",
            )?;
            return Ok(false);
        };
        let now = now_ms();
        let since = row.and_then(|v| v.parse::<u64>().ok());
        if since.is_none() {
            self.store.set_meta(&held_key, &now.to_string())?;
        }
        let since = since.unwrap_or(now);
        let mut held = self.pin_holds.held();
        let mine = held.get(from).copied().unwrap_or(0);
        let total: u32 = held.values().sum();
        if now.saturating_sub(since) >= PIN_HOLD_MS
            || mine >= MAX_HELD_PER_DEVICE
            || total >= MAX_HELD_PER_CONNECTION
        {
            // `PIN_HELD` stays: past the time, what comes later is dropped
            // too, and once the pin loads, what is still held on this
            // connection comes again first.
            drop(held);
            self.drop_owing(from, &why)?;
            return Ok(false);
        }
        *held.entry(from.clone()).or_insert(0) += 1;
        batonly_core::elog!(
            "batonly: pin unreadable for {}: what it sends is left for the relay to deliver again: {}",
            untrusted(from.as_str()),
            untrusted(&why)
        );
        Ok(true)
    }

    /// A delivery from `from` is dropped (the caller acks it) with the
    /// re-check owed: the pair's mark is `DROPPED` from now on, and a
    /// model key still queued for it is not sent. Logged once per device
    /// and connection; the rest are counted ([`Self::new_connection`]).
    fn drop_owing(&self, from: &DeviceId, why: &str) -> Result<()> {
        self.store
            .set_meta(&format!("{UNRECORDED}{from}"), DROPPED)?;
        self.withhold_keys_logged(from);
        let mut dropped = self.pin_holds.dropped();
        let n = dropped.entry(from.clone()).or_insert(0);
        *n += 1;
        if *n == 1 {
            batonly_core::elog!(
                "batonly: pin unreadable for {}: what it sent is dropped (more from it on this connection is counted, not listed); once its pairing record reads again, its safety code must be re-checked: {}",
                untrusted(from.as_str()),
                untrusted(why)
            );
        }
        Ok(())
    }

    /// After the peers were loaded: end the connection if deliveries are
    /// held on it from a device that is loaded now, drop the hold of a
    /// device loaded again, and flag each loaded pair that owes a
    /// re-check.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn sweep_pin_holds(&mut self) -> Result<()> {
        // Held on this connection, and loaded now: end it, so they come
        // again. By what this connection holds, not by the rows: a row
        // can be gone (the device was forgotten and paired again) while
        // its deliveries are still held here. Held on an earlier
        // connection only, they are still to come on this one.
        let again = self
            .pin_holds
            .held()
            .iter()
            .any(|(id, n)| *n > 0 && self.peers.contains_key(id));
        if again {
            self.pin_holds.redeliver.store(true, Ordering::SeqCst);
        }
        for (key, _) in self.store.meta_prefixed(PIN_HELD)? {
            let Ok(id) = key[PIN_HELD.len()..].parse::<DeviceId>() else {
                self.store.delete_meta(&key)?;
                continue;
            };
            // Not loaded: the row stays, also when its pin is gone (a pin
            // deleted during a hold is not "not paired": `pin_hold`).
            if !self.peers.contains_key(&id) {
                continue;
            }
            batonly_core::elog!(
                "batonly: the pairing record of {} reads again: what it sent is taken now",
                untrusted(id.as_str())
            );
            self.store.delete_meta(&key)?;
        }
        for (key, _) in self.store.meta_prefixed(UNRECORDED)? {
            let Ok(id) = key[UNRECORDED.len()..].parse::<DeviceId>() else {
                continue;
            };
            if !self.peers.contains_key(&id) {
                continue;
            }
            // Flagged: a model key still queued for it is not sent.
            self.withhold_keys_logged(&id);
            if let Err(e) = self.flag_owed(&id) {
                batonly_core::elog!(
                    "batonly: flagging {} for a re-check: {}",
                    untrusted(id.as_str()),
                    untrusted(&e.to_string())
                );
            }
        }
        Ok(())
    }

    /// The refusal for sending to (or starting something with) `peer`,
    /// which is not a loaded peer. "Not paired" only when it has no pin: a
    /// pin that is there but can't be read, or names another device, says
    /// so, with the way out ([`pin_trouble`]).
    pub(super) fn not_loaded(&self, peer: &DeviceId) -> super::RequesterError {
        if let Some(t) = pin_trouble(&self.dir, peer) {
            return invalid(format!(
                "{}; nothing is sent to it meanwhile. {}",
                t.what, t.way_out
            ));
        }
        let there = matches!(self.dir.load_peer(peer), Ok(Some(_)));
        let retiring = self.retiring().is_ok_and(|r| r.contains(peer));
        if there && !retiring {
            // It reads, but isn't loaded: written just now, or its folder
            // can't be listed.
            return invalid(format!(
                "the pairing record of {peer} is there but isn't loaded yet; try again"
            ));
        }
        invalid(format!("{peer} is not paired"))
    }

    /// Owe `peer` a re-check (module docs) and flag it now as far as can
    /// be: in memory at once, on its pin if that can be written.
    ///
    /// # Errors
    ///
    /// The store fails, or the pin can't be read or written (the row stays
    /// and the flag is tried again at the next load).
    pub(super) fn owe_recheck(&mut self, peer: &DeviceId) -> Result<()> {
        self.count_as_flagged(peer);
        // A key still queued for it is not sent.
        self.withhold_keys_logged(peer);
        self.flag_owed(peer)
    }

    /// `peer`'s pin, read for `peer`: one that names another device is
    /// an error, as if it couldn't be read (nothing is written to the
    /// device it names).
    ///
    /// # Errors
    ///
    /// The pin can't be read, or names another device.
    pub(super) fn pin_of(&self, peer: &DeviceId) -> Result<Option<StoredPeer>> {
        match self.dir.load_peer(peer)? {
            Some(s) if s.record.device_id != *peer => Err(invalid(format!(
                "the pairing record of {peer} names another device"
            ))),
            s => Ok(s),
        }
    }

    /// Apply a re-verification's `change` to `peer`'s pin ([`Self::pin_of`]);
    /// the record as saved, or `None` with no pin.
    ///
    /// # Errors
    ///
    /// The pin can't be read (or names another device) or written.
    pub(super) fn change_pin(
        &self,
        peer: &DeviceId,
        change: &RecordChange,
    ) -> Result<Option<PeerRecord>> {
        let Some(mut stored) = self.pin_of(peer)? else {
            return Ok(None);
        };
        if change.apply(&mut stored.record) {
            self.dir.save_peer(&stored)?;
        }
        Ok(Some(stored.record))
    }

    /// `identity.update {"enc_key"}` from `peer`: its pin takes the newer
    /// key; in memory, a flag stays as it was.
    ///
    /// # Errors
    ///
    /// Not pinned, a pin that can't be read or written, or a statement
    /// that isn't a valid update.
    pub(super) fn update_pin_key(&mut self, peer: &DeviceId, statement: &Value) -> Result<()> {
        let mut stored = self
            .pin_of(peer)?
            .ok_or_else(|| invalid(format!("{peer} is not paired")))?;
        stored.record.enc_key =
            EncKeyStatement::verify_update(statement, peer, &stored.record.enc_key)
                .map_err(|e| invalid(format!("identity.update from {peer}: {e}")))?;
        self.dir.save_peer(&stored)?;
        let mut rec = stored.record;
        let was = self.peers.get(peer).is_none_or(|r| r.safety_code_verified);
        rec.safety_code_verified &= was && !self.reverify_unrecorded(peer);
        self.peers.insert(peer.clone(), rec);
        Ok(())
    }

    /// Whether the loaded `peer` counts as verified: its record says so
    /// and it isn't flagged apart from it ([`Self::reverify_unrecorded`]),
    /// as [`Self::refuse_unverified`] decides it.
    #[cfg(test)]
    pub(super) fn verified(&self, peer: &DeviceId) -> bool {
        self.peers.get(peer).is_some_and(|r| r.safety_code_verified)
            && !self.reverify_unrecorded(peer)
    }

    /// Flag `peer`, which owes a re-check: in memory, then on its pin; the
    /// row goes once the flag is on the pin.
    fn flag_owed(&mut self, peer: &DeviceId) -> Result<()> {
        if let Some(rec) = self.peers.get_mut(peer) {
            RecordChange::Unverified.apply(rec);
        }
        if let Some(rec) = self.change_pin(peer, &RecordChange::Unverified)? {
            if let Some(held) = self.peers.get_mut(peer) {
                *held = rec;
            }
            // On its pin: no longer flagged apart from it.
            self.reverify_recorded(peer)?;
            batonly_core::elog!(
                "batonly: {} is flagged: re-check its safety code before sending to it",
                untrusted(peer.as_str())
            );
        }
        Ok(())
    }

    /// Whether `peer` owes a re-check (module docs).
    #[cfg(test)]
    pub(super) fn recheck_owed(&self, peer: &DeviceId) -> Result<bool> {
        Ok(self.store.meta(&format!("{UNRECORDED}{peer}"))?.is_some())
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use batonly_core::envelope::ErrorCode;
    use batonly_core::types::Timestamp;
    use batonly_relay_client::device_dir::DataDir;
    use serde_json::json;

    use super::super::peers::tests::{B, pin, pin_path, send};
    use super::super::{Received, Requester, peer_views, unpaired_notices};
    use super::*;
    use crate::model::PeerStatus;

    fn rows(a: &Requester, prefix: &str) -> usize {
        a.store.meta_prefixed(prefix).unwrap().len()
    }

    /// A paired `b` whose pin in `dir` can't be read; A opened. Returns
    /// A and the pin's readable contents.
    fn a_with_unreadable_pin(dir: &std::path::Path, b: &B) -> (Requester, Vec<u8>) {
        pin(dir, b);
        let path = pin_path(dir, &b.id());
        let good = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"not a pin").unwrap();
        let a = Requester::open(dir).unwrap();
        a.new_connection();
        (a, good)
    }

    /// Held deliveries are not acked and don't end the connection; once
    /// the pin reads again, the connection is to end and the next one takes
    /// them, a `pair.remove` included.
    #[test]
    fn deliveries_are_held_until_the_pin_reads_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, good) = a_with_unreadable_pin(dir.path(), &b);
        let remove = b.envelope(&a, "pair.remove", json!({}));
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(a.receive(&remove).unwrap(), Received::Held);
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        assert!(!a.redeliver_held(), "the connection goes on");
        assert_eq!(rows(&a, PIN_HELD), 1, "one row per device");

        std::fs::write(pin_path(dir.path(), &b.id()), &good).unwrap();
        // What comes on this connection now is held too, and it ends.
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        assert!(a.redeliver_held());
        assert_eq!(rows(&a, PIN_HELD), 0);
        // The next connection brings both again, in order.
        a.new_connection();
        assert!(matches!(
            a.receive(&remove).unwrap(),
            Received::Accepted { .. }
        ));
        assert!(!a.knows(&b.id()));
        assert_eq!(unpaired_notices(&a.store).unwrap().len(), 1);
    }

    /// Past the hold, deliveries are dropped and a re-check is owed: when
    /// the pin reads again the pair is flagged, and nothing is sent to it.
    #[test]
    fn past_the_hold_the_pair_is_flagged_when_its_pin_reads_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, good) = a_with_unreadable_pin(dir.path(), &b);
        let remove = b.envelope(&a, "pair.remove", json!({}));
        assert_eq!(a.receive(&remove).unwrap(), Received::Held);
        // The hold began long ago (by this computer's clock).
        let key = format!("{PIN_HELD}{}", b.id());
        let long_ago = now_ms() - PIN_HOLD_MS - 1;
        a.store.set_meta(&key, &long_ago.to_string()).unwrap();
        assert_eq!(
            a.receive(&remove).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert_eq!(rows(&a, UNRECORDED), 1);
        // Dropped from now on, without holding again.
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(
            a.receive(&ping).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );

        // The pin reads again on the same connection: one held on it
        // comes again first, in order.
        std::fs::write(pin_path(dir.path(), &b.id()), &good).unwrap();
        a.reload_peers().unwrap();
        assert!(a.redeliver_held());
        assert_eq!(rows(&a, PIN_HELD), 0);
        assert!(a.knows(&b.id()));
        assert!(!a.peers[&b.id()].safety_code_verified);
        assert!(
            !DataDir::new(dir.path())
                .load_peer(&b.id())
                .unwrap()
                .unwrap()
                .record
                .safety_code_verified
        );
        assert_eq!(rows(&a, UNRECORDED), 0);
        assert!(send(&mut a, &b.id()).contains("not verified"));
        let views = peer_views(dir.path(), &a.store).unwrap();
        assert_eq!(views[0].status, PeerStatus::Unverified);
    }

    /// At most [`MAX_HELD_PER_DEVICE`] deliveries from one device and
    /// [`MAX_HELD_PER_CONNECTION`] in all are held on one connection (each
    /// takes a slot of the relay's push window); past that they are
    /// dropped with a re-check owed. One device using up its share leaves
    /// the others theirs.
    #[test]
    fn a_connection_holds_only_so_many_per_device_and_in_all() {
        let dir = tempfile::tempdir().unwrap();
        let mut devices: Vec<B> = (0..3).map(|_| B::new()).collect();
        for d in &devices {
            pin(dir.path(), d);
            std::fs::write(pin_path(dir.path(), &d.id()), b"not a pin").unwrap();
        }
        let mut a = Requester::open(dir.path()).unwrap();
        a.new_connection();
        let [b, c, d] = &mut devices[..] else {
            unreachable!()
        };
        for _ in 0..MAX_HELD_PER_DEVICE {
            let ping = b.envelope(&a, "peer.ping", json!({}));
            assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        }
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(
            a.receive(&ping).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert!(a.recheck_owed(&b.id()).unwrap());
        // C still has its share.
        for _ in 0..MAX_HELD_PER_DEVICE {
            let ping = c.envelope(&a, "peer.ping", json!({}));
            assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        }
        assert!(!a.recheck_owed(&c.id()).unwrap());
        // The connection's slots are used up: D's is dropped.
        let ping = d.envelope(&a, "peer.ping", json!({}));
        assert_eq!(
            a.receive(&ping).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert!(a.recheck_owed(&d.id()).unwrap());
        // A new connection: held again.
        a.new_connection();
        let ping = c.envelope(&a, "peer.ping", json!({}));
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
    }

    /// A pin that names another device is held like one that can't be read.
    #[test]
    fn a_pin_naming_another_device_is_held_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let other = B::new();
        pin(dir.path(), &other);
        pin(dir.path(), &b);
        std::fs::copy(
            pin_path(dir.path(), &other.id()),
            pin_path(dir.path(), &b.id()),
        )
        .unwrap();
        let mut a = Requester::open(dir.path()).unwrap();
        a.new_connection();
        assert!(!a.knows(&b.id()));
        let remove = b.envelope(&a, "pair.remove", json!({}));
        assert_eq!(a.receive(&remove).unwrap(), Received::Held);
    }

    /// A pin deleted while deliveries from its device are held is not "not
    /// paired": what the device sent comes again on the next connection
    /// and is dropped with the re-check owed, and the hold stays. Put back
    /// as it was (verified), the pin loads flagged. A device never paired
    /// is dropped at once, with nothing kept.
    #[test]
    fn a_pin_deleted_during_a_hold_and_put_back_loads_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, good) = a_with_unreadable_pin(dir.path(), &b);
        let remove = b.envelope(&a, "pair.remove", json!({}));
        assert_eq!(a.receive(&remove).unwrap(), Received::Held);
        assert_eq!(rows(&a, UNRECORDED), 0);

        // The user deletes the damaged pin; the next connection brings
        // the removal again.
        let path = pin_path(dir.path(), &b.id());
        std::fs::remove_file(&path).unwrap();
        a.new_connection();
        assert_eq!(
            a.receive(&remove).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert_eq!(rows(&a, PIN_HELD), 1, "the hold outlives the pin");
        let mark = |a: &Requester| a.store.meta(&format!("{UNRECORDED}{}", b.id())).unwrap();
        assert_eq!(mark(&a).as_deref(), Some(DROPPED));
        assert!(!a.redeliver_held());
        // So does a restart, and a load with the pin still gone.
        drop(a);
        let mut a = Requester::open(dir.path()).unwrap();
        a.new_connection();
        assert_eq!(rows(&a, PIN_HELD), 1);
        assert_eq!(mark(&a).as_deref(), Some(DROPPED));
        assert_eq!(
            a.receive(&remove).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );

        // Put back as it was (verified): flagged as it loads, on the pin
        // too, and nothing is sent to it.
        std::fs::write(&path, &good).unwrap();
        a.reload_peers().unwrap();
        assert!(a.knows(&b.id()));
        assert!(!a.peers[&b.id()].safety_code_verified);
        assert!(
            !DataDir::new(dir.path())
                .load_peer(&b.id())
                .unwrap()
                .unwrap()
                .record
                .safety_code_verified
        );
        assert!(send(&mut a, &b.id()).contains("not verified"));
        assert_eq!(rows(&a, PIN_HELD), 0, "loaded again: the hold is over");
        assert_eq!(rows(&a, UNRECORDED), 0, "the flag is on the pin");

        let mut stranger = B::new();
        let env = stranger.envelope(&a, "peer.ping", json!({}));
        assert_eq!(
            a.receive(&env).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert_eq!(rows(&a, PIN_HELD), 0);
        assert_eq!(rows(&a, UNRECORDED), 0);
    }

    /// The user's unpairing of a device whose pin was deleted during a
    /// hold ends the hold and what was owed for it.
    #[test]
    fn unpairing_ends_the_hold_of_a_pin_deleted_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, _) = a_with_unreadable_pin(dir.path(), &b);
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        std::fs::remove_file(pin_path(dir.path(), &b.id())).unwrap();
        a.new_connection();
        assert_eq!(
            a.receive(&ping).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert_eq!((rows(&a, PIN_HELD), rows(&a, UNRECORDED)), (1, 1));
        assert_eq!(
            a.unpair(&b.id()).unwrap(),
            super::super::UnpairOutcome::AlreadyUnpaired
        );
        assert_eq!((rows(&a, PIN_HELD), rows(&a, UNRECORDED)), (0, 0));
        // Not paired from here on: dropped, with nothing kept.
        assert_eq!(
            a.receive(&ping).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert_eq!((rows(&a, PIN_HELD), rows(&a, UNRECORDED)), (0, 0));
    }

    /// The connection ends for what it holds, whatever the rows say: a
    /// device with deliveries held here that loads ends it even when its
    /// hold's row is gone.
    #[test]
    fn a_loaded_device_with_deliveries_held_here_ends_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, good) = a_with_unreadable_pin(dir.path(), &b);
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        a.store
            .delete_meta(&format!("{PIN_HELD}{}", b.id()))
            .unwrap();
        std::fs::write(pin_path(dir.path(), &b.id()), &good).unwrap();
        a.reload_peers().unwrap();
        assert!(a.knows(&b.id()));
        assert!(a.redeliver_held());
        // Nothing held on the next one: it goes on.
        a.new_connection();
        a.reload_peers().unwrap();
        assert!(!a.redeliver_held());
    }

    /// Dropped deliveries are counted per device and connection (one log
    /// line for the first, a count for the rest), each with the re-check
    /// owed.
    #[test]
    fn dropped_deliveries_are_counted_per_device_and_connection() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, _) = a_with_unreadable_pin(dir.path(), &b);
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        a.store
            .set_meta(
                &format!("{PIN_HELD}{}", b.id()),
                &(now_ms() - PIN_HOLD_MS - 1).to_string(),
            )
            .unwrap();
        for _ in 0..5 {
            assert_eq!(
                a.receive(&ping).unwrap(),
                Received::Dropped(ErrorCode::UnknownSender)
            );
        }
        assert_eq!(a.pin_holds.dropped().get(&b.id()), Some(&5));
        assert!(a.recheck_owed(&b.id()).unwrap());
        a.new_connection();
        assert!(a.pin_holds.dropped().is_empty(), "summed up and cleared");
    }

    /// What is wrong with a pin, in the user's words: one that can't be
    /// read and one that names another device each say so and name the
    /// way out; a pin that reads, or none, is no trouble. A send to a
    /// device with such a pin is refused with those words, not as "not
    /// paired".
    #[test]
    fn a_pin_in_trouble_says_what_and_the_way_out() {
        let dir = tempfile::tempdir().unwrap();
        let (b, other, none) = (B::new(), B::new(), B::new());
        pin(dir.path(), &other);
        pin(dir.path(), &b);
        let dd = DataDir::new(dir.path());
        assert!(pin_trouble(&dd, &b.id()).is_none());
        assert!(pin_trouble(&dd, &none.id()).is_none());

        // A copy of another device's pin under this one's name.
        std::fs::copy(
            pin_path(dir.path(), &other.id()),
            pin_path(dir.path(), &b.id()),
        )
        .unwrap();
        let t = pin_trouble(&dd, &b.id()).unwrap();
        assert!(t.what.contains("names another device"), "{}", t.what);
        assert!(t.what.contains(other.id().as_str()), "{}", t.what);
        assert!(t.what.contains(&format!("{}.json", b.id())), "{}", t.what);
        assert!(t.way_out.contains("delete it"), "{}", t.way_out);
        let mut a = Requester::open(dir.path()).unwrap();
        let refused = send(&mut a, &b.id());
        assert!(refused.contains("names another device"), "{refused}");
        assert!(!refused.contains("not paired"), "{refused}");
        let unpair = a.unpair(&b.id()).unwrap_err().to_string();
        assert!(unpair.contains("names another device"), "{unpair}");
        assert!(unpair.contains("nothing was changed"), "{unpair}");
        assert!(unpair.contains("delete it"), "{unpair}");

        // Damaged.
        std::fs::write(pin_path(dir.path(), &b.id()), b"not a pin").unwrap();
        let t = pin_trouble(&dd, &b.id()).unwrap();
        assert!(t.what.contains("can't be read"), "{}", t.what);
        assert!(t.what.contains(&format!("{}.json", b.id())), "{}", t.what);
        assert!(t.way_out.contains("delete the file"), "{}", t.way_out);
        assert!(t.way_out.contains("pairing again"), "{}", t.way_out);
        let refused = send(&mut a, &b.id());
        assert!(refused.contains("can't be read"), "{refused}");
        assert!(!refused.contains("not paired"), "{refused}");
        // The way out works: deleted, it is not paired, and says so.
        std::fs::remove_file(pin_path(dir.path(), &b.id())).unwrap();
        assert!(send(&mut a, &b.id()).contains("not paired"));
        assert_eq!(
            a.unpair(&b.id()).unwrap(),
            super::super::UnpairOutcome::AlreadyUnpaired
        );
    }

    /// A re-check owed whose flag can't be written to the pin (a folder
    /// that refuses writes) still flags the pair at every load, and still
    /// refuses sends, until the flag is written.
    #[cfg(unix)]
    #[test]
    fn a_recheck_owed_holds_across_reloads_until_written() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = super::super::peers::tests::a_paired_with(dir.path(), &b);
        let peers = DataDir::new(dir.path()).peers_dir().unwrap();
        std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o500)).unwrap();
        let probe = peers.join(".probe");
        if std::fs::write(&probe, b"").is_ok() {
            // Permissions don't bind this user (root): nothing to test.
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        assert!(a.owe_recheck(&b.id()).is_err(), "can't be written");
        assert!(!a.peers[&b.id()].safety_code_verified);
        a.reload_peers().unwrap();
        assert!(!a.peers[&b.id()].safety_code_verified, "still flagged");
        assert!(send(&mut a, &b.id()).contains("not verified"));
        assert!(a.recheck_owed(&b.id()).unwrap());
        std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o700)).unwrap();
        a.reload_peers().unwrap();
        assert!(!a.recheck_owed(&b.id()).unwrap());
        assert!(
            !DataDir::new(dir.path())
                .load_peer(&b.id())
                .unwrap()
                .unwrap()
                .record
                .safety_code_verified
        );
    }

    /// A pin that reads but wasn't loaded (it became readable just after
    /// the peers were loaded) is held, not dropped.
    #[test]
    fn a_pin_that_reads_but_wasnt_loaded_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, good) = a_with_unreadable_pin(dir.path(), &b);
        std::fs::write(pin_path(dir.path(), &b.id()), &good).unwrap();
        assert!(a.pin_hold(&b.id()).unwrap());
        // The next delivery from it loads it and ends the connection, so
        // the held one comes again first.
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert_eq!(a.receive(&ping).unwrap(), Received::Held);
        assert!(a.redeliver_held());
        assert!(a.knows(&b.id()));
    }

    fn owe(a: &Requester, id: &DeviceId) {
        a.store.set_meta(&format!("{UNRECORDED}{id}"), "1").unwrap();
    }

    /// Unpairing settles a re-check owed: with a pin (once the device is on
    /// its way out) and without one.
    #[test]
    fn unpairing_settles_a_recheck_owed() {
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = super::super::peers::tests::a_paired_with(dir.path(), &b);
        owe(&a, &b.id());
        assert_eq!(
            a.unpair(&b.id()).unwrap(),
            super::super::UnpairOutcome::Unpaired
        );
        assert!(!a.recheck_owed(&b.id()).unwrap());
        // No pin at all.
        let gone = B::new();
        owe(&a, &gone.id());
        assert_eq!(
            a.unpair(&gone.id()).unwrap(),
            super::super::UnpairOutcome::AlreadyUnpaired
        );
        assert!(!a.recheck_owed(&gone.id()).unwrap());
    }

    /// A pin verified on disk with a re-check owed counts as unverified
    /// everywhere: the device list, the send gate, the shared helper.
    #[test]
    fn a_recheck_owed_shows_and_gates_as_unverified() {
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let mut a = super::super::peers::tests::a_paired_with(dir.path(), &b);
        owe(&a, &b.id());
        let rec = DataDir::new(dir.path())
            .load_peer(&b.id())
            .unwrap()
            .unwrap()
            .record;
        assert!(rec.safety_code_verified, "the pin still says verified");
        assert!(
            super::super::reverify::FlaggedApart::load(dir.path(), &a.store)
                .unwrap()
                .has(b.id().as_str())
        );
        assert!(!a.verified(&b.id()));
        assert_eq!(
            peer_views(dir.path(), &a.store).unwrap()[0].status,
            PeerStatus::Unverified
        );
        assert!(send(&mut a, &b.id()).contains("not verified"));
    }

    /// A newer encryption key from a flagged pair keeps the flag in memory.
    #[test]
    fn a_new_encryption_key_keeps_the_flag() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let mut a = super::super::peers::tests::a_paired_with(dir.path(), &b);
        owe(&a, &b.id());
        a.peers.get_mut(&b.id()).unwrap().safety_code_verified = false;
        let other = batonly_core::crypto::DeviceIdentity::generate(Timestamp::now()).unwrap();
        let pk = other.enc_keys.current_statement().public_key().unwrap();
        let st = EncKeyStatement::sign(&b.key, &pk, Timestamp::now().plus_seconds(60));
        let env = b.envelope(&a, "identity.update", json!({"enc_key": st.to_value()}));
        assert!(matches!(
            a.receive(&env).unwrap(),
            Received::Accepted { .. }
        ));
        assert_eq!(a.peers[&b.id()].enc_key, st, "taken");
        assert!(!a.peers[&b.id()].safety_code_verified, "still flagged");
    }

    /// A pin of B that names C is never flagged, verified or written for
    /// B: C's pin is left as it is and B's re-check stays owed.
    #[test]
    fn a_pin_naming_another_device_is_never_written_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let c = B::new();
        pin(dir.path(), &c);
        let b = B::new();
        let mut a = super::super::peers::tests::a_paired_with(dir.path(), &b);
        let c_path = pin_path(dir.path(), &c.id());
        std::fs::copy(&c_path, pin_path(dir.path(), &b.id())).unwrap();
        let c_before = std::fs::read(&c_path).unwrap();
        // An interrupted re-verification with B.
        a.store
            .set_meta(
                &format!("requester/reverify_nonce/{}", b.id()),
                "019a9b00-0000-7000-8000-000000000002",
            )
            .unwrap();
        a.recover_reverify().unwrap();
        assert!(a.recheck_owed(&b.id()).unwrap());
        assert!(a.reverify_unrecorded(&b.id()));
        assert!(!a.peers[&b.id()].safety_code_verified);
        // Nor is a match written for B.
        let verified = RecordChange::Verified {
            code: batonly_core::pairing::SafetyCode::from_hash(&[1; 64]),
            at: Timestamp::now(),
        };
        assert!(a.change_pin(&b.id(), &verified).is_err());
        assert_eq!(std::fs::read(&c_path).unwrap(), c_before);
    }

    /// A re-check owed by a device with no pin, then a new pairing with it:
    /// that pairing compared the safety words, so it isn't flagged.
    #[test]
    fn a_new_pairing_after_a_stale_recheck_is_not_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let b = B::new();
        let other = B::new();
        let mut a = super::super::peers::tests::a_paired_with(dir.path(), &other);
        // Owed while it has no pin (a failed re-verification whose pin was
        // deleted meanwhile, say): kept.
        a.owe_recheck(&b.id()).unwrap();
        a.reload_peers().unwrap();
        assert!(a.recheck_owed(&b.id()).unwrap(), "kept with no pin");
        // Paired anew: its pin's first load clears the mark (no clock is
        // asked).
        pin(dir.path(), &b);
        a.reload_peers().unwrap();
        assert!(a.verified(&b.id()));
        assert!(!a.recheck_owed(&b.id()).unwrap());
        assert!(!a.reverify_unrecorded(&b.id()));
    }

    /// Recovery at the start finds an interrupted re-verification with a
    /// pair whose pin is gone (deleted by hand): the mark stays, so the pin
    /// put back afterwards is flagged, also across another start.
    #[test]
    fn recovery_with_the_pin_gone_keeps_the_pair_flagged_once_it_is_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let a = super::super::peers::tests::a_paired_with(dir.path(), &b);
        a.store
            .set_meta(
                &format!("requester/reverify_nonce/{}", b.id()),
                "019a9b00-0000-7000-8000-000000000002",
            )
            .unwrap();
        let path = pin_path(dir.path(), &b.id());
        let good = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        drop(a);
        let a = Requester::open(dir.path()).unwrap();
        assert!(a.recheck_owed(&b.id()).unwrap(), "kept with no pin");
        drop(a);
        std::fs::write(&path, &good).unwrap();
        let mut a = Requester::open(dir.path()).unwrap();
        assert!(a.knows(&b.id()));
        assert!(!a.peers[&b.id()].safety_code_verified);
        assert!(
            !DataDir::new(dir.path())
                .load_peer(&b.id())
                .unwrap()
                .unwrap()
                .record
                .safety_code_verified,
            "flagged on the pin"
        );
        assert!(send(&mut a, &b.id()).contains("not verified"));
        // Its ping is still taken (a flagged pair is still a peer).
        let ping = b.envelope(&a, "peer.ping", json!({}));
        assert!(matches!(
            a.receive(&ping).unwrap(),
            Received::Accepted { .. }
        ));
    }

    /// Deliveries dropped while a pin couldn't be read: a model key still
    /// queued for that device is held back, not sent; and a later mark of
    /// a failed check doesn't weaken the dropped one.
    #[test]
    fn dropping_deliveries_holds_back_a_queued_key() {
        use super::super::mode2::{LEDGER, LedgerEntry};
        let dir = tempfile::tempdir().unwrap();
        let mut b = B::new();
        let (mut a, _) = a_with_unreadable_pin(dir.path(), &b);
        let entry = LedgerEntry {
            credential_id: "id-k1".into(),
            name: format!("{}k1", a.key_prefix()),
            handle: Some("k1".into()),
            local_id: "task-1".into(),
            peer: b.id().as_str().to_owned(),
            deadline_ms: now_ms() + 3_600_000,
            state: "live".into(),
            created_ms: now_ms(),
            superseded_ms: None,
            usage_usd: None,
            read_usd: None,
            usage_read_ms: None,
            usage_rose_ms: None,
            usage_gap_ms: None,
            pending: false,
            unsent: false,
            disabled_ms: None,
            disable_failed_ms: None,
            minted_by: None,
            limit_usd: Some("1".into()),
            over_ceiling: false,
            provide_env: Some("env-1".into()),
            withheld_ms: None,
            reask_ms: None,
            provide_taken_ms: None,
            unused_missing_ms: None,
            lowered_ms: None,
            auto_attempt_ms: None,
            ceiling_limit_usd: None,
            lower_failed_ms: None,
            extra: serde_json::Map::new(),
        };
        a.store
            .set_meta(
                &format!("{LEDGER}{}", entry.credential_id),
                &serde_json::to_string(&entry).unwrap(),
            )
            .unwrap();
        a.store
            .outbox_add(&crate::store::OutboxEntry {
                envelope_id: "env-1".into(),
                peer: b.id().as_str().to_owned(),
                seq: 1,
                bytes: vec![1],
                local_id: None,
                created_ms: now_ms(),
            })
            .unwrap();
        let remove = b.envelope(&a, "pair.remove", json!({}));
        assert_eq!(a.receive(&remove).unwrap(), Received::Held);
        let key = format!("{PIN_HELD}{}", b.id());
        a.store
            .set_meta(&key, &(now_ms() - PIN_HOLD_MS - 1).to_string())
            .unwrap();
        assert_eq!(
            a.receive(&remove).unwrap(),
            Received::Dropped(ErrorCode::UnknownSender)
        );
        assert!(a.store.outbox_pending().unwrap().is_empty(), "not sent");
        let row = a.ledger_entry("id-k1").unwrap().unwrap();
        assert!(row.withheld_ms.is_some());
        // A failed check marked later keeps the stronger mark.
        a.count_as_flagged(&b.id());
        assert_eq!(
            a.store
                .meta(&format!("{UNRECORDED}{}", b.id()))
                .unwrap()
                .as_deref(),
            Some(DROPPED)
        );
    }
}
