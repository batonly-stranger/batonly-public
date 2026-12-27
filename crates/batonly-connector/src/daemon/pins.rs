//! The loaded pins, and which pairing each one is (#597).
//!
//! A receive that opens an envelope under one pairing may commit it only under
//! that same pairing, whatever the clock says. The pairing's identity is a
//! generation kept with the pin in the same map and changed by the same
//! `insert`, `remove` or `get_mut` that changes the pin, under the map's lock:
//! any removal, reinstall or replacement by another pairing advances it by
//! construction, on every path, so there are no separate places to remember.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};

use batonly_core::pairing::PeerRecord;
use batonly_core::types::{DeviceId, Timestamp};

/// The loaded pins by device, with the generation of each.
#[derive(Debug, Default, Clone)]
pub(super) struct Pins {
    map: HashMap<DeviceId, PeerRecord>,
    gens: HashMap<DeviceId, u64>,
    next: u64,
}

impl Deref for Pins {
    type Target = HashMap<DeviceId, PeerRecord>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl Pins {
    pub(super) fn new(map: HashMap<DeviceId, PeerRecord>) -> Self {
        let mut pins = Self::default();
        for (id, rec) in map {
            pins.insert(id, rec);
        }
        pins
    }

    fn bump(gens: &mut HashMap<DeviceId, u64>, next: &mut u64, id: &DeviceId) {
        *next += 1;
        gens.insert(id.clone(), *next);
    }

    /// The generation of `id`'s pin: it changes whenever the pin is removed,
    /// installed or replaced by another pairing (0: never loaded).
    pub(super) fn generation(&self, id: &DeviceId) -> u64 {
        self.gens.get(id).copied().unwrap_or(0)
    }

    /// The pin of `id` with its pairing time and generation (what a receive
    /// opened under), if loaded.
    pub(super) fn pairing(&self, id: &DeviceId) -> Option<(Timestamp, u64)> {
        self.map.get(id).map(|r| (r.paired_at, self.generation(id)))
    }

    /// Install or replace `id`'s pin. The generation advances unless it is
    /// the same pairing as the one loaded ([`PeerRecord::same_pairing`]: a
    /// reload of the same file, or a flag or bookkeeping that changed).
    #[allow(clippy::needless_pass_by_value)] // the signature of `HashMap::insert`
    pub(super) fn insert(&mut self, id: DeviceId, rec: PeerRecord) -> Option<PeerRecord> {
        let old = self.map.insert(id.clone(), rec);
        let same = old
            .as_ref()
            .zip(self.map.get(&id))
            .is_some_and(|(a, b)| a.same_pairing(b));
        if !same {
            Self::bump(&mut self.gens, &mut self.next, &id);
        }
        old
    }

    /// Remove `id`'s pin; the generation advances.
    pub(super) fn remove(&mut self, id: &DeviceId) -> Option<PeerRecord> {
        let old = self.map.remove(id);
        if old.is_some() {
            Self::bump(&mut self.gens, &mut self.next, id);
        }
        old
    }

    /// Edit `id`'s pin in place. If the edit makes it another pairing
    /// ([`PeerRecord::same_pairing`]) the generation advances when the guard
    /// is dropped; a flag or bookkeeping edit does not.
    pub(super) fn get_mut(&mut self, id: &DeviceId) -> Option<PinMut<'_>> {
        let rec = self.map.get_mut(id)?;
        let before = rec.clone();
        Some(PinMut {
            rec,
            before,
            id: id.clone(),
            gens: &mut self.gens,
            next: &mut self.next,
        })
    }
}

/// An edit of one pin ([`Pins::get_mut`]).
pub(super) struct PinMut<'a> {
    rec: &'a mut PeerRecord,
    before: PeerRecord,
    id: DeviceId,
    gens: &'a mut HashMap<DeviceId, u64>,
    next: &'a mut u64,
}

impl Deref for PinMut<'_> {
    type Target = PeerRecord;
    fn deref(&self) -> &PeerRecord {
        self.rec
    }
}

impl DerefMut for PinMut<'_> {
    fn deref_mut(&mut self) -> &mut PeerRecord {
        self.rec
    }
}

impl Drop for PinMut<'_> {
    fn drop(&mut self) {
        if !self.before.same_pairing(self.rec) {
            Pins::bump(self.gens, self.next, &self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::crypto::{DeviceKey, EncKeyStatement, EncryptionSecret};
    use batonly_core::pairing::{Role, SafetyCode};

    fn pin(seed: u8, at: i64, code: u8) -> PeerRecord {
        let dk = DeviceKey::from_seed(&[seed; 32]);
        let at = Timestamp::from_unix_millis(at);
        PeerRecord {
            device_id: dk.device_id(),
            name: None,
            enc_key: EncKeyStatement::sign(
                &dk,
                &EncryptionSecret::generate().unwrap().public_key(),
                at,
            ),
            relay: "wss://relay.example".into(),
            versions: vec![1],
            features: Vec::new(),
            paired_at: at,
            safety_code: SafetyCode::from_hash(&[code; 64]),
            safety_code_verified: true,
            safety_code_version: 2,
            safety_code_verified_at: None,
            role: Role::Inviter,
            own_device: false,
            joined_by_link: false,
        }
    }

    /// What a receive does: capture at open, compare at commit.
    fn same_pairing(pins: &Pins, id: &DeviceId, at_open: Option<(Timestamp, u64)>) -> bool {
        at_open.is_some() && pins.pairing(id) == at_open
    }

    fn loaded(rec: &PeerRecord) -> (Pins, DeviceId) {
        let id = rec.device_id.clone();
        (Pins::new([(id.clone(), rec.clone())].into()), id)
    }

    /// #597 (review S-11): an untouched pairing is accepted, also after a
    /// reload that read the very same pin again.
    #[test]
    fn an_untouched_pairing_is_accepted() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        assert!(same_pairing(&pins, &id, open));
        pins.insert(id.clone(), r1);
        assert!(same_pairing(&pins, &id, open), "the same pin again");
    }

    /// #597 (review S-11): a replacement installed by a reload between open
    /// and commit is refused, even with the very same pairing time.
    #[test]
    fn a_replacement_installed_by_a_reload_is_refused_even_with_the_same_time() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        pins.insert(id.clone(), pin(1, 100, 2));
        assert!(!same_pairing(&pins, &id, open));
    }

    /// #597 (review S-11): the changed-pin path of `forget_peer` installs the
    /// replacement with the same one call, so it advances the generation in the
    /// same critical section, whatever the time.
    #[test]
    fn a_replacement_installed_by_the_changed_pin_path_is_refused() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        pins.insert(id.clone(), pin(1, 200, 1));
        assert!(!same_pairing(&pins, &id, open));
    }

    /// #597 (review S-11): the same pin removed and added again is another
    /// pairing as far as an envelope opened before is concerned.
    #[test]
    fn the_same_pin_removed_and_added_again_is_refused() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        let before = pins.generation(&id);
        pins.remove(&id);
        assert!(pins.generation(&id) > before, "a removal advances it");
        assert!(!same_pairing(&pins, &id, open), "gone");
        pins.insert(id.clone(), r1);
        assert!(!same_pairing(&pins, &id, open), "back, same time");
    }

    /// #597 (review S-11): a key-only replacement (same device, time and
    /// safety code, another encryption key) is another pairing.
    #[test]
    fn a_key_only_replacement_advances_the_generation() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        let mut r2 = r1.clone();
        r2.enc_key = pin(1, 100, 1).enc_key;
        assert_ne!(r1.enc_key, r2.enc_key);
        pins.insert(id.clone(), r2);
        assert!(!same_pairing(&pins, &id, open));
        // The same through an edit in place.
        let open = pins.pairing(&id);
        pins.get_mut(&id).unwrap().enc_key = r1.enc_key.clone();
        assert!(!same_pairing(&pins, &id, open));
    }

    /// #597 (review S-13): a relay-only change is where the same peer is
    /// reached, not another pairing: it does not advance the generation.
    #[test]
    fn a_relay_only_change_does_not_advance_the_generation() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        let mut r2 = r1.clone();
        r2.relay = "wss://other.example".into();
        pins.insert(id.clone(), r2);
        assert!(same_pairing(&pins, &id, open));
    }

    /// Flags and bookkeeping (name, versions, features, verified marks, the
    /// own-device mark) do not advance the generation, by insert or by edit:
    /// an envelope opened before still commits. An identical reinsert does not
    /// either.
    #[test]
    fn a_flag_only_change_does_not_advance_the_generation() {
        let r1 = pin(1, 100, 1);
        let (mut pins, id) = loaded(&r1);
        let open = pins.pairing(&id);
        pins.insert(id.clone(), r1.clone());
        assert!(same_pairing(&pins, &id, open), "identical reinsert");
        let mut r2 = r1.clone();
        r2.name = Some("a name".into());
        r2.versions = vec![1, 2];
        r2.features = vec!["f".into()];
        r2.safety_code_verified = false;
        r2.safety_code_version = 3;
        r2.safety_code_verified_at = Some(Timestamp::from_unix_millis(7));
        r2.own_device = true;
        pins.insert(id.clone(), r2);
        assert!(same_pairing(&pins, &id, open), "flags by insert");
        pins.get_mut(&id).unwrap().own_device = false;
        assert!(same_pairing(&pins, &id, open), "a flag by edit");
    }

    /// An edit in place that makes it another pairing advances the generation.
    #[test]
    fn an_edit_in_place_that_makes_another_pairing_advances_the_generation() {
        let (mut pins, id) = loaded(&pin(1, 100, 1));
        let open = pins.pairing(&id);
        pins.get_mut(&id).unwrap().safety_code = SafetyCode::from_hash(&[9; 64]);
        assert!(!same_pairing(&pins, &id, open));
    }
}
