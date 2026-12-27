use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::crypto::{DeviceIdentity, IDENTITY_ENTRY, KeyStore, MemoryKeyStore, PENDING_ENTRY};
use zeroize::Zeroizing;

fn t0() -> Timestamp {
    "2026-11-23T10:00:00Z".parse().unwrap()
}

fn peer(n: u8) -> DeviceId {
    DeviceKey::from_seed(&[n; 32]).device_id()
}

/// The device seed an entry holds, if any (never printed).
fn seed_in(store: &MemoryKeyStore, entry: &str) -> Option<Zeroizing<String>> {
    store.get(entry).unwrap().map(|b| {
        let v: Value = serde_json::from_slice(&b).unwrap();
        Zeroizing::new(v["device_seed"].as_str().unwrap().to_owned())
    })
}

/// A rotation started with the relay's clock agreeing.
fn begin(store: &MemoryKeyStore, now: Timestamp) -> PendingRotation {
    DeviceIdentity::begin_rotation(store, now, now).unwrap()
}

/// What the caller keeps in its database: the rotation state and the
/// outbox, written together in one transaction.
#[derive(Default, Clone)]
struct Db {
    state: Option<String>,
    /// (peer, body, envelope number).
    outbox: Vec<(DeviceId, Value, usize)>,
}

/// The relay, as far as the rotation sees it.
#[derive(Default)]
struct Relay {
    registered: BTreeSet<DeviceId>,
    /// (owner, allowed peer).
    allowed: BTreeSet<(DeviceId, DeviceId)>,
    /// Envelope numbers accepted (a repeat is a duplicate).
    accepted: BTreeMap<usize, DeviceId>,
    /// Refuse new devices (its limit).
    refuse_new: bool,
    /// Peers that applied the rotation once its push was accepted: they
    /// took the old ID off their allowlist, so the relay answers a later
    /// push from the old ID with `relay.not_allowed` (the same answer as for
    /// a recipient that does not exist).
    applied: BTreeSet<DeviceId>,
}

struct World {
    store: MemoryKeyStore,
    db: Db,
    relay: Relay,
    pins: Vec<PeerPin>,
    /// Points passed (each I/O and each write counts one).
    points: usize,
    /// The old device key's stored seed (never printed).
    old_seed: Zeroizing<String>,
}

/// Stopped at a crash point.
struct Crash;

impl World {
    fn new(peers: &[u8]) -> Self {
        let store = MemoryKeyStore::default();
        let _ = DeviceIdentity::load_or_create(&store, t0()).unwrap();
        let old_seed = seed_in(&store, IDENTITY_ENTRY).unwrap();
        Self {
            store,
            db: Db::default(),
            relay: Relay::default(),
            pins: peers.iter().map(|n| PeerPin::readable(peer(*n))).collect(),
            points: 0,
            old_seed,
        }
    }

    fn point(&mut self, crash_at: Option<usize>) -> Result<(), Crash> {
        self.points += 1;
        if crash_at == Some(self.points) {
            return Err(Crash);
        }
        Ok(())
    }

    fn commit(&mut self, s: &OwnRotation, crash_at: Option<usize>) -> Result<(), Crash> {
        self.point(crash_at)?;
        self.db.state = Some(serde_json::to_string(s).unwrap());
        Ok(())
    }

    /// One run of the caller, from what is persisted, until done, held,
    /// refused or crashed. Returns the last step it saw.
    fn run(&mut self, crash_at: Option<usize>) -> Result<NextStep, Crash> {
        let now = t0().plus_seconds(60);
        let (id, _) = DeviceIdentity::load_or_create(&self.store, now).unwrap();
        let pending = DeviceIdentity::pending_rotation(&self.store).unwrap();
        let mut s: OwnRotation = if let Some(j) = &self.db.state {
            serde_json::from_str(j).unwrap()
        } else {
            let p = begin(&self.store, now);
            self.point(crash_at)?;
            let s = OwnRotation::start(&id.device.device_id(), &p, &self.pins).unwrap();
            self.commit(&s, crash_at)?;
            s
        };
        let pending = pending.or(DeviceIdentity::pending_rotation(&self.store).unwrap());
        s.check_keys(&id.device.device_id(), pending.as_ref())
            .unwrap();
        loop {
            let step = s.next(&self.pins);
            match &step {
                NextStep::Register => {
                    if self.relay.refuse_new {
                        return Ok(step);
                    }
                    self.relay.registered.insert(s.new_id().clone());
                    self.point(crash_at)?;
                    s.record(RotationEvent::Registered, &self.pins).unwrap();
                    self.commit(&s, crash_at)?;
                }
                NextStep::Allow(peers) => {
                    for p in peers {
                        assert!(self.relay.registered.contains(s.new_id()));
                        self.relay.allowed.insert((s.new_id().clone(), p.clone()));
                        self.point(crash_at)?;
                        s.record(RotationEvent::Allowed(p.clone()), &self.pins)
                            .unwrap();
                        self.commit(&s, crash_at)?;
                    }
                }
                NextStep::Hold(_) | NextStep::Done => return Ok(step),
                NextStep::Queue(peers) => {
                    // Every peer is allowed under the new ID before
                    // anything is sent.
                    for p in self.pins.iter().filter(|p| !s.excluded().contains(&p.peer)) {
                        assert!(
                            self.relay
                                .allowed
                                .contains(&(s.new_id().clone(), p.peer.clone()))
                        );
                    }
                    // Not before the key store marked the rotation sent.
                    let unmarked = pending.as_ref().expect("pending until promoted");
                    if !unmarked.sent() {
                        assert_eq!(
                            s.update_body(&id.device, unmarked),
                            Err(OwnRotationError::NotMarkedSent)
                        );
                    }
                    let marked = s.mark_sent(&self.store).unwrap();
                    self.point(crash_at)?;
                    let body = s.update_body(&id.device, &marked).unwrap();
                    for p in peers {
                        s.record(RotationEvent::Queued(p.clone()), &self.pins)
                            .unwrap();
                        // One transaction: the outbox entry and the state.
                        self.point(crash_at)?;
                        let n = self.db.outbox.len();
                        self.db.outbox.push((p.clone(), body.clone(), n));
                        self.db.state = Some(serde_json::to_string(&s).unwrap());
                    }
                }
                NextStep::AwaitAccepted(peers) => {
                    let mut refused = false;
                    for p in peers {
                        refused |= !self.push(&mut s, p, crash_at)?;
                    }
                    // A refusal changes nothing: the caller waits and
                    // pushes again later.
                    if refused {
                        let left = s.next(&self.pins);
                        assert!(matches!(left, NextStep::AwaitAccepted(_)));
                        return Ok(left);
                    }
                }
                NextStep::Promote => {
                    // The old device key goes only once every push was
                    // accepted (an excluded peer is no longer waited for).
                    for (to, _, n) in &self.db.outbox {
                        if !s.excluded().contains(to) {
                            assert_eq!(self.relay.accepted.get(n), Some(to));
                        }
                    }
                    let id = s.promote(&self.store, &self.pins, now).unwrap();
                    assert_eq!(&id.device.device_id(), s.new_id());
                    self.point(crash_at)?;
                    self.commit(&s, crash_at)?;
                }
            }
        }
    }

    /// Push the kept envelope to `p` again and record what the relay said.
    /// Returns whether the relay accepted it.
    fn push(
        &mut self,
        s: &mut OwnRotation,
        p: &DeviceId,
        crash_at: Option<usize>,
    ) -> Result<bool, Crash> {
        let entry = self
            .db
            .outbox
            .iter()
            .find(|(to, _, _)| to == p)
            .cloned()
            .unwrap();
        // Stopped before the push went out.
        self.point(crash_at)?;
        // W1: a peer that applied the rotation no longer allows the old ID,
        // so the relay answers a push again with `relay.not_allowed`.
        // Unknown: it is not recorded as acceptance.
        let accepted = !self.relay.applied.contains(p);
        let event = if accepted {
            self.relay.accepted.insert(entry.2, p.clone());
            self.relay.applied.insert(p.clone());
            RotationEvent::Accepted(p.clone())
        } else {
            RotationEvent::OldIdRefusedUnknown {
                peer: p.clone(),
                from: s.old().clone(),
            }
        };
        self.point(crash_at)?;
        s.record(event, &self.pins).unwrap();
        self.commit(s, crash_at)?;
        Ok(accepted)
    }

    fn finish(&mut self, crash_at: Option<usize>) {
        if !matches!(self.run(crash_at), Ok(NextStep::Done)) {
            self.run_to_end();
        }
    }

    /// Resume from what was persisted, without crashing again. A crash
    /// between the relay's acceptance and recording it leaves the peer
    /// waiting, its pushes refused (unknown); the user's explicit choice to
    /// stop waiting for it ends the rotation with promotion.
    fn run_to_end(&mut self) {
        loop {
            match self.run(None) {
                Ok(NextStep::Done) => return,
                Ok(NextStep::AwaitAccepted(stuck)) => {
                    let mut s: OwnRotation =
                        serde_json::from_str(self.db.state.as_ref().unwrap()).unwrap();
                    for p in &stuck {
                        // Only a peer whose acceptance went unrecorded.
                        let (_, _, n) = self.db.outbox.iter().find(|(to, _, _)| to == p).unwrap();
                        assert_eq!(self.relay.accepted.get(n), Some(p));
                        let progress = s.peers()[p];
                        assert!(progress.old_id_refused_unknown && !progress.accepted);
                        // Queued: stays allowed, nothing to take back.
                        assert_eq!(s.exclude_peer(p), Ok(false));
                    }
                    self.db.state = Some(serde_json::to_string(&s).unwrap());
                }
                other => panic!("{:?}", other.ok()),
            }
        }
    }

    fn assert_finished(&self, peers: &[u8]) -> DeviceId {
        let s: OwnRotation = serde_json::from_str(self.db.state.as_ref().unwrap()).unwrap();
        assert_eq!(s.next(&self.pins), NextStep::Done);
        let (id, _) = DeviceIdentity::load_or_create(&self.store, t0().plus_seconds(60)).unwrap();
        assert_eq!(&id.device.device_id(), s.new_id());
        assert!(self.store.get(PENDING_ENTRY).unwrap().is_none());
        // The old device key is gone from the key store (compared as a
        // boolean: a failure prints no key material).
        assert!(
            seed_in(&self.store, IDENTITY_ENTRY).unwrap().as_str() != self.old_seed.as_str(),
            "the old device key is still the identity"
        );
        // Exactly one rotation per peer, ever.
        let mut sent: Vec<DeviceId> = self.db.outbox.iter().map(|(p, _, _)| p.clone()).collect();
        sent.sort();
        let mut want: Vec<DeviceId> = peers.iter().map(|n| peer(*n)).collect();
        want.sort();
        assert_eq!(sent, want);
        assert_eq!(self.relay.accepted.len(), peers.len());
        for (_, body, _) in &self.db.outbox {
            let r = Rotation::verify(&body["rotate"], s.old()).unwrap();
            assert_eq!(&r.new, s.new_id());
            assert_eq!(r.at, s.at());
        }
        s.new_id().clone()
    }
}

/// A run stopped at the first point where the rotation is queued for a
/// peer.
fn stopped_once_queued(peers: &[u8]) -> World {
    (1..200)
        .find_map(|p| {
            let mut w = World::new(peers);
            (w.run(Some(p)).is_err() && !w.db.outbox.is_empty()).then_some(w)
        })
        .unwrap()
}

#[test]
fn a_rotation_runs_in_order_to_the_end() {
    let mut w = World::new(&[1, 2, 3]);
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 2, 3]);
}

/// A crash after every single step (an I/O done but not recorded, or a
/// write), then a resume: the same end state, and the rotation is never
/// queued twice for a peer.
#[test]
fn a_crash_after_any_step_resumes_to_the_same_end() {
    let mut total = World::new(&[1, 2, 3]);
    assert!(matches!(total.run(None), Ok(NextStep::Done)));
    let points = total.points;
    assert!(points > 10, "{points}");
    for crash_at in 1..=points {
        let mut w = World::new(&[1, 2, 3]);
        w.finish(Some(crash_at));
        w.assert_finished(&[1, 2, 3]);
    }
}

/// Two crashes in one rotation, at every pair of points (one peer, to
/// keep the run short).
#[test]
fn crashes_at_two_points_resume_to_the_same_end() {
    let mut total = World::new(&[1]);
    assert!(matches!(total.run(None), Ok(NextStep::Done)));
    let points = total.points;
    for a in 1..=points {
        for b in 1..=points {
            let mut w = World::new(&[1]);
            if w.run(Some(a)).is_ok() {
                continue;
            }
            w.points = 0;
            if !matches!(w.run(Some(b)), Ok(NextStep::Done)) {
                w.run_to_end();
            }
            w.assert_finished(&[1]);
        }
    }
}

#[test]
fn a_refused_new_device_stops_before_anything_is_sent() {
    let mut w = World::new(&[1, 2]);
    w.relay.refuse_new = true;
    assert!(matches!(w.run(None), Ok(NextStep::Register)));
    assert_eq!(w.db.outbox.len(), 0);
    assert!(w.relay.allowed.is_empty());
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    // No later step can be recorded.
    for e in [
        RotationEvent::Allowed(peer(1)),
        RotationEvent::Queued(peer(1)),
        RotationEvent::Accepted(peer(1)),
        RotationEvent::Promoted,
    ] {
        assert!(
            matches!(s.record(e, &w.pins), Err(OwnRotationError::OutOfOrder(_))),
            "out of order"
        );
    }
    // Nor the key store steps.
    assert!(matches!(
        s.mark_sent(&w.store),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    assert!(matches!(
        s.promote(&w.store, &w.pins, t0().plus_seconds(60)),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    // The old identity is still the device's.
    let (id, _) = DeviceIdentity::load_or_create(&w.store, t0().plus_seconds(60)).unwrap();
    assert_eq!(&id.device.device_id(), s.old());
    // Nothing was sent, so the rotation can be discarded.
    s.check_discard().unwrap();
    s.discard(&w.store).unwrap();
    assert!(w.store.get(PENDING_ENTRY).unwrap().is_none());
    // Or retried later.
    let mut w = World::new(&[1]);
    w.relay.refuse_new = true;
    assert!(matches!(w.run(None), Ok(NextStep::Register)));
    w.relay.refuse_new = false;
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1]);
}

#[test]
fn a_peer_whose_pin_cannot_be_used_holds_the_rotation() {
    for bad in [PinState::Unreadable, PinState::Mismatched] {
        let mut w = World::new(&[1, 2, 3]);
        w.pins[1].state = bad;
        let step = w.run(None).ok().unwrap();
        assert_eq!(
            step,
            NextStep::Hold(vec![PeerPin {
                peer: peer(2),
                state: bad
            }])
        );
        // Never treated as not paired: the others are allowed, but
        // nothing is sent to anyone and nothing is promoted.
        assert_eq!(w.db.outbox.len(), 0);
        assert!(
            DeviceIdentity::pending_rotation(&w.store)
                .unwrap()
                .is_some()
        );
        let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
        let before = s.clone();
        // `record` holds as `next` does: nothing queued or promoted while a
        // peer is held, and the held peer is not allowed.
        for e in [
            RotationEvent::Queued(peer(1)),
            RotationEvent::Allowed(peer(2)),
            RotationEvent::Promoted,
        ] {
            assert!(
                matches!(s.record(e, &w.pins), Err(OwnRotationError::OutOfOrder(_))),
                "held"
            );
        }
        assert!(matches!(
            s.promote(&w.store, &w.pins, t0().plus_seconds(60)),
            Err(OwnRotationError::OutOfOrder(_))
        ));
        assert_eq!(s, before);
        // Readable again: the rotation goes on.
        w.pins[1].state = PinState::Readable;
        assert!(matches!(w.run(None), Ok(NextStep::Done)));
        w.assert_finished(&[1, 2, 3]);
    }
}

#[test]
fn a_known_peer_missing_from_the_list_is_held_not_dropped() {
    let mut w = World::new(&[1, 2]);
    // Started with both; peer 2 then drops out of the list (its pin file
    // gone, say).
    assert!(w.run(Some(3)).is_err());
    w.pins.pop();
    assert_eq!(
        w.run(None).ok().unwrap(),
        NextStep::Hold(vec![PeerPin {
            peer: peer(2),
            state: PinState::Missing
        }])
    );
    assert_eq!(w.db.outbox.len(), 0);
    // Only the user's unpairing lets the rotation go on without it.
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    s.forget_peer(&Unpaired::by_user(peer(2)), &w.pins).unwrap();
    assert!(s.unpaired().contains(&peer(2)));
    w.db.state = Some(serde_json::to_string(&s).unwrap());
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1]);
}

/// F8: the user's unpairing is accepted only for a peer gone from the
/// pair store's list; a pin that can't be read is not an unpairing.
#[test]
fn forgetting_a_peer_needs_it_unpaired() {
    for bad in [
        PinState::Unreadable,
        PinState::Mismatched,
        PinState::Readable,
    ] {
        let mut w = World::new(&[1, 2]);
        w.pins[1].state = bad;
        let _ = w.run(Some(3));
        let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
        let before = s.clone();
        assert_eq!(
            s.forget_peer(&Unpaired::by_user(peer(2)), &w.pins),
            Err(OwnRotationError::StillListed(peer(2)))
        );
        assert_eq!(s, before);
    }
    // Paired again after it was forgotten: a new peer, sent to like the
    // others.
    let mut w = World::new(&[1, 2]);
    assert!(w.run(Some(3)).is_err());
    let back = w.pins.pop().unwrap();
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    s.forget_peer(&Unpaired::by_user(peer(2)), &w.pins).unwrap();
    w.db.state = Some(serde_json::to_string(&s).unwrap());
    w.pins.push(back);
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 2]);
}

/// F8, W1: the user's choice to stop waiting for a peer. A held peer is
/// never sent the rotation, nor allowed under the new ID, even once its pin
/// reads again; the state records it. A peer already queued is no longer
/// waited for; one whose push the relay accepted can't be excluded.
#[test]
fn a_peer_excluded_by_the_user_is_never_sent_to() {
    let mut w = World::new(&[1, 2, 3]);
    w.pins[1].state = PinState::Unreadable;
    assert!(matches!(w.run(None), Ok(NextStep::Hold(_))));
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    // Nothing excludes a peer but this call.
    assert!(s.excluded().is_empty());
    // Held, so never allowed under the new ID: nothing to take back.
    assert_eq!(s.exclude_peer(&peer(2)), Ok(false));
    assert!(s.excluded().contains(&peer(2)));
    assert!(!s.peers().contains_key(&peer(2)));
    assert_eq!(
        s.record(RotationEvent::Allowed(peer(2)), &w.pins),
        Err(OwnRotationError::Excluded(peer(2)))
    );
    // The state keeps it across a restart.
    let back: OwnRotation = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    assert_eq!(back, s);
    w.db.state = Some(serde_json::to_string(&s).unwrap());
    // Its pin reads again: still left out.
    w.pins[1].state = PinState::Readable;
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 3]);
    assert!(!w.relay.allowed.iter().any(|(_, p)| p == &peer(2)));
    // A peer the rotation was already queued for: the user stops waiting
    // for it. Its progress is kept, it stays allowed under the new ID
    // (nothing to take back), and the rotation promotes without its
    // acceptance.
    let mut w = stopped_once_queued(&[1, 2]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let queued = w.db.outbox[0].0.clone();
    assert_eq!(s.exclude_peer(&queued), Ok(false));
    assert!(s.peers()[&queued].queued);
    assert!(s.excluded().contains(&queued));
    w.db.state = Some(serde_json::to_string(&s).unwrap());
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    assert!(w.relay.accepted.values().all(|p| p != &queued));
    let (id, _) = DeviceIdentity::load_or_create(&w.store, t0().plus_seconds(60)).unwrap();
    assert_eq!(&id.device.device_id(), s.new_id());
    // A peer whose push the relay accepted is not waited for: nothing to
    // stop.
    let w = stopped_once_queued(&[1]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    s.record(RotationEvent::Accepted(peer(1)), &w.pins).unwrap();
    let before = s.clone();
    assert!(matches!(
        s.exclude_peer(&peer(1)),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    assert_eq!(s, before);
}

/// F4: the key store's sent mark is set before the first queue, and
/// outlives the caller's state: a fresh state can't discard the key.
#[test]
fn a_lost_state_cannot_discard_a_rotation_that_was_sent() {
    let mut w = stopped_once_queued(&[1, 2]);
    let p = DeviceIdentity::pending_rotation(&w.store).unwrap().unwrap();
    assert!(p.sent());
    // The caller's state is lost: a fresh one knows nothing was queued.
    let (id, _) = DeviceIdentity::load_or_create(&w.store, t0().plus_seconds(60)).unwrap();
    let fresh = OwnRotation::start(&id.device.device_id(), &p, &w.pins).unwrap();
    fresh.check_discard().unwrap();
    assert_eq!(fresh.discard(&w.store), Err(OwnRotationError::AlreadySent));
    assert!(matches!(
        DeviceIdentity::discard_rotation(&w.store, &p.new_id()),
        Err(crate::crypto::CryptoError::Rotation(_))
    ));
    assert!(
        DeviceIdentity::pending_rotation(&w.store)
            .unwrap()
            .is_some()
    );
    // The kept state goes on to the end.
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 2]);
}

/// F4: the mark comes before the body, so it is set before anything is
/// queued.
#[test]
fn the_body_needs_the_sent_mark() {
    let store = MemoryKeyStore::default();
    let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
    let p = begin(&store, t0().plus_seconds(1));
    let pins = [PeerPin::readable(peer(1))];
    let mut s = OwnRotation::start(&id.device.device_id(), &p, &pins).unwrap();
    assert_eq!(
        s.update_body(&id.device, &p),
        Err(OwnRotationError::NotMarkedSent)
    );
    s.record(RotationEvent::Registered, &pins).unwrap();
    let marked = s.mark_sent(&store).unwrap();
    assert!(marked.sent());
    let body = s.update_body(&id.device, &marked).unwrap();
    assert_eq!(
        Rotation::verify(&body["rotate"], &id.device.device_id())
            .unwrap()
            .new,
        p.new_id()
    );
    // The state alone would still allow a discard; the mark refuses it.
    s.check_discard().unwrap();
    assert_eq!(s.discard(&store), Err(OwnRotationError::AlreadySent));
}

#[test]
fn a_pin_that_breaks_after_its_rotation_was_queued_does_not_hold_it() {
    // Stop at the first point where both rotations are queued.
    let mut w = (1..200)
        .map(|p| {
            let mut w = World::new(&[1, 2]);
            assert!(w.run(Some(p)).is_err());
            w
        })
        .find(|w| w.db.outbox.len() == 2)
        .unwrap();
    assert!(w.relay.accepted.len() < 2);
    w.pins[0].state = PinState::Unreadable;
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.pins[0].state = PinState::Readable;
    w.assert_finished(&[1, 2]);
}

#[test]
fn a_peer_paired_meanwhile_is_allowed_before_it_is_sent_to() {
    let mut w = World::new(&[1]);
    // Stop after the new ID registered.
    assert!(w.run(Some(4)).is_err());
    w.pins.push(PeerPin::readable(peer(9)));
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 9]);
}

#[test]
fn promotion_waits_for_every_push_to_be_accepted() {
    let store = MemoryKeyStore::default();
    let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
    let p = begin(&store, t0().plus_seconds(1));
    let pins = [PeerPin::readable(peer(1)), PeerPin::readable(peer(2))];
    let mut s = OwnRotation::start(&id.device.device_id(), &p, &pins).unwrap();
    s.record(RotationEvent::Registered, &pins).unwrap();
    for x in [1, 2] {
        s.record(RotationEvent::Allowed(peer(x)), &pins).unwrap();
    }
    s.mark_sent(&store).unwrap();
    for x in [1, 2] {
        s.record(RotationEvent::Queued(peer(x)), &pins).unwrap();
    }
    assert!(matches!(
        s.record(RotationEvent::Queued(peer(1)), &pins),
        Err(OwnRotationError::AlreadyQueued(_))
    ));
    assert!(matches!(
        s.check_discard(),
        Err(OwnRotationError::AlreadySent)
    ));
    s.record(RotationEvent::Accepted(peer(1)), &pins).unwrap();
    assert_eq!(s.next(&pins), NextStep::AwaitAccepted(vec![peer(2)]));
    assert!(matches!(
        s.record(RotationEvent::Promoted, &pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    assert!(matches!(
        s.promote(&store, &pins, t0().plus_seconds(2)),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    // The old key is still the identity.
    let (still, _) = DeviceIdentity::load_or_create(&store, t0().plus_seconds(2)).unwrap();
    assert_eq!(still.device.device_id(), id.device.device_id());
    s.record(RotationEvent::Accepted(peer(2)), &pins).unwrap();
    assert_eq!(s.next(&pins), NextStep::Promote);
    // A peer paired meanwhile (with the old key) still needs the rotation.
    let more = [pins[0].clone(), pins[1].clone(), PeerPin::readable(peer(3))];
    assert!(matches!(
        s.promote(&store, &more, t0().plus_seconds(2)),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    let new = s.promote(&store, &pins, t0().plus_seconds(2)).unwrap();
    assert_eq!(&new.device.device_id(), s.new_id());
    assert_eq!(s.next(&pins), NextStep::Done);
    // Again: the same identity, nothing changes.
    let again = s.promote(&store, &pins, t0().plus_seconds(3)).unwrap();
    assert_eq!(again.device.device_id(), new.device.device_id());
    assert!(s.record(RotationEvent::Registered, &pins).is_err());
}

#[test]
fn a_rotation_to_the_same_key_is_refused() {
    let k = DeviceKey::from_seed(&[4; 32]);
    let st = EncKeyStatement::sign(&k, &[9; 32], t0());
    assert_eq!(
        rotation_update(&k, &k, &st, t0()),
        Err(RotationError::Unchanged)
    );
    // A statement not signed by the new key is refused too.
    let n = DeviceKey::from_seed(&[5; 32]);
    assert!(matches!(
        rotation_update(&k, &n, &st, t0()),
        Err(RotationError::BadEncKey(_))
    ));
    let good = EncKeyStatement::sign(&n, &[9; 32], t0());
    let body = rotation_update(&k, &n, &good, t0()).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1);
    let r = Rotation::verify(&body["rotate"], &k.device_id()).unwrap();
    assert_eq!(r.new, n.device_id());
    // Deterministic: built again, the same bytes.
    assert_eq!(rotation_update(&k, &n, &good, t0()).unwrap(), body);
}

#[test]
fn a_state_for_other_keys_is_refused() {
    let store = MemoryKeyStore::default();
    let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
    let p = begin(&store, t0().plus_seconds(1));
    let other = peer(7);
    assert!(matches!(
        OwnRotation::start(&other, &p, &[]),
        Err(OwnRotationError::KeysDiffer(_))
    ));
    let s = OwnRotation::start(&id.device.device_id(), &p, &[]).unwrap();
    s.check_keys(&id.device.device_id(), Some(&p)).unwrap();
    assert!(matches!(
        s.check_keys(&id.device.device_id(), None),
        Err(OwnRotationError::KeysDiffer(_))
    ));
    assert!(matches!(
        s.check_keys(&other, Some(&p)),
        Err(OwnRotationError::KeysDiffer(_))
    ));
    // After the key store promoted, the new ID alone is enough.
    s.check_keys(&p.new_id(), None).unwrap();
    // The body needs this rotation's old key.
    assert!(matches!(
        s.update_body(&DeviceKey::from_seed(&[7; 32]), &p),
        Err(OwnRotationError::KeysDiffer(_))
    ));
    // A discarded rotation and a new one: the old state no longer fits.
    s.discard(&store).unwrap();
    let q = begin(&store, t0().plus_seconds(2));
    assert!(matches!(
        s.check_keys(&id.device.device_id(), Some(&q)),
        Err(OwnRotationError::KeysDiffer(_))
    ));
    // Nor can it discard or mark the new one.
    assert!(matches!(
        s.discard(&store),
        Err(OwnRotationError::Crypto(_))
    ));
    assert!(DeviceIdentity::pending_rotation(&store).unwrap().is_some());
}

#[test]
fn a_device_with_no_peers_still_registers_and_promotes() {
    let mut w = World::new(&[]);
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    assert_eq!(w.relay.registered.len(), 1);
    w.assert_finished(&[]);
}

#[test]
fn two_rotations_in_a_row() {
    let mut w = World::new(&[1, 2]);
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    let first = w.assert_finished(&[1, 2]);
    let first_at = serde_json::from_str::<OwnRotation>(w.db.state.as_ref().unwrap())
        .unwrap()
        .at();
    // The second rotation starts from the new identity, later.
    let now = t0().plus_seconds(120);
    let (id, _) = DeviceIdentity::load_or_create(&w.store, now).unwrap();
    assert_eq!(id.device.device_id(), first);
    let p = begin(&w.store, now);
    assert_eq!(p.old, first);
    assert!(p.at > first_at);
    let mut s = OwnRotation::start(&first, &p, &w.pins).unwrap();
    let pins = w.pins.clone();
    let mut sent = 0;
    loop {
        match s.next(&pins) {
            NextStep::Register => s.record(RotationEvent::Registered, &pins).unwrap(),
            NextStep::Allow(ps) => {
                for x in ps {
                    s.record(RotationEvent::Allowed(x), &pins).unwrap();
                }
            }
            NextStep::Queue(ps) => {
                let marked = s.mark_sent(&w.store).unwrap();
                let body = s.update_body(&id.device, &marked).unwrap();
                let r = Rotation::verify(&body["rotate"], &first).unwrap();
                assert_eq!(r.new, p.new_id());
                assert_eq!(r.at, p.at);
                for x in ps {
                    sent += 1;
                    s.record(RotationEvent::Queued(x), &pins).unwrap();
                }
            }
            NextStep::AwaitAccepted(ps) => {
                for x in ps {
                    s.record(RotationEvent::Accepted(x), &pins).unwrap();
                }
            }
            NextStep::Promote => {
                s.promote(&w.store, &pins, now).unwrap();
            }
            NextStep::Done => break,
            NextStep::Hold(h) => panic!("{h:?}"),
        }
    }
    assert_eq!(sent, 2);
    let (id, _) = DeviceIdentity::load_or_create(&w.store, now).unwrap();
    assert_eq!(id.device.device_id(), p.new_id());
}

/// `OwnRotation::promote`'s signature.
type Promote = fn(
    &mut OwnRotation,
    &dyn KeyStore,
    &[PeerPin],
    Timestamp,
) -> Result<DeviceIdentity, OwnRotationError>;

/// The rotation takes and returns no pair records, own-device marks or
/// confirmation records: a peer is only its device ID and how its pin
/// reads, and every step is about the relay, the outbox or the key store.
#[test]
fn the_api_takes_and_returns_no_pair_records_or_marks() {
    let _: fn(&DeviceId, &PendingRotation, &[PeerPin]) -> Result<OwnRotation, OwnRotationError> =
        OwnRotation::start;
    let _: fn(&OwnRotation, &[PeerPin]) -> NextStep = OwnRotation::next;
    let _: fn(&mut OwnRotation, RotationEvent, &[PeerPin]) -> Result<(), OwnRotationError> =
        OwnRotation::record;
    let _: fn(&mut OwnRotation, &Unpaired, &[PeerPin]) -> Result<(), OwnRotationError> =
        OwnRotation::forget_peer;
    let _: fn(&mut OwnRotation, &DeviceId) -> Result<bool, OwnRotationError> =
        OwnRotation::exclude_peer;
    let _: fn(&OwnRotation, &DeviceId) -> bool = OwnRotation::applied;
    let _: fn(&OwnRotation, &DeviceKey, &PendingRotation) -> Result<Value, OwnRotationError> =
        OwnRotation::update_body;
    let _: fn(&OwnRotation, &dyn KeyStore) -> Result<PendingRotation, OwnRotationError> =
        OwnRotation::mark_sent;
    let _: Promote = OwnRotation::promote;
    let _: fn(&OwnRotation, &dyn KeyStore) -> Result<(), OwnRotationError> = OwnRotation::discard;
    // PeerPin has exactly these two fields.
    let PeerPin { peer: _, state: _ } = PeerPin::readable(peer(1));
    // The persisted state names only device IDs and step flags.
    let store = MemoryKeyStore::default();
    let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
    let p = begin(&store, t0().plus_seconds(1));
    let mut s =
        OwnRotation::start(&id.device.device_id(), &p, &[PeerPin::readable(peer(1))]).unwrap();
    let v = serde_json::to_value(&s).unwrap();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["at", "new", "old", "peers", "promoted", "registered"]
    );
    let progress = &v["peers"][peer(1).as_str()];
    let keys: Vec<&str> = progress
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["accepted", "allowed", "queued"]);
    // With a peer excluded and one unpaired: two lists of device IDs.
    assert_eq!(s.exclude_peer(&peer(1)), Ok(false));
    s.forget_peer(&Unpaired::by_user(peer(2)), &[]).unwrap();
    let v = serde_json::to_value(&s).unwrap();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "at",
            "excluded",
            "new",
            "old",
            "peers",
            "promoted",
            "registered",
            "unpaired"
        ]
    );
    assert_eq!(v["excluded"], json!([peer(1).as_str()]));
    assert_eq!(v["unpaired"], json!([peer(2).as_str()]));
}

/// Q3: excluding a peer already allowed under the new ID says so, so the
/// caller can take it off the new ID's allowlist; one not yet allowed does
/// not.
#[test]
fn excluding_a_peer_says_whether_it_was_allowed_under_the_new_id() {
    let store = MemoryKeyStore::default();
    let (id, _) = DeviceIdentity::load_or_create(&store, t0()).unwrap();
    let p = begin(&store, t0().plus_seconds(1));
    let pins = [PeerPin::readable(peer(1)), PeerPin::readable(peer(2))];
    let mut s = OwnRotation::start(&id.device.device_id(), &p, &pins).unwrap();
    s.record(RotationEvent::Registered, &pins).unwrap();
    s.record(RotationEvent::Allowed(peer(1)), &pins).unwrap();
    assert_eq!(s.exclude_peer(&peer(1)), Ok(true));
    assert_eq!(s.exclude_peer(&peer(2)), Ok(false));
    // X4: excluding again gives the same answer, so a caller that crashed
    // before its `peers.remove` still learns it has one to do.
    assert_eq!(s.exclude_peer(&peer(1)), Ok(true));
    assert_eq!(s.exclude_peer(&peer(2)), Ok(false));
    assert_eq!(s.excluded().iter().cloned().collect::<Vec<_>>(), {
        let mut v = vec![peer(1), peer(2)];
        v.sort();
        v
    });
    // And after a reload of the persisted state.
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["excluded_allowed"], json!([peer(1).as_str()]));
    let mut back: OwnRotation = serde_json::from_value(v).unwrap();
    assert_eq!(back, s);
    assert_eq!(back.exclude_peer(&peer(1)), Ok(true));
    assert_eq!(back.exclude_peer(&peer(2)), Ok(false));
    // A state with no such peer leaves the field out.
    let mut t = OwnRotation::start(&id.device.device_id(), &p, &pins).unwrap();
    t.record(RotationEvent::Registered, &pins).unwrap();
    assert_eq!(t.exclude_peer(&peer(2)), Ok(false));
    let v = serde_json::to_value(&t).unwrap();
    assert!(v.get("excluded_allowed").is_none());
    let mut back: OwnRotation = serde_json::from_value(v).unwrap();
    assert_eq!(back.exclude_peer(&peer(2)), Ok(false));
}

/// W1: a crash after the relay accepted a push but before `Accepted` was
/// recorded. The peer applied the rotation and no longer allows the old
/// ID, so the relay answers the push again with `relay.not_allowed`. That
/// refusal is unknown: it changes nothing, the peer stays waiting, and
/// nothing promotes. Only the user's explicit choice to stop waiting for
/// the peer ends it, with promotion; the peer speaking to the new ID later
/// shows it applied the rotation.
#[test]
fn a_refusal_after_an_unrecorded_acceptance_waits_until_the_user_stops_waiting() {
    let mut found = false;
    for crash_at in 1..200 {
        let mut w = World::new(&[1, 2]);
        if w.run(Some(crash_at)).is_ok() {
            break;
        }
        let Some(j) = &w.db.state else { continue };
        let s: OwnRotation = serde_json::from_str(j).unwrap();
        let lost: Vec<DeviceId> = w
            .relay
            .applied
            .iter()
            .filter(|p| !s.peers()[*p].accepted)
            .cloned()
            .collect();
        if lost.is_empty() {
            continue;
        }
        found = true;
        // Resumed: the other peer is accepted, the lost one is refused and
        // left waiting.
        assert_eq!(
            w.run(None).ok(),
            Some(NextStep::AwaitAccepted(lost.clone()))
        );
        let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
        for p in &lost {
            let progress = s.peers()[p];
            assert!(progress.old_id_refused_unknown);
            assert!(!progress.accepted && !progress.applied);
        }
        // The refusal again changes nothing.
        let before = s.clone();
        s.record(
            RotationEvent::OldIdRefusedUnknown {
                peer: lost[0].clone(),
                from: s.old().clone(),
            },
            &w.pins,
        )
        .unwrap();
        assert_eq!(s, before);
        assert_eq!(s.next(&w.pins), NextStep::AwaitAccepted(lost.clone()));
        // No promotion, and no discard: the old key is still the identity.
        let now = t0().plus_seconds(60);
        assert!(matches!(
            s.record(RotationEvent::Promoted, &w.pins),
            Err(OwnRotationError::OutOfOrder(_))
        ));
        assert!(matches!(
            s.promote(&w.store, &w.pins, now),
            Err(OwnRotationError::OutOfOrder(_))
        ));
        assert_eq!(s.discard(&w.store), Err(OwnRotationError::AlreadySent));
        let (id, _) = DeviceIdentity::load_or_create(&w.store, now).unwrap();
        assert_eq!(&id.device.device_id(), s.old());
        // Another run: still waiting, nothing queued again.
        let sent = w.db.outbox.len();
        assert_eq!(
            w.run(None).ok(),
            Some(NextStep::AwaitAccepted(lost.clone()))
        );
        assert_eq!(w.db.outbox.len(), sent);
        // The user's explicit choice: stop waiting for it. It was queued,
        // so it stays allowed (nothing to take back).
        let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
        for p in &lost {
            assert_eq!(s.exclude_peer(p), Ok(false));
        }
        w.db.state = Some(serde_json::to_string(&s).unwrap());
        assert!(matches!(w.run(None), Ok(NextStep::Done)));
        w.assert_finished(&[1, 2]);
        let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
        assert_eq!(s.excluded().iter().cloned().collect::<Vec<_>>(), lost);
        // The state keeps the unknown refusal across a restart.
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(
            v["peers"][lost[0].as_str()]["old_id_refused_unknown"],
            json!(true)
        );
        // Later the peer speaks to the new key: it applied the rotation.
        assert!(!s.applied(&lost[0]));
        s.record(
            RotationEvent::PeerSpoke {
                peer: lost[0].clone(),
            },
            &w.pins,
        )
        .unwrap();
        assert!(s.applied(&lost[0]));
        assert_eq!(s.next(&w.pins), NextStep::Done);
    }
    assert!(found, "no crash point between acceptance and its record");
}

/// W1, W2: the refusal is recorded only for a peer the rotation was queued
/// for, and only from the old ID; it never counts as acceptance.
#[test]
fn a_refusal_from_the_old_id_is_unknown_and_needs_a_queued_peer() {
    let refused = |s: &OwnRotation, n: u8| RotationEvent::OldIdRefusedUnknown {
        peer: peer(n),
        from: s.old().clone(),
    };
    // Held (its pin can't be read): not queued, so refused; still held.
    let mut w = World::new(&[1, 2]);
    w.pins[1].state = PinState::Unreadable;
    assert!(matches!(w.run(None), Ok(NextStep::Hold(_))));
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let before = s.clone();
    for n in [1, 2, 9] {
        let e = refused(&s, n);
        assert!(matches!(
            s.record(e, &w.pins),
            Err(OwnRotationError::OutOfOrder(_))
        ));
    }
    assert_eq!(s, before);
    assert!(matches!(s.next(&w.pins), NextStep::Hold(_)));
    // Excluded before it was queued: refused as excluded.
    s.exclude_peer(&peer(2)).unwrap();
    let e = refused(&s, 2);
    assert_eq!(
        s.record(e, &w.pins),
        Err(OwnRotationError::Excluded(peer(2)))
    );
    assert!(!s.peers().contains_key(&peer(2)));
    // Queued, but the refused push was not from the old ID.
    let w = stopped_once_queued(&[1]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let before = s.clone();
    for from in [s.new_id().clone(), peer(7)] {
        assert!(matches!(
            s.record(
                RotationEvent::OldIdRefusedUnknown {
                    peer: peer(1),
                    from
                },
                &w.pins
            ),
            Err(OwnRotationError::KeysDiffer(_))
        ));
    }
    assert_eq!(s, before);
    // From the old ID: recorded as unknown, and the peer still waits.
    let e = refused(&s, 1);
    s.record(e, &w.pins).unwrap();
    assert!(s.peers()[&peer(1)].old_id_refused_unknown);
    assert!(!s.peers()[&peer(1)].accepted);
    assert_eq!(s.next(&w.pins), NextStep::AwaitAccepted(vec![peer(1)]));
    assert!(matches!(
        s.promote(&w.store, &w.pins, t0().plus_seconds(60)),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    // Only the relay's acceptance moves it on.
    s.record(RotationEvent::Accepted(peer(1)), &w.pins).unwrap();
    assert_eq!(s.next(&w.pins), NextStep::Promote);
}

/// W1: the peer speaking to the new key sets a durable `applied` status,
/// only for a peer the rotation was queued for, also after promotion; it
/// has no effect on promotion.
#[test]
fn a_peer_speaking_to_the_new_key_marks_it_applied_and_nothing_else() {
    let spoke = |n: &DeviceId| RotationEvent::PeerSpoke { peer: n.clone() };
    // Not queued (allowed, held, or unknown): refused.
    let mut w = World::new(&[1, 2]);
    w.pins[1].state = PinState::Unreadable;
    assert!(matches!(w.run(None), Ok(NextStep::Hold(_))));
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let before = s.clone();
    for n in [1, 2, 9] {
        assert!(matches!(
            s.record(spoke(&peer(n)), &w.pins),
            Err(OwnRotationError::OutOfOrder(_))
        ));
    }
    assert_eq!(s, before);
    // Queued: recorded, and the next step is the same as before.
    let mut w = stopped_once_queued(&[1, 2]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let queued = w.db.outbox[0].0.clone();
    let other = [peer(1), peer(2)]
        .into_iter()
        .find(|p| p != &queued)
        .unwrap();
    assert!(matches!(
        s.record(spoke(&other), &w.pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    let next = s.next(&w.pins);
    s.record(spoke(&queued), &w.pins).unwrap();
    assert!(s.applied(&queued) && !s.applied(&other));
    assert!(!s.peers()[&queued].accepted);
    assert_eq!(s.next(&w.pins), next);
    // Durable.
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["peers"][queued.as_str()]["applied"], json!(true));
    let back: OwnRotation = serde_json::from_value(v).unwrap();
    assert_eq!(back, s);
    // The rotation still waits for the relay's acceptance, then finishes.
    w.db.state = Some(serde_json::to_string(&s).unwrap());
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 2]);
    // After promotion: taken (again harmless), and still done.
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    assert!(s.applied(&queued));
    s.record(spoke(&other), &w.pins).unwrap();
    s.record(spoke(&other), &w.pins).unwrap();
    assert!(s.applied(&other) && !s.applied(&peer(9)));
    assert_eq!(s.next(&w.pins), NextStep::Done);
    assert!(matches!(
        s.record(spoke(&peer(9)), &w.pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    // Other events stay refused after promotion.
    assert!(matches!(
        s.record(RotationEvent::Accepted(other.clone()), &w.pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
}

/// The client's probe: a push from the new ID that the relay accepted sets
/// the same durable `applied` status as `PeerSpoke`, only for a peer the
/// rotation was queued for, before or after promotion; it never counts as
/// the relay's acceptance of the rotation, so promotion still waits.
#[test]
fn an_accepted_push_from_the_new_id_marks_it_applied_and_nothing_else() {
    let accepted_new = |n: &DeviceId| RotationEvent::NewIdPushAccepted { peer: n.clone() };
    // Not queued (held, or unknown): refused, nothing changes.
    let mut w = World::new(&[1, 2]);
    w.pins[1].state = PinState::Unreadable;
    assert!(matches!(w.run(None), Ok(NextStep::Hold(_))));
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let before = s.clone();
    for n in [1, 2, 9] {
        assert!(matches!(
            s.record(accepted_new(&peer(n)), &w.pins),
            Err(OwnRotationError::OutOfOrder(_))
        ));
    }
    assert_eq!(s, before);

    // Queued but not accepted: applied, and promotion still waits for the
    // relay's acceptance of the rotation push itself.
    let mut w = stopped_once_queued(&[1, 2]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let queued = w.db.outbox[0].0.clone();
    let other = [peer(1), peer(2)]
        .into_iter()
        .find(|p| p != &queued)
        .unwrap();
    let next = s.next(&w.pins);
    s.record(accepted_new(&queued), &w.pins).unwrap();
    assert!(s.applied(&queued) && !s.applied(&other));
    assert!(
        !s.peers()[&queued].accepted,
        "not the rotation's acceptance"
    );
    assert_eq!(s.next(&w.pins), next);
    assert!(matches!(
        s.record(RotationEvent::Promoted, &w.pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    // Durable, in the same field as `PeerSpoke`.
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["peers"][queued.as_str()]["applied"], json!(true));
    let back: OwnRotation = serde_json::from_value(v).unwrap();
    assert_eq!(back, s);

    // The rotation finishes on the relay's acceptances only; afterwards the
    // probe is taken (again harmless) and changes nothing else.
    w.db.state = Some(serde_json::to_string(&s).unwrap());
    assert!(matches!(w.run(None), Ok(NextStep::Done)));
    w.assert_finished(&[1, 2]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let before = s.peers()[&other];
    s.record(accepted_new(&other), &w.pins).unwrap();
    s.record(accepted_new(&other), &w.pins).unwrap();
    let after = s.peers()[&other];
    assert!(after.applied && !before.applied);
    assert_eq!(
        PeerProgress {
            applied: false,
            ..after
        },
        before,
        "only `applied` changed"
    );
    assert_eq!(s.next(&w.pins), NextStep::Done);
    assert!(matches!(
        s.record(accepted_new(&peer(9)), &w.pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
}

/// An excluded peer the rotation was queued for keeps its progress, so the
/// probe can still show that it applied the rotation; one never queued
/// can't be marked.
#[test]
fn the_probe_marks_an_excluded_peer_only_if_it_was_queued() {
    let w = stopped_once_queued(&[1, 2]);
    let mut s: OwnRotation = serde_json::from_str(w.db.state.as_ref().unwrap()).unwrap();
    let queued = w.db.outbox[0].0.clone();
    s.exclude_peer(&queued).unwrap();
    s.record(
        RotationEvent::NewIdPushAccepted {
            peer: queued.clone(),
        },
        &w.pins,
    )
    .unwrap();
    assert!(s.applied(&queued));
    // `other` was not queued yet when it was excluded: never sent to, so
    // nothing can show it applied.
    let mut w2 = World::new(&[1, 2]);
    w2.pins[1].state = PinState::Unreadable;
    assert!(matches!(w2.run(None), Ok(NextStep::Hold(_))));
    let mut s2: OwnRotation = serde_json::from_str(w2.db.state.as_ref().unwrap()).unwrap();
    let held = w2.pins[1].peer.clone();
    s2.exclude_peer(&held).unwrap();
    assert!(matches!(
        s2.record(RotationEvent::NewIdPushAccepted { peer: held }, &w2.pins),
        Err(OwnRotationError::OutOfOrder(_))
    ));
}

fn sent_and_queued(
    store: &MemoryKeyStore,
    accepted: bool,
) -> (OwnRotation, [PeerPin; 1], DeviceIdentity) {
    let (id, _) = DeviceIdentity::load_or_create(store, t0()).unwrap();
    let p = begin(store, t0().plus_seconds(1));
    let pins = [PeerPin::readable(peer(1))];
    let mut s = OwnRotation::start(&id.device.device_id(), &p, &pins).unwrap();
    s.record(RotationEvent::Registered, &pins).unwrap();
    s.record(RotationEvent::Allowed(peer(1)), &pins).unwrap();
    s.mark_sent(store).unwrap();
    s.record(RotationEvent::Queued(peer(1)), &pins).unwrap();
    if accepted {
        s.record(RotationEvent::Accepted(peer(1)), &pins).unwrap();
    }
    (s, pins, id)
}

/// The guarded promotion (A's #220 path, and B's before its final check)
/// refuses unless every peer is accepted, and the unguarded one does not
/// replace it.
#[test]
fn the_guarded_promotion_still_refuses_until_every_peer_is_accepted() {
    let store = MemoryKeyStore::default();
    let (mut s, pins, id) = sent_and_queued(&store, false);
    assert!(matches!(
        s.promote(&store, &pins, t0().plus_seconds(2)),
        Err(OwnRotationError::OutOfOrder(_))
    ));
    let (still, _) = DeviceIdentity::load_or_create(&store, t0().plus_seconds(2)).unwrap();
    assert_eq!(still.device.device_id(), id.device.device_id());
    s.record(RotationEvent::Accepted(peer(1)), &pins).unwrap();
    s.promote(&store, &pins, t0().plus_seconds(2)).unwrap();
}

/// Condition 1: the final check proof exists only when every peer is
/// accepted, with the locks.
#[test]
fn the_final_check_proof_needs_every_peer_accepted_and_the_locks() {
    let store = MemoryKeyStore::default();
    let (mut s, pins, _id) = sent_and_queued(&store, false);
    let (a, b) = ((), ());
    let locks = SwitchLocks::held(&a, &b);
    assert!(s.final_check(&pins, &locks).is_err(), "not accepted");
    s.record(RotationEvent::Accepted(peer(1)), &pins).unwrap();
    // A peer paired meanwhile needs the notice first.
    let more = [pins[0].clone(), PeerPin::readable(peer(2))];
    assert!(s.final_check(&more, &locks).is_err(), "a new peer");
    let held = [PeerPin {
        peer: peer(1),
        state: PinState::Unreadable,
    }];
    // An accepted peer whose pin broke later does not hold (as `next`).
    assert!(s.final_check(&held, &locks).is_ok());
    assert!(s.final_check(&pins, &locks).is_ok());
}

/// The durable marks as a record reports them.
struct Marks(bool, bool);

impl DurableSwitchMarks for Marks {
    fn final_check_passed(&self) -> bool {
        self.0
    }
    fn old_session_closed(&self) -> bool {
        self.1
    }
}

struct Session(bool);

impl RelaySessionState for Session {
    fn is_connected(&self) -> bool {
        self.0
    }
}

/// Condition 2: the old session proof needs the session seen down (the core
/// asks), or both marks of an earlier run.
#[test]
fn the_session_proof_needs_the_session_down_or_both_marks() {
    assert!(SessionDown::observe(&Session(true)).is_none());
    assert!(SessionDown::observe(&Session(false)).is_some());
    let store = MemoryKeyStore::default();
    let (s, _pins, _id) = sent_and_queued(&store, true);
    for (fc, closed, some) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        assert_eq!(
            s.resume_proof(&Marks(fc, closed)).is_some(),
            some,
            "{fc} {closed}"
        );
    }
}

/// With both proofs the promotion is finished whatever the pins say now; a
/// proof of another rotation is refused; adopting reads the key store.
#[test]
fn a_promotion_after_the_final_check_needs_the_proof_and_ignores_the_pins() {
    let store = MemoryKeyStore::default();
    let (mut s, pins, _id) = sent_and_queued(&store, true);
    let (a, b) = ((), ());
    let check = s.final_check(&pins, &SwitchLocks::held(&a, &b)).unwrap();
    let proof = OldSessionClosed::closing(check, SessionDown::observe(&Session(false)).unwrap());
    let other = MemoryKeyStore::default();
    let (o, _p, _i) = sent_and_queued(&other, true);
    let foreign = o.resume_proof(&Marks(true, true)).unwrap();
    assert!(matches!(
        s.promote_with_proof(foreign, &store, t0().plus_seconds(2)),
        Err(OwnRotationError::KeysDiffer(_))
    ));
    let mut untold = s.clone();
    // Adopting while the store still holds the old key changes nothing.
    assert_eq!(
        untold.adopt_with_proof(untold.resume_proof(&Marks(true, true)).unwrap(), &store),
        Ok(false)
    );
    let new = s
        .promote_with_proof(proof, &store, t0().plus_seconds(2))
        .unwrap();
    assert_eq!(&new.device.device_id(), s.new_id());
    assert_eq!(s.next(&pins), NextStep::Done);
    let again = s.resume_proof(&Marks(true, true)).unwrap();
    s.promote_with_proof(again, &store, t0().plus_seconds(3))
        .unwrap();
    // A copy that was not told adopts what the key store has.
    assert_eq!(
        untold.adopt_with_proof(untold.resume_proof(&Marks(true, true)).unwrap(), &store),
        Ok(true)
    );
    assert_eq!(untold.next(&pins), NextStep::Done);
}

/// C-1: the resume proof also needs what the state itself knows: the new ID
/// registered and every peer that is not excluded accepted, whatever the
/// marks say.
#[test]
fn the_resume_proof_needs_every_known_peer_accepted() {
    let store = MemoryKeyStore::default();
    let (s, _pins, _id) = sent_and_queued(&store, false);
    assert!(
        s.resume_proof(&Marks(true, true)).is_none(),
        "a peer was never accepted"
    );
    let store2 = MemoryKeyStore::default();
    let (mut s2, pins, _id2) = sent_and_queued(&store2, true);
    assert!(s2.resume_proof(&Marks(true, true)).is_some());
    // An excluded peer that never accepted does not count.
    let store3 = MemoryKeyStore::default();
    let (mut s3, _p3, _i3) = sent_and_queued(&store3, false);
    let peer1 = s3.peers().keys().next().unwrap().clone();
    // A queued peer stays in `peers` when excluded (its progress is kept).
    s3.exclude_peer(&peer1).unwrap();
    assert!(s3.resume_proof(&Marks(true, true)).is_some());
    // A state that never registered the new ID gets none.
    let store4 = MemoryKeyStore::default();
    let (id, _) = DeviceIdentity::load_or_create(&store4, t0()).unwrap();
    let p = begin(&store4, t0().plus_seconds(1));
    let fresh = OwnRotation::start(&id.device.device_id(), &p, &[]).unwrap();
    assert!(fresh.resume_proof(&Marks(true, true)).is_none());
    let _ = (&mut s2, pins);
}
