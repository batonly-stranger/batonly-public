//! The registry of Mode 3 stream connections (`/v1/stream`,
//! [mode3.md § 3](../../../docs/protocol/mode3.md#3-the-stream-relay-feature), #22).
//!
//! The relay knows nothing of the stream's inner protocol: it pairs two
//! authenticated connections by `sid` and forwards their binary frames
//! unchanged. Each connection is one *slot*, keyed by `(device, sid)`. Two
//! slots pair when they have the same `sid`, each names the other's device
//! as its peer, and both devices allow each other (checked when each slot
//! opened). Pairing hands each side a [`Link`]: two bounded channels of
//! frames, one per direction, and the stream's shared rate bucket.
//!
//! All changes happen under the one registry lock, so pairing, replacement,
//! expiry and revocation never race each other. The connection tasks
//! themselves live in `conn/stream.rs`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use batonly_core::types::DeviceId;
use tokio::sync::{mpsc, watch};

use crate::rate::Bucket;

/// A stream ID: 32 bytes the two ends derive; the relay learns nothing
/// from it.
pub(crate) type Sid = [u8; 32];

/// Frames that may wait in one direction of a link before the sender's
/// connection stops reading (back-pressure).
const LINK_FRAMES: usize = 16;

/// Why the registry closes a connection: a close code and its reason.
pub(crate) type CloseWhy = (u16, &'static str);

/// One side of a paired stream.
#[derive(Debug)]
pub(crate) struct Link {
    /// Frames to the peer's connection.
    pub to_peer: mpsc::Sender<Bytes>,
    /// Frames from the peer's connection. Closed when the peer's
    /// connection ends: the stream is detached.
    pub from_peer: mpsc::Receiver<Bytes>,
    /// The stream's rate bucket, shared by both directions.
    pub rate: Arc<Mutex<Bucket>>,
    /// When either side last moved a frame, or a throttled side last
    /// checked its limits: the stream is idle only when both are.
    pub activity: Arc<Mutex<tokio::time::Instant>>,
}

/// What the registry tells a stream connection.
#[derive(Debug)]
pub(crate) enum Ctl {
    /// Paired: forward frames over this link (replacing any earlier one).
    Attach(Link),
}

/// One stream connection in the registry.
#[derive(Debug)]
pub(crate) struct Slot {
    pub conn_id: u64,
    pub peer: DeviceId,
    /// Both devices had each other on their allowlists when the slot
    /// opened, and neither has removed the other since.
    pub allowed: bool,
    /// The `conn_id` of the peer's slot while paired.
    pub paired: Option<u64>,
    pub ctl: mpsc::UnboundedSender<Ctl>,
    pub close: watch::Sender<Option<CloseWhy>>,
}

/// The answer to [`Streams::open`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    /// The device already has `stream_max_open` other streams.
    Full,
    /// Registered (and paired, if the peer was waiting).
    Ok,
}

/// Every stream connection, by device and `sid`.
#[derive(Debug, Default)]
pub(crate) struct Streams {
    slots: HashMap<DeviceId, HashMap<Sid, Slot>>,
    /// Allowlist checks in flight, by ID: the two devices, and whether a
    /// revocation between them (or a purge of either) ran meanwhile, so the
    /// open checks again. Only these two devices' changes count, so
    /// unrelated `peers.remove` churn never disturbs an open.
    checks: HashMap<u64, (DeviceId, DeviceId, bool)>,
    next_check: u64,
}

impl Link {
    /// Note activity on the stream now.
    pub fn touch(&self) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        *self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = now;
        now
    }

    /// When either side last noted activity.
    pub fn last_activity(&self) -> tokio::time::Instant {
        *self
            .activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Streams {
    /// Note an allowlist check of `a` and `b` starting; its ID.
    pub fn begin_check(&mut self, a: &DeviceId, b: &DeviceId) -> u64 {
        self.next_check += 1;
        self.checks
            .insert(self.next_check, (a.clone(), b.clone(), false));
        self.next_check
    }

    /// The check `id` is over: `true` if no revocation touched its two
    /// devices meanwhile.
    pub fn end_check(&mut self, id: u64) -> bool {
        self.checks.remove(&id).is_some_and(|c| !c.2)
    }

    fn dirty(&mut self, hit: impl Fn(&DeviceId, &DeviceId) -> bool) {
        for (a, b, dirty) in self.checks.values_mut() {
            if hit(a, b) {
                *dirty = true;
            }
        }
    }

    /// Register `slot` as `(device, sid)`, closing the connection it
    /// replaces (close 4009), and pair it if its peer is waiting. `rate` is
    /// the per-stream bucket a new pairing gets.
    pub fn open(
        &mut self,
        device: &DeviceId,
        sid: Sid,
        slot: Slot,
        max_open: usize,
        rate: impl FnOnce() -> Bucket,
    ) -> Opened {
        let mine = self.slots.entry(device.clone()).or_default();
        let others = mine.len() - usize::from(mine.contains_key(&sid));
        if others >= max_open {
            if mine.is_empty() {
                self.slots.remove(device);
            }
            return Opened::Full;
        }
        if let Some(old) = mine.insert(sid, slot) {
            let _ = old.close.send(Some((
                batonly_relay_client::frames::close::REPLACED,
                "replaced by a newer stream connection",
            )));
            if old.paired.is_some() {
                self.unpair(&old.peer, &sid, old.conn_id);
            }
        }
        self.try_pair(device, &sid, rate);
        Opened::Ok
    }

    /// Clear the pairing of `(device, sid)` if it is paired with the
    /// connection `conn_id` (the one that just left).
    fn unpair(&mut self, device: &DeviceId, sid: &Sid, conn_id: u64) {
        if let Some(s) = self.slots.get_mut(device).and_then(|m| m.get_mut(sid))
            && s.paired == Some(conn_id)
        {
            s.paired = None;
        }
    }

    /// Pair `(device, sid)` with its peer's slot if both are free and
    /// allowed: each side gets its link through its `ctl` channel.
    fn try_pair(&mut self, device: &DeviceId, sid: &Sid, rate: impl FnOnce() -> Bucket) {
        let Some(me) = self.slots.get(device).and_then(|m| m.get(sid)) else {
            return;
        };
        if !me.allowed || me.paired.is_some() {
            return;
        }
        let (peer, my_conn, my_ctl) = (me.peer.clone(), me.conn_id, me.ctl.clone());
        let Some(other) = self.slots.get_mut(&peer).and_then(|m| m.get_mut(sid)) else {
            return;
        };
        if other.peer != *device || !other.allowed || other.paired.is_some() {
            return;
        }
        let (to_other, from_me) = mpsc::channel(LINK_FRAMES);
        let (to_me, from_other) = mpsc::channel(LINK_FRAMES);
        let rate = Arc::new(Mutex::new(rate()));
        let activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let theirs = Link {
            to_peer: to_me,
            from_peer: from_me,
            rate: Arc::clone(&rate),
            activity: Arc::clone(&activity),
        };
        let mine = Link {
            to_peer: to_other,
            from_peer: from_other,
            rate,
            activity,
        };
        // A task that is already ending has dropped its receiver: no pairing.
        if other.ctl.is_closed() || my_ctl.is_closed() {
            return;
        }
        let _ = other.ctl.send(Ctl::Attach(theirs));
        let _ = my_ctl.send(Ctl::Attach(mine));
        other.paired = Some(my_conn);
        let other_conn = other.conn_id;
        if let Some(me) = self.slots.get_mut(device).and_then(|m| m.get_mut(sid)) {
            me.paired = Some(other_conn);
        }
    }

    /// The connection `conn_id` of `(device, sid)` ended.
    pub fn leave(&mut self, device: &DeviceId, sid: &Sid, conn_id: u64) {
        let Some(m) = self.slots.get_mut(device) else {
            return;
        };
        if m.get(sid).is_none_or(|s| s.conn_id != conn_id) {
            return;
        }
        let s = m.remove(sid).expect("checked above");
        if m.is_empty() {
            self.slots.remove(device);
        }
        if s.paired.is_some() {
            self.unpair(&s.peer, sid, s.conn_id);
        }
    }

    /// The wait of `(device, sid)`'s connection `conn_id` ran out. `true`
    /// (and the slot is gone) unless it was paired meanwhile, when its link
    /// is on the way.
    pub fn expire(&mut self, device: &DeviceId, sid: &Sid, conn_id: u64) -> bool {
        let paired = self
            .slots
            .get(device)
            .and_then(|m| m.get(sid))
            .is_some_and(|s| s.conn_id == conn_id && s.paired.is_some());
        if paired {
            return false;
        }
        self.leave(device, sid, conn_id);
        true
    }

    /// `a` or `b` took the other off its allowlist: close every stream
    /// between them that was allowed, at once. A connection that was never
    /// allowed is not told: it times out as usual, so the stream endpoint
    /// does not show that the other device changed its allowlist.
    pub fn revoke(&mut self, a: &DeviceId, b: &DeviceId) {
        self.dirty(|x, y| (x == a && y == b) || (x == b && y == a));
        for (x, y) in [(a, b), (b, a)] {
            for s in self
                .slots
                .get_mut(x)
                .into_iter()
                .flat_map(|m| m.values_mut())
            {
                if s.peer == *y {
                    Self::shut(s, "peer removed");
                }
            }
        }
    }

    /// `a` was purged: close its streams and every allowed stream naming
    /// it (others time out as usual, as in [`Streams::revoke`]).
    pub fn purge(&mut self, a: &DeviceId) {
        self.dirty(|x, y| x == a || y == a);
        for (d, m) in &mut self.slots {
            for s in m.values_mut() {
                if d == a {
                    // Its own connections: it purged itself.
                    s.allowed = false;
                    let _ = s.close.send(Some((
                        batonly_relay_client::frames::close::NORMAL,
                        "device purged",
                    )));
                } else if s.peer == *a {
                    Self::shut(s, "device purged");
                }
            }
        }
    }

    fn shut(s: &mut Slot, why: &'static str) {
        if std::mem::replace(&mut s.allowed, false) {
            let _ = s
                .close
                .send(Some((batonly_relay_client::frames::close::NORMAL, why)));
        }
    }

    /// Stream connections (waiting, attached).
    pub fn counts(&self) -> (u64, u64) {
        let mut c = (0, 0);
        for s in self.slots.values().flat_map(HashMap::values) {
            if s.paired.is_some() {
                c.1 += 1;
            } else {
                c.0 += 1;
            }
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_core::types::b64u_encode;

    fn dev(n: u8) -> DeviceId {
        b64u_encode([n; 32]).parse().unwrap()
    }

    struct T {
        ctl: mpsc::UnboundedReceiver<Ctl>,
        close: watch::Receiver<Option<CloseWhy>>,
    }

    fn slot(conn_id: u64, peer: &DeviceId, allowed: bool) -> (Slot, T) {
        let (ctl, ctl_rx) = mpsc::unbounded_channel();
        let (close, close_rx) = watch::channel(None);
        (
            Slot {
                conn_id,
                peer: peer.clone(),
                allowed,
                paired: None,
                ctl,
                close,
            },
            T {
                ctl: ctl_rx,
                close: close_rx,
            },
        )
    }

    fn bucket() -> Bucket {
        Bucket::new(1 << 20, 1 << 20, 1000, 0)
    }

    #[test]
    fn pairs_only_mutual_allowed_slots_with_the_same_sid() {
        let (a, b, c) = (dev(1), dev(2), dev(3));
        let mut st = Streams::default();
        let (s, mut ta) = slot(1, &b, true);
        assert_eq!(st.open(&a, [9; 32], s, 8, bucket), Opened::Ok);
        // Another sid, and a third device naming a: no pairing.
        let (s, mut tb0) = slot(2, &a, true);
        st.open(&b, [8; 32], s, 8, bucket);
        let (s, mut tc) = slot(3, &a, false);
        st.open(&c, [9; 32], s, 8, bucket);
        assert!(ta.ctl.try_recv().is_err() && tb0.ctl.try_recv().is_err());
        assert!(tc.ctl.try_recv().is_err());
        assert_eq!(st.counts(), (3, 0));
        // Not allowed: no pairing.
        let (s, mut tb) = slot(4, &a, false);
        st.open(&b, [9; 32], s, 8, bucket);
        assert!(ta.ctl.try_recv().is_err() && tb.ctl.try_recv().is_err());
        // Replaced by an allowed one: pairs, and the old one is told to close.
        let (s, mut tb2) = slot(5, &a, true);
        st.open(&b, [9; 32], s, 8, bucket);
        assert_eq!(tb.close.borrow().unwrap().0, 4009);
        assert!(matches!(ta.ctl.try_recv(), Ok(Ctl::Attach(_))));
        assert!(matches!(tb2.ctl.try_recv(), Ok(Ctl::Attach(_))));
        assert_eq!(st.counts(), (2, 2));
        assert!(!st.expire(&a, &[9; 32], 1), "paired: not expired");
        // b leaves: a is free again, and its next peer pairs with it.
        st.leave(&b, &[9; 32], 5);
        let (s, mut tb3) = slot(6, &a, true);
        st.open(&b, [9; 32], s, 8, bucket);
        assert!(matches!(ta.ctl.try_recv(), Ok(Ctl::Attach(_))));
        assert!(matches!(tb3.ctl.try_recv(), Ok(Ctl::Attach(_))));
        // Revocation closes both ends and only them.
        let ab = st.begin_check(&a, &b);
        let ac = st.begin_check(&a, &c);
        st.revoke(&b, &a);
        assert!(!st.end_check(ab), "a check of the pair is dirty");
        assert!(st.end_check(ac), "another pair's is not");
        assert_eq!(ta.close.borrow().unwrap().0, 1000);
        assert_eq!(tb3.close.borrow().unwrap().0, 1000);
        assert!(tc.close.borrow().is_none());
        // c was never allowed: a purge of a does not tell it.
        st.purge(&a);
        assert!(tc.close.borrow().is_none(), "never allowed: not told");
    }

    #[test]
    fn open_limit_counts_other_sids_only() {
        let (a, b) = (dev(1), dev(2));
        let mut st = Streams::default();
        let mut keep = Vec::new();
        for i in 0..2u8 {
            let (s, t) = slot(u64::from(i), &b, true);
            assert_eq!(st.open(&a, [i; 32], s, 2, bucket), Opened::Ok);
            keep.push(t);
        }
        let (s, _t) = slot(10, &b, true);
        assert_eq!(st.open(&a, [5; 32], s, 2, bucket), Opened::Full);
        let (s, _t) = slot(11, &b, true);
        assert_eq!(st.open(&a, [1; 32], s, 2, bucket), Opened::Ok, "replaces");
        assert!(st.expire(&a, &[0; 32], 0));
        assert!(st.expire(&a, &[1; 32], 11));
        assert_eq!(st.counts(), (0, 0));
        assert!(st.slots.is_empty());
    }
}
