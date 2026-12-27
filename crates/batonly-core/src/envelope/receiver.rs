//! Receiver and sender bookkeeping ([envelope.md § Replay
//! protection](../../../../docs/protocol/envelope.md#replay-protection),
//! [§ Ordering](../../../../docs/protocol/envelope.md#ordering)).
//!
//! Everything here is plain data with `serde` support, so the caller can
//! persist it in the same transaction as the payload (receiving step 11).
//! The caller holds one lock (or database transaction) across
//! [`super::open`] and [`ReceiverState::commit`]; `commit` refuses a
//! `(from, id)` it already has, so a race that slipped past `open` still
//! cannot apply an envelope twice.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::{Header, Opened, SKEW_MS};
use crate::types::{DeviceId, Timestamp, Uuid7};

/// How long the recipient waits for a missing `seq` before carrying on.
pub const GAP_WAIT_MS: i64 = 60_000;

/// Most open gaps tracked per sender; beyond this the oldest is given up
/// and reported in [`SeqStatus::Gap`].
pub const MAX_GAPS_PER_SENDER: usize = 256;

/// Most seen-set entries per sender. At the 30-day maximum TTL this allows
/// over 3,000 envelopes a day from one peer; past it, [`ReceiverState::commit`]
/// refuses new envelopes from that sender rather than forgetting old ones
/// (which would allow replays).
pub const MAX_SEEN_PER_SENDER: usize = 100_000;

/// Why [`ReceiverState::commit`] refused an envelope. The caller acks it to
/// the relay and drops it, as for any rejected envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CommitError {
    /// `(from, id)` is already in the seen set (`envelope.replay`).
    #[error("envelope.replay: (from, id) already seen")]
    Replay,
    /// The sender has [`MAX_SEEN_PER_SENDER`] live entries.
    #[error("seen set full for this sender")]
    SenderFull,
}

/// One seen-set entry, for storing the set as rows (one per accepted
/// envelope) rather than as one blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenRow {
    /// Sender.
    pub from: DeviceId,
    /// Envelope ID.
    pub id: Uuid7,
    /// When the entry may be dropped, ms since the epoch
    /// (`ts + ttl + 5 min`).
    pub until_ms: i64,
}

/// The seen set: `(from, id)` of every accepted envelope, kept until
/// `ts + ttl + 5 min`, after which the freshness check rejects the envelope
/// anyway.
///
/// It also remembers the time it last pruned at (its horizon), which
/// [`super::open`] uses as a floor for "now" in the expiry check, so a clock
/// stepping back cannot revive a pruned envelope. Pruning never runs past
/// the newest `ts` of an accepted (authenticated) envelope, so a local clock
/// that jumps forward cannot push the horizon ahead of real time and make
/// genuine envelopes look expired.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SeenRows", into = "SeenRows")]
pub struct SeenSet {
    by_sender: HashMap<DeviceId, HashMap<Uuid7, i64>>,
    horizon_ms: i64,
    newest_ts_ms: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenRows {
    horizon_ms: i64,
    newest_ts_ms: i64,
    rows: Vec<SeenRow>,
}

impl From<SeenRows> for SeenSet {
    fn from(r: SeenRows) -> Self {
        Self::from_rows(r.rows, r.horizon_ms, r.newest_ts_ms)
    }
}

impl From<SeenSet> for SeenRows {
    fn from(s: SeenSet) -> Self {
        Self {
            horizon_ms: s.horizon_ms,
            newest_ts_ms: s.newest_ts_ms,
            rows: s.rows().collect(),
        }
    }
}

impl SeenSet {
    /// Rebuild a set from stored rows, horizon and newest accepted `ts`
    /// ([`horizon_ms`](Self::horizon_ms), [`newest_ts_ms`](Self::newest_ts_ms)).
    #[must_use]
    pub fn from_rows(
        rows: impl IntoIterator<Item = SeenRow>,
        horizon_ms: i64,
        newest_ts_ms: i64,
    ) -> Self {
        let mut s = Self {
            by_sender: HashMap::new(),
            horizon_ms: horizon_ms.min(newest_ts_ms),
            newest_ts_ms,
        };
        for r in rows {
            let e = s
                .by_sender
                .entry(r.from)
                .or_default()
                .entry(r.id)
                .or_insert(r.until_ms);
            *e = (*e).max(r.until_ms);
        }
        s
    }

    /// Every entry, as rows.
    pub fn rows(&self) -> impl Iterator<Item = SeenRow> + '_ {
        self.by_sender.iter().flat_map(|(from, ids)| {
            ids.iter().map(move |(id, until)| SeenRow {
                from: from.clone(),
                id: id.clone(),
                until_ms: *until,
            })
        })
    }

    /// Whether `(from, id)` was accepted before. Expired entries still
    /// count until [`prune`](Self::prune) removes them.
    #[must_use]
    pub fn contains(&self, from: &DeviceId, id: &Uuid7) -> bool {
        self.by_sender
            .get(from)
            .is_some_and(|ids| ids.contains_key(id))
    }

    /// Record an accepted envelope and return the new row.
    ///
    /// # Errors
    ///
    /// [`CommitError::Replay`] if it is already present,
    /// [`CommitError::SenderFull`] if the sender is at
    /// [`MAX_SEEN_PER_SENDER`].
    pub fn insert(&mut self, h: &Header) -> Result<SeenRow, CommitError> {
        let ids = self.by_sender.entry(h.from.clone()).or_default();
        if ids.contains_key(&h.id) {
            return Err(CommitError::Replay);
        }
        if ids.len() >= MAX_SEEN_PER_SENDER {
            return Err(CommitError::SenderFull);
        }
        let until = h.expires_at_ms().saturating_add(SKEW_MS);
        ids.insert(h.id.clone(), until);
        self.newest_ts_ms = self
            .newest_ts_ms
            .max(i64::try_from(h.ts).unwrap_or(i64::MAX));
        Ok(SeenRow {
            from: h.from.clone(),
            id: h.id.clone(),
            until_ms: until,
        })
    }

    /// Drop entries whose envelopes step 6 would reject. Prunes at
    /// `max(horizon, min(now, newest accepted ts))` and records that as the
    /// new horizon: never earlier than before (a clock stepping back), and
    /// never later than the newest genuine envelope (a clock jumping
    /// forward). Returns how many were dropped.
    pub fn prune(&mut self, now: Timestamp) -> usize {
        let at = self
            .horizon_ms
            .max(now.unix_millis().min(self.newest_ts_ms));
        self.horizon_ms = at;
        let mut dropped = 0;
        self.by_sender.retain(|_, ids| {
            let before = ids.len();
            ids.retain(|_, until| *until >= at);
            dropped += before - ids.len();
            !ids.is_empty()
        });
        dropped
    }

    /// The latest time (ms) the set was pruned at.
    #[must_use]
    pub fn horizon_ms(&self) -> i64 {
        self.horizon_ms
    }

    /// The newest `ts` (ms) of an accepted envelope.
    #[must_use]
    pub fn newest_ts_ms(&self) -> i64 {
        self.newest_ts_ms
    }

    /// Lower the horizon to `to_ms` (never raises it), for recovery after a
    /// known-bad clock. Lowering it below a time the set already pruned at
    /// can re-admit a replay of an envelope pruned since then, until that
    /// envelope's own expiry; only do it on the user's or operator's say-so.
    pub fn reset_horizon(&mut self, to_ms: i64) {
        self.horizon_ms = self.horizon_ms.min(to_ms);
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_sender.values().map(HashMap::len).sum()
    }

    /// Number of entries from one sender.
    #[must_use]
    pub fn len_for(&self, from: &DeviceId) -> usize {
        self.by_sender.get(from).map_or(0, HashMap::len)
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_sender.is_empty()
    }
}

/// A run of missing sequence numbers, `first..=last`, first noticed at
/// `noticed_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    /// First missing `seq`.
    pub first: u64,
    /// Last missing `seq`.
    pub last: u64,
    /// When the gap was noticed, ms since the epoch.
    pub noticed_ms: i64,
}

/// What a newly accepted `seq` means for ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeqStatus {
    /// The next number: in order.
    Next,
    /// Ahead of the next number: `gap` is missing. Wait up to
    /// [`GAP_WAIT_MS`] for it, then carry on (A's app reconciles with
    /// `GetTask`).
    Gap {
        /// The new gap.
        gap: Gap,
        /// The oldest open gap, given up because the sender already had
        /// [`MAX_GAPS_PER_SENDER`]: treat it as overdue now.
        evicted: Option<Gap>,
    },
    /// Fills (part of) an open gap: a late envelope.
    FilledGap,
    /// At or below the highest seen and not in an open gap: a duplicate
    /// `seq` under a new `id`, or a gap already given up. Task events with
    /// it must not move task state backwards.
    Stale,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PairSeq {
    highest: u64,
    gaps: Vec<Gap>,
}

/// Per-sender `seq` tracking: highest seen and open gaps. The connector
/// and app use [`highest`](Self::highest) and [`SeqStatus`] to apply task
/// events in `seq` order; never moving a finished task back is theirs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqTracker {
    senders: HashMap<DeviceId, PairSeq>,
}

impl SeqTracker {
    /// Record `seq` from `from`, accepted at `now`.
    pub fn record(&mut self, from: &DeviceId, seq: u64, now: Timestamp) -> SeqStatus {
        let s = self.senders.entry(from.clone()).or_default();
        if seq == s.highest.saturating_add(1) {
            s.highest = seq;
            return SeqStatus::Next;
        }
        if seq > s.highest {
            let gap = Gap {
                first: s.highest + 1,
                last: seq - 1,
                noticed_ms: now.unix_millis(),
            };
            s.gaps.push(gap);
            let evicted = (s.gaps.len() > MAX_GAPS_PER_SENDER).then(|| s.gaps.remove(0));
            s.highest = seq;
            return SeqStatus::Gap { gap, evicted };
        }
        let Some(i) = s
            .gaps
            .iter()
            .position(|g| (g.first..=g.last).contains(&seq))
        else {
            return SeqStatus::Stale;
        };
        let g = s.gaps.remove(i);
        let mut parts = Vec::with_capacity(2);
        if g.first < seq {
            parts.push(Gap { last: seq - 1, ..g });
        }
        if seq < g.last {
            parts.push(Gap {
                first: seq + 1,
                ..g
            });
        }
        for (k, p) in parts.into_iter().enumerate() {
            s.gaps.insert(i + k, p);
        }
        SeqStatus::FilledGap
    }

    /// The highest `seq` accepted from `from`.
    #[must_use]
    pub fn highest(&self, from: &DeviceId) -> Option<u64> {
        self.senders.get(from).map(|s| s.highest)
    }

    /// Open gaps from `from`.
    #[must_use]
    pub fn gaps(&self, from: &DeviceId) -> &[Gap] {
        self.senders.get(from).map_or(&[], |s| s.gaps.as_slice())
    }

    /// Remove and return the gaps that have waited [`GAP_WAIT_MS`] or more
    /// at `now`: the caller carries on without them.
    pub fn give_up_overdue(&mut self, now: Timestamp) -> Vec<(DeviceId, Gap)> {
        let now = now.unix_millis();
        let mut out = Vec::new();
        for (from, s) in &mut self.senders {
            s.gaps.retain(|g| {
                let overdue = now.saturating_sub(g.noticed_ms) >= GAP_WAIT_MS;
                if overdue {
                    out.push((from.clone(), *g));
                }
                !overdue
            });
        }
        out
    }

    /// Forget a sender (after unpairing).
    pub fn forget(&mut self, from: &DeviceId) {
        self.senders.remove(from);
    }
}

/// Everything the recipient persists about received envelopes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiverState {
    /// Accepted `(from, id)`.
    pub seen: SeenSet,
    /// Per-sender sequence numbers.
    pub seq: SeqTracker,
}

impl ReceiverState {
    /// Record an envelope [`super::open`] accepted (receiving step 11). The
    /// caller persists the new state with the payload in one transaction,
    /// then acks to the relay.
    ///
    /// # Errors
    ///
    /// [`CommitError::Replay`] when `(from, id)` is already recorded (a
    /// concurrent delivery got there first): drop it like any replay.
    /// [`CommitError::SenderFull`]: see [`MAX_SEEN_PER_SENDER`]. Nothing is
    /// changed on error.
    pub fn commit(&mut self, opened: &Opened, now: Timestamp) -> Result<SeqStatus, CommitError> {
        self.seen.insert(&opened.header)?;
        Ok(self
            .seq
            .record(&opened.header.from, opened.payload.seq, now))
    }

    /// Drop expired seen-set entries.
    pub fn prune(&mut self, now: Timestamp) -> usize {
        self.seen.prune(now)
    }
}

/// The sender's per-recipient `seq` counters. A retry reuses the envelope
/// (and its `seq`); each new envelope takes [`next`](Self::next). Persist
/// before sending.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundSeq {
    last: HashMap<DeviceId, u64>,
}

impl OutboundSeq {
    /// The `seq` for the next new envelope to `to`, starting at 1.
    pub fn next(&mut self, to: &DeviceId) -> u64 {
        let n = self.last.entry(to.clone()).or_insert(0);
        *n += 1;
        *n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(n: u8) -> DeviceId {
        crate::crypto::DeviceKey::from_seed(&[n; 32]).device_id()
    }

    fn t(ms: i64) -> Timestamp {
        Timestamp::from_unix_millis(ms)
    }

    #[test]
    fn seq_in_order_gaps_and_fills() {
        let a = dev(1);
        let b = dev(2);
        let mut s = SeqTracker::default();
        assert_eq!(s.record(&a, 1, t(0)), SeqStatus::Next);
        assert_eq!(s.record(&a, 2, t(0)), SeqStatus::Next);
        let SeqStatus::Gap {
            gap: g,
            evicted: None,
        } = s.record(&a, 6, t(10))
        else {
            panic!("expected gap")
        };
        assert_eq!((g.first, g.last), (3, 5));
        assert_eq!(s.record(&a, 4, t(20)), SeqStatus::FilledGap);
        assert_eq!(
            s.gaps(&a)
                .iter()
                .map(|g| (g.first, g.last))
                .collect::<Vec<_>>(),
            vec![(3, 3), (5, 5)]
        );
        assert_eq!(s.record(&a, 4, t(20)), SeqStatus::Stale);
        assert_eq!(s.record(&a, 2, t(20)), SeqStatus::Stale);
        assert_eq!(s.record(&a, 7, t(20)), SeqStatus::Next);
        assert_eq!(s.highest(&a), Some(7));
        // Pairs are independent
        assert_eq!(s.record(&b, 1, t(20)), SeqStatus::Next);
        // Overdue gaps are given up after 60 s
        assert_eq!(s.give_up_overdue(t(10 + GAP_WAIT_MS - 1)).len(), 0);
        let gone = s.give_up_overdue(t(10 + GAP_WAIT_MS));
        assert_eq!(gone.len(), 2);
        assert_eq!(s.record(&a, 3, t(70_000)), SeqStatus::Stale);
    }

    #[test]
    fn gaps_are_bounded() {
        let a = dev(1);
        let mut s = SeqTracker::default();
        let mut evicted = Vec::new();
        for i in 0..(MAX_GAPS_PER_SENDER as u64 + 10) {
            match s.record(&a, i * 2 + 2, t(0)) {
                SeqStatus::Gap {
                    evicted: Some(g), ..
                } => evicted.push(g.first),
                SeqStatus::Gap { evicted: None, .. } => {}
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(s.gaps(&a).len(), MAX_GAPS_PER_SENDER);
        // The ten oldest gaps (seq 1, 3, 5, ...) were evicted and reported.
        assert_eq!(evicted, (0..10).map(|i| i * 2 + 1).collect::<Vec<u64>>());
    }

    fn header(from: &DeviceId, n: u8, ts: u64, ttl: u64) -> Header {
        Header {
            v: 1,
            id: format!("019a7a3e-5c00-7000-8000-0000000000{n:02x}")
                .parse()
                .unwrap(),
            from: from.clone(),
            to: dev(9),
            ts,
            ttl,
            alg: super::super::ALG.into(),
            rkid: crate::crypto::KeyId::of(&[1; 32]),
            epk: String::new(),
            nonce: String::new(),
        }
    }

    #[test]
    fn seen_set_rows_replay_and_horizon() {
        let a = dev(1);
        let mut s = SeenSet::default();
        let h1 = header(&a, 1, 1_000_000, 60);
        let row = s.insert(&h1).unwrap();
        assert_eq!(row.until_ms, 1_000_000 + 60_000 + SKEW_MS);
        assert_eq!(s.insert(&h1), Err(CommitError::Replay));
        s.insert(&header(&dev(2), 2, 1_000_000, 3600)).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s.len_for(&a), 1);
        // Row-oriented storage round-trips.
        let json = serde_json::to_value(&s).unwrap();
        assert!(json["rows"].is_array());
        let back: SeenSet = serde_json::from_value(json).unwrap();
        assert_eq!(back, s);
        // Pruning stops at the newest accepted ts: nothing goes yet.
        let later = t(row.until_ms + 1);
        assert_eq!(s.prune(later), 0);
        assert_eq!(s.horizon_ms(), 1_000_000);
        // A newer genuine envelope arrives; now pruning reaches h1.
        let newer = u64::try_from(row.until_ms + 1).unwrap();
        s.insert(&header(&dev(3), 3, newer, 3600)).unwrap();
        assert_eq!(s.prune(later), 1);
        assert_eq!(s.horizon_ms(), row.until_ms + 1);
        // A clock that stepped back: the horizon never goes back.
        assert_eq!(s.prune(t(0)), 0);
        assert_eq!(s.horizon_ms(), row.until_ms + 1);
        // Recovery path: lower it explicitly (never raises).
        s.reset_horizon(5);
        assert_eq!(s.horizon_ms(), 5);
        s.reset_horizon(i64::MAX);
        assert_eq!(s.horizon_ms(), 5);
    }

    #[test]
    fn a_forward_clock_jump_does_not_push_the_horizon_ahead() {
        // N2: pruning while the local clock is a year ahead must not make
        // genuine envelopes look expired once the clock is right again.
        let a = dev(1);
        let mut s = SeenSet::default();
        let ts = 1_794_492_150_000_u64;
        let row = s.insert(&header(&a, 1, ts, 3600)).unwrap();
        let year = 365 * 86_400_000;
        let ahead = t(i64::try_from(ts).unwrap() + year);
        assert_eq!(s.prune(ahead), 0);
        assert!(s.horizon_ms() <= i64::try_from(ts).unwrap());
        assert!(s.contains(&a, &header(&a, 1, ts, 3600).id));
        assert!(row.until_ms > s.horizon_ms());
    }

    #[test]
    fn seen_set_is_capped_per_sender() {
        let a = dev(1);
        let rows = (0..MAX_SEEN_PER_SENDER).map(|i| SeenRow {
            from: a.clone(),
            id: format!("019a7a3e-5c00-7000-8000-{i:012x}").parse().unwrap(),
            until_ms: i64::MAX,
        });
        let mut s = SeenSet::from_rows(rows, 0, 0);
        let mut h = header(&a, 0, 1_000_000, 60);
        h.id = "019a7a3e-5c00-7000-8000-ffffffffffff".parse().unwrap();
        assert_eq!(s.insert(&h), Err(CommitError::SenderFull));
        // Other senders are unaffected.
        assert!(s.insert(&header(&dev(2), 1, 1_000_000, 60)).is_ok());
    }

    #[test]
    fn commit_refuses_replays() {
        let a = dev(1);
        let opened = Opened {
            header: header(&a, 1, 1_000_000, 60),
            payload: super::super::Payload::new(1, "peer.ping", serde_json::Map::new()),
            via_pairing: false,
        };
        let mut st = ReceiverState::default();
        assert_eq!(st.commit(&opened, t(0)), Ok(SeqStatus::Next));
        let before = st.clone();
        assert_eq!(st.commit(&opened, t(0)), Err(CommitError::Replay));
        assert_eq!(st, before);
    }

    #[test]
    fn outbound_counts_from_one_per_peer() {
        let mut o = OutboundSeq::default();
        assert_eq!(o.next(&dev(1)), 1);
        assert_eq!(o.next(&dev(1)), 2);
        assert_eq!(o.next(&dev(2)), 1);
        let json = serde_json::to_string(&o).unwrap();
        let mut back: OutboundSeq = serde_json::from_str(&json).unwrap();
        assert_eq!(back.next(&dev(1)), 3);
    }
}
