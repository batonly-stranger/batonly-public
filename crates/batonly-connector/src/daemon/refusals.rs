//! Flow control for the wire outbox (pairing-NEW-1): what the relay's
//! refusals of its envelopes mean for the next pushes, and how much each
//! peer can make this device answer.
//!
//! A refusal that depends on one recipient (`relay.not_allowed`,
//! `relay.mailbox_full`, or a relay fault answered for one of its
//! envelopes) holds back only that recipient: its envelopes wait, in
//! order, and its next try waits too, longer after each refusal (relay.md
//! § Backoff: `retry_after_ms`, then doubling up to 5 minutes). Each cause
//! keeps its own start. Once the recipient itself has refused (not
//! allowed, mailbox full) with [`MAX_WAITING`] envelopes or
//! [`MAX_WAITING_BYTES`] waiting, nothing new is sealed for it; nor after
//! an hour of refusals, except the JSON-RPC answer to a request this
//! device acted on, and anything else that answers a request received
//! after the latest refusal (both exempt from the hour, never from the
//! caps). What waits already keeps being tried until its lifetime ends.
//! An envelope the recipient takes ends all of that, and so does a
//! restart or nothing waiting for it any more; an envelope it sends brings
//! its next try forward, at most once per [`PROBE_EVERY`].
//!
//! A refusal for the whole device (`relay.rate_limited`, or this computer's
//! clock off the relay's) pauses every push for a while. After
//! `relay.rate_limited`, the envelopes that the peers who drew much of what
//! this device sent lately ([`AnswerBudget::low`], [`ByteBudget::low`])
//! drew are held back beyond the pause ([`DrawerHolds`]); this device's own
//! envelopes and a task's to them are not, nor anything to other peers.
//!
//! Everything this device sends in reaction to a peer's envelope takes a
//! token from that peer's [`AnswerBudget`]; a peer with no live grant gets
//! a smaller budget. A request (`a2a.request`, `credential.provide`) takes
//! its token when it is dispatched, before anything is done for it: one
//! over the budget is not acted on. A `SendMessage` or `CancelTask` over
//! the budget gets a small JSON-RPC error answer instead, from a second,
//! smaller budget per peer ([`AnswerBudget::busy`]); past that, and for
//! any other request over the budget, nothing. Any other reaction (errors,
//! `peer.pong`, cards, the key statement after `stale_key`, the current
//! grant after a stale revision, a key release or usage record a request
//! drew without a task running, a re-verification result) takes its token
//! when it is sealed, and is dropped without one. The key statement and
//! the grant go at most once per [`REACT_EVERY`] per peer ([`Reactions`]).
//!
//! What a peer draws also comes out of its [`ByteBudget`], by the size of
//! each sealed envelope (#572), and so does what a task held for it sends
//! (counted, never refused). A request other than `CancelTask` is acted on
//! only while that budget is above zero. The JSON-RPC answer to one acted
//! on may take it below zero, down to minus its burst, and past that it
//! cannot go as it is (the orchestrator sends its small error stand-in),
//! except the answer to a `SendMessage`, which always goes: A learns a
//! task's ID from it alone. Any other reaction needs room for its size and
//! is dropped without it. A small envelope ([`SMALL_ENVELOPE_BYTES`])
//! always goes and is still counted, though never below the floor.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use batonly_core::types::Timestamp;

/// The first wait after a refusal, unless the relay asks for longer.
const FIRST_WAIT: Duration = Duration::from_secs(5);
/// The longest wait between tries (relay.md § Backoff).
const MAX_WAIT: Duration = Duration::from_secs(300);
/// A recipient that has refused for this long gets nothing new sealed.
pub(super) const STOP_SEALING_AFTER: Duration = Duration::from_secs(3600);
/// A recipient that refuses with this many envelopes waiting gets nothing
/// new sealed.
pub(super) const MAX_WAITING: usize = 500;
/// A recipient that refuses with this many bytes of envelopes waiting gets
/// nothing new sealed.
pub(super) const MAX_WAITING_BYTES: u64 = 32 * 1024 * 1024;
/// The clock warning is logged at most this often.
const CLOCK_WARNING_EVERY: Duration = Duration::from_secs(600);
/// The longest `ttl`, seconds, of what a peer with no live grant draws
/// (answers and other reactions), and of a JSON-RPC error answer to any
/// peer. A JSON-RPC result for a peer with a live grant keeps its type's
/// default (envelope.md § TTL): A learns a task's ID from it.
pub(super) const SHORT_ANSWER_TTL_S: u64 = 3600;
/// A peer that sends an envelope while refusing gets its next try brought
/// forward at most this often.
pub(super) const PROBE_EVERY: Duration = Duration::from_secs(30);
/// The key statement or the grant goes to a peer in reaction to its
/// envelopes, and its lost state goes again, at most this often.
pub(super) const REACT_EVERY: Duration = Duration::from_secs(600);

/// The least time between two `card.update`s that a friend's request draws
/// from this device, while the cards sealed to that friend stay the same
/// (a changed card is sent at once).
pub(super) const CARD_UPDATE_REACT_EVERY: Duration = Duration::from_secs(60);
/// A request from a peer that was not acted on, because the relay refuses
/// this device's envelopes for it, is logged at most this often.
pub(super) const NOT_SERVED_LOG_EVERY: Duration = Duration::from_secs(60);

/// The causes that are the recipient's own: they count toward
/// [`stop_sealing`].
pub(super) fn refused_by_recipient(code: &str) -> bool {
    matches!(code, "relay.not_allowed" | "relay.mailbox_full")
}

/// Payload types that carry state the peer must end up with: when one is
/// dropped, the current state goes again once the peer is back
/// (`resend/<peer>` in the wire store's meta).
pub(super) fn carries_state(kind: &str) -> bool {
    matches!(
        kind,
        "grant.issue" | "grant.revoke" | "card.update" | "identity.update"
    )
}

#[derive(Debug, Clone)]
struct Refusal {
    /// When each cause first refused since the recipient was last heard
    /// from or took an envelope, by the daemon's clock.
    starts: BTreeMap<&'static str, Timestamp>,
    /// The latest refusal, by the daemon's clock.
    last: Timestamp,
    /// The current wait.
    wait: Duration,
    /// No try before this.
    next: Instant,
    /// When an envelope from the peer last brought its next try forward.
    probed: Option<Instant>,
}

/// What [`Refusals::refusing`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Refusing {
    /// The earliest start of a cause that is the recipient's own
    /// ([`refused_by_recipient`]), if any.
    pub(super) by_recipient_since: Option<Timestamp>,
    /// The latest refusal of any cause.
    pub(super) last: Timestamp,
}

/// Refusals per recipient, and the device-wide pause. In memory only: a
/// restart tries every recipient again.
#[derive(Debug, Default)]
pub(super) struct Refusals {
    by_peer: Mutex<HashMap<String, Refusal>>,
    paused_until: Mutex<Option<Instant>>,
    clock_warned: Mutex<Option<Instant>>,
    /// Which recipient goes first in the next pass.
    turn: std::sync::atomic::AtomicUsize,
    /// Refused pushes per recipient since the start, for diagnostics.
    refused_total: Mutex<HashMap<String, u64>>,
}

impl Refusals {
    /// The turn for the next pass over the outbox (recipients take turns
    /// going first).
    pub(super) fn next_turn(&self) -> usize {
        self.turn.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Refusal>> {
        self.by_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `peer` refused an envelope with `code`: hold it back for a while
    /// (at least `retry_after`, if the relay gave one). Returns the wait.
    pub(super) fn refused(
        &self,
        peer: &str,
        code: &'static str,
        now: Timestamp,
        retry_after: Option<Duration>,
    ) -> Duration {
        *self
            .refused_total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(peer.to_owned())
            .or_default() += 1;
        let mut m = self.map();
        let r = m.entry(peer.to_owned()).or_insert_with(|| Refusal {
            starts: BTreeMap::new(),
            last: now,
            wait: Duration::ZERO,
            next: Instant::now(),
            probed: None,
        });
        r.wait = if r.wait.is_zero() {
            FIRST_WAIT
        } else {
            (r.wait * 2).min(MAX_WAIT)
        }
        .max(retry_after.unwrap_or_default());
        r.starts.entry(code).or_insert(now);
        r.last = now;
        r.next = Instant::now() + r.wait;
        r.wait
    }

    /// Whether `peer` is waiting out a refusal now.
    pub(super) fn waiting(&self, peer: &str) -> bool {
        self.map()
            .get(peer)
            .is_some_and(|r| Instant::now() < r.next)
    }

    /// How many pushes to `peer` the relay refused since the start.
    pub(super) fn refused_count(&self, peer: &str) -> u64 {
        self.refused_total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer)
            .copied()
            .unwrap_or(0)
    }

    /// `peer` sent an envelope this device accepted while it refuses: its
    /// next try comes now, at most once per [`PROBE_EVERY`]. Its refusals,
    /// and so its caps, stay. Returns whether the try was brought forward.
    pub(super) fn heard(&self, peer: &str, now: Instant) -> bool {
        let mut m = self.map();
        let Some(r) = m.get_mut(peer) else {
            return false;
        };
        if r.probed
            .is_some_and(|t| now.saturating_duration_since(t) < PROBE_EVERY)
        {
            return false;
        }
        r.probed = Some(now);
        r.next = now;
        true
    }

    /// `peer` took an envelope: its refusals and its wait end. Returns the
    /// earliest start and the causes, if it had refused.
    pub(super) fn cleared(&self, peer: &str) -> Option<(Timestamp, Vec<&'static str>)> {
        self.map().remove(peer).and_then(|r| {
            let since = r.starts.values().min().copied()?;
            Some((since, r.starts.keys().copied().collect()))
        })
    }

    /// How `peer` has refused, if it has.
    pub(super) fn refusing(&self, peer: &str) -> Option<Refusing> {
        self.map().get(peer).map(|r| Refusing {
            by_recipient_since: r
                .starts
                .iter()
                .filter(|(c, _)| refused_by_recipient(c))
                .map(|(_, t)| *t)
                .min(),
            last: r.last,
        })
    }

    /// Whether the relay's refusals of `peer` now include `code`.
    pub(super) fn refused_with(&self, peer: &str, code: &str) -> bool {
        self.map()
            .get(peer)
            .is_some_and(|r| r.starts.contains_key(code))
    }

    /// Forget the recipients `waits` says have nothing waiting.
    pub(super) fn keep_only(&self, waits: impl Fn(&str) -> bool) {
        self.map().retain(|p, _| waits(p));
    }

    /// The relay refused a push for the whole device: no push for `wait`.
    pub(super) fn pause(&self, wait: Duration) {
        *self
            .paused_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now() + wait);
    }

    /// Whether every push waits out a device-wide refusal now.
    pub(super) fn paused(&self) -> bool {
        self.paused_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|t| Instant::now() < t)
    }

    /// Whether to log the clock warning now (at most every 10 minutes).
    pub(super) fn warn_clock(&self) -> bool {
        let mut w = self
            .clock_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.is_some_and(|t| t.elapsed() < CLOCK_WARNING_EVERY) {
            return false;
        }
        *w = Some(Instant::now());
        true
    }
}

/// Whether nothing new should be sealed for a recipient refusing as `r`,
/// with `pending` (envelopes, bytes) waiting, at `now`; `None` when what
/// waits could not be read, which counts as the caps reached. The row and
/// byte caps always hold; the hour does not for a payload that is
/// `hour_exempt` (the answer to a request this device acted on, or one
/// that answers a request received after the latest refusal,
/// [`received_since`]).
pub(super) fn stop_sealing(
    r: Refusing,
    now: Timestamp,
    pending: Option<(usize, u64)>,
    hour_exempt: bool,
) -> bool {
    let Some(since) = r.by_recipient_since else {
        return false;
    };
    let Some((waiting, bytes)) = pending else {
        return true;
    };
    if waiting >= MAX_WAITING || bytes >= MAX_WAITING_BYTES {
        return true;
    }
    if hour_exempt {
        return false;
    }
    let refused_ms = now.unix_millis().saturating_sub(since.unix_millis());
    refused_ms >= i64::try_from(STOP_SEALING_AFTER.as_millis()).unwrap_or(i64::MAX)
}

/// Whether an envelope received at `received_ms` (by the daemon's clock)
/// came after the latest refusal in `r`.
pub(super) fn received_since(r: Refusing, received_ms: Option<i64>) -> bool {
    received_ms.is_some_and(|at| at > r.last.unix_millis())
}

/// When something last went to each peer, per kind, so it goes at most
/// once per interval. In memory only.
#[derive(Debug, Default)]
pub(super) struct Reactions {
    last: Mutex<HashMap<(String, &'static str), Instant>>,
}

impl Reactions {
    /// Whether `what` may go to `peer` at `now` (nothing of it in the last
    /// `every`); if so, it counts as gone.
    pub(super) fn once_per(
        &self,
        peer: &str,
        what: &'static str,
        every: Duration,
        now: Instant,
    ) -> bool {
        let mut m = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (peer.to_owned(), what);
        if m.get(&key)
            .is_some_and(|t| now.saturating_duration_since(*t) < every)
        {
            return false;
        }
        m.insert(key, now);
        true
    }

    /// `what` did not go to `peer` after all (it was counted at `at` by
    /// [`Self::once_per`], then dropped): it no longer counts as gone.
    pub(super) fn undo(&self, peer: &str, what: &'static str, at: Instant) {
        let mut m = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (peer.to_owned(), what);
        if m.get(&key) == Some(&at) {
            m.remove(&key);
        }
    }
}

/// A budget's size: a burst, then one per `1 / per_s` seconds.
#[derive(Debug, Clone, Copy)]
struct Rate {
    burst: f64,
    per_s: f64,
}

/// The answer budget of a peer with a live grant: 120, then one every 2 s.
const GRANTED: Rate = Rate {
    burst: 120.0,
    per_s: 0.5,
};
/// The answer budget of a peer with no live grant.
const UNGRANTED: Rate = Rate {
    burst: 10.0,
    per_s: 1.0 / 12.0,
};
/// The budget for small error answers to requests over the answer budget
/// ([`AnswerBudget::busy`]), with a live grant: 30, then one every 4 s.
const BUSY_GRANTED: Rate = Rate {
    burst: 30.0,
    per_s: 0.25,
};
/// The same without a live grant: 3, then one a minute.
const BUSY_UNGRANTED: Rate = Rate {
    burst: 3.0,
    per_s: 1.0 / 60.0,
};
/// A peer over its budget is logged at most this often, ms.
const OVER_BUDGET_LOG_EVERY_MS: i64 = 60_000;

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    /// When the tokens were last counted, ms by the daemon's clock.
    at: i64,
    dropped: u64,
    logged: Option<i64>,
    /// What the peer drew lately, whatever its grant: everything taken,
    /// less what a peer with a live grant gets back over the time since
    /// ([`Self::refilled`]). It says whether the peer is a heavy drawer
    /// ([`AnswerBudget::low`]); a grant that ends does not reset it.
    recent: f64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Bucket {
    /// `peer`'s bucket in `m` (a full one if it has none), refilled at
    /// `rate` up to `now_ms` by the daemon's clock; [`Self::recent`] goes
    /// down at `decay` (the rate with a live grant).
    ///
    /// The balance is kept across a grant change: debt carries over, it
    /// refills at the current rate, and it is capped at the current burst
    /// (what a peer with a grant had not used is cut to the smaller burst
    /// when the grant ends).
    fn refilled<'a>(
        m: &'a mut HashMap<String, Self>,
        peer: &str,
        rate: Rate,
        decay: Rate,
        now_ms: i64,
    ) -> &'a mut Self {
        let Rate { burst, per_s } = rate;
        let b = m.entry(peer.to_owned()).or_insert(Self {
            tokens: burst,
            at: now_ms,
            dropped: 0,
            logged: None,
            recent: 0.0,
        });
        // The clock set back: nothing is refilled, and counting goes on
        // from the new time.
        let elapsed_ms = now_ms.saturating_sub(b.at).max(0);
        #[allow(clippy::cast_precision_loss)] // a refill, capped at the burst
        let secs = elapsed_ms as f64 / 1000.0;
        b.tokens = (b.tokens + secs * per_s).min(burst);
        b.recent = (b.recent - secs * decay.per_s).max(0.0);
        b.at = now_ms;
        b
    }

    /// [`Self::recent`] at `now_ms`, going down at `decay` since it was last
    /// counted. Read only: the balance, its rate and its time are not
    /// touched, so asking whether a peer is a heavy drawer never refills
    /// it (R12N-02).
    fn recent_at(&self, decay: Rate, now_ms: i64) -> f64 {
        let elapsed_ms = now_ms.saturating_sub(self.at).max(0);
        #[allow(clippy::cast_precision_loss)] // a decay, floored at zero
        let secs = elapsed_ms as f64 / 1000.0;
        (self.recent - secs * decay.per_s).max(0.0)
    }

    /// Take `n`: never below `floor`, and never raising a balance already
    /// below it (a grant that ended leaves a deeper debt than the new
    /// floor; it is not forgiven).
    fn charge(&mut self, n: f64, floor: f64) {
        self.tokens = (self.tokens - n).max(floor.min(self.tokens));
        self.recent += n;
    }

    /// One more dropped: logged at most once per
    /// [`OVER_BUDGET_LOG_EVERY_MS`].
    fn over(&mut self, now_ms: i64) -> Budget {
        self.dropped += 1;
        if self
            .logged
            .is_some_and(|t| (0..OVER_BUDGET_LOG_EVERY_MS).contains(&now_ms.saturating_sub(t)))
        {
            return Budget::Drop;
        }
        self.logged = Some(now_ms);
        Budget::DropAndLog {
            dropped: self.dropped,
        }
    }
}

/// Token buckets per peer for what the peer makes this device send it.
/// Counted by the daemon's clock (a clock set back refills nothing until
/// it runs again; one set forward refills at most the burst). In memory
/// only: a restart starts every peer with a full bucket; forgetting a peer
/// ([`Self::forget`]) drops its bucket.
#[derive(Debug)]
pub(super) struct AnswerBudget {
    granted: Rate,
    ungranted: Rate,
    by_peer: Mutex<HashMap<String, Bucket>>,
}

impl Default for AnswerBudget {
    /// The answer budget: everything a peer draws, its requests included.
    fn default() -> Self {
        Self::with(GRANTED, UNGRANTED)
    }
}

/// What [`AnswerBudget::take`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Budget {
    /// Within the budget: send it.
    Send,
    /// Over: drop it, and log that `dropped` were dropped so far.
    DropAndLog { dropped: u64 },
    /// Over: drop it quietly (logged a moment ago).
    Drop,
}

impl AnswerBudget {
    fn with(granted: Rate, ungranted: Rate) -> Self {
        Self {
            granted,
            ungranted,
            by_peer: Mutex::new(HashMap::new()),
        }
    }

    /// The second, smaller budget: the small error answers to a
    /// `SendMessage` or `CancelTask` over the answer budget, so A's user
    /// learns that B's connector could not take it and may send it again.
    pub(super) fn busy() -> Self {
        Self::with(BUSY_GRANTED, BUSY_UNGRANTED)
    }

    fn rate(&self, granted: bool) -> Rate {
        if granted {
            self.granted
        } else {
            self.ungranted
        }
    }

    /// Take one token for something `peer` draws (`granted`: it holds a
    /// live grant), at `now_ms` by the daemon's clock.
    pub(super) fn take(&self, peer: &str, granted: bool, now_ms: i64) -> Budget {
        let mut m = lock(&self.by_peer);
        let b = Bucket::refilled(&mut m, peer, self.rate(granted), self.granted, now_ms);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            b.recent += 1.0;
            return Budget::Send;
        }
        b.over(now_ms)
    }

    /// Give back a token taken for something that was not sent after all.
    pub(super) fn give_back(&self, peer: &str) {
        if let Some(b) = lock(&self.by_peer).get_mut(peer) {
            b.tokens = (b.tokens + 1.0).min(self.granted.burst);
            b.recent = (b.recent - 1.0).max(0.0);
        }
    }

    /// Whether `peer` drew much lately, at `now_ms`: more than half the
    /// burst of a peer with a live grant, net of what such a peer gets back
    /// over the time since. The same whether it holds a grant now or not.
    pub(super) fn low(&self, peer: &str, now_ms: i64) -> bool {
        lock(&self.by_peer)
            .get(peer)
            .is_some_and(|b| b.recent_at(self.granted, now_ms) > self.granted.burst / 2.0)
    }

    /// The peers this budget has counted for.
    pub(super) fn peers(&self) -> Vec<String> {
        lock(&self.by_peer).keys().cloned().collect()
    }

    /// Forget `peer` (it is no longer paired): a later pair of the same
    /// device starts with a full budget.
    pub(super) fn forget(&self, peer: &str) {
        lock(&self.by_peer).remove(peer);
    }
}

/// The byte budget of a peer with a live grant: 4 MiB at once, then 4 MiB
/// an hour (#572; owner's coordinator decision R12M-04). The relay's push
/// allowance for the whole device is 20 MiB an hour at its defaults
/// (relay.md § Limits).
const GRANTED_BYTES: Rate = Rate {
    burst: 4.0 * 1024.0 * 1024.0,
    per_s: 4.0 * 1024.0 * 1024.0 / 3600.0,
};
/// The byte budget of a peer with no live grant: 256 KiB at once, then
/// 256 KiB an hour.
const UNGRANTED_BYTES: Rate = Rate {
    burst: 256.0 * 1024.0,
    per_s: 256.0 * 1024.0 / 3600.0,
};
/// An envelope this size or smaller always fits the byte budget (it is
/// still counted, though never below the floor): the small error answer
/// that stands in for a JSON-RPC answer over the budget, `peer.pong`,
/// `envelope.error`. A payload in the 1 KiB padding bucket seals to about
/// 1.9 KiB (a test holds the stand-in with the longest echoed request ID
/// to it). The envelope count budget ([`AnswerBudget`]) bounds how many
/// there are.
pub(super) const SMALL_ENVELOPE_BYTES: usize = 2048;

/// Why a payload for a peer is counted, for [`ByteBudget::take`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Drawn {
    /// A reaction: it needs room in the budget.
    Reaction,
    /// The JSON-RPC answer to a request this device acted on: the request
    /// needed room when it was admitted ([`ByteBudget::room`]); the answer
    /// may take the budget below zero, down to minus its burst.
    /// `send_message`: it answers a `SendMessage`, and always goes (A
    /// learns a task's ID from it alone), with no floor.
    Answer { send_message: bool },
    /// Part of a task this device holds for the peer: counted, so what
    /// the peer's tasks send weighs on its next requests, and never
    /// refused (the task's caps bound it); not below the floor.
    Task,
}

/// Byte buckets per peer for the envelopes the peer makes this device send
/// it (#572): the relay's push allowance for a device is in bytes as well
/// as envelopes. Counted in envelope bytes, as the relay counts them, by
/// the daemon's clock, and kept in memory, as [`AnswerBudget`] is. Bytes
/// taken for an envelope that is then not stored (a later store error)
/// stay taken.
#[derive(Debug)]
pub(super) struct ByteBudget {
    granted: Rate,
    ungranted: Rate,
    by_peer: Mutex<HashMap<String, Bucket>>,
}

impl Default for ByteBudget {
    fn default() -> Self {
        Self {
            granted: GRANTED_BYTES,
            ungranted: UNGRANTED_BYTES,
            by_peer: Mutex::new(HashMap::new()),
        }
    }
}

impl ByteBudget {
    fn rate(&self, granted: bool) -> Rate {
        if granted {
            self.granted
        } else {
            self.ungranted
        }
    }

    /// Whether a request from `peer` may be acted on, at `now_ms`: its
    /// budget is above zero. Nothing is taken: its answer is counted when
    /// it is sealed ([`Drawn::Answer`]).
    pub(super) fn room(&self, peer: &str, granted: bool, now_ms: i64) -> Budget {
        let mut m = lock(&self.by_peer);
        let b = Bucket::refilled(&mut m, peer, self.rate(granted), self.granted, now_ms);
        if b.tokens > 0.0 {
            Budget::Send
        } else {
            b.over(now_ms)
        }
    }

    /// Take `bytes` for an envelope sealed for `peer`, at `now_ms`
    /// ([`Drawn`]). One of [`SMALL_ENVELOPE_BYTES`] or less always goes.
    pub(super) fn take(
        &self,
        peer: &str,
        granted: bool,
        bytes: usize,
        drawn: Drawn,
        now_ms: i64,
    ) -> Budget {
        let rate = self.rate(granted);
        let mut m = lock(&self.by_peer);
        let b = Bucket::refilled(&mut m, peer, rate, self.granted, now_ms);
        #[allow(clippy::cast_precision_loss)] // an envelope's size
        let n = bytes as f64;
        let floor = -rate.burst;
        if bytes <= SMALL_ENVELOPE_BYTES || drawn == Drawn::Task {
            b.charge(n, floor);
            return Budget::Send;
        }
        let fits = match drawn {
            Drawn::Reaction => b.tokens >= n,
            Drawn::Answer {
                send_message: false,
            } => b.tokens - n >= floor,
            // The answer to a `SendMessage` always goes (`Task` went above).
            Drawn::Answer { send_message: true } | Drawn::Task => true,
        };
        if fits {
            b.charge(n, f64::NEG_INFINITY);
            return Budget::Send;
        }
        b.over(now_ms)
    }

    /// As [`AnswerBudget::low`], in bytes.
    pub(super) fn low(&self, peer: &str, now_ms: i64) -> bool {
        lock(&self.by_peer)
            .get(peer)
            .is_some_and(|b| b.recent_at(self.granted, now_ms) > self.granted.burst / 2.0)
    }

    /// The peers this budget has counted for.
    pub(super) fn peers(&self) -> Vec<String> {
        lock(&self.by_peer).keys().cloned().collect()
    }

    /// As [`AnswerBudget::forget`].
    pub(super) fn forget(&self, peer: &str) {
        lock(&self.by_peer).remove(peer);
    }
}

/// How long a heavy drawer's backoff level is kept after its last hold.
pub(super) const HOLD_DECAY: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy)]
struct DrawerHold {
    /// Holds in a row, each within [`HOLD_DECAY`] of the one before.
    level: u32,
    /// No drawn envelope of the peer's goes before this.
    until: Instant,
    /// When it was last held.
    last: Instant,
}

/// After a device-wide `relay.rate_limited` (#572): the envelopes heavy
/// drawers drew wait past the pause, so this device's own envelopes and
/// other peers' go first when it ends. Only drawn envelopes wait (the
/// outbox row says so, [`super::wire::OutboxRow::drawn`]); the peer's
/// refusals, its caps and its lost-state resends are not touched. In
/// memory only.
#[derive(Debug, Default)]
pub(super) struct DrawerHolds {
    by_peer: Mutex<HashMap<String, DrawerHold>>,
}

impl DrawerHolds {
    /// Hold `peer`'s drawn envelopes until `pause_end` plus its own
    /// backoff: 5 s, twice as long for each hold within [`HOLD_DECAY`] of
    /// the one before, up to 5 minutes. The level is kept for
    /// [`HOLD_DECAY`] after the last hold, whatever the peer takes
    /// meanwhile. Returns how long from `now` it waits.
    pub(super) fn hold(&self, peer: &str, pause_end: Instant, now: Instant) -> Duration {
        let mut m = lock(&self.by_peer);
        m.retain(|_, h| now.saturating_duration_since(h.last) < HOLD_DECAY);
        let level = m.get(peer).map_or(0, |h| h.level.saturating_add(1));
        let backoff = FIRST_WAIT
            .checked_mul(2u32.saturating_pow(level.min(16)))
            .unwrap_or(MAX_WAIT)
            .min(MAX_WAIT);
        let until = pause_end + backoff;
        m.insert(
            peer.to_owned(),
            DrawerHold {
                level,
                until,
                last: now,
            },
        );
        until.saturating_duration_since(now)
    }

    /// Whether `peer`'s drawn envelopes wait at `now`.
    pub(super) fn held(&self, peer: &str, now: Instant) -> bool {
        lock(&self.by_peer).get(peer).is_some_and(|h| now < h.until)
    }

    /// Forget `peer` (it is no longer paired).
    pub(super) fn forget(&self, peer: &str) {
        lock(&self.by_peer).remove(peer);
    }
}

/// What the loss of an envelope of type `kind` means for its recipient,
/// for the log line that reports it.
pub(super) fn loss_note(kind: &str) -> &'static str {
    match kind {
        "a2a.event" | "a2a.response" => {
            "the sender's side reads its open tasks again with GetTask (on start and after 10 minutes offline)"
        }
        "usage.record" => {
            "the task's usage stays in this computer's audit log; the sender's side counts the provider's own figure for the task"
        }
        "credential.release" => "the sender's side deletes the key itself once the task has ended",
        "grant.issue" | "grant.revoke" | "card.update" | "identity.update" => {
            "the current state of what was lost goes to it again once it takes an envelope"
        }
        _ => "nothing else waits for it",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(ms: i64) -> Timestamp {
        Timestamp::from_unix_millis(ms)
    }

    #[test]
    fn refusals_say_which_codes_they_hold() {
        let r = Refusals::default();
        assert!(!r.refused_with("p", "relay.not_allowed"));
        r.refused("p", "relay.mailbox_full", t(1_000_000), None);
        assert!(r.refused_with("p", "relay.mailbox_full"));
        assert!(!r.refused_with("p", "relay.not_allowed"));
        r.refused("p", "relay.not_allowed", t(2_000_000), None);
        assert!(r.refused_with("p", "relay.not_allowed"));
        assert!(!r.refused_with("q", "relay.not_allowed"));
    }

    #[test]
    fn a_refusing_recipient_waits_longer_each_time_and_is_cleared_when_heard_from() {
        let r = Refusals::default();
        let t0 = t(1_000_000);
        assert!(!r.waiting("p"));
        assert_eq!(r.refused("p", "relay.not_allowed", t0, None), FIRST_WAIT);
        assert!(r.waiting("p"));
        assert!(!r.waiting("q"), "only that recipient waits");
        assert_eq!(
            r.refused("p", "relay.mailbox_full", t(2_000_000), None),
            FIRST_WAIT * 2
        );
        // The relay's own wait wins when longer.
        assert_eq!(
            r.refused(
                "p",
                "relay.mailbox_full",
                t(3_000_000),
                Some(Duration::from_secs(30))
            ),
            Duration::from_secs(30)
        );
        for _ in 0..20 {
            r.refused("p", "relay.not_allowed", t(4_000_000), None);
        }
        assert!(r.map().get("p").unwrap().wait <= MAX_WAIT);
        let (since, causes) = r.cleared("p").unwrap();
        assert_eq!(since, t0);
        assert_eq!(causes, ["relay.mailbox_full", "relay.not_allowed"]);
        assert!(!r.waiting("p"), "the wait ends with it");
        assert_eq!(r.cleared("p"), None);
        r.refused("p", "relay.not_allowed", t0, None);
        r.refused("q", "relay.not_allowed", t0, None);
        r.keep_only(|p| p == "q");
        assert_eq!(r.refusing("p"), None);
        assert!(r.refusing("q").is_some());
    }

    /// Each cause keeps its own start: a relay fault before the recipient's
    /// own refusal does not count toward the hour, nor does a fault later.
    #[test]
    fn each_cause_keeps_its_own_start() {
        let r = Refusals::default();
        r.refused("p", "relay.internal", t(0), None);
        r.refused("p", "relay.not_allowed", t(600_000), None);
        r.refused("p", "relay.internal", t(900_000), None);
        let x = r.refusing("p").unwrap();
        assert_eq!(x.by_recipient_since, Some(t(600_000)));
        assert_eq!(x.last, t(900_000));
        let only_faults = Refusals::default();
        only_faults.refused("p", "relay.unavailable", t(0), None);
        let y = only_faults.refusing("p").unwrap();
        assert_eq!(y.by_recipient_since, None);
        assert!(!stop_sealing(y, t(10 * 3_600_000), Some((1, 1)), false));
        // What waits can't be read: no cause of its own, nothing stops.
        assert!(!stop_sealing(y, t(10 * 3_600_000), None, false));
    }

    #[test]
    fn sealing_stops_after_an_hour_or_too_much_waiting_but_not_for_a_fresh_request() {
        let r = Refusing {
            by_recipient_since: Some(t(0)),
            last: t(30 * 60_000),
        };
        let at = |min: i64| t(min * 60_000);
        let some = |n: usize, b: u64| Some((n, b));
        assert!(!stop_sealing(r, at(59), some(1, 1), false));
        assert!(stop_sealing(r, at(60), some(1, 1), false));
        assert!(stop_sealing(r, at(1), some(MAX_WAITING, 1), false));
        assert!(!stop_sealing(r, at(1), some(MAX_WAITING - 1, 1), false));
        assert!(stop_sealing(r, at(1), some(1, MAX_WAITING_BYTES), false));
        assert!(!stop_sealing(
            r,
            at(1),
            some(1, MAX_WAITING_BYTES - 1),
            false
        ));
        // A payload exempt from the hour is never exempt from the caps.
        assert!(!stop_sealing(r, at(90), some(1, 1), true));
        assert!(stop_sealing(r, at(90), some(MAX_WAITING, 1), true));
        assert!(stop_sealing(r, at(90), some(1, MAX_WAITING_BYTES), true));
        // What waits could not be read: the caps count as reached, also
        // for a payload exempt from the hour.
        assert!(stop_sealing(r, at(1), None, false));
        assert!(stop_sealing(r, at(1), None, true));
        // Received after the latest refusal, or not.
        assert!(received_since(r, Some(31 * 60_000)));
        assert!(!received_since(r, Some(30 * 60_000)));
        assert!(!received_since(r, Some(29 * 60_000)));
        assert!(!received_since(r, None));
        assert!(refused_by_recipient("relay.not_allowed"));
        assert!(refused_by_recipient("relay.mailbox_full"));
        assert!(!refused_by_recipient("relay.internal"));
        assert!(!refused_by_recipient("relay.unavailable"));
    }

    #[test]
    fn a_device_wide_pause_ends_and_the_clock_warning_is_not_repeated_at_once() {
        let r = Refusals::default();
        assert!(!r.paused());
        r.pause(Duration::from_secs(60));
        assert!(r.paused());
        r.pause(Duration::ZERO);
        assert!(!r.paused());
        assert!(r.warn_clock());
        assert!(!r.warn_clock());
    }

    /// An ungranted peer gets a small budget for answers, refilled slowly;
    /// a granted one a larger one; each peer has its own; drops are logged
    /// at most once a minute.
    #[test]
    fn answers_take_from_a_per_peer_budget() {
        let b = AnswerBudget::default();
        let t0 = 1_000_000;
        for _ in 0..10 {
            assert_eq!(b.take("u", false, t0), Budget::Send);
        }
        assert_eq!(b.take("u", false, t0), Budget::DropAndLog { dropped: 1 });
        assert_eq!(b.take("u", false, t0), Budget::Drop);
        // Another peer is not affected.
        assert_eq!(b.take("v", false, t0), Budget::Send);
        // One more every 12 s.
        assert_eq!(b.take("u", false, t0 + 13_000), Budget::Send);
        assert_eq!(b.take("u", false, t0 + 14_000), Budget::Drop);
        assert_eq!(b.take("u", false, t0 + 80_000), Budget::Send);
        let mut sent = 0;
        while b.take("g", true, t0) == Budget::Send {
            sent += 1;
        }
        assert_eq!(sent, 120);
        assert_eq!(b.take("g", true, t0 + 2_000), Budget::Send);
    }

    /// The budget for small error answers to requests over the answer
    /// budget: 30, then one every 4 s, with a live grant; 3, then one a
    /// minute, without.
    #[test]
    fn the_busy_budget_is_smaller() {
        let b = AnswerBudget::busy();
        let t0 = 1_000_000;
        let drain = |peer: &str, granted: bool, at: i64| {
            let mut sent = 0;
            while b.take(peer, granted, at) == Budget::Send {
                sent += 1;
            }
            sent
        };
        assert_eq!(drain("g", true, t0), 30);
        assert_eq!(drain("g", true, t0 + 3_000), 0);
        assert_eq!(drain("g", true, t0 + 4_000), 1);
        assert_eq!(drain("u", false, t0), 3);
        assert_eq!(drain("u", false, t0 + 59_000), 0);
        assert_eq!(drain("u", false, t0 + 60_000), 1);
    }

    /// The budget is counted by the daemon's clock: set back, it refills
    /// nothing and counts on from the new time; set far forward, it
    /// refills no more than the burst.
    #[test]
    fn a_clock_step_never_gives_more_than_the_burst() {
        let b = AnswerBudget::default();
        let t0 = 10_000_000;
        while b.take("u", false, t0) == Budget::Send {}
        assert_ne!(b.take("u", false, t0 - 3_600_000), Budget::Send);
        assert_eq!(b.take("u", false, t0 - 3_600_000 + 12_500), Budget::Send);
        let mut sent = 0;
        while b.take("u", false, t0 + 30 * 86_400_000) == Budget::Send {
            sent += 1;
        }
        assert_eq!(sent, 10);
    }

    /// An envelope from a refusing peer brings its next try forward at most
    /// once per 30 s, and its refusals stay.
    #[test]
    fn a_refusing_peer_that_sends_gets_one_early_try_per_interval() {
        let r = Refusals::default();
        let t0 = Instant::now();
        assert!(!r.heard("p", t0), "not refusing: nothing to bring forward");
        r.refused("p", "relay.not_allowed", t(0), None);
        assert!(r.waiting("p"));
        assert!(r.heard("p", Instant::now()));
        assert!(!r.waiting("p"), "its next try is now");
        assert!(r.refusing("p").is_some(), "its refusals stay");
        r.refused("p", "relay.not_allowed", t(1), None);
        assert!(!r.heard("p", Instant::now()), "once per interval");
        assert!(r.waiting("p"));
        assert!(r.heard("p", Instant::now() + PROBE_EVERY));
        assert_eq!(r.refused_count("p"), 2);
        assert_eq!(r.refused_count("q"), 0);
    }

    #[test]
    fn a_reaction_goes_at_most_once_per_interval_per_peer_and_kind() {
        let x = Reactions::default();
        let t0 = Instant::now();
        assert!(x.once_per("p", "identity.update", REACT_EVERY, t0));
        assert!(!x.once_per(
            "p",
            "identity.update",
            REACT_EVERY,
            t0 + Duration::from_secs(1)
        ));
        assert!(x.once_per("p", "grant.issue", REACT_EVERY, t0));
        assert!(x.once_per("q", "identity.update", REACT_EVERY, t0));
        assert!(x.once_per("p", "identity.update", REACT_EVERY, t0 + REACT_EVERY));
        // One counted and then dropped does not count as gone; an undo for
        // another time changes nothing.
        let t1 = t0 + REACT_EVERY + Duration::from_secs(1);
        x.undo("p", "identity.update", t0);
        assert!(!x.once_per("p", "identity.update", REACT_EVERY, t1));
        x.undo("p", "identity.update", t0 + REACT_EVERY);
        assert!(x.once_per("p", "identity.update", REACT_EVERY, t1));
    }

    const MIB: usize = 1024 * 1024;
    const KIB: usize = 1024;
    const ANSWER: Drawn = Drawn::Answer {
        send_message: false,
    };

    /// #572: a reaction needs room in the peer's byte budget; the answer
    /// to a request acted on may take it below zero, down to minus the
    /// burst, and the answer to a `SendMessage` goes whatever the budget;
    /// a small envelope always goes; each peer has its own.
    #[test]
    fn drawn_bytes_take_from_a_per_peer_byte_budget() {
        let b = ByteBudget::default();
        let t0 = 1_000_000;
        let big = 512 * KIB;
        // 4 MiB at once for a granted peer: 8 big reactions.
        for n in 0..8 {
            assert_eq!(
                b.take("g", true, big, Drawn::Reaction, t0),
                Budget::Send,
                "reaction {n}"
            );
        }
        assert_eq!(
            b.take("g", true, big, Drawn::Reaction, t0),
            Budget::DropAndLog { dropped: 1 }
        );
        assert_eq!(b.take("g", true, big, Drawn::Reaction, t0), Budget::Drop);
        assert_eq!(
            b.room("g", true, t0),
            Budget::Drop,
            "no room: nothing acted on"
        );
        // Small envelopes still go.
        assert_eq!(
            b.take("g", true, SMALL_ENVELOPE_BYTES, Drawn::Reaction, t0),
            Budget::Send
        );
        // Answers go into debt down to minus the burst.
        let mut answers = 0;
        while b.take("g", true, big, ANSWER, t0) == Budget::Send {
            answers += 1;
        }
        assert_eq!(answers, 7, "4 MiB of debt, less the small one");
        assert_eq!(
            b.take("g", true, SMALL_ENVELOPE_BYTES, ANSWER, t0),
            Budget::Send,
            "a small one goes at the floor"
        );
        // The answer to a SendMessage goes, past the floor.
        assert_eq!(
            b.take("g", true, big, Drawn::Answer { send_message: true }, t0),
            Budget::Send
        );
        // So does what a task sends (counted, never refused).
        assert_eq!(b.take("g", true, big, Drawn::Task, t0), Budget::Send);
        // Another peer is not affected.
        assert_eq!(b.room("h", true, t0), Budget::Send);
        // 4 MiB an hour: about 4 MiB in debt (what a task sends is not
        // taken below the floor), so room again after a bit over an hour.
        let hour = 3_600_000;
        assert_ne!(b.room("g", true, t0 + hour), Budget::Send);
        assert_eq!(b.room("g", true, t0 + hour + hour / 5), Budget::Send);
        // Without a grant: 256 KiB at once.
        assert_eq!(
            b.take("u", false, 200 * KIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert_ne!(
            b.take("u", false, 100 * KIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert_eq!(b.room("u", false, t0), Budget::Send, "some left");
        assert_eq!(b.take("u", false, 100 * KIB, ANSWER, t0), Budget::Send);
        assert_ne!(b.room("u", false, t0), Budget::Send);
    }

    /// #572 (R12M-05): a grant change keeps the balance. A grant that ends
    /// forgives no debt (a small envelope never raises a balance below the
    /// smaller floor) and cuts an unused balance to the smaller burst; a
    /// grant issued refills at the larger rate from where the peer was.
    #[test]
    fn a_grant_change_keeps_the_byte_balance() {
        let b = ByteBudget::default();
        let t0 = 1_000_000;
        // Granted, deep in debt, then the grant ends.
        assert_eq!(
            b.take("g", true, 4 * MIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert_eq!(b.take("g", true, 3 * MIB, ANSWER, t0), Budget::Send);
        assert_eq!(b.take("g", false, 100, Drawn::Reaction, t0), Budget::Send);
        assert_ne!(b.room("g", false, t0), Budget::Send, "the debt stays");
        assert_ne!(
            b.take("g", false, 100 * KIB, ANSWER, t0),
            Budget::Send,
            "below the smaller floor already"
        );
        // 14 hours later without a grant: 3.5 MiB back, so out of it.
        assert_eq!(b.room("g", false, t0 + 14 * 3_600_000), Budget::Send);
        // Still a heavy drawer while the grant is gone.
        let fresh = ByteBudget::default();
        assert_eq!(
            fresh.take("h", true, 3 * MIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert!(fresh.low("h", t0));
        assert_eq!(
            fresh.take("h", false, 10, Drawn::Reaction, t0),
            Budget::Send
        );
        assert!(fresh.low("h", t0), "a grant that ends does not reset it");
        // An unused granted balance is cut to the smaller burst.
        assert_eq!(b.take("c", true, 10, Drawn::Reaction, t0), Budget::Send);
        assert_ne!(
            b.take("c", false, 300 * KIB, Drawn::Reaction, t0),
            Budget::Send
        );
        // Ungranted, then granted: refills at the larger rate from there.
        assert_eq!(
            b.take("u", false, 200 * KIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert_ne!(b.take("u", true, MIB, Drawn::Reaction, t0), Budget::Send);
        assert_eq!(
            b.take("u", true, MIB, Drawn::Reaction, t0 + 15 * 60_000),
            Budget::Send
        );
    }

    /// #572 (R12N-02): asking whether a peer is a heavy drawer refills
    /// nothing, and what a task sends to a peer without a grant counts at
    /// that peer's own rate: an ungranted peer in debt stays in debt.
    #[test]
    fn asking_about_a_peer_refills_nothing() {
        let b = ByteBudget::default();
        let t0 = 1_000_000;
        let later = t0 + 4 * 60_000;
        assert_eq!(
            b.take("u", false, 200 * KIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert_eq!(b.take("u", false, 200 * KIB, ANSWER, t0), Budget::Send);
        assert!(!b.low("u", later));
        assert_ne!(b.room("u", false, later), Budget::Send, "still in debt");
        assert_eq!(
            b.take("u", false, 100 * KIB, Drawn::Task, later),
            Budget::Send
        );
        assert_ne!(b.room("u", false, later), Budget::Send);
        let count = AnswerBudget::default();
        while count.take("v", false, t0) == Budget::Send {}
        assert!(!count.low("v", t0 + 20_000));
        assert_eq!(
            count.take("v", false, t0 + 20_000),
            Budget::Send,
            "20 s: one back"
        );
        assert_ne!(count.take("v", false, t0 + 20_000), Budget::Send);
    }

    /// The byte budget is counted by the daemon's clock, as the envelope
    /// budget is: a clock step never gives more than the burst.
    #[test]
    fn a_clock_step_never_gives_more_than_the_byte_burst() {
        let b = ByteBudget::default();
        let t0 = 10_000_000;
        assert_eq!(
            b.take("g", true, 4 * MIB, Drawn::Reaction, t0),
            Budget::Send
        );
        assert_ne!(b.room("g", true, t0 - 3_600_000), Budget::Send);
        let far = t0 + 30 * 86_400_000;
        assert_eq!(
            b.take("g", true, 4 * MIB, Drawn::Reaction, far),
            Budget::Send
        );
        assert_ne!(b.room("g", true, far), Budget::Send);
    }

    /// A peer that drew more than half of a granted burst lately (net of
    /// a granted peer's refill) is a heavy drawer; one never counted is
    /// not; a forgotten one starts afresh.
    #[test]
    fn a_peer_that_drew_much_is_low() {
        let bytes = ByteBudget::default();
        let count = AnswerBudget::default();
        let t0 = 1_000_000;
        assert!(!bytes.low("p", t0));
        assert!(!count.low("p", t0));
        assert_eq!(
            bytes.take("p", true, 2 * MIB, Drawn::Task, t0),
            Budget::Send
        );
        assert!(!bytes.low("p", t0), "half");
        assert_eq!(
            bytes.take("p", true, 4096, Drawn::Reaction, t0),
            Budget::Send
        );
        assert!(bytes.low("p", t0));
        assert!(!bytes.low("p", t0 + 3_600_000), "an hour later");
        for _ in 0..61 {
            assert_eq!(count.take("q", true, t0), Budget::Send);
        }
        assert!(count.low("q", t0));
        assert!(!count.low("p", t0));
        assert_eq!(bytes.peers(), ["p"]);
        assert_eq!(count.peers(), ["q"]);
        assert!(!count.low("q", t0 + 10_000), "it drew less since");
        count.forget("q");
        bytes.forget("p");
        assert!(count.peers().is_empty() && bytes.peers().is_empty());
        assert_eq!(count.take("q", false, t0), Budget::Send);
    }

    /// #572 (R12M-02): a heavy drawer's drawn envelopes wait past the end
    /// of the pause, longer for each hold within ten minutes of the one
    /// before, up to 5 minutes; the level lasts ten minutes.
    #[test]
    fn a_heavy_drawer_waits_past_the_pause_longer_each_time() {
        let h = DrawerHolds::default();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        assert!(!h.held("p", t0));
        assert_eq!(h.hold("p", t0 + s(3), t0), s(8));
        assert!(h.held("p", t0 + s(7)));
        assert!(!h.held("p", t0 + s(8)));
        assert!(!h.held("q", t0), "only that peer");
        assert_eq!(h.hold("p", t0 + s(13), t0 + s(10)), s(13), "5 s then 10 s");
        assert_eq!(h.hold("p", t0 + s(33), t0 + s(30)), s(23));
        let mut at = t0 + s(30);
        let mut last = Duration::ZERO;
        for _ in 0..10 {
            at += s(60);
            last = h.hold("p", at, at);
        }
        assert_eq!(last, MAX_WAIT, "5 minutes at most");
        // Ten minutes after the last hold, it starts over.
        let later = at + HOLD_DECAY;
        assert_eq!(h.hold("p", later, later), FIRST_WAIT);
        h.forget("p");
        assert!(!h.held("p", later));
    }

    #[test]
    fn state_carrying_types_are_known() {
        for k in [
            "grant.issue",
            "grant.revoke",
            "card.update",
            "identity.update",
        ] {
            assert!(carries_state(k));
            assert!(loss_note(k).contains("again"));
        }
        assert!(!carries_state("a2a.event"));
    }
}
