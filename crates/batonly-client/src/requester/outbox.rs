//! The outbox rows [`Requester::flush`] cannot push as they are: one sealed
//! so long ago that the relay would refuse it for its age (`relay.md` §
//! Push, rule 5: `|h.ts − now| ≤ 15 min`), and the relay's answers that
//! belong to one envelope or one recipient. None of them may hold back
//! what is queued for anyone else.
//!
//! An envelope is sealed once, with its `ts`, and kept with its bytes
//! until the relay takes it. Beside it, in the same transaction, the
//! outbox keeps a note ([`OUTBOX_NOTE`]): its type, and its payload unless
//! the payload carries a model key (that is never written to disk in the
//! clear) or is short-lived. A row whose `ts` is more than
//! [`RESEAL_AFTER_MS`] from this device's clock is sealed again before it
//! is pushed, and one refused for its time is sealed again once and pushed
//! again (the two clocks may differ by a few minutes): same ID and `seq`, a
//! new `ts`, the same expiry. The relay and the recipient de-duplicate by
//! `(from, id)` until that expiry, so an envelope the relay had already
//! taken (its answer lost) still arrives once, and every record that names
//! the envelope ID stays valid.
//!
//! A `pair.remove` goes to a device this one has already forgotten, so its
//! note also keeps the key it was sealed to, and it is sealed again to that.
//!
//! A row that cannot be sealed again (no payload kept, its life over, the
//! recipient forgotten) is dropped with a log line, and what waited on it
//! is told, as for any envelope the relay refuses for good: a task request
//! that was never pushed (or whose every push was answered) becomes
//! `undelivered` (`reason_params.cause`, [`Cause`]); a Mode 3 request
//! that may have reached B (a push of it got no answer) is canceled there
//! instead, with A's own `send_abandoned` and the same `cause`
//! ([`Requester::give_up_maybe_sent`]); a model key is held back and
//! released, an unpairing is noted as unconfirmed, a re-verification ends.
//!
//! A task B has already answered for (it has B's task ID, a state, or B's
//! answer to the request) is left as it is: B has the request's first copy,
//! and what the relay does with a later copy of it (the relay may forget an
//! envelope ID before the envelope's lifetime is over, once the recipient
//! acked it) says nothing about the task. That row is dropped with a log
//! line only.
//!
//! No row is dropped before a sync on this connection has taken everything
//! that waited at the relay ([`OutboxState::caught_up`]): after a time
//! away, B's answer to a request may be waiting there while the request's
//! row, its push answered but the answer lost, looks undelivered. Until
//! then such a row is kept and passed over.
//!
//! This device's clock is found off when the relay refuses an envelope
//! sealed just now for its time, or refuses `auth` while its `hello` shows
//! a clock more than [`AUTH_SKEW_MS`] from this one (the relay takes an
//! `auth` only within that, so a clock wrong at connect never gets as far
//! as a push). It is fine again once the relay takes an `auth` or a push,
//! or once the two clocks agree again.
//!
//! A recipient that refuses (`relay.not_allowed`, `relay.mailbox_full`, or
//! an envelope it can never take) is tried again after a pause that grows
//! from [`BACKOFF_FIRST`] to [`BACKOFF_MAX`]. Once it has refused for
//! [`REFUSING_LIMIT_MS`], or [`WAITING_LIMIT`] rows wait for it, what waits
//! for it is dropped at its next refusal, and so is each new row it
//! refuses, until it takes one again.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use batonly_core::crypto::EncKeyStatement;
use batonly_core::envelope::{self, Payload, SealParams, TTL_MIN};
use batonly_core::log::untrusted;
use batonly_core::types::{DeviceId, Uuid7};
use batonly_relay_client::client::{Client, ClientError};
use batonly_relay_client::frames::ErrorCode as RelayCode;
use serde_json::{Map, Value, json};

use super::{Pusher, Requester, Result, now_ms};
use crate::model::TaskView;
use crate::store::{OUTBOX_NOTE, OutboxEntry};

/// How far a waiting row's `ts` may be from this device's clock before it
/// is sealed again: inside the relay's 15 minutes, with a minute to spare
/// for the push itself and a small difference between the two clocks.
pub(super) const RESEAL_AFTER_MS: u64 = 14 * 60 * 1000;

/// A row refused for its time within this of its `ts` (by this device's
/// clock) was sealed just now: this device's clock is off.
pub(super) const JUST_NOW_MS: u64 = 60 * 1000;

/// How far from its own clock the relay takes the `ts` of an `auth`, ms
/// (relay.md § Device auth).
pub(super) const AUTH_SKEW_MS: u64 = 5 * 60 * 1000;

/// Why [`Requester::reseal`] can't seal a row again once its lifetime is
/// over.
pub(super) const LIFETIME_OVER: &str = "its lifetime is over";

/// How long pushes pause once this device's clock is found off.
pub(super) const CLOCK_PAUSE: Duration = Duration::from_secs(15);

/// The first pause before a refusing recipient is tried again; it doubles
/// with each refusal, up to [`BACKOFF_MAX`].
pub(super) const BACKOFF_FIRST: Duration = Duration::from_secs(5);

/// The longest pause before a refusing recipient is tried again.
pub(super) const BACKOFF_MAX: Duration = Duration::from_mins(5);

/// After refusing for this long (ms), a recipient has what waits for it
/// dropped.
pub(super) const REFUSING_LIMIT_MS: u64 = 60 * 60 * 1000;

/// With this many rows waiting for a refusing recipient, what waits for it
/// is dropped.
pub(super) const WAITING_LIMIT: usize = 500;

/// At most this many rows per recipient in one pass. A pass takes the
/// recipients in turn, one row each, starting with a different one each
/// pass, so a recipient with much queued (or one that makes this device
/// answer a lot) uses only its own share of the relay's per-device limits.
pub(super) const PER_PEER_PER_PASS: usize = 16;

/// At most this many answers (`envelope.error`, `peer.pong`) are queued
/// for one device per [`ANSWER_WINDOW_MS`]; past that, its envelopes get
/// none.
pub(super) const ANSWERS_PER_WINDOW: u32 = 20;

/// The window of [`ANSWERS_PER_WINDOW`], ms.
pub(super) const ANSWER_WINDOW_MS: u64 = 60 * 1000;

/// The `meta` key prefix of when a recipient started refusing (ms), kept
/// across restarts until it takes an envelope again.
pub(super) const REFUSING: &str = "outbox/refusing/";

/// Refusals further apart than this (ms) are not one stretch of refusing:
/// longer than the longest pause between tries ([`BACKOFF_MAX`]), with room.
pub(super) const REFUSING_GAP_MS: u64 = 10 * 60 * 1000;

/// Whose refusal an answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The recipient's (`relay.not_allowed`, `relay.mailbox_full`): counts
    /// toward [`REFUSING_LIMIT_MS`] and [`WAITING_LIMIT`].
    Recipient,
    /// One envelope's (too large, expired): only a pause.
    Envelope,
}

/// At most this many rows are remembered as logged (one line per envelope
/// and answer, not one per pass).
const LOGGED_MAX: usize = 1024;

/// What A is told while [`Requester::clock_off`] holds.
pub const CLOCK_OFF_TEXT: &str = "This computer's clock is wrong. Nothing can be sent until the time is right. Turn on 'Set time automatically' in your computer's date and time settings.";

/// What [`Requester::push_row`] did with a row.
pub(super) enum Pushed {
    /// The relay's answer.
    Answer(std::result::Result<(), ClientError>),
    /// Dropped; go on with the next row.
    Skipped,
    /// Refused for its time and kept, as it can't be sealed again: only
    /// its recipient waits; go on with the others' rows.
    Held,
}

/// Why a row was dropped, as the task's `reason_params.cause` (with reason
/// `undelivered`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    /// `"waited"`: it waited in this device's outbox longer than the relay
    /// takes envelopes for, and could not be sealed again.
    Waited,
    /// `"refused"`: the relay refused it for good, or its recipient kept
    /// refusing this device.
    Refused,
    /// `"rotated"`: this device changed its own device key (#220) before
    /// the relay took it; what the old key sealed can't be sent any more.
    Rotated,
}

impl Cause {
    fn params(self) -> Map<String, Value> {
        let mut m = Map::new();
        let cause = match self {
            Self::Waited => "waited",
            Self::Refused => "refused",
            Self::Rotated => "rotated",
        };
        m.insert("cause".into(), json!(cause));
        m
    }
}

/// What [`Requester::flush`] remembers between passes.
#[derive(Debug)]
pub(super) struct OutboxState {
    /// The relay refused an envelope sealed just now for its time, or an
    /// `auth` signed at a time far from its own: this device's clock is
    /// off. (Atomic: connecting, which may find it, borrows the requester
    /// shared.)
    clock_off: AtomicBool,
    /// The relay took an `auth` since the last pass: the clock is fine,
    /// and what was held for it is looked at again.
    authed: AtomicBool,
    /// The connection (the nonce of its `hello`) on which a sync has taken
    /// everything that waited at the relay.
    caught_up: Option<String>,
    /// Whether dropping a row waits for that (not in most tests).
    pub drops_wait: bool,
    /// The pass under way is on that connection.
    pass_caught_up: bool,
    /// A drop was put off, in the latest pass or since.
    put_off: bool,
    /// No pushes until then (the clock is off).
    clock_paused_until: Option<Instant>,
    /// [`CLOCK_PAUSE`], shorter in tests.
    pub clock_pause: Duration,
    /// Refusing recipients: when to try again, and the pause before that.
    backoff: HashMap<String, (Instant, Duration)>,
    /// [`BACKOFF_FIRST`], shorter in tests.
    pub backoff_first: Duration,
    /// Refusals already logged, by envelope ID and code.
    refusals_logged: HashSet<(String, &'static str)>,
    /// Rows whose sealing again was logged.
    resealed_logged: HashSet<String>,
    /// Tasks (local ID) a dropped row changed, for [`Requester::sync_with`]
    /// to report.
    dropped: Vec<String>,
    /// Rows refused for their time that can't be sealed again: not pushed
    /// again until a push goes through, or until they are old enough by
    /// this device's clock to be dropped (then kept still while the clock
    /// is found off, until their lifetime is over).
    clock_held: HashSet<String>,
    /// Passes so far: which recipient goes first.
    passes: usize,
    /// Answers queued per device in the current window: (window start,
    /// count).
    answers: HashMap<String, (u64, u32)>,
    /// Tasks (local ID) a give-up ended as the user's cancel, relying on
    /// the user's own `CancelTask` queued for them (`give_up_maybe_sent`):
    /// if a sweep then drops that cancel row, it is queued again
    /// ([`Requester::drop_row`]) once, outside the sweep's rows. Limits: if B
    /// keeps refusing, a later sweep drops the new row like any other (the
    /// `REFUSING` stretch is not reset), the same one more try the give-up's
    /// own cancel has; a cancel pushed normally leaves its entry here
    /// (a task ID, until restart). In memory only: the
    /// sweep is in the same pass.
    pub(super) relied_cancels: HashSet<String>,
    /// Tasks whose owed cancel could not be queued, already logged once
    /// (`cancel_maybe_sent`).
    pub(super) owed_stuck_logged: HashSet<String>,
}

impl Default for OutboxState {
    fn default() -> Self {
        Self {
            clock_off: AtomicBool::new(false),
            authed: AtomicBool::new(false),
            caught_up: None,
            drops_wait: true,
            pass_caught_up: false,
            put_off: false,
            clock_paused_until: None,
            clock_pause: CLOCK_PAUSE,
            backoff: HashMap::new(),
            backoff_first: BACKOFF_FIRST,
            refusals_logged: HashSet::new(),
            resealed_logged: HashSet::new(),
            dropped: Vec::new(),
            clock_held: HashSet::new(),
            passes: 0,
            answers: HashMap::new(),
            relied_cancels: HashSet::new(),
            owed_stuck_logged: HashSet::new(),
        }
    }
}

impl OutboxState {
    /// Whether pushes pause because this device's clock is off.
    pub(super) fn clock_paused(&self) -> bool {
        self.clock_paused_until.is_some_and(|t| Instant::now() < t)
    }

    /// The order of this pass: the recipients in turn, one row each, at
    /// most [`PER_PEER_PER_PASS`] each, each recipient's rows in `seq`
    /// order. `rows` come per recipient in `seq` order.
    pub(super) fn this_pass(&mut self, rows: Vec<OutboxEntry>) -> Vec<OutboxEntry> {
        let mut groups: Vec<Vec<OutboxEntry>> = Vec::new();
        for e in rows {
            match groups.last_mut() {
                Some(g) if g[0].peer == e.peer => g.push(e),
                _ => groups.push(vec![e]),
            }
        }
        if !groups.is_empty() {
            let first = self.passes % groups.len();
            groups.rotate_left(first);
        }
        self.passes = self.passes.wrapping_add(1);
        let mut queues: Vec<std::vec::IntoIter<OutboxEntry>> = groups
            .into_iter()
            .map(|mut g| {
                g.truncate(PER_PEER_PER_PASS);
                g.into_iter()
            })
            .collect();
        let mut out = Vec::new();
        loop {
            let before = out.len();
            for q in &mut queues {
                out.extend(q.next());
            }
            if out.len() == before {
                return out;
            }
        }
    }

    /// Whether one more answer to `peer` may be queued now (and count it).
    pub(super) fn answer_allowed(&mut self, peer: &str, now_ms: u64) -> bool {
        if self.answers.len() > LOGGED_MAX {
            self.answers
                .retain(|_, (start, _)| now_ms.saturating_sub(*start) < ANSWER_WINDOW_MS);
        }
        let (start, n) = self.answers.entry(peer.to_owned()).or_insert((now_ms, 0));
        if now_ms.saturating_sub(*start) >= ANSWER_WINDOW_MS {
            *start = now_ms;
            *n = 0;
        }
        *n += 1;
        if *n == ANSWERS_PER_WINDOW + 1 {
            batonly_core::elog!(
                "batonly: {peer} drew more than {ANSWERS_PER_WINDOW} answers in a minute; the rest go unanswered"
            );
        }
        *n <= ANSWERS_PER_WINDOW
    }

    /// Whether row `envelope_id` (sealed as `env`) is held back: refused
    /// for its time, it can't be sealed again, and it is not yet old
    /// enough by this device's clock to be looked at again.
    pub(super) fn clock_holds(&self, envelope_id: &str, env: &Value) -> bool {
        self.clock_held.contains(envelope_id) && !sealed_long_ago(env, now_ms())
    }

    /// A push went through, the relay took an `auth`, or the two clocks
    /// agree again: the clock is not in question, and the rows held for it
    /// are looked at again.
    pub(super) fn clock_fine(&mut self) {
        self.clock_off.store(false, Ordering::Release);
        self.clock_held.clear();
    }

    /// Whether this device's clock is found off.
    pub(super) fn clock_off(&self) -> bool {
        self.clock_off.load(Ordering::Acquire)
    }

    /// A pass starts on `connection` (the nonce of its `hello`).
    pub(super) fn begin_pass(&mut self, connection: &str) {
        self.pass_caught_up = self.caught_up.as_deref() == Some(connection);
        self.put_off = false;
    }

    /// A connection starts (the nonce of its `hello`): a drop may be made
    /// before its first pass (`sync_with` finishes an unpairing first, which
    /// ends tasks) only when a sync on this very connection has caught up,
    /// not on the word of the previous connection's pass.
    pub(super) fn new_connection(&mut self, connection: &str) {
        self.pass_caught_up = self.is_caught_up(connection);
    }

    /// A sync on `connection` has taken everything that waited at the
    /// relay: rows may be dropped on it from now on. Returns whether a
    /// drop was put off, so that a pass is due at once.
    pub(super) fn caught_up(&mut self, connection: &str) -> bool {
        if self.caught_up.as_deref() != Some(connection) {
            self.caught_up = Some(connection.to_owned());
        }
        std::mem::take(&mut self.put_off)
    }

    /// Whether a sync on `connection` has taken everything that waited at
    /// the relay ([`Self::caught_up`]).
    pub(super) fn is_caught_up(&self, connection: &str) -> bool {
        self.caught_up.as_deref() == Some(connection)
    }

    /// Whether a row may be dropped now; if not, a drop was put off.
    pub(super) fn may_drop(&mut self) -> bool {
        let may = !self.drops_wait || self.pass_caught_up;
        self.put_off |= !may;
        may
    }

    /// Whether `peer` refused and its pause is not over.
    pub(super) fn backing_off(&self, peer: &str) -> bool {
        self.backoff
            .get(peer)
            .is_some_and(|(t, _)| Instant::now() < *t)
    }
}

/// Insert into a set kept below [`LOGGED_MAX`]; whether it was new.
pub(super) fn first_time<T: std::hash::Hash + Eq>(set: &mut HashSet<T>, item: T) -> bool {
    if set.len() >= LOGGED_MAX {
        set.clear();
    }
    set.insert(item)
}

/// What the outbox keeps beside a sealed row, as stored under
/// [`OUTBOX_NOTE`].
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Note {
    /// The payload type.
    pub kind: String,
    /// The payload's `reply_to` and `body`, when it may be kept.
    pub payload: Option<(Option<String>, Map<String, Value>)>,
    /// For a `pair.remove`: the recipient's encryption key statement as
    /// pinned when it was queued (public; the pin itself goes at once).
    pub to_key: Option<Value>,
}

impl Note {
    fn parse(text: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(text).ok()?;
        let kind = v.get("type")?.as_str()?.to_owned();
        let payload = v.get("payload").and_then(|p| {
            let body = p.get("body")?.as_object()?.clone();
            let reply_to = p.get("reply_to").and_then(Value::as_str).map(str::to_owned);
            Some((reply_to, body))
        });
        let to_key = v.get("to_key").filter(|k| !k.is_null()).cloned();
        Some(Self {
            kind,
            payload,
            to_key,
        })
    }
}

/// Whether a payload of `kind` with `body` may be kept in the clear beside
/// its sealed row, so it can be sealed again. Not one that carries a model
/// key (`credential.*`, or a `SendMessage` with its first key), and not a
/// short-lived one (pairing and re-verification steps, pings, errors):
/// those are dropped once they waited too long.
pub(super) fn keeps_payload(kind: &str, body: &Map<String, Value>) -> bool {
    matches!(
        kind,
        "a2a.request" | "card.list" | "identity.update" | "pair.remove"
    ) && !carries_key(body)
}

/// Whether `body` holds a model key at any depth: a `credential` (as a
/// `SendMessage` carries its first key, `task.credential`) or an
/// `api_key`; or a Mode 3 `stream_secret` (a `tunnel.offer` is not kept in
/// the clear by kind either: this is the second guard, F10).
fn carries_key(body: &Map<String, Value>) -> bool {
    body.iter().any(|(k, v)| {
        (matches!(k.as_str(), "credential" | "api_key" | "stream_secret") && !v.is_null())
            || holds_key(v)
    })
}

/// [`carries_key`] for a value inside the body.
fn holds_key(v: &Value) -> bool {
    match v {
        Value::Object(m) => carries_key(m),
        Value::Array(a) => a.iter().any(holds_key),
        _ => false,
    }
}

/// The note for an envelope of `kind` with `body`, sealed to `to_key`.
pub(super) fn note(
    kind: &str,
    body: &Map<String, Value>,
    reply_to: Option<&str>,
    to_key: &EncKeyStatement,
) -> String {
    let mut v = json!({"type": kind});
    if keeps_payload(kind, body) {
        v["payload"] = json!({"reply_to": reply_to, "body": body});
    }
    // Its recipient is forgotten here before it is pushed: without the key
    // it could never be sealed again, and the unpairing never be sent.
    if kind == "pair.remove" {
        v["to_key"] = serde_json::to_value(to_key).unwrap_or(Value::Null);
    }
    v.to_string()
}

/// The `ts` of a sealed envelope, ms (0 if it has none).
fn sealed_ts(env: &Value) -> u64 {
    env.pointer("/h/ts").and_then(Value::as_u64).unwrap_or(0)
}

/// Whether `env` was sealed so far from `now_ms` (either way: a clock that
/// was set right since counts too) that the relay would refuse it.
pub(super) fn sealed_long_ago(env: &Value, now_ms: u64) -> bool {
    sealed_ts(env).abs_diff(now_ms) > RESEAL_AFTER_MS
}

/// Whether `env` was sealed within [`JUST_NOW_MS`] of `now_ms`.
pub(super) fn sealed_just_now(env: &Value, now_ms: u64) -> bool {
    sealed_ts(env).abs_diff(now_ms) <= JUST_NOW_MS
}

/// The least and the most minutes [`clock_gap`] says.
const CLOCK_GAP_MIN: u64 = 14;
const CLOCK_GAP_MAX: u64 = 24 * 60;

/// How far this device's clock (`mine_ms`) is from the relay's
/// (`relay_ms`), as a clause for the clock-off line, or `None` to say
/// nothing of it. The relay's clock is the relay's own word (the `time` of
/// its `hello`), so the figure is said only when it fits what the relay
/// did: whole minutes, from about the 15 it refuses at to a day. It is
/// written from a number here, digits only, never from the relay's text.
pub(super) fn clock_gap(mine_ms: i64, relay_ms: i64) -> Option<String> {
    let off_min = mine_ms.saturating_sub(relay_ms) / 60_000;
    let side = if off_min >= 0 { "ahead of" } else { "behind" };
    let n = off_min.unsigned_abs();
    (CLOCK_GAP_MIN..=CLOCK_GAP_MAX)
        .contains(&n)
        .then(|| format!(" (It is about {n} min {side} the relay's clock.)"))
}

/// How many rows wait for each recipient.
pub(super) fn waiting_per_peer(rows: &[OutboxEntry]) -> HashMap<String, usize> {
    let mut m: HashMap<String, usize> = HashMap::new();
    for e in rows {
        *m.entry(e.peer.clone()).or_default() += 1;
    }
    m
}

impl Requester {
    /// The note kept beside outbox row `envelope_id`, if any (a row an
    /// earlier build queued has none).
    pub(super) fn outbox_note(&self, envelope_id: &str) -> Result<Option<Note>> {
        Ok(self
            .store
            .meta(&format!("{OUTBOX_NOTE}{envelope_id}"))?
            .and_then(|t| Note::parse(&t)))
    }

    /// The payload type of outbox row `envelope_id`, for log lines.
    pub(super) fn outbox_kind(&self, envelope_id: &str) -> String {
        self.outbox_note(envelope_id)
            .ok()
            .flatten()
            .map_or_else(|| "unknown type".to_owned(), |n| n.kind)
    }

    /// Whether `peer` is not loaded although its pin is there (it can't
    /// be read, names another device, or was written just now) and it is
    /// not being forgotten. It is still paired as far as this device can
    /// tell (`pin_hold`): what waits for it is not handled as for a
    /// forgotten device.
    pub(super) fn pin_unloaded(&self, peer: &DeviceId) -> bool {
        !self.peers.contains_key(peer)
            && !matches!(self.dir.load_peer(peer), Ok(None))
            && !self.retiring().is_ok_and(|r| r.contains(peer))
    }

    /// Seal row `e` (sealed as `env`) again, or drop it if it can't be.
    /// Returns the envelope to push now, or `None` when there is none
    /// (dropped, or the row is gone).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn refresh(&mut self, e: &OutboxEntry, env: &Value) -> Result<Option<Value>> {
        let note = self.outbox_note(&e.envelope_id)?;
        let kind = note
            .as_ref()
            .map_or_else(|| "unknown type".to_owned(), |n| n.kind.clone());
        let now = now_ms();
        let ts = sealed_ts(env);
        let ttl = env.pointer("/h/ttl").and_then(Value::as_u64).unwrap_or(0);
        let expiry = ts.saturating_add(ttl.saturating_mul(1000));
        let waited_min = now.abs_diff(ts) / 60_000;
        let resealed = match self.reseal(e, note.as_ref(), now, (expiry, ttl)) {
            Ok(v) => v,
            // This device's clock may be off: the row's age by it is not to
            // be trusted. Kept until a push goes through, unless its
            // lifetime is over by this clock too, or its recipient is gone.
            Err(_)
                if self.outbox.clock_off()
                    && now < expiry
                    && e.peer.parse::<DeviceId>().is_ok_and(|p| !self.retired(&p)) =>
            {
                self.hold_for_clock(e, &kind);
                return Ok(None);
            }
            Err(why) => {
                self.drop_row(
                    e,
                    &kind,
                    &format!("it waited {waited_min} min to be sent and {why}"),
                    Cause::Waited,
                )?;
                return Ok(None);
            }
        };
        let bytes = resealed.to_vec();
        if !self.store.outbox_reseal(&e.envelope_id, &bytes)? {
            return Ok(None);
        }
        if first_time(&mut self.outbox.resealed_logged, e.envelope_id.clone()) {
            batonly_core::elog!(
                "batonly: sealed an envelope to {} ({}) again (same ID, new time) to send it",
                e.peer,
                untrusted(&kind)
            );
        }
        Ok(Some(resealed.to_value()))
    }

    /// Keep row `e` (of type `kind`) while the clock is in question.
    fn hold_for_clock(&mut self, e: &OutboxEntry, kind: &str) {
        if self.outbox.clock_held.insert(e.envelope_id.clone()) {
            batonly_core::elog!(
                "batonly: kept an envelope to {} ({}) that the relay refused for its time and that can't be sealed again: this computer's clock may be off",
                e.peer,
                untrusted(kind)
            );
        }
    }

    /// [`Self::drop_row`] at once, whether or not a sync on this connection
    /// has caught up: for rows that can never be sent any more (sealed by
    /// a device key this device no longer has, #220).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn drop_row_now(
        &mut self,
        e: &OutboxEntry,
        kind: &str,
        why: &str,
        cause: Cause,
    ) -> Result<()> {
        let waits = std::mem::replace(&mut self.outbox.drops_wait, false);
        let r = self.drop_row(e, kind, why, cause);
        self.outbox.drops_wait = waits;
        r
    }

    /// Push row `e` (sealed as `env`). Refused for its time although
    /// sealed a while ago by this device's clock, it is sealed again once
    /// and pushed again: the two clocks may differ by a few minutes. One
    /// that can't be sealed again is kept and not pushed again
    /// ([`Pushed::Held`]). That never ends the pass or pauses the others:
    /// with clocks a few minutes apart, a device that refuses this one
    /// could otherwise pause every push, row after row, with the answers
    /// it draws. If this device's clock is off, the next row sealed here
    /// says so ([`Requester::note_clock_off`]).
    ///
    /// `marker`: the [`super::own_device::PUSHING`] key of a queued Mode 3
    /// request (mode3.md § 14.2), set before each push. It goes once the
    /// relay accepted the envelope. A refusal goes before de-duplication
    /// at the relay (clock skew, rate limit), so it proves nothing about
    /// an earlier push of the same envelope that got no answer: after one,
    /// the marker goes only if it was not there before this call. With no
    /// answer at all it stays. Any refusal, `relay.internal` included,
    /// proves that this push was not stored: the relay stores an envelope
    /// in one transaction and answers `relay.internal` only when it did
    /// not commit (`relay.md` § Push).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) async fn push_row<P: Pusher>(
        &mut self,
        relay: &mut P,
        e: &OutboxEntry,
        mut env: Value,
        marker: Option<&str>,
    ) -> Result<Pushed> {
        // Whether an earlier push of this envelope may have reached the
        // relay: then only an accepted push removes the marker.
        let earlier = match marker {
            Some(m) => self.store.meta(m)?.is_some(),
            None => false,
        };
        let mut retried = false;
        loop {
            if let Some(m) = marker {
                self.store.set_meta(m, "1")?;
            }
            let r = relay.push_env(&env).await;
            match (&r, marker) {
                (Ok(()), Some(m)) => self.store.delete_meta(m)?,
                (Err(ClientError::Relay { .. }), Some(m)) if !earlier => {
                    self.store.delete_meta(m)?;
                }
                _ => {}
            }
            if let Err(ClientError::Relay {
                code: RelayCode::ClockSkew,
                message,
                ..
            }) = &r
                && !retried
                && !sealed_just_now(&env, now_ms())
            {
                self.log_refusal(e, RelayCode::ClockSkew, message);
                retried = true;
                let note = self.outbox_note(&e.envelope_id)?;
                if note.as_ref().is_none_or(|n| n.payload.is_none()) {
                    let kind = note.map_or_else(|| "unknown type".to_owned(), |n| n.kind);
                    self.hold_for_clock(e, &kind);
                    return Ok(Pushed::Held);
                }
                match self.refresh(e, &env)? {
                    Some(fresh) => {
                        env = fresh;
                        continue;
                    }
                    None => return Ok(Pushed::Skipped),
                }
            }
            return Ok(Pushed::Answer(r));
        }
    }

    /// Row `e` sealed again under its own ID and `seq`, with `ts` now (to
    /// the second) and the expiry it had (`life`: its expiry, ms, and its
    /// `ttl`); or why it can't be. (Never later: the relay and the
    /// recipient de-duplicate its ID only until then.)
    pub(super) fn reseal(
        &self,
        e: &OutboxEntry,
        note: Option<&Note>,
        now: u64,
        life: (u64, u64),
    ) -> std::result::Result<envelope::Envelope, &'static str> {
        let note = note.ok_or("nothing to seal it again from was kept")?;
        let (reply_to, body) = note
            .payload
            .clone()
            .ok_or("its content is not kept for sealing again")?;
        let (expiry, was) = life;
        let left = expiry.saturating_sub(now) / 1000;
        let ttl = left.min(was);
        if ttl < TTL_MIN {
            return Err(LIFETIME_OVER);
        }
        // The same expiry to the millisecond: `ttl` is whole seconds, so
        // `ts` is counted back from the expiry (less than a second ahead of
        // now). A row sealed by a clock that ran ahead has more left than
        // its `ttl`: it keeps the `ttl`, from now, and expires earlier.
        let ts = if left > was {
            now
        } else {
            expiry.saturating_sub(ttl.saturating_mul(1000))
        };
        let to: DeviceId = e
            .peer
            .parse()
            .map_err(|_| "its recipient is not a device ID")?;
        let id: Uuid7 = e
            .envelope_id
            .parse()
            .map_err(|_| "its ID is not an envelope ID")?;
        // Only to a device still paired, to the key pinned now. An
        // unpairing goes to a device already forgotten here: to the key
        // pinned when it was queued, if it is that device's own statement.
        let enc_pk = match self.peers.get(&to) {
            Some(rec) if rec.enc_key_invalid() => {
                return Err("its recipient's key can't be used");
            }
            Some(rec) => rec.enc_pk(),
            None => note
                .to_key
                .as_ref()
                .filter(|_| note.kind == "pair.remove")
                .and_then(|k| EncKeyStatement::verify(k, &to).ok())
                .and_then(|s| s.public_key().ok())
                .ok_or_else(|| {
                    if self.pin_unloaded(&to) {
                        "its recipient's pairing record can't be read"
                    } else {
                        "its recipient is no longer paired"
                    }
                })?,
        };
        let mut p = Payload::new(e.seq, note.kind.clone(), body);
        p.reply_to = reply_to.and_then(|r| r.parse().ok());
        envelope::seal_payload(
            &SealParams {
                sender: &self.identity.device,
                to: &to,
                recipient_enc_pk: &enc_pk,
                id,
                ts,
                ttl,
            },
            &p,
        )
        .map_err(|_| "sealing it again failed")
    }

    /// Give up on row `e` (of type `kind`) for `why`, and tell what waited
    /// on it, as for an envelope the relay refused for good. The outcomes
    /// are written before the row goes: a crash between leaves the row,
    /// which the next pass drops again. A user's cancel a give-up of the
    /// task's request relied on is queued again when it is dropped here
    /// (`OutboxState::relied_cancels`).
    ///
    /// Not before a sync on this connection has taken what waited at the
    /// relay ([`OutboxState::caught_up`]): until then the row is kept, and
    /// B's answer, if one waits there, is read first.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn drop_row(
        &mut self,
        e: &OutboxEntry,
        kind: &str,
        why: &str,
        cause: Cause,
    ) -> Result<()> {
        if !self.outbox.may_drop() {
            return Ok(());
        }
        // The user's cancel that a give-up relied on, dropped in the same
        // sweep (`recipient_refused` drops every row to its recipient): the
        // task ended as the user's cancel, so the cancel goes again, queued
        // anew (outside the sweep's rows), once: a later sweep of a
        // recipient that keeps refusing drops it like any row.
        let relied = match &e.local_id {
            Some(l) if self.outbox.relied_cancels.contains(l) => self.row_is_cancel(e)?,
            _ => false,
        };
        batonly_core::elog!(
            "batonly: dropped an envelope to {} ({}) without sending it: {why}",
            e.peer,
            untrusted(kind)
        );
        // A queued Mode 3 request whose push got no answer may be at the
        // relay: its task ends canceled, with a cancel by its message ID,
        // never as `undelivered` (mode3.md § 14.2).
        if let Some(local_id) = self.give_up_maybe_sent(e, &cause.params())? {
            if !local_id.is_empty() {
                self.outbox.dropped.push(local_id);
            }
            return Ok(());
        }
        // A task request B never saw. One whose task B has answered for
        // was a later copy of it: logged there, the task left as it is.
        let (marked, relinked) = self.undelivered(&e.envelope_id, cause.params())?;
        self.outbox
            .dropped
            .extend(marked.into_iter().chain(relinked.map(|t| t.local_id)));
        let peer = e.peer.parse::<DeviceId>().ok();
        if let Some(p) = &peer
            && self.retired(p)
        {
            self.unpairing_refused(p, &e.envelope_id)?;
        }
        // A model key that never left (whatever the note says, or with no
        // note at all): held back and released, its rows written with the
        // row's removal.
        let mut gone = false;
        if let Some(p) = &peer {
            let only = HashSet::from([e.envelope_id.clone()]);
            gone = self.withhold_keys_in(p, &only)? > 0;
        }
        if !gone {
            self.store.outbox_done(&e.envelope_id)?;
        }
        self.reverify_pushed(&e.envelope_id, false);
        if relied && let Some(l) = &e.local_id {
            self.outbox.relied_cancels.remove(l);
            self.requeue_cancel(l)?;
        }
        Ok(())
    }

    /// `peer` refused a row; `waiting`: how many rows wait for it. Its
    /// pause grows; once it has refused for too long, or too much waits for
    /// it, what waits for it is dropped.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn recipient_refused(
        &mut self,
        peer: &str,
        waiting: Option<usize>,
        refusal: Refusal,
    ) -> Result<()> {
        let first = self.outbox.backoff_first;
        let wait = self
            .outbox
            .backoff
            .get(peer)
            .map_or(first, |(_, w)| (*w * 2).min(BACKOFF_MAX));
        self.outbox
            .backoff
            .insert(peer.to_owned(), (Instant::now() + wait, wait));
        // A refusal of one envelope (too large, expired) says nothing
        // about the recipient.
        if refusal == Refusal::Envelope {
            return Ok(());
        }
        let key = format!("{REFUSING}{peer}");
        let now = now_ms();
        // `since,last`: when the refusals started, and the latest. Only
        // refusals without a longer gap than [`REFUSING_GAP_MS`] between
        // them count as one stretch.
        let stored = self.store.meta(&key)?.and_then(|v| {
            let mut it = v.split(',').map(|n| n.parse::<u64>().ok());
            let since = it.next().flatten()?;
            Some((since, it.next().flatten().unwrap_or(since)))
        });
        let since = match stored {
            Some((since, last)) if now.saturating_sub(last) <= REFUSING_GAP_MS => since,
            _ => now,
        };
        self.store.set_meta(&key, &format!("{since},{now}"))?;
        let long = now.saturating_sub(since) >= REFUSING_LIMIT_MS;
        let many = waiting.unwrap_or(0) >= WAITING_LIMIT;
        if !(long || many) {
            return Ok(());
        }
        let why = if long {
            format!(
                "its recipient has refused this device for {} min",
                now.saturating_sub(since) / 60_000
            )
        } else {
            format!("{WAITING_LIMIT} or more envelopes wait for its recipient, which refuses them")
        };
        // Never this device's own key rotation's rows: they wait for the
        // relay's acceptance or the user's choice (`own_rotation`).
        let keep = self.rotation_rows();
        let rows: Vec<OutboxEntry> = self
            .store
            .outbox_pending()?
            .into_iter()
            .filter(|e| e.peer == peer && !keep.contains_key(&e.envelope_id))
            .collect();
        for e in rows {
            let kind = self.outbox_kind(&e.envelope_id);
            self.drop_row(&e, &kind, &why, Cause::Refused)?;
        }
        Ok(())
    }

    /// The relay refused row `e` for good with `code` (too large,
    /// expired): it is dropped, and its recipient pauses (this says
    /// nothing about the recipient itself).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn refused_for_good(&mut self, e: &OutboxEntry, code: RelayCode) -> Result<()> {
        let kind = self.outbox_kind(&e.envelope_id);
        self.drop_row(
            e,
            &kind,
            &format!("the relay refused it ({code})"),
            Cause::Refused,
        )?;
        self.recipient_refused(&e.peer, None, Refusal::Envelope)
    }

    /// Count nothing `peer` refused so far (an unpairing or a new pair).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn forget_refusals(&mut self, peer: &DeviceId) -> Result<()> {
        self.outbox.backoff.remove(peer.as_str());
        self.store.delete_meta(&format!("{REFUSING}{peer}"))?;
        Ok(())
    }

    /// `peer` took an envelope: it no longer refuses.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn recipient_answered(&mut self, peer: &str) -> Result<()> {
        self.outbox.backoff.remove(peer);
        let key = format!("{REFUSING}{peer}");
        if self.store.meta(&key)?.is_some() {
            self.store.delete_meta(&key)?;
        }
        Ok(())
    }

    /// Report the tasks dropped rows changed since the last call.
    pub(super) fn publish_dropped<F: FnMut(&TaskView)>(&mut self, on_task: &mut F) {
        for l in std::mem::take(&mut self.outbox.dropped) {
            match self.store.task(&l) {
                Ok(Some(t)) => on_task(&t),
                Ok(None) => {}
                Err(e) => batonly_core::elog!("batonly: reading a task: {e}"),
            }
        }
    }

    /// Log the relay's refusal of row `e`, once per envelope and code.
    pub(super) fn log_refusal(&mut self, e: &OutboxEntry, code: RelayCode, message: &str) {
        if !first_time(
            &mut self.outbox.refusals_logged,
            (e.envelope_id.clone(), code.as_str()),
        ) {
            return;
        }
        let kind = self.outbox_kind(&e.envelope_id);
        batonly_core::elog!(
            "batonly: the relay refused an envelope to {} ({}): {code} {}",
            e.peer,
            untrusted(&kind),
            untrusted(message)
        );
    }

    /// The relay refused, for its time, an envelope this device sealed
    /// just now: this device's clock and the relay's disagree, and
    /// anything sealed here would be refused the same way. Pushes pause for
    /// [`CLOCK_PAUSE`]; said once, until the clock is fine again
    /// ([`Self::clock_off`]). `relay_ms`: the relay's clock now
    /// ([`Pusher::relay_now_ms`]).
    pub(super) fn note_clock_off(&mut self, relay_ms: i64) {
        self.say_clock_off(relay_ms);
        self.outbox.clock_paused_until = Some(Instant::now() + self.outbox.clock_pause);
    }

    /// This device's clock is off, the relay's being `relay_ms`: said
    /// once, until it is fine again.
    fn say_clock_off(&self, relay_ms: i64) {
        if !self.outbox.clock_off.swap(true, Ordering::AcqRel) {
            let mine = i64::try_from(now_ms()).unwrap_or(i64::MAX);
            let gap = clock_gap(mine, relay_ms).unwrap_or_default();
            batonly_core::elog!("batonly: {CLOCK_OFF_TEXT}{gap}");
        }
    }

    /// The relay took this device's `auth`, whose `ts` it takes only
    /// within [`AUTH_SKEW_MS`] of its clock: this device's clock is fine.
    /// The next pass looks again at the rows held while it was not.
    pub(super) fn auth_taken(&self) {
        self.outbox.clock_off.store(false, Ordering::Release);
        self.outbox.authed.store(true, Ordering::Release);
    }

    /// The relay refused this device's `auth`, and its `hello` gave
    /// `relay_ms` as its clock. It answers every failed `auth` alike; when
    /// this device's clock is further from the relay's than it takes an
    /// `auth` for, that is the reason, and A is told as for a refused push.
    pub(super) fn auth_refused(&self, relay_ms: i64) {
        let mine = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        if mine.abs_diff(relay_ms) > AUTH_SKEW_MS {
            self.say_clock_off(relay_ms);
        }
    }

    /// Before a pass on `client`: the clock is no longer in question once
    /// the relay took an `auth` since the last pass, or, while it is found
    /// off, once the relay's clock (from its `hello` and the time since)
    /// is within [`RESEAL_AFTER_MS`] of this device's again. Otherwise only
    /// an accepted push would say so, and a row that can't be sealed
    /// again, kept while the clock is off, would keep it "off" for as long
    /// as the row lives.
    pub(super) fn check_clock(&mut self, client: &Client) {
        let authed = self.outbox.authed.swap(false, Ordering::AcqRel);
        let mine = i64::try_from(now_ms()).unwrap_or(i64::MAX);
        let agree = mine.abs_diff(client.relay_now_ms()) <= RESEAL_AFTER_MS;
        if authed || (self.outbox.clock_off() && agree) {
            self.outbox.clock_fine();
        }
    }

    /// Whether the relay refuses what this device seals or signs now
    /// because this device's clock is off: a push or an `auth` said so, and
    /// no `auth` or push went through since, nor do the two clocks agree
    /// again. Sending pauses meanwhile.
    #[must_use]
    pub fn clock_off(&self) -> bool {
        self.outbox.clock_off()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use batonly_core::crypto::DeviceIdentity;
    use batonly_core::envelope::{OpenContext, ReceiverState};
    use batonly_core::pairing::{PeerRecord, Role, SafetyCode};
    use batonly_core::types::Timestamp;
    use batonly_relay::config::Config;
    use batonly_relay::mailbox::MemoryMailbox;
    use batonly_relay_client::client::{Client, Options};
    use batonly_relay_client::clock::{Clock, ManualClock};
    use batonly_relay_client::device_dir::{DataDir, StoredPeer};
    use batonly_relay_client::frames::Mode;

    use super::super::tests::{advance_clock, view};
    use super::*;
    use crate::model::DeliveryState;

    const MINUTE_MS: i64 = 60_000;

    /// A device paired with A, with its own relay connection.
    struct Peer {
        id: DeviceIdentity,
    }

    impl Peer {
        fn new() -> Self {
            Self {
                id: DeviceIdentity::generate(super::super::now()).unwrap(),
            }
        }

        fn device_id(&self) -> DeviceId {
            self.id.device.device_id()
        }

        /// Pin this peer in A's `dir`.
        fn pin(&self, dir: &std::path::Path) {
            let dd = DataDir::new(dir);
            let at = Timestamp::now().plus_seconds(-3600);
            let _ = dd.identity(at).unwrap();
            dd.save_peer(&StoredPeer {
                record: PeerRecord {
                    device_id: self.device_id(),
                    name: Some("B".into()),
                    enc_key: self.id.enc_keys.current_statement().clone(),
                    relay: "ws://127.0.0.1:1/v1/ws".into(),
                    versions: vec![1],
                    features: Vec::new(),
                    paired_at: at,
                    safety_code: SafetyCode::from_hash(&[0; 64]),
                    safety_code_verified: true,
                    safety_code_version: 2,
                    safety_code_verified_at: None,
                    role: Role::Inviter,
                    own_device: false,
                    joined_by_link: false,
                },
                last_seq_sent: 0,
                last_seq_received: 0,
                seen: Vec::new(),
                peer_paired_at_ms: None,
            })
            .unwrap();
        }

        /// Connect to `relay` (at the relay's clock).
        async fn connect(&self, relay: &Relay) -> Client {
            let opts = Options {
                mode: Mode::Pull,
                ts: Some(relay.clock.now_ms()),
                ..Options::default()
            };
            Client::connect(&relay.running.ws_url(), self.id.device.signing_key(), &opts)
                .await
                .unwrap()
                .0
        }

        /// An envelope of `kind` from this peer to A, with `seq`.
        fn seal_to(&self, a: &Requester, seq: u64, kind: &str, body: Value) -> Value {
            let Value::Object(body) = body else {
                panic!("an object")
            };
            let at = super::super::now();
            envelope::seal_payload(
                &SealParams {
                    sender: &self.id.device,
                    to: &a.device_id(),
                    recipient_enc_pk: &a.identity.enc_keys.current().secret.public_key(),
                    id: envelope::new_envelope_id(at).unwrap(),
                    ts: u64::try_from(at.unix_millis()).unwrap(),
                    ttl: 3600,
                },
                &Payload::new(seq, kind, body),
            )
            .unwrap()
            .to_value()
        }

        /// What reached this peer: (envelope ID, `ts`, type, `seq`).
        async fn received(&self, c: &mut Client, a: &DeviceId) -> Vec<(String, u64, String, u64)> {
            let (items, _) = c.fetch(0, 100).await.unwrap();
            let me = self.device_id();
            let paired = |d: &DeviceId| d == a;
            items
                .into_iter()
                .filter_map(|d| d.env)
                .map(|env| {
                    let bytes = serde_json::to_vec(&env).unwrap();
                    let o = envelope::open(
                        &bytes,
                        &OpenContext {
                            me: &me,
                            keys: &self.id.enc_keys,
                            is_paired: &paired,
                            provisional: &envelope::no_provisional,
                            state: &ReceiverState::default(),
                            now: super::super::now(),
                        },
                    )
                    .unwrap();
                    (
                        o.header.id.as_str().to_owned(),
                        o.header.ts,
                        o.payload.kind,
                        o.payload.seq,
                    )
                })
                .collect()
        }
    }

    struct Relay {
        running: batonly_relay::Running,
        clock: ManualClock,
    }

    async fn relay() -> Relay {
        relay_with(batonly_relay::config::Limits::default()).await
    }

    async fn relay_with(limits: batonly_relay::config::Limits) -> Relay {
        let clock = ManualClock::at_system_time();
        let running = batonly_relay::start(
            Config {
                listen: "127.0.0.1:0".parse().unwrap(),
                relay_id: "127.0.0.1".to_owned(),
                limits,
                ..Config::default()
            },
            Arc::new(MemoryMailbox::new()),
            Arc::new(clock.clone()),
        )
        .await
        .unwrap();
        Relay { running, clock }
    }

    /// A with two paired peers, the first sorting before the second (as
    /// the outbox orders them), both allowing A at the relay.
    async fn world(relay: &Relay) -> (tempfile::TempDir, Requester, Peer, Peer) {
        let dir = tempfile::tempdir().unwrap();
        let (mut p, mut q) = (Peer::new(), Peer::new());
        if p.device_id().as_str() > q.device_id().as_str() {
            std::mem::swap(&mut p, &mut q);
        }
        p.pin(dir.path());
        q.pin(dir.path());
        let mut a = Requester::open(dir.path()).unwrap();
        // No waiting between passes here (one test keeps the pauses), and
        // rows are dropped at once (one test waits for the sync).
        a.outbox.backoff_first = Duration::ZERO;
        a.outbox.clock_pause = Duration::ZERO;
        a.outbox.drops_wait = false;
        for peer in [&p, &q] {
            let mut c = peer.connect(relay).await;
            c.peers_allow(&a.device_id()).await.unwrap();
        }
        (dir, a, p, q)
    }

    /// A's connection, its `auth` signed at A's own clock.
    async fn connect_a(a: &mut Requester, relay: &Relay) -> Client {
        try_connect_a(a, relay).await.unwrap()
    }

    async fn try_connect_a(a: &mut Requester, relay: &Relay) -> Result<Client> {
        a.client_opts.ts = Some(i64::try_from(now_ms()).unwrap());
        a.connect(&relay.running.ws_url()).await
    }

    /// Both clocks move on by `ms`, as when A was away from the relay.
    fn time_passes(relay: &Relay, ms: i64) {
        relay.clock.advance_ms(ms);
        advance_clock(ms);
    }

    /// A row that waited past the relay's window is sealed again (same
    /// ID and `seq`, a new `ts`) and goes; it no longer holds back the
    /// rows of a device that sorts after it.
    #[tokio::test]
    async fn a_row_that_waited_too_long_is_sealed_again_and_holds_back_no_one() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        a.request_cards(&p.device_id()).unwrap();
        let stale = a.store.outbox_pending().unwrap()[0].clone();
        // A is away for 16 minutes; then a request to the other device.
        time_passes(&relay, 16 * MINUTE_MS);
        a.request_cards(&q.device_id()).unwrap();

        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 2);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        assert!(!a.clock_off());

        let got = p
            .received(&mut p.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 1);
        let (id, ts, kind, seq) = &got[0];
        assert_eq!(id, &stale.envelope_id, "the same envelope ID");
        assert_eq!((kind.as_str(), *seq), ("card.list", 1));
        assert!(*ts >= now_ms() - 60_000, "sealed again with a new ts");
        let got = q
            .received(&mut q.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 1, "the device that sorts after it gets its row");
        advance_clock(-16 * MINUTE_MS);
    }

    /// A row that can't be sealed again (here its content was not kept,
    /// as for a row an earlier build queued) is dropped, and its task is
    /// A's own `undelivered`; the other device's row still goes.
    #[tokio::test]
    async fn a_row_that_waited_too_long_and_cant_be_sealed_again_is_dropped_visibly() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        let mut task = view();
        task.delivery = DeliveryState::Sending;
        a.a2a(
            &p.device_id(),
            "SendMessage",
            json!({"message": {"messageId": "m1"}}),
            None,
            "l",
            Some(&task),
        )
        .unwrap();
        let stale = a.store.outbox_pending().unwrap()[0].clone();
        let key = format!("{OUTBOX_NOTE}{}", stale.envelope_id);
        assert!(
            Note::parse(&a.store.meta(&key).unwrap().unwrap())
                .unwrap()
                .payload
                .is_some()
        );
        a.store.delete_meta(&key).unwrap();
        time_passes(&relay, 16 * MINUTE_MS);
        a.request_cards(&q.device_id()).unwrap();

        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 1);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        let task = a.store.task("l").unwrap().unwrap();
        assert_eq!(task.delivery, DeliveryState::Expired);
        assert_eq!(
            task.reason.as_deref(),
            Some(crate::model::reason::UNDELIVERED)
        );
        assert!(task.state.is_none());
        assert_eq!(task.reason_params["cause"], "waited");

        let got = p
            .received(&mut p.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 0);
        let got = q
            .received(&mut q.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 1);
        advance_clock(-16 * MINUTE_MS);
    }

    /// A row sealed just now that the relay refuses for its time: A's
    /// clock is off. The pass stops (anything else sealed here would be
    /// refused alike), nothing is dropped, and A says so; a push that goes
    /// through again clears it.
    #[tokio::test]
    async fn a_fresh_row_refused_for_its_time_stops_the_pass_and_says_so() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        a.outbox.clock_pause = CLOCK_PAUSE;
        // Connected, A's clock is set 20 minutes ahead of the relay's.
        let mut c = connect_a(&mut a, &relay).await;
        advance_clock(20 * MINUTE_MS);
        a.request_cards(&p.device_id()).unwrap();
        a.request_cards(&q.device_id()).unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(a.clock_off());
        assert!(a.outbox.clock_paused(), "sending pauses");
        assert_eq!(
            a.store.outbox_pending().unwrap().len(),
            2,
            "nothing dropped"
        );

        // The clock is set right: the rows, now 20 minutes in the future
        // by A's clock, are sealed again and go (once the pause is over).
        advance_clock(-20 * MINUTE_MS);
        assert_eq!(a.flush(&mut c).await.unwrap(), 0, "still paused");
        a.outbox.clock_paused_until = None;
        assert_eq!(a.flush(&mut c).await.unwrap(), 2);
        assert!(!a.clock_off());
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
    }

    /// A recipient that refuses A (`relay.not_allowed`) holds back only
    /// its own rows, before and after they waited past the relay's window
    /// (then they are sealed again, refused again, and kept).
    #[tokio::test]
    async fn a_refusing_recipient_holds_back_only_its_own_rows() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        let mut pc = p.connect(&relay).await;
        pc.peers_remove(&a.device_id()).await.unwrap();
        a.request_cards(&p.device_id()).unwrap();
        a.request_cards(&q.device_id()).unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 1);
        let left = a.store.outbox_pending().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].peer, p.device_id().as_str());
        drop(c);

        time_passes(&relay, 16 * MINUTE_MS);
        a.request_cards(&q.device_id()).unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 1, "q's new row goes");
        let left = a.store.outbox_pending().unwrap();
        assert_eq!(left.len(), 1, "p's row is kept");
        let env: Value = serde_json::from_slice(&left[0].bytes).unwrap();
        assert!(!sealed_long_ago(&env, now_ms()), "sealed again");
        let got = q
            .received(&mut q.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 2);
        advance_clock(-16 * MINUTE_MS);
    }

    /// A paired device whose pin can't be read is not loaded, but it is
    /// not a forgotten one: a row it refuses waits like any refusing
    /// recipient's, and is not removed as a forgotten device's is.
    #[tokio::test]
    async fn a_device_whose_pin_cant_be_read_is_not_handled_as_forgotten() {
        let relay = relay().await;
        let (dir, mut a, p, _q) = world(&relay).await;
        let peer = p.device_id();
        let mut task = view();
        task.delivery = DeliveryState::Sending;
        a.a2a(
            &peer,
            "SendMessage",
            json!({"message": {"messageId": "m1"}}),
            None,
            "l",
            Some(&task),
        )
        .unwrap();
        // Its pin is damaged, and it is no longer loaded.
        let pin = dir.path().join("peers").join(format!("{peer}.json"));
        assert!(pin.exists());
        std::fs::write(&pin, b"{").unwrap();
        a.peers.remove(&peer);
        assert!(a.retired(&peer) && a.pin_unloaded(&peer));
        assert!(!a.pin_unloaded(&a.device_id()), "no pin: not paired");

        let mut pc = p.connect(&relay).await;
        pc.peers_remove(&a.device_id()).await.unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 1, "it waits");
        let task = a.store.task("l").unwrap().unwrap();
        assert_eq!(task.delivery, DeliveryState::Sending);
        let key = format!("{REFUSING}{peer}");
        assert!(a.store.meta(&key).unwrap().is_some(), "as a refusal");

        // What it sends meanwhile is held, not read (`pin_hold`): with a
        // delivery held on the connection, a row too old to push is not
        // given up when the sync goes idle. An answer may be held.
        a.outbox.drops_wait = true;
        c.peers_allow(&peer).await.unwrap();
        drop(c);
        time_passes(&relay, 20 * MINUTE_MS);
        let ping = p.seal_to(&a, 1, "peer.ping", json!({}));
        pc = p.connect(&relay).await;
        pc.push(&ping, None).await.unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        a.sync(&mut c, Duration::from_millis(500), |_| false, |_| {})
            .await
            .unwrap();
        assert!(a.holding(), "its delivery is held");
        assert_eq!(a.store.outbox_pending().unwrap().len(), 1, "kept");
        let task = a.store.task("l").unwrap().unwrap();
        assert_eq!(task.delivery, DeliveryState::Sending);
        advance_clock(-20 * MINUTE_MS);
    }

    /// The row's (envelope ID, opened payload) as `peer` opens `bytes` with
    /// receiver state `st`.
    fn open_as(
        peer: &Peer,
        a: &DeviceId,
        bytes: &[u8],
        st: &ReceiverState,
    ) -> std::result::Result<envelope::Opened, envelope::Rejected> {
        let me = peer.device_id();
        let paired = |d: &DeviceId| d == a;
        envelope::open(
            bytes,
            &OpenContext {
                me: &me,
                keys: &peer.id.enc_keys,
                is_paired: &paired,
                provisional: &envelope::no_provisional,
                state: st,
                now: super::super::now(),
            },
        )
    }

    fn expiry(env: &Value) -> u64 {
        sealed_ts(env) + env.pointer("/h/ttl").and_then(Value::as_u64).unwrap() * 1000
    }

    /// The relay took a row but its answer was lost; the row waited and is
    /// sealed again under the same ID: the relay answers `duplicate`, A
    /// counts it as delivered, the recipient gets it once and would refuse
    /// the second copy as a replay. Sealing again never moves the expiry.
    #[tokio::test]
    async fn a_row_whose_answer_was_lost_is_taken_once() {
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        a.request_cards(&p.device_id()).unwrap();
        let row = a.store.outbox_pending().unwrap()[0].clone();
        let first: Value = serde_json::from_slice(&row.bytes).unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        c.push(&first, None).await.unwrap();
        drop(c);

        time_passes(&relay, 16 * MINUTE_MS);
        let again = a.refresh(&row, &first).unwrap().unwrap();
        assert_eq!(again["h"]["id"], first["h"]["id"]);
        assert_ne!(again["h"]["ts"], first["h"]["ts"]);
        assert_eq!(expiry(&again), expiry(&first), "the same expiry");
        assert!(sealed_ts(&again).abs_diff(now_ms()) < 1000, "sealed now");

        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 1, "duplicate counts");
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        let got = p
            .received(&mut p.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 1, "the relay keeps one");

        let me = a.device_id();
        let mut st = ReceiverState::default();
        let opened = open_as(&p, &me, &serde_json::to_vec(&first).unwrap(), &st).unwrap();
        st.commit(&opened, super::super::now()).unwrap();
        let second = open_as(&p, &me, &serde_json::to_vec(&again).unwrap(), &st);
        assert_eq!(
            second.err().map(|r| r.code),
            Some(envelope::ErrorCode::Replay)
        );
        advance_clock(-16 * MINUTE_MS);
    }

    /// A row whose lifetime is over is dropped, not sealed again.
    #[tokio::test]
    async fn a_row_past_its_lifetime_is_dropped() {
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        a.request_cards(&p.device_id()).unwrap();
        let row = a.store.outbox_pending().unwrap()[0].clone();
        let env: Value = serde_json::from_slice(&row.bytes).unwrap();
        advance_clock(25 * 60 * MINUTE_MS);
        assert_eq!(a.refresh(&row, &env).unwrap(), None);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        advance_clock(-25 * 60 * MINUTE_MS);
    }

    /// A `credential.provide` row dropped releases its key, whether its
    /// note is there or not.
    #[tokio::test]
    async fn a_dropped_key_row_releases_its_key_with_or_without_a_note() {
        use super::super::mode2::{LEDGER, LedgerEntry};
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        let peer = p.device_id();
        let mut ids = Vec::new();
        for n in 0..2 {
            let mut b = Map::new();
            b.insert("task_id".into(), json!("t"));
            let id = a
                .queue(super::super::Out::new(&peer, "credential.provide", b))
                .unwrap();
            let e = LedgerEntry {
                credential_id: format!("c{n}"),
                name: format!("k{n}"),
                handle: Some(format!("h{n}")),
                local_id: "task-1".into(),
                peer: peer.as_str().to_owned(),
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
                limit_usd: None,
                over_ceiling: false,
                provide_env: Some(id.clone()),
                withheld_ms: None,
                reask_ms: None,
                provide_taken_ms: None,
                unused_missing_ms: None,
                lowered_ms: None,
                auto_attempt_ms: None,
                ceiling_limit_usd: None,
                lower_failed_ms: None,
                extra: Map::new(),
            };
            a.store
                .set_meta(
                    &format!("{LEDGER}{}", e.credential_id),
                    &serde_json::to_string(&e).unwrap(),
                )
                .unwrap();
            ids.push(id);
        }
        // The second as an earlier build left it: no note.
        a.store
            .delete_meta(&format!("{OUTBOX_NOTE}{}", ids[1]))
            .unwrap();
        advance_clock(16 * MINUTE_MS);
        for row in a.store.outbox_pending().unwrap() {
            let env: Value = serde_json::from_slice(&row.bytes).unwrap();
            assert_eq!(a.refresh(&row, &env).unwrap(), None);
        }
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        for e in a.ledger().unwrap() {
            assert_eq!(e.state, "released", "{}", e.credential_id);
            assert!(e.withheld_ms.is_some() && e.provide_env.is_none());
        }
        advance_clock(-16 * MINUTE_MS);
    }

    /// An unpairing made while A can't reach the relay: its `pair.remove`
    /// waits past the relay's window, for a device A has forgotten by
    /// then. It is sealed again, to the key kept with the row, and reaches
    /// the device under the same envelope ID. Only once its lifetime is
    /// over is one dropped, and the unpairing noted as unconfirmed.
    #[tokio::test]
    async fn a_late_unpairing_still_reaches_a_forgotten_device() {
        const DAY_MS: i64 = 24 * 60 * MINUTE_MS;
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        a.unpair(&p.device_id()).unwrap();
        assert!(a.retired(&p.device_id()), "forgotten at once");
        let rows = a.store.outbox_pending().unwrap();
        assert_eq!(rows.len(), 1);
        let first: Value = serde_json::from_slice(&rows[0].bytes).unwrap();
        time_passes(&relay, 16 * MINUTE_MS);
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 1, "the unpairing goes");
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        let got = p
            .received(&mut p.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 1);
        let (id, ts, kind, _) = &got[0];
        assert_eq!(kind, "pair.remove");
        assert_eq!(id, &rows[0].envelope_id, "the same envelope ID");
        assert!(*ts > sealed_ts(&first), "sealed again");
        let noted = super::super::peers::unconfirmed_unpairings(&a.store).unwrap();
        assert_eq!(noted.len(), 0, "it arrived");
        drop(c);

        // Its lifetime (7 days) over before A is back: dropped and noted.
        a.unpair(&q.device_id()).unwrap();
        time_passes(&relay, 8 * DAY_MS);
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        let noted = super::super::peers::unconfirmed_unpairings(&a.store).unwrap();
        assert_eq!(noted.len(), 1);
        assert_eq!(noted[0].peer, q.device_id());
        let got = q
            .received(&mut q.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(got.len(), 0);
        advance_clock(-(16 * MINUTE_MS + 8 * DAY_MS));
    }

    /// A `pair.remove` is sealed again only to its own recipient's key:
    /// with no key kept (a row an earlier build queued), or another
    /// device's, it can't be.
    #[tokio::test]
    async fn an_unpairing_is_sealed_again_only_to_its_recipients_own_key() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        a.unpair(&p.device_id()).unwrap();
        let row = a.store.outbox_pending().unwrap()[0].clone();
        let env: Value = serde_json::from_slice(&row.bytes).unwrap();
        let key = format!("{OUTBOX_NOTE}{}", row.envelope_id);
        let kept = Note::parse(&a.store.meta(&key).unwrap().unwrap()).unwrap();
        assert_eq!(
            kept.to_key,
            Some(serde_json::to_value(p.id.enc_keys.current_statement()).unwrap())
        );
        let life = (expiry(&env), 7 * 24 * 3600);
        let with = |to_key: Option<Value>| Note {
            to_key,
            ..kept.clone()
        };
        let now = now_ms() + 16 * 60_000;
        assert!(a.reseal(&row, Some(&kept), now, life).is_ok());
        assert!(a.reseal(&row, Some(&with(None)), now, life).is_err());
        let other = serde_json::to_value(q.id.enc_keys.current_statement()).unwrap();
        assert!(a.reseal(&row, Some(&with(Some(other))), now, life).is_err());
        // Any other type to a forgotten device is not sealed again.
        let cards = Note {
            kind: "card.list".into(),
            ..kept.clone()
        };
        assert!(a.reseal(&row, Some(&cards), now, life).is_err());
    }

    /// A's clock 3 minutes behind the relay's: a row 13 minutes old by
    /// A's clock is 16 by the relay's and refused for its time; it is
    /// sealed again and goes, and A's clock is not taken as off.
    #[tokio::test]
    async fn clocks_a_few_minutes_apart_raise_no_false_alarm() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        a.outbox.clock_pause = CLOCK_PAUSE;
        advance_clock(-3 * MINUTE_MS);
        a.request_cards(&p.device_id()).unwrap();
        time_passes(&relay, 13 * MINUTE_MS);
        a.request_cards(&q.device_id()).unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 2);
        assert!(!a.clock_off() && !a.outbox.clock_paused());
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
        advance_clock(-10 * MINUTE_MS);
    }

    /// A refusing recipient waits longer each time; after an hour of
    /// refusals what waits for it, and each new row it refuses, is dropped
    /// (a task as `undelivered`, cause `refused`); once it takes a row
    /// again, rows wait for it as before.
    #[tokio::test]
    async fn a_recipient_refusing_for_an_hour_has_its_rows_dropped() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        let mut pc = p.connect(&relay).await;
        pc.peers_remove(&a.device_id()).await.unwrap();
        a.outbox.backoff_first = BACKOFF_FIRST;
        let mut task = view();
        task.delivery = DeliveryState::Sending;
        a.a2a(
            &p.device_id(),
            "SendMessage",
            json!({"message": {"messageId": "m1"}}),
            None,
            "l",
            Some(&task),
        )
        .unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(a.outbox.backing_off(p.device_id().as_str()));
        // Within the pause, only the other device's rows go.
        a.request_cards(&q.device_id()).unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 1);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 1, "p's row waits");
        drop(c);

        // It goes on refusing, try after try, for an hour.
        for _ in 0..11 {
            time_passes(&relay, 5 * MINUTE_MS);
            a.outbox.backoff.clear();
            let mut c = connect_a(&mut a, &relay).await;
            assert_eq!(a.flush(&mut c).await.unwrap(), 0);
            assert_eq!(a.store.outbox_pending().unwrap().len(), 1, "still waits");
        }
        time_passes(&relay, 6 * MINUTE_MS);
        a.outbox.backoff.clear();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0, "dropped");
        let task = a.store.task("l").unwrap().unwrap();
        assert_eq!(task.delivery, DeliveryState::Expired);
        assert_eq!(task.reason_params["cause"], "refused");
        // A new row it refuses goes too.
        a.outbox.backoff.clear();
        a.request_cards(&p.device_id()).unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);

        // It allows A again: its rows go, and it is no longer refusing.
        let mut pc = p.connect(&relay).await;
        pc.peers_allow(&a.device_id()).await.unwrap();
        a.outbox.backoff.clear();
        a.request_cards(&p.device_id()).unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 1);
        let key = format!("{REFUSING}{}", p.device_id());
        assert_eq!(a.store.meta(&key).unwrap(), None);
        advance_clock(-61 * MINUTE_MS);
    }

    /// One device with much queued doesn't hold back another's single row:
    /// the pass takes the devices in turn, so the other's row goes in the
    /// first pass, even when the relay's per-device push limit ends it
    /// after a few rows.
    #[tokio::test]
    async fn a_device_with_much_queued_does_not_delay_another() {
        let relay = relay_with(batonly_relay::config::Limits {
            push_burst: 5,
            push_per_min: 5,
            ..batonly_relay::config::Limits::default()
        })
        .await;
        let (_dir, mut a, p, q) = world(&relay).await;
        for _ in 0..40 {
            a.request_cards(&p.device_id()).unwrap();
        }
        a.request_cards(&q.device_id()).unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        let sent = a.flush(&mut c).await.unwrap();
        assert!((2..=5).contains(&sent), "{sent}");
        let got = q
            .received(&mut q.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(
            got.len(),
            1,
            "the other device's row went in the first pass"
        );
        assert_eq!(a.store.outbox_pending().unwrap().len(), 41 - sent);
    }

    /// Rows queued for two devices in an interleaved order reach each
    /// device in its own `seq` order, across the passes a long queue needs
    /// (pairing-NEW-3, A's side): the share per pass cuts a device's queue,
    /// never reorders it, and the short queue is not held for the long one.
    #[tokio::test]
    async fn each_devices_rows_arrive_in_seq_order_across_passes() {
        let relay = relay_with(batonly_relay::config::Limits::default()).await;
        let (_dir, mut a, p, q) = world(&relay).await;
        let long = PER_PEER_PER_PASS + 4;
        let (mut left_p, mut left_q) = (long, 3);
        while left_p + left_q > 0 {
            if left_p > 0 {
                a.request_cards(&p.device_id()).unwrap();
                left_p -= 1;
            }
            if left_q > 0 {
                a.request_cards(&q.device_id()).unwrap();
                left_q -= 1;
            }
        }
        let mut c = connect_a(&mut a, &relay).await;
        let first = a.flush(&mut c).await.unwrap();
        assert_eq!(
            first,
            PER_PEER_PER_PASS + 3,
            "a share each in the first pass"
        );
        let got_q = q
            .received(&mut q.connect(&relay).await, &a.device_id())
            .await;
        assert_eq!(
            got_q.len(),
            3,
            "the short queue went whole in the first pass"
        );
        assert_eq!(
            a.flush(&mut c).await.unwrap(),
            4,
            "the rest of the long queue"
        );
        assert_eq!(
            a.store.outbox_pending().unwrap().len(),
            0,
            "nothing left queued"
        );
        for (who, n) in [(&p, long), (&q, 3)] {
            let seqs: Vec<u64> = who
                .received(&mut who.connect(&relay).await, &a.device_id())
                .await
                .into_iter()
                .map(|(_, _, _, seq)| seq)
                .collect();
            assert_eq!(seqs.len(), n);
            assert!(
                seqs.windows(2).all(|w| w[0] < w[1]),
                "in seq order: {seqs:?}"
            );
        }
    }

    #[test]
    fn a_pass_takes_the_devices_in_turn_with_a_share_each() {
        let row = |peer: &str, seq: u64| OutboxEntry {
            envelope_id: format!("{peer}{seq}"),
            peer: peer.into(),
            seq,
            bytes: Vec::new(),
            local_id: None,
            created_ms: 0,
        };
        let mut rows: Vec<OutboxEntry> = (1..=40).map(|s| row("p", s)).collect();
        rows.push(row("q", 1));
        rows.push(row("r", 1));
        rows.push(row("r", 2));
        let mut st = OutboxState::default();
        let ids = |v: Vec<OutboxEntry>| v.into_iter().map(|e| e.envelope_id).collect::<Vec<_>>();
        let first = ids(st.this_pass(rows.clone()));
        assert_eq!(first[..5], ["p1", "q1", "r1", "p2", "r2"]);
        assert_eq!(first.len(), PER_PEER_PER_PASS + 3);
        assert_eq!(first.last().map(String::as_str), Some("p16"));
        let second = ids(st.this_pass(rows));
        assert_eq!(second[..3], ["q1", "r1", "p1"], "another device goes first");
    }

    #[test]
    fn answers_to_one_device_are_budgeted() {
        let mut st = OutboxState::default();
        let allowed = (0..30).filter(|_| st.answer_allowed("p", 1_000)).count();
        assert_eq!(allowed, ANSWERS_PER_WINDOW as usize);
        assert!(st.answer_allowed("q", 1_000), "another device has its own");
        assert!(
            st.answer_allowed("p", 1_000 + ANSWER_WINDOW_MS),
            "a new window"
        );
    }

    /// One old refusal, an hour of quiet, then one passing refusal: not a
    /// stretch of refusing, so nothing is dropped. A refusal of one
    /// envelope never counts; an unpairing forgets the count.
    #[tokio::test]
    async fn refusals_an_hour_apart_drop_nothing() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        let (pid, qid) = (p.device_id(), q.device_id());
        a.request_cards(&pid).unwrap();
        let key = format!("{REFUSING}{pid}");
        a.recipient_refused(pid.as_str(), Some(1), Refusal::Recipient)
            .unwrap();
        let first = a.store.meta(&key).unwrap().unwrap();
        advance_clock(61 * MINUTE_MS);
        a.recipient_refused(pid.as_str(), Some(1), Refusal::Recipient)
            .unwrap();
        assert_eq!(
            a.store.outbox_pending().unwrap().len(),
            1,
            "nothing dropped"
        );
        let again = a.store.meta(&key).unwrap().unwrap();
        assert_ne!(
            again.split(',').next(),
            first.split(',').next(),
            "a new stretch"
        );

        a.recipient_refused(qid.as_str(), Some(1), Refusal::Envelope)
            .unwrap();
        assert_eq!(a.store.meta(&format!("{REFUSING}{qid}")).unwrap(), None);

        a.unpair(&pid).unwrap();
        assert_eq!(a.store.meta(&key).unwrap(), None);
        advance_clock(-61 * MINUTE_MS);
    }

    /// A's clock 20 minutes ahead: a row that can't be sealed again is
    /// kept while the clock is off, even once it is old by A's clock; once
    /// the clock is right and a row goes through, it is dropped.
    #[tokio::test]
    async fn a_row_that_cant_be_sealed_again_waits_while_the_clock_is_off() {
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        let peer = p.device_id();
        let mut c = connect_a(&mut a, &relay).await;
        advance_clock(20 * MINUTE_MS);
        a.queue(super::super::Out::new(&peer, "peer.pong", Map::new()))
            .unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(a.clock_off());

        // Old by A's clock now, and the clock still off.
        advance_clock(15 * MINUTE_MS);
        a.request_cards(&peer).unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(a.clock_off());
        assert_eq!(a.store.outbox_pending().unwrap().len(), 2, "both kept");

        // The clock is set right: the two clocks agree again, so the pong,
        // which can't be sealed again, is dropped, and the card request is
        // sealed again and goes.
        advance_clock(-35 * MINUTE_MS);
        assert_eq!(a.flush(&mut c).await.unwrap(), 1);
        assert!(!a.clock_off());
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0);
    }

    /// B has answered for a task (B's task ID, a state, or its answer to
    /// the request): B has the request's first copy. A later copy the
    /// relay refuses, or reports expired, is dropped with a log line and
    /// the task stays as it is; a task B never answered for is still
    /// `undelivered`.
    #[tokio::test]
    async fn a_refused_or_expired_copy_of_a_request_b_answered_leaves_the_task() {
        use crate::model::TaskState;
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        let peer = p.device_id();
        for l in ["answered", "named", "faulted", "unseen"] {
            let mut t = view();
            t.local_id = l.into();
            t.delivery = DeliveryState::Sending;
            a.a2a(
                &peer,
                "SendMessage",
                json!({"message": {"messageId": l}}),
                None,
                l,
                Some(&t),
            )
            .unwrap();
        }
        // B's answers to the first copies came in; the relay's answers to
        // the pushes were lost, so the rows are still there.
        let heard = |l: &str, change: &dyn Fn(&mut TaskView)| {
            let mut t = a.store.task(l).unwrap().unwrap();
            change(&mut t);
            t.touch();
            assert!(a.store.put_task(&t).unwrap());
            t
        };
        let kept = [
            heard("answered", &|t| {
                t.task_id = Some("t1".into());
                t.state = Some(TaskState::Working);
                t.delivery = DeliveryState::Acked;
            }),
            heard("named", &|t| t.task_id = Some("t2".into())),
            heard("faulted", &|t| {
                t.delivery = DeliveryState::Acked;
                t.set_reason(
                    Some(crate::model::reason::CONNECTOR_FAULT.into()),
                    Map::new(),
                );
            }),
        ];
        let envelope_of: HashMap<String, String> = a
            .store
            .outbox_pending()
            .unwrap()
            .into_iter()
            .filter_map(|e| Some((e.local_id?, e.envelope_id)))
            .collect();
        assert_eq!(envelope_of.len(), 4);

        // The recipient refuses the copies, and has for an hour.
        let mut pc = p.connect(&relay).await;
        pc.peers_remove(&a.device_id()).await.unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 4, "they wait");
        a.store
            .set_meta(
                &format!("{REFUSING}{peer}"),
                &format!("{},{}", now_ms() - REFUSING_LIMIT_MS, now_ms()),
            )
            .unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0, "all dropped");
        for t in &kept {
            let now = a.store.task(&t.local_id).unwrap().unwrap();
            assert_eq!(&now, t, "{} is left as it is", t.local_id);
        }
        let unseen = a.store.task("unseen").unwrap().unwrap();
        assert_eq!(unseen.delivery, DeliveryState::Expired);
        assert_eq!(
            unseen.reason.as_deref(),
            Some(crate::model::reason::UNDELIVERED)
        );
        assert_eq!(unseen.reason_params["cause"], "refused");
        let mut told = Vec::new();
        a.publish_dropped(&mut |t: &TaskView| told.push(t.local_id.clone()));
        assert_eq!(told, ["unseen"], "only the task that changed is reported");

        // The relay's notice that a copy expired changes nothing either.
        for t in &kept {
            assert_eq!(a.expired(&envelope_of[&t.local_id]).unwrap(), None);
            let now = a.store.task(&t.local_id).unwrap().unwrap();
            assert_eq!(&now, t, "{} is left as it is", t.local_id);
        }
    }

    /// Queue the `SendMessage` of Mode 2 task `l` for `peer`, its first key
    /// in it.
    fn send_with_key(a: &Requester, peer: &DeviceId, l: &str) {
        let sidecar = serde_json::from_value(json!({"mode": 2, "credential": {
            "credential_id": envelope::new_envelope_id(super::super::now()).unwrap(),
            "provider": "openrouter",
            "format": "openai-chat-completions",
            "base_url": "https://provider.example/api/v1",
            "api_key": "not-a-real-key",
            "limit_usd": "0.50",
            "expires_at": "2099-01-01T00:00:00Z",
        }}))
        .unwrap();
        let mut t = view();
        t.local_id = l.into();
        t.mode = 2;
        t.agent_key = format!("{peer}/a");
        t.delivery = DeliveryState::Sending;
        a.a2a(
            peer,
            "SendMessage",
            json!({"message": {"messageId": l}}),
            Some(sidecar),
            l,
            Some(&t),
        )
        .unwrap();
    }

    /// A Mode 2 request (its first key in it, so it can't be sealed
    /// again) is pushed and stored, but the relay's answer is lost; A is
    /// away for 20 minutes, and B answers meanwhile. Back on, the row is
    /// too old to push. It is not given up before B's answer, waiting at
    /// the relay, is read: the task keeps B's state, is never reported
    /// `undelivered`, and the row then goes quietly. A request the relay
    /// never got is given up at the same point, as `undelivered`.
    #[tokio::test]
    async fn a_row_is_not_given_up_before_bs_waiting_answer_is_read() {
        use crate::model::TaskState;
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        a.outbox.drops_wait = true;
        let peer = p.device_id();
        let mut c = connect_a(&mut a, &relay).await;
        c.peers_allow(&peer).await.unwrap();
        for l in ["answered", "unseen"] {
            send_with_key(&a, &peer, l);
        }
        let rows = a.store.outbox_pending().unwrap();
        assert_eq!(rows.len(), 2);
        for r in &rows {
            let note = a.store.meta(&format!("{OUTBOX_NOTE}{}", r.envelope_id));
            let note = Note::parse(&note.unwrap().unwrap()).unwrap();
            assert_eq!(note.payload, None, "a request with a key is not kept");
        }
        // The relay takes the first; A never hears that it did.
        let first = rows
            .iter()
            .find(|r| r.local_id.as_deref() == Some("answered"))
            .unwrap();
        let env: Value = serde_json::from_slice(&first.bytes).unwrap();
        c.push(&env, None).await.unwrap();
        drop(c);
        // B takes it and answers while A is away.
        let rpc = a
            .store
            .meta_prefixed(super::super::RPC)
            .unwrap()
            .into_iter()
            .find(|(_, v)| v.contains("\"answered\""))
            .map(|(k, _)| k[super::super::RPC.len()..].to_owned())
            .unwrap();
        let mut pc = p.connect(&relay).await;
        assert_eq!(p.received(&mut pc, &a.device_id()).await.len(), 1);
        let answer = p.seal_to(
            &a,
            1,
            "a2a.response",
            json!({"rpc": {"jsonrpc": "2.0", "id": rpc, "result": {"task": {
                "id": "t1", "contextId": "c",
                "status": {"state": "TASK_STATE_WORKING"}}}}}),
        );
        pc.push(&answer, None).await.unwrap();
        time_passes(&relay, 20 * MINUTE_MS);

        let mut c = connect_a(&mut a, &relay).await;
        // The first pass, before anything is read, gives nothing up.
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 2, "both kept");
        assert_eq!(a.store.task("answered").unwrap().unwrap().state, None);
        let mut seen: Vec<TaskView> = Vec::new();
        a.sync(
            &mut c,
            Duration::from_millis(500),
            |_| false,
            |t| seen.push(t.clone()),
        )
        .await
        .unwrap();
        let undelivered =
            |t: &TaskView| t.reason.as_deref() == Some(crate::model::reason::UNDELIVERED);
        let of = |l: &str| seen.iter().filter(|t| t.local_id == l).collect::<Vec<_>>();
        assert!(!of("answered").is_empty(), "B's answer was read");
        assert!(
            !of("answered").iter().any(|t| undelivered(t)),
            "never reported undelivered"
        );
        let answered = a.store.task("answered").unwrap().unwrap();
        assert_eq!(answered.state, Some(TaskState::Working));
        assert_eq!(answered.task_id.as_deref(), Some("t1"));
        assert_eq!(answered.delivery, DeliveryState::Acked);
        assert_eq!(answered.reason, None, "B still runs it; its key stays");
        // The request the relay never got: given up once all was read.
        let unseen = a.store.task("unseen").unwrap().unwrap();
        assert!(undelivered(&unseen));
        assert_eq!(unseen.reason_params["cause"], "waited");
        assert!(of("unseen").iter().any(|t| undelivered(t)), "and reported");
        let left = a.store.outbox_pending().unwrap();
        assert!(
            !left.iter().any(|r| r.local_id.is_some()),
            "both rows are gone"
        );
        advance_clock(-20 * MINUTE_MS);
    }

    /// A clock that is wrong when A connects never gets as far as a push:
    /// the relay refuses `auth`. That alone says the clock is off, when
    /// the relay's `hello` shows a clock far from A's; the next `auth` the
    /// relay takes says it is fine again.
    #[tokio::test]
    async fn a_wrong_clock_at_connect_is_found_and_cleared_by_auth() {
        let relay = relay().await;
        let (_dir, mut a, _p, _q) = world(&relay).await;
        // Within what the relay takes: connected, nothing found.
        advance_clock(4 * MINUTE_MS);
        drop(connect_a(&mut a, &relay).await);
        assert!(!a.clock_off());
        // 20 minutes ahead: `auth` is refused, and the clock is found off.
        advance_clock(16 * MINUTE_MS);
        assert!(try_connect_a(&mut a, &relay).await.is_err());
        assert!(a.clock_off());
        // Set right: the next connection clears it.
        advance_clock(-20 * MINUTE_MS);
        let mut c = connect_a(&mut a, &relay).await;
        assert!(!a.clock_off());
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(!a.clock_off());
        // An `auth` refused for another reason (here: a relay name the
        // relay isn't) with the clocks together says nothing of the clock.
        a.client_opts.relay_id = Some("another.example".into());
        assert!(try_connect_a(&mut a, &relay).await.is_err());
        assert!(!a.clock_off());
    }

    /// The clock goes wrong while A is connected, with only a key row to
    /// send (it can't be sealed again): the relay refuses it, the clock is
    /// found off and the row is kept. Once the clock is right the two
    /// clocks agree again, and that clears it, although no push has gone
    /// through; the row no longer holds the warning.
    #[tokio::test]
    async fn the_clock_is_fine_again_with_only_a_key_row_left() {
        let relay = relay().await;
        let (_dir, mut a, p, _q) = world(&relay).await;
        let mut c = connect_a(&mut a, &relay).await;
        advance_clock(20 * MINUTE_MS);
        let mut b = Map::new();
        b.insert("task_id".into(), json!("t"));
        a.queue(super::super::Out::new(
            &p.device_id(),
            "credential.provide",
            b,
        ))
        .unwrap();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(a.clock_off());
        // Still wrong, pass after pass: kept, and still off.
        advance_clock(15 * MINUTE_MS);
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(a.clock_off());
        assert_eq!(a.store.outbox_pending().unwrap().len(), 1, "kept");
        // The clock is set right.
        advance_clock(-35 * MINUTE_MS);
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(!a.clock_off(), "the clocks agree again");
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert!(!a.clock_off(), "and the row doesn't bring it back");
    }

    /// A's clock 3 minutes behind the relay's, and a row that can't be
    /// sealed again, 13 minutes old by A's clock: the relay refuses it for
    /// its time. It is kept and only its recipient waits; the other
    /// device's row goes in the same pass and pushes don't pause. Old
    /// enough by A's clock, it is dropped.
    #[tokio::test]
    async fn a_row_kept_for_its_time_pauses_only_its_recipient() {
        let relay = relay().await;
        let (_dir, mut a, p, q) = world(&relay).await;
        a.outbox.clock_pause = CLOCK_PAUSE;
        a.outbox.backoff_first = BACKOFF_FIRST;
        advance_clock(-3 * MINUTE_MS);
        a.queue(super::super::Out::new(
            &p.device_id(),
            "peer.pong",
            Map::new(),
        ))
        .unwrap();
        time_passes(&relay, 13 * MINUTE_MS);
        a.request_cards(&q.device_id()).unwrap();
        let mut c = connect_a(&mut a, &relay).await;
        assert_eq!(a.flush(&mut c).await.unwrap(), 1, "the other's row goes");
        assert!(!a.clock_off() && !a.outbox.clock_paused(), "no pause");
        assert!(a.outbox.backing_off(p.device_id().as_str()));
        assert!(!a.outbox.backing_off(q.device_id().as_str()));
        let left = a.store.outbox_pending().unwrap();
        assert_eq!(left.len(), 1, "the refused row is kept");
        assert_eq!(left[0].peer, p.device_id().as_str());

        time_passes(&relay, 2 * MINUTE_MS);
        a.outbox.backoff.clear();
        assert_eq!(a.flush(&mut c).await.unwrap(), 0);
        assert_eq!(a.store.outbox_pending().unwrap().len(), 0, "dropped");
        advance_clock(-12 * MINUTE_MS);
    }

    /// The clock-off line says how far the clocks are apart only for a
    /// figure that fits the refusal; whatever the relay claims as its
    /// time, nothing else is said and nothing overflows.
    #[test]
    fn the_clock_gap_is_said_only_within_bounds() {
        const MIN: i64 = 60_000;
        let now = 1_800_000_000_000_i64;
        assert_eq!(
            clock_gap(now, now - 20 * MIN).as_deref(),
            Some(" (It is about 20 min ahead of the relay's clock.)")
        );
        assert_eq!(
            clock_gap(now, now + 20 * MIN).as_deref(),
            Some(" (It is about 20 min behind the relay's clock.)")
        );
        assert!(clock_gap(now, now - 24 * 60 * MIN).is_some());
        for relay in [
            now,
            now - 5 * MIN,
            now + 13 * MIN,
            now - (24 * 60 + 1) * MIN,
            0,
            -1,
            i64::MIN,
            i64::MAX,
        ] {
            assert_eq!(clock_gap(now, relay), None, "{relay}");
        }
    }

    #[test]
    fn a_cause_has_its_own_words() {
        use crate::model::reason::{UNDELIVERED, explain, explain_for};
        let with = |c: &str| {
            let mut m = Map::new();
            m.insert("cause".into(), json!(c));
            explain_for(UNDELIVERED, &m).unwrap()
        };
        assert!(with("waited").starts_with("This couldn't be sent in time"));
        assert!(with("refused").starts_with("The other computer kept refusing"));
        assert_ne!(with("other"), explain(UNDELIVERED).unwrap());
        assert_eq!(explain_for(UNDELIVERED, &Map::new()), explain(UNDELIVERED));
    }

    #[test]
    fn a_payload_with_a_model_key_is_not_kept() {
        let body = |v: Value| v.as_object().unwrap().clone();
        assert!(keeps_payload("a2a.request", &body(json!({"rpc": {}}))));
        assert!(keeps_payload(
            "a2a.request",
            &body(json!({"task": {"mode": 1}}))
        ));
        assert!(!keeps_payload(
            "a2a.request",
            &body(json!({"task": {"credential": {"key": "k"}}}))
        ));
        // Wherever a key sits in the body.
        for b in [
            json!({"credential": {"api_key": "k"}}),
            json!({"rpc": {"params": {"metadata": {"api_key": "k"}}}}),
            json!({"rpc": {"params": [{"credential": {"x": 1}}]}}),
        ] {
            assert!(!keeps_payload("a2a.request", &body(b.clone())), "{b}");
            let to = Peer::new();
            let to_key = to.id.enc_keys.current_statement();
            assert!(!note("a2a.request", &body(b), None, to_key).contains("payload"));
        }
        assert!(!keeps_payload("credential.provide", &body(json!({}))));
        assert!(!keeps_payload("pair.verify.reveal", &body(json!({}))));
        assert!(keeps_payload("identity.update", &body(json!({}))));
        let to = Peer::new();
        let to_key = to.id.enc_keys.current_statement();
        let n = note(
            "credential.provide",
            &body(json!({"credential": {"key": "k"}})),
            None,
            to_key,
        );
        assert!(!n.contains("\"k\""), "{n}");
        assert_eq!(Note::parse(&n).unwrap().kind, "credential.provide");
    }
}
