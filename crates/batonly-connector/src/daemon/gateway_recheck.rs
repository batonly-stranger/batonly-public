//! A gateway that does not answer is asked again while it is down (C87, #1772, Steerer's design).
//!
//! The status board learns the runtime's readiness only at start and at each task start, so with no card the board
//! would never see a gateway come back, and the app's line "OpenClaw isn't answering" would stay. While the board says
//! the gateway does not answer (and only then) the ticker asks readiness again: the read-only look the adapter makes at
//! each card (its agent-card read and its own checks). One look at a time, about every 10 s at first and every 30 s
//! once the outage has lasted (a bounded backoff, so a long outage does not hammer the gateway). Nothing here starts,
//! stops or restarts a gateway.

use std::path::Path;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use batonly_core::types::Timestamp;

/// The longest one look may take: a look that hangs ends here, so the next may start.
pub(crate) const LOOK_LIMIT: Duration = Duration::from_secs(60);

/// How long after the outage was first seen, and after each look, the next look waits: for the first
/// [`QUICK_LOOKS`] looks.
pub(crate) const FIRST_EVERY: Duration = Duration::from_secs(10);
/// The wait after that.
pub(crate) const LATER_EVERY: Duration = Duration::from_secs(30);
/// How many looks keep the short wait.
pub(crate) const QUICK_LOOKS: u32 = 2;

/// The wait before look number `looks` (0 for the first one of an outage).
pub(crate) fn wait_after(looks: u32) -> Duration {
    if looks < QUICK_LOOKS {
        FIRST_EVERY
    } else {
        LATER_EVERY
    }
}

/// The meta record in the wire store (read-only for the app and the terminal) that says the gateway does not answer:
/// `{"since": ms, "at": ms, "copies": bool}`. Written by the ticker while the board says so (`at` kept fresh), removed
/// when the gateway answers; a connector that stopped or died leaves it to go stale, and a stale one says nothing.
pub(crate) const GATEWAY_DOWN: &str = "daemon/gateway_down";

/// A line is shown only after the gateway has not answered this long (the app's setup check waits as long,
/// [`super::doctor::APP_GATEWAY_WAIT`]), so a normal start of OpenClaw does not flash it.
pub const SHOWN_AFTER: Duration = super::doctor::APP_GATEWAY_WAIT;

/// The line for a gateway that does not answer, with the friends' copies on (Dee, 17 Dec): the check's own line for the
/// cause with its retry (C99). The app words it from `checkWords.ts`; a test holds the two the same.
pub const LINE_WITH_COPIES: &str = "OpenClaw isn't answering, so the cards your friends pass wait until it does. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again. Batonly tries again by itself every 2 minutes.";

/// The same without copies: a card's start fails then, so nothing is said of waiting or of trying again (Dee, 17 Dec;
/// `gatewayLine.ts` has it too).
pub const LINE_NO_COPIES: &str = "OpenClaw isn't answering. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again.";

/// The line for `copies` on or off: what `batonly connector service status` prints (no button in a terminal).
#[must_use]
pub fn gateway_line(copies: bool) -> &'static str {
    if copies {
        LINE_WITH_COPIES
    } else {
        LINE_NO_COPIES
    }
}

/// How often the record's `at` is renewed while the gateway stays down.
const RENEW_EVERY: Duration = Duration::from_secs(20);

/// A record older than the slowest look ([`LATER_EVERY`]) and this margin says nothing: the connector that wrote it is
/// gone or stuck.
const STALE_MARGIN: Duration = Duration::from_secs(60);

/// What the ticker does with the record this tick.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Note {
    Write,
    Delete,
    Nothing,
}

/// The record's content for a gateway down since `since`.
pub(crate) fn record(since: Timestamp, copies: bool, now: Timestamp) -> String {
    serde_json::json!({"since": since.unix_millis(), "at": now.unix_millis(), "copies": copies})
        .to_string()
}

/// Whether `record` (if any) says, at `now_ms`, that the gateway has not answered for [`SHOWN_AFTER`], and is fresh:
/// `Some(copies)` then. Anything else (no record, a damaged one, a stale one, too short a gap) is `None`.
pub(crate) fn down_in(record: Option<&str>, now_ms: i64) -> Option<bool> {
    let v = serde_json::from_str::<serde_json::Value>(record?).ok()?;
    let since = v.get("since")?.as_i64()?;
    let at = v.get("at")?.as_i64()?;
    let ms = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
    let fresh = (0..=ms(LATER_EVERY + STALE_MARGIN)).contains(&(now_ms - at));
    let long = now_ms - since >= ms(SHOWN_AFTER);
    (fresh && long).then(|| {
        v.get("copies")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    })
}

/// Whether the connector on `data_dir` says OpenClaw's gateway has not answered for [`SHOWN_AFTER`] ([`GATEWAY_DOWN`],
/// fresh): `Some(copies)`, copies for friends on or not. Reads the wire store read-only; one that can't be read is `None`.
#[must_use]
pub fn gateway_not_answering(data_dir: &Path) -> Option<bool> {
    let path = super::connector_dir(data_dir).join("wire.sqlite");
    let record = crate::sqlite_open::read_only(&path, &crate::sqlite_open::DEFAULT, |conn| {
        conn.query_row(
            "SELECT value FROM meta WHERE key = ?1",
            [GATEWAY_DOWN],
            |r| r.get::<_, String>(0),
        )
    })
    .ok();
    down_in(record.as_deref(), Timestamp::now().unix_millis())
}

#[derive(Default)]
struct Outage {
    /// Looks made in this outage.
    looks: u32,
    /// When the outage was first seen, or the last look began.
    since: Option<Instant>,
}

/// The ticker's schedule of those looks.
#[derive(Default)]
pub(crate) struct Recheck {
    inflight: AtomicBool,
    outage: Mutex<Outage>,
    /// When the record was last written, while it stands.
    noted: Mutex<Option<Instant>>,
    /// The first tick has cleared what an earlier connector may have left (a record that went stale when it died).
    cleared: AtomicBool,
}

impl Recheck {
    /// Called by each tick with whether the board says the gateway does not answer, and the time. `true`: start a look
    /// now (it is marked in flight until [`Self::finished`]). Anything but "down" ends the outage: no look, and the
    /// backoff starts again at the next one.
    pub(crate) fn due(&self, down: bool, now: Instant) -> bool {
        let mut o = self.outage.lock().unwrap_or_else(PoisonError::into_inner);
        if !down {
            *o = Outage::default();
            return false;
        }
        let Some(since) = o.since else {
            // Seen for the first time: the first look comes one wait later.
            o.since = Some(now);
            return false;
        };
        if now.saturating_duration_since(since) < wait_after(o.looks) {
            return false;
        }
        if self.inflight.swap(true, Ordering::SeqCst) {
            return false;
        }
        o.looks += 1;
        o.since = Some(now);
        true
    }

    /// What to do with the [`GATEWAY_DOWN`] record this tick: written when the outage is seen and renewed while it
    /// lasts, removed once the board no longer says it.
    pub(crate) fn note(&self, down: bool, now: Instant) -> Note {
        let mut n = self.noted.lock().unwrap_or_else(PoisonError::into_inner);
        match (down, *n) {
            (true, None) => {
                *n = Some(now);
                Note::Write
            }
            (true, Some(at)) if now.saturating_duration_since(at) >= RENEW_EVERY => {
                *n = Some(now);
                Note::Write
            }
            (false, Some(_)) => {
                *n = None;
                Note::Delete
            }
            // The first tick of this connector with the gateway answering: a record an earlier one left goes now.
            (false, None) if !self.cleared.swap(true, Ordering::SeqCst) => Note::Delete,
            _ => Note::Nothing,
        }
    }

    /// The look that [`Self::due`] started has ended.
    pub(crate) fn finished(&self) {
        self.inflight.store(false, Ordering::SeqCst);
    }

    /// A guard that ends the look when dropped: also when the look panicked or was cut short.
    pub(crate) fn guard(&self) -> impl Drop + '_ {
        struct End<'a>(&'a Recheck);
        impl Drop for End<'_> {
            fn drop(&mut self) {
                self.0.finished();
            }
        }
        End(self)
    }
}

#[cfg(test)]
#[path = "gateway_recheck_tests.rs"]
mod tests;
