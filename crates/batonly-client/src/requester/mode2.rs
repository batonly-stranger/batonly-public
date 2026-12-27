//! A's side of Mode 2 (#17, #18; usage.md § Mode 2 credential): per-task
//! capped keys from a [`CredentialProvider`], the ledger that tracks them,
//! renewals on `credential.request`, deletion on `credential.release` or
//! when the task ends, and the sweeper.
//!
//! **Ledger.** One `meta` row per key, `requester/ledger/<credential_id>`,
//! written **before** the key is minted (state `minting`), updated with the
//! provider's handle once it is (`live`), then `released` when B is done
//! with it and `deleted` once the provider confirmed. The key itself is
//! never stored on A; it goes to B in the sealed envelope only.
//!
//! **Deleting.** A finished key is first disabled, so it can't spend, and
//! deleted once the provider has booked its spend, which is noted in its
//! row: when the provider's figure for the task reaches B's final usage
//! record, or [`USAGE_SETTLE_MS`] after it was disabled ([`USAGE_SETTLE_MAX_MS`]
//! while a provider-reported final record isn't reached, #308). The
//! provider books usage late, and a deleted key's figure is gone (#159).
//!
//! **Renewals settle first.** A renewal's limit is the spend cap minus
//! what the task has spent, and the provider books a key's spend late. So
//! no renewal is sized while that figure may still move
//! ([`Requester::renewal_settle`]): for a key B reports `missing`, the
//! task's live keys are switched off first, and the new key is minted only
//! once the provider's figure for them has stood unchanged
//! ([`RENEWAL_SETTLE_STABLE_MS`]) at least [`RENEWAL_SETTLE_AFTER_DISABLE_MS`]
//! after the last was switched off; if it is still rising after
//! [`RENEWAL_SETTLE_MAX_MS`], no key is minted. While a request waits, the
//! task's disabled keys are kept, so their figure is still read; a key
//! deleted before its figure settled (or never disabled) counts at its
//! full limit. The same bar holds before a first key or a resubmission is
//! sized from earlier keys' spend. An `expiring` key is not
//! switched off (B's running calls use it until the new one arrives), so
//! it is only watched: the new key is sized from a figure that stood, or,
//! after the longest wait, from the figure plus a margin.
//!
//! **Renewals count the whole tree.** A resubmitted attempt's renewal is
//! sized from the task's cap less what every attempt of the task counts
//! for, not only its own chain ([`Requester::tree_budget_pico`], #742).
//!
//! **Limits add up to the cap.** A call running on a key is booked only
//! when it ends, also after the key was switched off, so a key that is not
//! deleted counts at its limit, not at its figure, when the next key is
//! sized ([`Requester::headroom_pico`]); a `missing` renewal of a task A
//! has seen no sign of use from is the one exception, once per chain
//! ([`Requester::missing_unused`]). An `expiring` key's limit is lowered
//! to its figure plus a slice before the new key is minted
//! ([`Requester::lower_replaced`]); the new key then waits, for at most
//! [`RENEWAL_SETTLE_MAX_MS`], until that figure has stood again. The old
//! key is switched off [`SUPERSEDED_OVERLAP_MS`] after the relay took the
//! new one. A renewal is answered only while the task's wall clock runs
//! by A's clock, and lives no longer than it ([`wall_clock_end_ms`]; for
//! an attempt B started by itself, the chain's,
//! [`Requester::chain_wall_clock_end_ms`]). A `missing` request that
//! finds nothing left of the cap ends the task
//! ([`Requester::end_without_key`]). When A lowers its ceiling under a
//! running task, the task's key is lowered in place the same way
//! ([`Requester::lower_for_ceiling`]).
//!
//! **Names.** `batonly-<device tag>-<credential_id>`: [`KEY_PREFIX`], this
//! device's tag, and the ledger ID (a `UUIDv7`, so its age is in the name).
//! A crash between minting and recording the handle leaves a ledger row
//! with the name, and the sweeper finds the key by it.
//!
//! **Sweeper**, on the first [`Requester::service_credentials`] of a
//! process and then every [`SWEEP_EVERY_MS`]: lists this device's keys
//! (disabled and expired included, every page) and deletes, as above, each
//! whose ledger row is released, whose task has ended, or which is past its
//! deadline; and keys with this device's prefix but no ledger row that are
//! older than [`ORPHAN_AGE_MS`]. Keys without the prefix are never touched.

use std::collections::HashMap;
use std::sync::Arc;

use batonly_core::a2a::Credential;
use batonly_core::grant::Caps;
use batonly_core::types::{DeviceId, Mode, Timestamp, Usd};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::foreign::KeyState;
use super::keypass::{
    KEY_CALL_LIMIT, KEY_DISABLE_LIMIT, KEY_PASS_BUDGET, KEY_RETRY_AFTER, Pass, Tried,
};
use super::{Out, Requester, RequesterError, Result, SendTask, invalid, new_uuid, now, now_ms};
use crate::credentials::{CredentialProvider, KEY_PREFIX, MintRequest};
use crate::model::{Speaker, TaskView, TimelineEntry};

pub(super) const LEDGER: &str = "requester/ledger/";
/// After a key couldn't be asked about ([`Requester::verify_unknown_keys`]):
/// how long before the rest are tried again, at first, and at most.
const VERIFY_FIRST_WAIT_MS: u64 = 30_000;
const VERIFY_MAX_WAIT_MS: u64 = 10 * 60 * 1000;
/// How long a request for more budget may be held (its task's spend can't
/// be read) before A is told ([`Requester::spend_holds`]).
pub const SPEND_HOLD_WARN_MS: u64 = 10 * 60 * 1000;
pub(super) const CREDREQ: &str = "requester/credreq/";
/// `requester/cancel_asked/<local id>`: A asked to cancel the task (audit
/// M2-04). A cancel marks every attempt of the task that exists then. The
/// keys of a marked attempt are finished from then on, whatever B answers,
/// and no attempt B starts from a marked one gets a key. A mark stays while
/// a key of its attempt may still spend, and a day after the attempt's wall
/// clock ended.
pub(super) const CANCEL_ASKED: &str = "requester/cancel_asked/";

/// `waiting_on` of a Mode 2 task whose key request is held because its
/// pair is flagged unverified: "held: re-verify <name>".
pub const WAITING_REVERIFY: &str = "reverify";
const LAST_SWEEP: &str = "requester/last_sweep";
/// Where the last sweep that was cut short stopped (a key name): the next
/// one starts after it, so a key that keeps stopping it doesn't keep the
/// sweep from the others.
const SWEEP_CURSOR: &str = "requester/sweep_cursor";
/// Where the round of sweeps cut short began (the cursor then, empty for
/// the first key): once they went round back to it, the sweep is done.
const SWEEP_ROUND: &str = "requester/sweep_round";

/// How often the sweeper runs while A's side is up.
pub const SWEEP_EVERY_MS: u64 = 10 * 60 * 1000;
/// A key with this device's prefix and no ledger row is deleted once it is
/// this old (its mint never reached the ledger).
pub const ORPHAN_AGE_MS: u64 = 60 * 60 * 1000;
/// How [`Requester::first_key`] answered.
enum FirstKey {
    Sent,
    /// Not now (the provider failed, or the old attempt's spend isn't
    /// known yet): asked again on the next pass.
    Later(String),
    Refused(String),
}

/// The delivery allowance in a key's lifetime: `min(request ttl, 24 h)`
/// (O13).
pub const DELIVERY_ALLOWANCE_S: u64 = 24 * 3600;
/// Lifetime used when the task has no wall-clock cap (MVP compromise).
pub const DEFAULT_WALL_CLOCK_S: u64 = 24 * 3600;
/// An `expiring` renewal is answered only this close to the key's deadline
/// (B asks 10 minutes before).
pub const RENEW_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Most renewals per task (keys after the first).
pub const MAX_RENEWALS: usize = 5;
/// Most `missing` renewals per resubmission chain sized as if B had not
/// used the task's keys ([`Requester::missing_unused`]): an honest
/// connector asks for one only for a task still queued, after a restart.
pub const MAX_UNUSED_MISSING: usize = 1;
/// How long a key replaced by an `expiring` renewal stays live after the
/// relay took the `credential.provide` that carries the new one: B's
/// calls switch to the new key as it arrives, and a call already running
/// on the old one goes on after it is switched off.
pub const SUPERSEDED_OVERLAP_MS: u64 = 2 * 60 * 1000;
/// The share of what a task's cap has left that the key replaced by an
/// `expiring` renewal keeps, as its limit is lowered, for the calls B
/// starts on it before it switches: one part in this many.
const EXPIRING_SLICE_PARTS: u128 = 10;
/// What A's timeline says of a task it canceled because B reported its
/// model key lost and no other could be sent
/// ([`Requester::end_without_key`]).
pub const NO_KEY_LEFT: &str = "The other device reported this task's model key lost, and no new one could be sent: what is left of the task's spend cap is held by the keys sent before, which may still be charged. The task was canceled. Send it again to run it.";
/// What A's timeline says of a task it canceled because B reported its
/// model key lost and the task record of the attempt it follows is gone.
pub const NO_KEY_PARENT_GONE: &str = "The other device reported this task's model key lost, and no new one could be sent: the task record of the attempt it follows is missing. The task was canceled. Send it again to run it.";
/// A renewed key lives for what is left of its task's wall clock plus
/// this: B takes no key that expires within 10 minutes, and the calls
/// running when its wall clock ends still finish and are costed.
pub const WALL_CLOCK_KEY_GRACE_S: u64 = 15 * 60;
/// A minted key whose task never made it into the store (a crash between
/// minting and sending) is deleted after this long.
pub const UNSENT_AGE_MS: u64 = 5 * 60 * 1000;
/// Longest a finished key is kept, disabled, for the provider to book its
/// spend before it is deleted (#159). OpenRouter books a request's usage
/// on the key some seconds after it ends (usage.md: about 15 s), and a
/// deleted key's figure is gone. A key is deleted sooner once the
/// provider's figure for the task reaches B's final usage record (of a
/// task that ended), but never before its figure has settled
/// ([`Requester::figure_settled`]).
pub const USAGE_SETTLE_MS: u64 = 60 * 1000;
/// Shortest a finished key is kept disabled, whatever B reported: the
/// provider's booking lag (usage.md: about 15 s; 5–7 s measured for one
/// request, #159). A key that reached B is kept longer still, until its
/// figure has settled ([`RENEWAL_SETTLE_AFTER_DISABLE_MS`],
/// [`RENEWAL_SETTLE_STABLE_MS`]).
pub const USAGE_SETTLE_MIN_MS: u64 = 15 * 1000;
/// Longest a finished key is kept, disabled, while the provider's figure
/// for its task is below B's final usage record and that record is
/// provider-reported (#308): what OpenRouter bills is exactly the sum of
/// the `usage.cost` B's proxy saw, so the figure gets there once booked,
/// and OpenRouter has been seen to book later than [`USAGE_SETTLE_MS`]
/// (BYOK spend counted, see [`crate::credentials::OpenRouterProvider`]). A
/// key replaced by a renewal while its task runs is kept as long, for the
/// task's final record, and so is a key whose figure is still rising. A
/// key whose spend is never booked in full is deleted after this long with
/// what was booked; one whose figure never settled counts at its full
/// limit ([`Requester::final_figure`]).
pub const USAGE_SETTLE_MAX_MS: u64 = 5 * 60 * 1000;
/// How far, in picodollars, the booked figure for a task may be below B's
/// final record and still count as reaching it: at least one picodollar
/// per call B's proxy rounded up ([`Requester::booked`]), and $0.000000001.
const BOOKED_SLACK_PICO: u128 = 1_000;
/// How often an idle sync looks at keys waiting to be deleted.
pub const SETTLE_POLL_MS: u64 = 5 * 1000;

/// A renewal waits at least this long after the task's keys were switched
/// off (a `missing` renewal) before their figure counts as settled: twice
/// the provider's booking lag (usage.md: about 15 s), so what a key spent
/// before it was disabled has been booked. Also the stretch of spending
/// the margin of an `expiring` renewal covers ([`RENEWAL_SETTLE_MAX_MS`]).
pub const RENEWAL_SETTLE_AFTER_DISABLE_MS: u64 = 30 * 1000;
/// The provider's figure for the task's keys counts as settled once two
/// reads at least this far apart show no rise: longer than the booking
/// lag, so one request's spend can't hide between them.
pub const RENEWAL_SETTLE_STABLE_MS: u64 = 20 * 1000;
/// Longest a renewal waits for the figure to settle while A's side keeps
/// looking. Past it, a `missing` renewal is refused. The disable blocks
/// new calls on the task's keys, but a call already running goes on, and
/// OpenRouter books a call only when it ends: a figure still rising this
/// long after the disable means calls are still running on a key B called
/// missing (an honest B that lost its key has none: it asks only for a
/// task still queued), and nothing bounds what they will book, so no
/// margin makes a new key safe. A figure that stands does not mean no call
/// is running either: one long call already running when the key was
/// switched off is booked only when it ends, after the wait (usage.md
/// § Renewal bound, "Not covered by the wait"). An `expiring` renewal is
/// minted all the same, with as much again counted as spent as the figure rose in
/// [`RENEWAL_SETTLE_AFTER_DISABLE_MS`] at the rate seen during the wait:
/// its old key is live and in use by a running task, so its figure moves
/// for as long as the task works, and refusing would end every long task
/// at its key's expiry. Also the longest an `expiring` renewal then waits
/// for its old key's figure to stand after that key's limit was lowered
/// ([`Requester::lower_replaced`]): a working task would otherwise use up
/// the slice it was left before the new key came.
pub const RENEWAL_SETTLE_MAX_MS: u64 = 3 * 60 * 1000;
/// One row per renewal waiting for its figure to settle:
/// `requester/renewal_settle/<local task id>`. Kept in the store, so a
/// one-shot run (`batonly task sync`) carries the wait on from the run
/// before it.
const RENEWAL_SETTLE: &str = "requester/renewal_settle/";

/// How long a renewal waits for the spend of the task's earlier keys to
/// settle ([`RENEWAL_SETTLE_AFTER_DISABLE_MS`], [`RENEWAL_SETTLE_STABLE_MS`],
/// [`RENEWAL_SETTLE_MAX_MS`]); shorter in tests.
#[derive(Debug, Clone, Copy)]
pub(super) struct RenewalSettle {
    /// Milliseconds a key must have been off.
    after_disable: u64,
    /// Milliseconds the figure must have stood.
    stable: u64,
    /// Milliseconds of waiting, at most.
    longest: u64,
}

impl Default for RenewalSettle {
    fn default() -> Self {
        Self {
            after_disable: RENEWAL_SETTLE_AFTER_DISABLE_MS,
            stable: RENEWAL_SETTLE_STABLE_MS,
            longest: RENEWAL_SETTLE_MAX_MS,
        }
    }
}

/// A renewal's wait for its figure to settle, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SettleRow {
    /// The key B asked about and why: another request starts another wait.
    asked: Option<String>,
    reason: String,
    /// When the wait began (ms).
    since_ms: u64,
    /// The provider's figure for the task's keys when it began, and the
    /// highest read since, in picodollars (as text: wider than a JSON
    /// number).
    first_pico: String,
    figure_pico: String,
    /// When the highest figure was first read (ms): it has not risen
    /// since.
    figure_ms: u64,
    /// The last read (ms).
    read_ms: u64,
    /// When this request's own lowering of the old key's limit (an
    /// `expiring` renewal, [`Requester::lower_replaced`]) was confirmed
    /// (ms). A lowering of the key's limit by anything else (an earlier
    /// request's, a lowered ceiling's) is not this request's: the key is
    /// lowered again for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lowered_ms: Option<u64>,
}

/// What the key an `expiring` renewal replaces may still add, once its
/// limit is lowered ([`Requester::lower_replaced`]).
enum Lowered {
    /// This much more than its figure and the margin, picodollars.
    Kept(u128),
    /// Its limit was lowered, and its figure has not stood since: calls
    /// admitted under the old limit may still be booking. Asked again on
    /// a later pass, for at most [`RENEWAL_SETTLE_MAX_MS`] from the
    /// lowering.
    Wait,
}

/// What a lowered ceiling does to one live key of a running task
/// ([`Requester::ceiling_fate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CeilingFate {
    /// Its limit (`limit`, picodollars) fits as it is. `room`: whether it
    /// can still spend.
    Keep { limit: u128, room: bool },
    /// Its limit is lowered in place, to this many picodollars. `room`:
    /// whether that leaves it anything to spend (none when it has already
    /// spent as much: its task then stops at its next call).
    Lower { to: u128, room: bool },
    /// It can't be brought within the ceiling by a lower limit: it is
    /// switched off.
    Off,
}

/// How lowering one key for a ceiling went
/// ([`Requester::lower_one_for_ceiling`]).
enum CeilingLowering {
    /// Lowered to this limit; `None`: it had no more than it may keep.
    Done(Option<Usd>),
    /// The provider gave no answer, or answered with a failure that may
    /// pass (for less than the settle time): tried again on the next
    /// pass. Why, for the log.
    Later(String),
    /// It can't be lowered: switched off instead, and why.
    Off(Option<String>),
}

/// Whether a renewal may be sized now ([`Requester::renewal_settle`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settled {
    /// The figure stood: the key is sized from it.
    Yes,
    /// Still moving at the end of the wait, for a key that stays live
    /// (`expiring`): sized with this much more counted as spent,
    /// picodollars.
    Margin(u128),
    /// Not yet.
    Wait,
    /// Still moving at the end of the wait, though the task's keys were
    /// switched off (`missing`): no key.
    No,
}

/// How long key housekeeping may take ([`KEY_PASS_BUDGET`],
/// [`KEY_CALL_LIMIT`], [`KEY_DISABLE_LIMIT`], [`KEY_RETRY_AFTER`]);
/// shorter in tests.
#[derive(Debug, Clone, Copy)]
pub(super) struct KeyLimits {
    pass: std::time::Duration,
    call: std::time::Duration,
    disable: std::time::Duration,
    retry_after: std::time::Duration,
    backoff: std::time::Duration,
}

impl Default for KeyLimits {
    fn default() -> Self {
        Self {
            pass: KEY_PASS_BUDGET,
            call: KEY_CALL_LIMIT,
            disable: KEY_DISABLE_LIMIT,
            retry_after: KEY_RETRY_AFTER,
            backoff: DISABLE_BACKOFF,
        }
    }
}

/// A key whose disable got no answer is tried again after this long, then
/// twice and three times as long (no longer): a hung OpenRouter doesn't
/// make every pass wait out the disable again. Not for `settle_keys`'
/// own task, and never for another key.
pub const DISABLE_BACKOFF: std::time::Duration = std::time::Duration::from_secs(10);

/// A key whose disable got no answer: when it is tried again.
#[derive(Debug, Clone, Copy)]
pub(super) struct Backoff {
    /// When.
    at: tokio::time::Instant,
    /// The wait that led to `at`.
    wait: std::time::Duration,
    /// The provider couldn't even be connected to: once a call gets an
    /// answer, the key is tried again at once.
    unreachable: bool,
}

/// One minted key's ledger row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    /// A's ledger ID (the credential's `credential_id`).
    pub credential_id: String,
    /// The key's name at the provider.
    pub name: String,
    /// The provider's handle, once minted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    /// The task's local ID.
    pub local_id: String,
    /// B.
    pub peer: String,
    /// The key's `expires_at` (ms): past it the key is dead anyway.
    pub deadline_ms: u64,
    /// `minting`, `live`, `released`, `deleted`.
    pub state: String,
    /// When the row was written.
    pub created_ms: u64,
    /// When an `expiring` renewal replaced this key. It stays live (B's
    /// calls on it in the meantime must not fail, and one still running
    /// must be costed) until B releases it `replaced`, which B does once
    /// no call uses it, or the task ends, or [`SUPERSEDED_OVERLAP_MS`]
    /// after the relay took the new key, or its own deadline passes:
    /// within [`RENEW_WINDOW_MS`] of the renewal, as A renews no sooner
    /// (#195). Its limit was lowered before the new key was minted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_ms: Option<u64>,
    /// The provider's last reported spend on this key, USD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_usd: Option<String>,
    /// The largest spend the provider itself reported for this key, USD:
    /// only ever a read ([`note_usage`]), never what A counts a key at
    /// without one (its full limit, [`count_in_full`]), which
    /// [`Self::usage_usd`] may hold. The task view's `provider_figure`
    /// adds it up over the task's keys, once final ([`final_figure_of`]). `None`:
    /// never read, or read before rows noted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_usd: Option<String>,
    /// When the provider's figure for this key was last read (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_read_ms: Option<u64>,
    /// When the noted figure last rose, or was first noted (ms). With
    /// [`Self::usage_read_ms`] and [`Self::disabled_ms`], whether the
    /// figure had settled when it was last read
    /// ([`Requester::figure_settled`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_rose_ms: Option<u64>,
    /// When the key's figure was read again after nobody read it for
    /// longer than the longest wait (A's app was closed, the computer
    /// asleep), or read for the first time that late (ms): what was booked
    /// meanwhile shows only then, so the figure gets one more window to
    /// stand from there before the key is counted at its full limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_gap_ms: Option<u64>,
    /// Minted to answer a `credential.request`, and its
    /// `credential.provide` not queued yet (the provide and the ledger
    /// rows it changes are stored in one transaction). Seen on a later
    /// pass, A stopped in between: the key never reached B, so it is
    /// marked [`Self::unsent`] and deleted (#142).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending: bool,
    /// A pending key found after a restart: it never reached B. Released
    /// (so deleted), and never counted as one of the task's keys, before
    /// or after it is deleted (#142).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsent: bool,
    /// When A disabled the key (ms), its task done with it: it can no
    /// longer spend, and is deleted once the provider has booked what it
    /// spent ([`USAGE_SETTLE_MS`], #159).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_ms: Option<u64>,
    /// When disabling the key first failed (ms): past the settle time it is
    /// deleted without being disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_failed_ms: Option<u64>,
    /// The [`CredentialProvider::fingerprint`] of the provider that minted
    /// the key: which management key. `None`: minted before rows noted
    /// it, or the row was rewritten by an older build, which drops the
    /// fields it doesn't know. Missing only ever means "not known" (the
    /// key is then asked about), never "another account's". After A
    /// changes the management key, a key that isn't the current one's is
    /// only touched if the current one can see it ([`super::foreign`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minted_by: Option<String>,
    /// The key's spend limit, USD. What it counts as having spent while
    /// its spend can't be read (it is in an account the current
    /// management key can't see). Without it, the task's own spend cap
    /// stands in: no key of the task had a higher limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_usd: Option<String>,
    /// Released by A because it could not be brought within A's own
    /// ceiling ([`super::KeyCeiling`]) by lowering its limit (its life
    /// was above it, nothing would have been left it, or the provider did
    /// not take the lower limit), not because B or its task was done with
    /// it: B may still ask for a `missing` renewal of it, which is sized
    /// from the task's lowered cap.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub over_ceiling: bool,
    /// The envelope of the `credential.provide` that carries this key to
    /// B, for a key that answers a request. While that envelope is still
    /// in the outbox the relay has not confirmed it, and the key is held
    /// back if the pair is flagged meanwhile
    /// ([`Requester::withhold_queued_keys`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provide_env: Option<String>,
    /// When this key was held back (ms): its envelope was taken out of the
    /// outbox before the relay confirmed it, because the pair was flagged.
    /// The envelope may have reached B all the same, so the key is not
    /// taken as unsent: it is released (disabled, its spend read and
    /// counted, then deleted) like any key that may have spent, and it
    /// counts as a renewal like any key past an attempt's first. It is not
    /// a key B is known to have: it is never the task's newest key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld_ms: Option<u64>,
    /// When the key that replaced this one was held back (ms): B is not
    /// known to have a later key, and may ask for this one again
    /// (`missing`), as long as no later key was sent for the task. Also
    /// set when A released this key to answer B's `missing` request for
    /// it: the request stands, over the passes its renewal waits for the
    /// key's spend to settle, and B may repeat it, until a later key is
    /// sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reask_ms: Option<u64>,
    /// When A first saw this key's `credential.provide` gone from its
    /// outbox, taken by the relay (ms). The key it replaced for an
    /// `expiring` renewal is switched off [`SUPERSEDED_OVERLAP_MS`] after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provide_taken_ms: Option<u64>,
    /// When this key was sent for a `missing` renewal sized as if B had
    /// not used the task's earlier keys ([`Requester::missing_unused`])
    /// (ms): at most [`MAX_UNUSED_MISSING`] per resubmission chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unused_missing_ms: Option<u64>,
    /// When A last lowered this key's limit (ms): for an `expiring`
    /// renewal ([`Requester::lower_replaced`]), or in place for a lowered
    /// ceiling ([`Requester::lower_for_ceiling`]). Calls admitted under
    /// the limit before that are booked only when they end, so a key
    /// that replaces this one is sized only once this key's figure has
    /// stood since, or [`RENEWAL_SETTLE_MAX_MS`] later; and no `missing`
    /// renewal of the task is taken at B's word from then on
    /// ([`Requester::missing_unused`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowered_ms: Option<u64>,
    /// Set (when it was minted, ms) on the first key of an attempt B's
    /// connector started by itself, minted to answer its request
    /// ([`Requester::first_key`]), not sent with a send of A's own: the
    /// attempt's wall clock is then bound by the attempt it resubmitted
    /// ([`Requester::chain_wall_clock_end_ms`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_attempt_ms: Option<u64>,
    /// A lowered ceiling leaves this live key less than its limit: the
    /// limit it was to be lowered to when the ceiling was set, USD. Key
    /// housekeeping lowers it at the provider, to what it may keep by the
    /// rows as they are then ([`Requester::lower_for_ceiling`]). Until
    /// that is done the key counts at the limit it has. Cleared once
    /// lowered, or once the key was switched off instead because it could
    /// not be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceiling_limit_usd: Option<String>,
    /// When lowering this key's limit for a lowered ceiling first failed
    /// with an answer that may pass (ms): an HTTP 408, 429 or 5xx, or an
    /// answer cut off. Tried again on each pass; once that has gone on for
    /// the settle time ([`USAGE_SETTLE_MS`]) the key is switched off
    /// instead ([`Requester::lower_for_ceiling`]). Cleared once lowered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower_failed_ms: Option<u64>,
    /// Fields a newer build wrote that this one doesn't know: kept, so
    /// rewriting the row here doesn't drop them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The smallest key `limit` A mints: one micro-dollar (a smaller one would
/// reach the provider as 0, #142).
pub(super) const MIN_LIMIT_PICO: u128 = Usd::MIN_KEY_LIMIT_PICO;

/// The `reason` of B's `credential.request`, for a log line: the reason
/// itself when it is one the protocol names (`missing`, `expiring`),
/// otherwise only how long it is. What B wrote there is never printed.
pub(super) fn shown_request_reason(reason: &str) -> String {
    match reason {
        "missing" | "expiring" => reason.to_owned(),
        other => format!("a reason of {} bytes", other.len()),
    }
}

/// Whether `limit` is enough to mint a key for.
pub(super) fn mintable(limit: &Usd) -> bool {
    limit.picodollars() >= MIN_LIMIT_PICO
}

/// What a task's keys have spent ([`Requester::spent_by`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Spent {
    /// The figure, if there is one.
    pub usd: Option<Usd>,
    /// One of the keys could be neither read nor placed: whether the
    /// current management key can see it isn't known yet (the question
    /// failed, or wasn't asked). The figure may be short. Nothing is to be
    /// decided on it: ask again later.
    pub unknown: bool,
}

/// What [`Requester::service_credentials`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialReport {
    /// Keys minted for renewals and sent.
    pub renewed: usize,
    /// Keys deleted.
    pub deleted: usize,
    /// Key requests that wait for the spend of their task's earlier keys
    /// to settle at the provider: answered on a later pass.
    pub settling: usize,
    /// Whether the sweeper ran.
    pub swept: bool,
    /// Failures (kept for the next pass).
    pub errors: Vec<String>,
    /// Tasks (local ID) whose `provider_figure` changed in the pass: their
    /// stored views were written again ([`Requester::note_provider_figures`]).
    pub figures: Vec<String>,
}

/// A key's life: the delivery allowance plus the task's wall-clock cap,
/// at most A's own ceiling ([`super::KeyCeiling`]); a longer task asks for
/// a renewal.
pub(super) fn key_lifetime_s(caps: &Caps, ceiling: &super::KeyCeiling) -> u64 {
    (DELIVERY_ALLOWANCE_S + caps.wall_clock_s.unwrap_or(DEFAULT_WALL_CLOCK_S))
        .min(ceiling.lifetime_s)
}

/// A picodollar amount as `Usd`.
pub(super) fn usd_from_pico(pico: u128) -> Option<Usd> {
    let whole = pico / 1_000_000_000_000;
    let frac = format!("{:012}", pico % 1_000_000_000_000);
    let frac = frac.trim_end_matches('0');
    let text = if frac.is_empty() {
        format!("{whole}.00")
    } else {
        format!("{whole}.{frac}")
    };
    text.parse().ok()
}

/// The largest amount a `Usd` holds, in picodollars (nine whole digits).
const MAX_USD_PICO: u128 = 1_000_000_000 * 1_000_000_000_000 - 1;

/// A picodollar amount as `Usd`, at most the largest one: a figure past it
/// counts as that, which is more than any cap (never as nothing).
pub(super) fn usd_at_most(pico: u128) -> Usd {
    let pico = pico.min(MAX_USD_PICO);
    usd_from_pico(pico).unwrap_or_else(|| {
        // Every amount up to the largest has a text form; this is the
        // largest, spelt out.
        "999999999.999999999999"
            .parse()
            .unwrap_or_else(|_| unreachable!("the largest amount parses"))
    })
}

/// `a` − `b`; `None` when nothing is left.
pub(super) fn usd_minus(a: &Usd, b: &Usd) -> Option<Usd> {
    let left = a.picodollars().saturating_sub(b.picodollars());
    if left == 0 {
        return None;
    }
    let whole = left / 1_000_000_000_000;
    let frac = format!("{:012}", left % 1_000_000_000_000);
    let frac = frac.trim_end_matches('0');
    let text = if frac.is_empty() {
        format!("{whole}.00")
    } else {
        format!("{whole}.{frac}")
    };
    text.parse().ok()
}

impl Requester {
    /// Use `provider` to mint A's Mode 2 keys. Without one, Mode 2 tasks
    /// cannot be sent and `credential.request` is not answered.
    ///
    /// The provider is used through a guard ([`super::foreign`]): a key in
    /// the ledger that isn't known to be this provider's (another
    /// management key minted it, or it was minted before rows noted which)
    /// is only deleted, disabled or read if the provider can see it;
    /// otherwise it is left as it is until its deadline, never recorded
    /// as gone. Such keys are asked about in the next housekeeping pass
    /// ([`Self::verify_unknown_keys`]).
    pub fn set_credential_provider(&mut self, provider: Arc<dyn CredentialProvider>) {
        let guard = Arc::new(super::foreign::ForeignKeyGuard::new(
            provider,
            Arc::clone(&self.store),
        ));
        self.guard = Some(Arc::clone(&guard));
        self.credentials = Some(guard);
        self.verify_keys = true;
        self.verify_wait_ms = 0;
        self.verify_after_ms = 0;
        self.keys_up();
    }

    /// Stop minting here (the management key went away or changed into
    /// one that can't be used).
    pub fn clear_credential_provider(&mut self) {
        self.credentials = None;
        self.guard = None;
        self.keys_up();
    }

    /// Report that something could not be done with the key `handle`,
    /// unless the current management key can't see it: the guard reported
    /// that once, and it would otherwise be said again on every pass.
    fn log_key(&self, handle: &str, what: &str) {
        if self.key_state(handle) != KeyState::Unseen {
            batonly_core::elog!("batonly: could not {what}");
        }
    }

    /// What the current management key is to the key with `handle`
    /// ([`KeyState`]): seen (handled as usual), unseen (OpenRouter told it
    /// there is no such key), or unknown (not asked yet, or the question
    /// failed).
    pub(super) fn key_state(&self, handle: &str) -> KeyState {
        self.guard
            .as_ref()
            .map_or(KeyState::Seen, |g| g.state(handle))
    }

    /// Ask the provider, **within `pass`** (its budget, its call limit,
    /// and stopping with it when the provider can't be reached), about
    /// every live key in the ledger whose state is unknown: after a start
    /// or a change of management key. One it can see is seen from then
    /// on; one it can't is unseen. After a question that couldn't be
    /// asked, the rest wait: for the next pass, and no sooner than a wait
    /// that doubles from 30 s to 10 minutes.
    pub(super) async fn verify_unknown_keys(&mut self, pass: &Arc<Pass>) {
        if !self.verify_keys || now_ms() < self.verify_after_ms {
            return;
        }
        let unknown: Vec<String> = self
            .ledger()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.state != "deleted")
            .filter_map(|e| e.handle)
            .filter(|h| self.key_state(h) == KeyState::Unknown)
            .collect();
        for h in unknown {
            if pass.stopped().is_some() || pass.knows(&h).await.is_err() {
                self.verify_wait_ms = self
                    .verify_wait_ms
                    .saturating_mul(2)
                    .clamp(VERIFY_FIRST_WAIT_MS, VERIFY_MAX_WAIT_MS);
                self.verify_after_ms = now_ms().saturating_add(self.verify_wait_ms);
                return;
            }
        }
        self.verify_keys = false;
        self.verify_wait_ms = 0;
    }

    /// How long one key housekeeping pass, and one call in it, may take,
    /// and how long passes are skipped after one found the provider
    /// unreachable ([`KEY_PASS_BUDGET`], [`KEY_CALL_LIMIT`],
    /// [`KEY_RETRY_AFTER`]); for tests.
    #[doc(hidden)]
    pub fn set_key_limits(
        &mut self,
        pass: std::time::Duration,
        call: std::time::Duration,
        retry_after: std::time::Duration,
    ) {
        self.key_limits = KeyLimits {
            pass,
            call,
            retry_after,
            ..self.key_limits
        };
    }

    /// The first wait before an unanswered disable is tried again
    /// ([`DISABLE_BACKOFF`]); for tests.
    #[doc(hidden)]
    pub fn set_key_disable_backoff(&mut self, backoff: std::time::Duration) {
        self.key_limits.backoff = backoff;
    }

    /// How long until key `credential_id`'s disable is tried again, if it
    /// waits.
    fn backoff_left(&self, credential_id: &str) -> Option<std::time::Duration> {
        let b = self.disable_backoff.lock().ok()?;
        let left = b
            .get(credential_id)?
            .at
            .saturating_duration_since(tokio::time::Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// Key `credential_id`'s disable got no answer: wait longer before the
    /// next try, up to three times [`DISABLE_BACKOFF`].
    fn backoff_more(&self, credential_id: &str, unreachable: bool) {
        let base = self.key_limits.backoff;
        if let Ok(mut b) = self.disable_backoff.lock() {
            let wait = b
                .get(credential_id)
                .map_or(base, |o| (o.wait + base).min(base * 3));
            b.insert(
                credential_id.to_owned(),
                Backoff {
                    at: tokio::time::Instant::now() + wait,
                    wait,
                    unreachable,
                },
            );
        }
    }

    /// Whether key `credential_id`'s disable got no answer before (it may
    /// be due again).
    fn backed_off(&self, credential_id: &str) -> bool {
        self.disable_backoff
            .lock()
            .is_ok_and(|b| b.contains_key(credential_id))
    }

    /// The earliest time after `after` at which a key whose disable got no
    /// answer is due to be tried again, if any: key housekeeping is due
    /// then. Times at or before `after` are left out, so a retry that came
    /// due before the last pass (and was not tried again because that pass
    /// stopped earlier) cannot hide a later one.
    #[must_use]
    pub fn next_disable_retry(&self, after: tokio::time::Instant) -> Option<tokio::time::Instant> {
        self.disable_backoff
            .lock()
            .ok()?
            .values()
            .map(|b| b.at)
            .filter(|at| *at > after)
            .min()
    }

    /// Key `credential_id`'s disable got an answer: no more waiting.
    fn backoff_clear(&self, credential_id: &str) {
        if let Ok(mut b) = self.disable_backoff.lock() {
            b.remove(credential_id);
        }
    }

    /// How long a disable may take ([`KEY_DISABLE_LIMIT`]); for tests.
    #[doc(hidden)]
    pub fn set_key_disable_limit(&mut self, disable: std::time::Duration) {
        self.key_limits.disable = disable;
    }

    /// Forget that the provider was unreachable.
    fn keys_up(&self) {
        if let Ok(mut d) = self.keys_down_until.lock() {
            *d = None;
        }
    }

    /// Whether a recent pass found the provider unreachable: housekeeping
    /// waits [`KEY_RETRY_AFTER`] before trying again.
    fn keys_down(&self) -> bool {
        self.keys_down_until
            .lock()
            .ok()
            .and_then(|d| *d)
            .is_some_and(|until| tokio::time::Instant::now() < until)
    }

    /// A housekeeping pass over `provider` whose budget ends at `end` and
    /// which ends for good, disables included, at `hard_end`.
    fn key_pass(
        &self,
        provider: Arc<dyn CredentialProvider>,
        end: tokio::time::Instant,
        hard_end: tokio::time::Instant,
    ) -> Arc<Pass> {
        Pass::new(
            provider,
            end,
            hard_end,
            self.key_limits.call,
            self.key_limits.disable,
        )
    }

    /// A housekeeping pass starting now: [`KEY_PASS_BUDGET`], and
    /// [`super::KEY_PASS_LIMIT`] in all.
    fn new_key_pass(&self, provider: Arc<dyn CredentialProvider>) -> Arc<Pass> {
        let now = tokio::time::Instant::now();
        self.key_pass(
            provider,
            now + self.key_limits.pass,
            now + self.key_limits.pass.max(self.key_limits.disable),
        )
    }

    /// After a pass: if the provider answered, the next ones don't wait;
    /// if it could not even be connected to, all but their disables wait
    /// [`KEY_RETRY_AFTER`].
    fn after_pass(&self, pass: &Pass) {
        if pass.answered() {
            self.keys_up();
            // A key whose disable couldn't connect is tried again at once
            // now that the provider answers.
            if let Ok(mut b) = self.disable_backoff.lock() {
                b.retain(|_, o| !o.unreachable);
            }
        } else if pass.unreachable()
            && let Ok(mut d) = self.keys_down_until.lock()
        {
            *d = Some(tokio::time::Instant::now() + self.key_limits.retry_after);
        }
    }

    /// Whether every finished key of task `local_id` that may still spend
    /// is disabled (or gone): none that reached B is still live. A key
    /// that never reached B is left out (it can't spend), and so is one
    /// whose handle isn't known (the sweeper finds it by name).
    ///
    /// # Errors
    ///
    /// The store fails, or the cancel mark of the task cannot be read (then
    /// nothing is said about its keys: the mark is what ends them).
    pub fn task_keys_disabled(&self, local_id: &str) -> Result<bool> {
        let now = now_ms();
        self.cancel_asked(local_id)?;
        Ok(!self.ledger()?.iter().any(|e| {
            e.local_id == local_id
                && e.state != "deleted"
                && e.handle.is_some()
                && !e.unsent
                && e.disabled_ms.is_none()
                && self.finished(e, now)
        }))
    }

    /// The tasks (their titles) whose request for more budget has been
    /// held for a while ([`SPEND_HOLD_WARN_MS`]) because what their keys
    /// (or, for a renewal, the keys of the other attempts of the same task:
    /// the task tree) spent can't be read from the provider. The hold itself is right (no
    /// key is minted on a figure that may be short) and goes on; this is
    /// for telling A, whose task will otherwise end when its key runs out
    /// with no word of why.
    #[must_use]
    pub fn spend_holds(&self) -> Vec<String> {
        let now = now_ms();
        let mut titles: Vec<String> = self
            .held_requests
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) >= self.spend_hold_warn_ms)
            .filter_map(|(local_id, _)| self.store.task(local_id).ok().flatten())
            .map(|t| t.title)
            .collect();
        titles.sort();
        titles
    }

    /// How long a request is held before A is told ([`SPEND_HOLD_WARN_MS`]);
    /// for tests.
    #[doc(hidden)]
    pub fn set_spend_hold_warn(&mut self, d: std::time::Duration) {
        self.spend_hold_warn_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    }

    /// How long a finished key is kept disabled, at most, for its spend
    /// to be booked ([`USAGE_SETTLE_MS`]); for tests.
    #[doc(hidden)]
    pub fn set_usage_settle(&mut self, d: std::time::Duration) {
        self.usage_settle_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    }

    /// The shortest wait ([`USAGE_SETTLE_MIN_MS`]); for tests.
    #[doc(hidden)]
    pub fn set_usage_settle_min(&mut self, d: std::time::Duration) {
        self.usage_settle_min_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    }

    /// The longest wait for a provider-reported figure
    /// ([`USAGE_SETTLE_MAX_MS`]); for tests.
    #[doc(hidden)]
    pub fn set_usage_settle_max(&mut self, d: std::time::Duration) {
        self.usage_settle_max_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    }

    /// How long a renewal waits for the spend of its task's earlier keys
    /// to settle: after they were switched off, with the figure
    /// unchanged, and at most ([`RENEWAL_SETTLE_AFTER_DISABLE_MS`],
    /// [`RENEWAL_SETTLE_STABLE_MS`], [`RENEWAL_SETTLE_MAX_MS`]); for
    /// tests. With the first two zero a renewal is sized from its first
    /// read.
    #[doc(hidden)]
    pub fn set_renewal_settle(
        &mut self,
        after_disable: std::time::Duration,
        stable: std::time::Duration,
        max: std::time::Duration,
    ) {
        let ms = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        self.renewal_settle = RenewalSettle {
            after_disable: ms(after_disable),
            stable: ms(stable),
            longest: ms(max),
        };
    }

    /// How long a key replaced by an `expiring` renewal stays live after
    /// the relay took the new key's `credential.provide`
    /// ([`SUPERSEDED_OVERLAP_MS`]); for tests.
    #[doc(hidden)]
    pub fn set_superseded_overlap(&mut self, d: std::time::Duration) {
        self.superseded_overlap_ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    }

    /// Whether Mode 2 keys can be minted here (a provider is set).
    #[must_use]
    pub fn can_mint(&self) -> bool {
        self.credentials.is_some()
    }

    /// The name prefix of this device's keys: `batonly-<device tag>-`.
    #[must_use]
    pub fn key_prefix(&self) -> String {
        let id = self.device_id();
        let tag: String = id
            .as_str()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(10)
            .collect::<String>()
            .to_ascii_lowercase();
        format!("{KEY_PREFIX}{tag}-")
    }

    /// Every ledger row.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn ledger(&self) -> Result<Vec<LedgerEntry>> {
        Ok(self
            .store
            .meta_prefixed(LEDGER)?
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_str(&v).ok())
            .collect())
    }

    /// The handles of the keys in `store`'s ledger that still exist at
    /// the provider and matter: minted, not deleted, and within their
    /// deadline (a disabled one too: its spend is still to be read, and
    /// it is still to be deleted). Newest first. What a new management key
    /// must be able to see before it replaces the old one.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn live_key_handles(store: &crate::store::Store) -> Result<Vec<String>> {
        let now = now_ms();
        let mut rows: Vec<LedgerEntry> = store
            .meta_prefixed(LEDGER)?
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_str::<LedgerEntry>(&v).ok())
            .filter(|e| e.state != "deleted" && e.handle.is_some() && now < e.deadline_ms)
            .collect();
        rows.sort_by_key(|e| std::cmp::Reverse(e.created_ms));
        Ok(rows.into_iter().filter_map(|e| e.handle).collect())
    }

    pub(super) fn ledger_entry(&self, credential_id: &str) -> Result<Option<LedgerEntry>> {
        Ok(self
            .store
            .meta(&format!("{LEDGER}{credential_id}"))?
            .and_then(|v| serde_json::from_str(&v).ok()))
    }

    pub(super) fn put_ledger(&self, e: &LedgerEntry) -> Result<()> {
        let (k, v) = ledger_meta(e)?;
        self.store.set_meta(&k, &v)?;
        Ok(())
    }

    /// Ledger row, then mint (usage.md § Mode 2 credential, steps 1 and 2).
    /// The key's limit and life stay within A's [`super::KeyCeiling`],
    /// whatever `limit` and `caps` say. Mode-agnostic: every key A mints,
    /// for Mode 2 or Mode 3 (which uses the Mode 2 credential), comes
    /// through here. Nothing is minted for a device that is not paired and
    /// verified ([`Self::refuse_unverified`]): the callers check it first,
    /// and it is checked again here, before the ledger row, so no path
    /// mints a key that can't or mustn't be sent.
    ///
    /// `ends_ms`: when the task's wall clock ends by A's clock, for a
    /// renewal, an attempt B started and a resubmission A sends once a
    /// start is known: the key lives no longer than that, plus
    /// [`WALL_CLOCK_KEY_GRACE_S`].
    #[allow(clippy::too_many_arguments)] // one mint, described in full
    pub(super) async fn mint_for(
        &self,
        provider: &Arc<dyn CredentialProvider>,
        local_id: &str,
        peer: &DeviceId,
        limit: &Usd,
        caps: &Caps,
        renewal: bool,
        answering: bool,
        ends_ms: Option<u64>,
    ) -> Result<Credential> {
        self.refuse_unverified(peer)?;
        // Mode 3 runs only between own devices: no key for a Mode 3 task
        // (a renewal, the first key of an attempt B started) unless both
        // devices have marked the pair (`own_device`).
        self.mode3_key_allowed(local_id, peer)?;
        let ceiling = self.key_ceiling()?;
        let limit = &ceiling.clamp_limit(limit);
        let credential_id = new_uuid()?;
        let mut life_s = key_lifetime_s(caps, &ceiling);
        if let Some(end) = ends_ms {
            let left_s = end.saturating_sub(now_ms()) / 1000;
            if left_s == 0 {
                return Err(invalid("the task's wall clock has ended"));
            }
            life_s = life_s.min(left_s.saturating_add(WALL_CLOCK_KEY_GRACE_S));
        }
        let lifetime = i64::try_from(life_s).unwrap_or(i64::MAX);
        // Whole seconds (OpenRouter refuses fractions).
        let secs = now().unix_millis() / 1000;
        let expires_at = Timestamp::from_unix_millis(secs * 1000).plus_seconds(lifetime);
        let mut entry = LedgerEntry {
            credential_id: credential_id.clone(),
            name: format!("{}{credential_id}", self.key_prefix()),
            handle: None,
            local_id: local_id.to_owned(),
            peer: peer.as_str().to_owned(),
            deadline_ms: u64::try_from(expires_at.unix_millis()).unwrap_or(0),
            state: "minting".into(),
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
            // In the row itself, written with it: which management key
            // mints it, and its limit.
            minted_by: provider.fingerprint(),
            limit_usd: Some(limit.to_string()),
            over_ceiling: false,
            provide_env: None,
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
        self.put_ledger(&entry)?;
        let req = MintRequest {
            name: entry.name.clone(),
            limit_usd: limit.clone(),
            expires_at,
        };
        let minted = if renewal {
            provider.renew(&req).await
        } else {
            provider.mint(&req).await
        };
        let minted = match minted {
            Ok(m) => m,
            Err(e) => {
                // No row is kept: if the provider did create the key after
                // all, the sweeper finds it by this device's prefix and age.
                self.store
                    .delete_meta(&format!("{LEDGER}{credential_id}"))?;
                return Err(invalid(format!("could not mint a model key: {e}")));
            }
        };
        // The provider answered: housekeeping need not wait for it.
        self.keys_up();
        entry.handle = Some(minted.handle);
        entry.state = "live".into();
        // A key answering a `credential.request` is sent in a later step:
        // until then it is pending.
        entry.pending = answering;
        self.put_ledger(&entry)?;
        Ok(Credential {
            credential_id: credential_id
                .parse()
                .map_err(|_| invalid("bad credential ID"))?,
            provider: provider.provider(),
            format: provider.format(),
            base_url: provider.base_url(),
            api_key: minted.key.expose().to_owned(),
            limit_usd: limit.clone(),
            expires_at,
        })
    }

    /// [`Self::send_task`], minting a per-task key first when the task is
    /// Mode 2 (O13: at send time, so A may go offline right after). The
    /// key's ledger row is written before it is minted; its `limit` is the
    /// task's `spend_usd` cap, which A must set itself, and its
    /// `expires_at` send time + a delivery allowance of 24 h + the
    /// wall-clock cap, both within A's [`super::KeyCeiling`].
    ///
    /// # Errors
    ///
    /// As [`Self::send_task`]; for Mode 2 also no credential provider, no
    /// spend cap of A's own, one above the grant's or A's ceiling, or a
    /// failed mint.
    pub async fn send_task_minting(&mut self, peer: &DeviceId, req: &SendTask) -> Result<TaskView> {
        // Everything the send checks is checked before a key exists.
        let (mode, caps) = self.plan_send(peer, req)?;
        // Every mode A pays for (2 and 3) mints a key here.
        if !super::own_caps::a_pays(mode) {
            return self.send_task(peer, req);
        }
        let provider = self.credentials.clone().ok_or_else(|| {
            invalid(format!(
                "mode {} needs a model key provider (an OpenRouter management key)",
                mode.number()
            ))
        })?;
        // A's own, checked by `plan_send`.
        let limit = caps
            .spend_usd
            .clone()
            .ok_or_else(|| invalid(format!("mode {} needs --spend", mode.number())))?;
        let message_id = new_uuid()?;
        let cred = self
            .mint_for(
                &provider,
                &message_id,
                peer,
                &limit,
                &caps,
                false,
                false,
                None,
            )
            .await?;
        let cid = cred.credential_id.as_str().to_owned();
        // The effective caps go in the sidecar and the view, so a renewal
        // knows them (M1): A's own spend cap, and the grant's wall-clock and
        // turn caps where A set none.
        let effective = SendTask {
            caps,
            ..req.clone()
        };
        match self.send_task_inner(peer, &effective, Some((message_id, cred))) {
            Ok(v) => {
                self.card_passed(peer);
                Ok(v)
            }
            Err(e) => {
                self.abandon_key(&cid).await;
                Err(e)
            }
        }
    }

    /// A key minted for a send that failed: never sent, so delete it now.
    pub(super) async fn abandon_key(&self, credential_id: &str) {
        if let Ok(Some(mut l)) = self.ledger_entry(credential_id) {
            l.state = "released".into();
            // It never reached B: nothing to wait for (#159).
            l.unsent = true;
            let _ = self.put_ledger(&l);
        }
        let _ = self.delete_released().await;
    }

    /// The mode and effective caps a [`SendTask`] resolves to, after the
    /// checks [`Self::send_task`] makes (so nothing is minted for a send
    /// that would be refused). Mode 2 only when the send names it; its spend
    /// cap A's own ([`super::own_caps`]), never the grant's.
    pub(super) fn plan_send(&self, peer: &DeviceId, req: &SendTask) -> Result<(Mode, Caps)> {
        // A pair not verified (a rotated key not re-checked, a flagged
        // pair) is refused first, whatever it shared.
        self.refuse_unverified(peer)?;
        let grant = self.grant(peer)?.ok_or_else(|| {
            invalid(super::mode3::ask_for_grant(
                "this device has no grant from that peer yet",
                req.mode == Some(3),
                true,
            ))
        })?;
        if grant.status == batonly_core::grant::GrantStatus::Revoked {
            return Err(invalid(super::mode3::ask_for_grant(
                "the grant from that peer was revoked",
                req.mode == Some(3),
                true,
            )));
        }
        if grant.is_expired_at(now()) {
            return Err(invalid(super::mode3::ask_for_grant(
                "the grant from that peer has expired",
                req.mode == Some(3),
                true,
            )));
        }
        if req.text.trim().is_empty() {
            return Err(invalid("write the task first"));
        }
        if req.text.len() > super::MAX_INLINE_TEXT_BYTES {
            return Err(invalid("the text is over 32 KiB"));
        }
        if !self.peers.contains_key(peer) {
            return Err(self.not_loaded(peer));
        }
        let agent = match &req.agent_id {
            Some(a) => grant
                .agent(a)
                .ok_or_else(|| invalid(format!("the grant does not share agent {a}")))?,
            None => match grant.agents.as_slice() {
                [one] => one,
                _ => return Err(invalid("choose an agent with --agent")),
            },
        };
        let mode = super::own_caps::send_mode(agent, req.mode)?;
        // Mode 3 runs only between own devices: refused here, before a
        // key exists, unless both devices have marked the pair.
        if mode == Mode::AHostsExecution {
            self.mode3_send_allowed(peer, agent.agent_id.as_str())?;
        }
        // A free task (Mode 1 on an agent that offers `starter`) is not a
        // mode the grant lists; it is checked by `send_task`, mints no key,
        // and so is no plan for one.
        if !super::starter::is_candidate(agent, mode) && !agent.modes.contains(&mode) {
            return Err(invalid(super::mode3::mode_not_allowed(mode.number())));
        }
        // A skill chosen, or what plain chat comes to (#444), before a key
        // is minted for a send that would be refused. For Mode 3 too: its
        // own-device check came first, so it wins over a skill refusal.
        self.resolve_skill(peer, agent, req.skill_id.as_deref(), mode)?;
        // A follow-up's conversation is checked before a key exists too.
        if let Some(o) = &req.follow_up_of {
            self.follow_up_context(peer, agent.agent_id.as_str(), o, req.even_if_running)?;
        }
        let max = agent.max_caps(&grant.caps);
        let mut caps = req.caps.or(&max);
        // Never the grant's: A pays.
        caps.spend_usd.clone_from(&req.caps.spend_usd);
        if super::own_caps::a_pays(mode) {
            let ceiling = self.key_ceiling()?;
            super::own_caps::own_spend(mode, &caps, &max, &ceiling)?;
            // Mode 3: A's approval of the sandbox and the battery question,
            // before a key is minted.
            if mode == Mode::AHostsExecution {
                self.check_mode3_send(peer, agent.agent_id.as_str(), req)?;
            }
            // How long A's keys may keep paying: A's own, never only the
            // grant's (which can only shorten it).
            if req.caps.wall_clock_s.is_none() {
                caps.wall_clock_s = Some(super::own_caps::own_wall_clock_s(
                    &ceiling,
                    max.wall_clock_s,
                ));
            }
        }
        Ok((mode, caps))
    }

    /// Answer B's `credential.request`s, delete keys B released or whose
    /// task ended, and run the sweeper when it is due. Call it after
    /// receiving, and on a timer while A's side is up; it does nothing
    /// without a credential provider.
    ///
    /// Bounded ([`super::keypass`]): it stops at the first call that finds
    /// the provider unreachable or unanswering, and after
    /// [`KEY_PASS_BUDGET`] ([`super::KEY_PASS_LIMIT`] for its disables). What is
    /// left is done on a later pass. A key is only taken as disabled or
    /// deleted once the provider said so.
    ///
    /// Every pass first disables the finished keys that aren't yet, then
    /// lowers the limit of the live keys a lowered ceiling left less
    /// ([`Self::lower_for_ceiling`]). After a pass could not connect to
    /// the provider (and got no answer at all), the next passes do only
    /// that for [`KEY_RETRY_AFTER`]: the other spend reads, the mints,
    /// deletes and sweeps wait.
    ///
    /// # Errors
    ///
    /// The store fails. Provider failures are reported, and retried on the
    /// next call.
    pub async fn service_credentials(&mut self) -> Result<CredentialReport> {
        let mut report = CredentialReport::default();
        // Approvals of devices no longer paired.
        if let Err(e) = self.prune_mode3_approvals() {
            report.errors.push(format!("mode 3 approvals: {e}"));
        }
        let Some(provider) = self.credentials.clone() else {
            // No key is answered: what only a provider would clear goes
            // now (audit M2-08).
            self.prune_cancel_marks()?;
            self.drop_unheld_requests()?;
            // No management key: an ended task's figure is final from what
            // is noted already.
            match self.note_provider_figures() {
                Ok(changed) => report.figures = changed,
                Err(e) => report.errors.push(format!("provider figures: {e}")),
            }
            for e in &report.errors {
                batonly_core::elog!("batonly: model keys: {e}");
            }
            return Ok(report);
        };
        let pass = self.new_key_pass(provider);
        // The provider was found unreachable lately: only the disables, the
        // rest is tried again shortly.
        let r = if self.keys_down() {
            self.stop_and_lower(&pass, None).await
        } else {
            self.service_pass(&pass, &mut report).await
        };
        self.after_pass(&pass);
        r?;
        if let Some(why) = pass.report() {
            report.errors.push(why);
        }
        match self.note_provider_figures() {
            Ok(changed) => report.figures = changed,
            Err(e) => report.errors.push(format!("provider figures: {e}")),
        }
        for e in &report.errors {
            batonly_core::elog!("batonly: model keys: {e}");
        }
        Ok(report)
    }

    /// Delete the key requests for tasks A does not hold, which nothing
    /// answers without a provider (B asks again once there is one). Called
    /// where there is no provider, by the app's key housekeeping too
    /// (audit M2-08).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn drop_unheld_requests(&self) -> Result<()> {
        for (key, v) in self.store.meta_prefixed(CREDREQ)? {
            let ids = serde_json::from_str::<Value>(&v).ok().and_then(|b| {
                Some((
                    b["peer"].as_str()?.parse::<DeviceId>().ok()?,
                    b["task_id"].as_str()?.to_owned(),
                ))
            });
            // A store error is not "not held": it is passed on.
            let held = match ids {
                Some((peer, task_id)) => self.task_of(&peer, &task_id)?.is_some(),
                None => false,
            };
            if !held {
                self.store.delete_meta(&key)?;
            }
        }
        Ok(())
    }

    /// Bring each task's `provider_figure` (ui-contract.md § 2.8, M2-05) up
    /// to the provider's figures noted in the ledger, once they are final
    /// ([`final_figure_of`]) and the task has ended: only for a task A's
    /// keys pay for, and only from what the provider reported, never from
    /// B's record. Needs no provider (nothing is read here), so it also
    /// runs while A has no management key. Returns the local IDs of the
    /// views written.
    ///
    /// The task's end is checked too: a running task's key can be past its
    /// deadline and deleted with a settled figure, and a later key of the
    /// same task still spend. Once shown, a figure is never taken away nor
    /// replaced: an ended attempt gets no new key (a re-run is a new
    /// attempt, with its own figure).
    ///
    /// A view is read only for a task whose keys' figure is final, and,
    /// once its figure is decided (shown, or for a mode A's keys don't pay
    /// for), not again while that figure stays the same.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn note_provider_figures(&mut self) -> Result<Vec<String>> {
        let mut by_task: HashMap<String, Vec<LedgerEntry>> = HashMap::new();
        for e in self.ledger()? {
            by_task.entry(e.local_id.clone()).or_default().push(e);
        }
        // Tasks with no ledger rows left need no entry.
        self.provider_figures
            .retain(|id, _| by_task.contains_key(id));
        let mut changed = Vec::new();
        for (local_id, rows) in by_task {
            // Not final: nothing to show, and nothing shown is taken away.
            let Some(figure) =
                final_figure_of(&rows, |e| self.figure_settled(e)).map(|u| u.as_str().to_owned())
            else {
                continue;
            };
            if self.provider_figures.get(&local_id) == Some(&figure) {
                continue;
            }
            let Some(mut view) = self.store.task(&local_id)? else {
                // Gone (erased): nothing to show it on, nor to look at again.
                self.provider_figures.insert(local_id, figure);
                continue;
            };
            if !super::own_caps::a_pays_mode(view.mode) {
                // Never shown for it (its mode doesn't change).
                self.provider_figures.insert(local_id, figure);
                continue;
            }
            if !view.state.is_some_and(crate::model::TaskState::is_terminal) {
                // Still running: a later key may still spend. Looked at
                // again on the next pass.
                continue;
            }
            if view.provider_figure.is_none() {
                view.provider_figure = Some(figure.clone());
                view.touch();
                if !self.store.put_task(&view)? {
                    // Not stored: looked at again on the next pass.
                    continue;
                }
                changed.push(local_id.clone());
            }
            self.provider_figures.insert(local_id, figure);
        }
        changed.sort();
        Ok(changed)
    }

    /// Whether a finished task's key may still be live (not disabled): the
    /// ledger says so, or it can't be read.
    pub(super) fn keys_unreleased(&self) -> bool {
        let now = now_ms();
        self.ledger().map_or(true, |l| {
            l.iter().any(|e| {
                e.state != "deleted"
                    && e.disabled_ms.is_none()
                    && e.handle.is_some()
                    && self.finished(e, now)
                    && self.may_spend(e)
            })
        })
    }

    /// Only the first step of [`Self::service_credentials`]: disable the
    /// finished keys that aren't yet, and lower the keys a lowered ceiling
    /// left less ([`Self::lower_for_ceiling`]). No mint, delete or sweep,
    /// so dropping it midway cuts off nothing that must not be (a
    /// lowering cut off is done again on the next pass).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub async fn disable_finished_keys(&mut self) -> Result<()> {
        let Some(provider) = self.credentials.clone() else {
            return Ok(());
        };
        let pass = self.new_key_pass(provider);
        let r = self.stop_and_lower(&pass, None).await;
        self.after_pass(&pass);
        if let Some(why) = pass.report() {
            batonly_core::elog!("batonly: model keys: {why}");
        }
        r
    }

    /// The work of [`Self::service_credentials`], in `pass`. Once the pass
    /// stopped, what failed is left to its own report.
    ///
    /// Finished keys are disabled first, before any spend read, mint or
    /// delete can use up the pass or stop it.
    async fn service_pass(
        &mut self,
        pass: &Arc<Pass>,
        report: &mut CredentialReport,
    ) -> Result<()> {
        // Store only: which new keys the relay has taken, so the keys they
        // replaced are switched off in time (below).
        self.note_provides_taken()?;
        self.stop_and_lower(pass, None).await?;
        if pass.stopped().is_some() {
            return Ok(());
        }
        // After the finished keys are disabled, and within the pass.
        self.verify_unknown_keys(pass).await;
        if pass.stopped().is_some() {
            return Ok(());
        }
        self.answer_requests(pass, report).await?;
        if pass.stopped().is_some() {
            return Ok(());
        }
        match self.delete_released_via(pass, None).await {
            Ok(n) => report.deleted += n,
            Err(e) => report.errors.push(e.to_string()),
        }
        if pass.stopped().is_some() {
            return Ok(());
        }
        let due = self
            .store
            .meta(LAST_SWEEP)?
            .and_then(|v| v.parse::<u64>().ok())
            .is_none_or(|t| !self.swept || now_ms().saturating_sub(t) >= SWEEP_EVERY_MS);
        if due {
            match self.sweep(pass).await {
                // A sweep cut short isn't done: it goes on from where it
                // stopped next pass, unless it went round every other key.
                Ok((n, done)) if done => {
                    report.deleted += n;
                    report.swept = true;
                    self.swept = true;
                    self.store.set_meta(LAST_SWEEP, &now_ms().to_string())?;
                }
                Ok((n, _)) => report.deleted += n,
                Err(_) if pass.stopped().is_some() => {}
                Err(e) => report.errors.push(e.to_string()),
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one pass over the requests, each checked in turn
    async fn answer_requests(
        &mut self,
        pass: &Arc<Pass>,
        report: &mut CredentialReport,
    ) -> Result<()> {
        let provider: Arc<dyn CredentialProvider> = pass.clone();
        let provider = &provider;
        // Keys minted for a request whose `credential.provide` was never
        // queued (A stopped in between): B never got them, and nothing
        // else changed with them. `unsent`: deleted, and left out below,
        // so B's request is answered again as if they never existed
        // (#142, F5).
        for mut e in self.ledger()?.into_iter().filter(|e| e.pending) {
            e.pending = false;
            e.unsent = true;
            e.state = "released".into();
            self.put_ledger(&e)?;
        }
        // Tasks whose request is no longer waiting (answered, refused, or
        // the task ended) are no longer held.
        let mut live: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (_, v) in self.store.meta_prefixed(CREDREQ)? {
            let Ok(b) = serde_json::from_str::<Value>(&v) else {
                continue;
            };
            let (Some(peer), Some(tid)) = (
                b["peer"].as_str().and_then(|p| p.parse::<DeviceId>().ok()),
                b["task_id"].as_str(),
            ) else {
                continue;
            };
            if let Some(t) = self
                .task_of(&peer, tid)?
                .and_then(|l| self.store.task(&l).ok().flatten())
                && !t.state.is_some_and(crate::model::TaskState::is_terminal)
            {
                live.insert(t.local_id);
            }
        }
        self.held_requests
            .retain(|local_id, _| live.contains(local_id));
        // Nor does a wait for a figure to settle outlive its request.
        for (row, _) in self.store.meta_prefixed(RENEWAL_SETTLE)? {
            if !live.contains(&row[RENEWAL_SETTLE.len()..]) {
                self.store.delete_meta(&row)?;
            }
        }
        self.prune_cancel_marks()?;
        for (key, v) in self.store.meta_prefixed(CREDREQ)? {
            // The provider can't be reached, or the pass is out of time:
            // the rest wait for a later pass, as stored.
            if pass.stopped().is_some() {
                break;
            }
            if v.is_empty() {
                continue;
            }
            let Ok(body) = serde_json::from_str::<Value>(&v) else {
                self.store.delete_meta(&key)?;
                continue;
            };
            let peer = body["peer"]
                .as_str()
                .and_then(|p| p.parse::<DeviceId>().ok());
            let task_id = body["task_id"].as_str().unwrap_or_default().to_owned();
            let view = match &peer {
                Some(p) => self
                    .task_of(p, &task_id)?
                    .and_then(|l| self.store.task(&l).ok().flatten()),
                None => None,
            };
            let (Some(peer), Some(view)) = (peer, view) else {
                self.store.delete_meta(&key)?;
                continue;
            };
            // Only a task A pays for has keys (Mode 2, and Mode 3 on the
            // same credential).
            if !super::own_caps::a_pays_mode(view.mode)
                || view.state.is_some_and(crate::model::TaskState::is_terminal)
            {
                self.store.delete_meta(&key)?;
                continue;
            }
            // A task A asked to cancel gets no new key either (audit
            // M2-04). A mark that cannot be read is not an answer: nothing
            // is minted now, and the request waits for a later pass.
            match self.cancel_asked(&view.local_id) {
                Ok(true) => {
                    batonly_core::elog!(
                        "{}",
                        refused_request(&task_id, None, "A asked to cancel the task")
                    );
                    self.store.delete_meta(&key)?;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    report.errors.push(e.to_string());
                    continue;
                }
            }
            // A pair whose pinned encryption key can't be sealed to gets
            // no key: nothing could carry it there. Nothing is minted and
            // the request goes; the device list says to pair again.
            if self
                .peers
                .get(&peer)
                .is_some_and(batonly_core::pairing::PeerRecord::enc_key_invalid)
            {
                batonly_core::elog!(
                    "batonly: no model key for task {}: {peer}'s encryption key can't be used; pair again",
                    crate::bounds::shown_id(&task_id)
                );
                self.store.delete_meta(&key)?;
                continue;
            }
            // A pair flagged unverified (a safety code check failed or did
            // not finish) gets no keys, not even for tasks already running:
            // the request waits until a re-verification matches, and the
            // task says so (`waiting_on: "reverify"`). The same check as
            // for a send: a device whose key rotation waits for A's
            // re-check, one that is no longer a peer, or a standing that
            // can't be read, gets no key either.
            let held = self.refuse_unverified(&peer).is_err();
            // Only a pinned device can be re-verified.
            let waits = held && self.peers.contains_key(&peer);
            let marked = view.waiting_on.as_deref() == Some(WAITING_REVERIFY);
            if waits != marked {
                let mut v = view.clone();
                v.waiting_on = waits.then(|| WAITING_REVERIFY.to_owned());
                // B's bound on its own wait isn't A's hold's.
                v.waiting_until = None;
                v.touch();
                self.store.put_task(&v)?;
            }
            if held {
                continue;
            }
            // Renew only the task's newest live key, only when it is
            // missing at B or close to its deadline, and at most
            // MAX_RENEWALS times (H2: a B that keeps asking gets nothing).
            let now = now_ms();
            let mut keys: Vec<LedgerEntry> = self
                .ledger()?
                .into_iter()
                .filter(|e| e.local_id == view.local_id && e.peer == peer.as_str() && !e.unsent)
                .collect();
            keys.sort_by_key(|e| e.created_ms);
            let asked = body["credential_id"].as_str();
            let reason = body["reason"].as_str().unwrap_or_default();
            // A key held back before the relay confirmed it may have
            // reached B: nothing more is minted next to it until it is
            // switched off, so that what it spent can be read and no two
            // keys of the task can spend at once.
            if keys
                .iter()
                .any(|e| e.withheld_ms.is_some() && e.state != "deleted" && e.disabled_ms.is_none())
            {
                if pass.stopped().is_none() {
                    report.errors.push(format!(
                        "a model key request for task {} waits: a key held back for it is still being switched off",
                        batonly_core::log::untrusted(&task_id)
                    ));
                }
                continue;
            }
            // The keys B is known to have had: a held-back one counts for
            // what was spent (`keys`), not as one of these.
            let delivered: Vec<&LedgerEntry> =
                keys.iter().filter(|e| e.withheld_ms.is_none()).collect();
            let newest = match delivered.last().copied() {
                // Released by A for its ceiling, or replaced by a key A
                // held back, not released by B: B may ask for it again,
                // `missing`, but only while no later key was sent for the
                // task (else B could cycle back to it).
                Some(e) if (e.over_ceiling || e.reask_ms.is_some()) && reason == "missing" => {
                    Some(e)
                }
                _ => delivered
                    .iter()
                    .rev()
                    .find(|e| e.state == "live" && e.superseded_ms.is_none())
                    .copied(),
            };
            if delivered.is_empty() {
                // No key yet: B's connector resubmitted the task by itself.
                match self
                    .first_key(provider, &view, &peer, asked, reason)
                    .await?
                {
                    FirstKey::Sent => {
                        self.store.delete_meta(&key)?;
                        report.renewed += 1;
                    }
                    // Asked again on the next pass.
                    FirstKey::Later(why) => {
                        if pass.stopped().is_none() {
                            report.errors.push(why);
                        }
                    }
                    FirstKey::Refused(why) => {
                        batonly_core::elog!("{}", refused_request(&task_id, None, &why));
                        self.store.delete_meta(&key)?;
                    }
                }
                continue;
            }
            // As for a task's first key and for a resubmission: no key
            // under a grant that is gone, revoked or expired, or that no
            // longer allows the agent the task's mode.
            if let Some(why) = self.grant_refuses_key(&peer, &view)? {
                batonly_core::elog!("{}", refused_request(&task_id, None, &why));
                self.store.delete_meta(&key)?;
                continue;
            }
            // Renewals count over the whole resubmission chain, so each
            // attempt doesn't get its own budget (#142, F3): every key past
            // an attempt's first is a renewal.
            let renewals = self.chain_renewals(&view)?;
            // Not past the task's wall clock, by A's own clock: a renewal
            // never stretches how long A's keys pay for a task. For an
            // attempt B started by itself that is the chain's wall clock,
            // as for its first key.
            let ends = self.chain_wall_clock_end_ms(&view)?;
            if now >= ends {
                batonly_core::elog!(
                    "batonly: refused a model key request for task {}: its wall clock has ended",
                    crate::bounds::shown_id(&task_id)
                );
                self.store.delete_meta(&key)?;
                continue;
            }
            let ok = newest.is_some_and(|n| {
                asked == Some(n.credential_id.as_str())
                    && (reason == "missing"
                        || (reason == "expiring"
                            && n.deadline_ms.saturating_sub(now) <= RENEW_WINDOW_MS))
            }) && renewals < MAX_RENEWALS;
            if !ok {
                batonly_core::elog!(
                    "{}",
                    refused_request(
                        &task_id,
                        Some(reason),
                        "not the newest key, not due, or too many renewals"
                    )
                );
                self.store.delete_meta(&key)?;
                continue;
            }
            // `missing`: B has no key of the task, so every key of it
            // that is still live is switched off before a new one is
            // sized. What it spent can then only be what is still being
            // booked (and calls already running), not new calls.
            if reason == "missing" {
                self.release_for_renewal(pass, &keys, asked, now).await?;
                let fresh = self.ledger()?;
                for k in &mut keys {
                    if let Some(row) = fresh.iter().find(|e| e.credential_id == k.credential_id) {
                        *k = row.clone();
                    }
                }
            }
            let replaced: Vec<LedgerEntry> = keys
                .iter()
                .filter(|e| e.state == "live" && e.superseded_ms.is_none())
                .cloned()
                .collect();
            // The provider's own per-key figure for the task's keys.
            let (provider_pico, unknown) = self.provider_spend(provider, &keys).await?;
            // What a key spent isn't known (it couldn't be asked about),
            // or the pass stopped while reading: nothing is decided on a
            // figure that may be short. The request is kept, and answered
            // on a later pass.
            if unknown || pass.stopped().is_some() {
                if pass.stopped().is_none() {
                    report.errors.push(format!(
                        "a model key request for task {} waits: what its keys spent isn't known yet",
                        batonly_core::log::untrusted(&task_id)
                    ));
                }
                // Since when, so that A is told if it lasts
                // ([`Self::spend_holds`]).
                self.held_requests
                    .entry(view.local_id.clone())
                    .or_insert_with(now_ms);
                continue;
            }
            // Kept (not removed) until the tree budget is read below, so
            // the time of a hold survives a pass that waits for a figure
            // to settle in between.
            // No key is sized while that figure may still move: the
            // provider books a key's spend some seconds late, and a key
            // sized before it landed would be a fuller one.
            let settled =
                self.renewal_settle(&view, &keys, asked, reason, provider_pico, now_ms())?;
            let margin = match settled {
                Settled::Yes => 0,
                Settled::Margin(m) => m,
                Settled::Wait => {
                    report.settling += 1;
                    continue;
                }
                Settled::No => {
                    let why = format!(
                        "what its earlier keys spent was still rising {} s after they were switched off, so calls started before then are still being booked",
                        self.renewal_settle.longest / 1000
                    );
                    batonly_core::elog!("{}", refused_request(&task_id, Some(reason), &why));
                    self.store.delete_meta(&key)?;
                    continue;
                }
            };
            // The spend so far: the larger of B's last usage record and
            // that settled figure, so a B that under-reports does not get
            // a fuller key.
            let spent = spent_of(&view, provider_pico, margin);
            let spent_pico = spent.as_ref().map_or(0, Usd::picodollars);
            // The caps that hold: A's own, tightened by B's (#230). The
            // spend cap counts at no more than A's ceiling, before what was
            // spent comes off: a task whose stored cap is above it gets no
            // key once it has spent the ceiling.
            let caps = view.effective_caps();
            let ceiling = match self.key_ceiling() {
                Ok(c) => c,
                // Unreadable: no key until A sets it again; the request
                // stays.
                Err(e) => {
                    report.errors.push(e.to_string());
                    continue;
                }
            };
            let cap_pico = caps
                .spend_usd
                .as_ref()
                .map_or(0, |cap| ceiling.clamp_limit(cap).picodollars());
            // And no more than the rest of the task's tree leaves: the
            // attempts it follows, its siblings and what hangs off it
            // (#742). A figure not known yet holds the request, with no
            // bound of its own: it ends when the figure is known, or when
            // the key runs out (fails closed). A is told if it lasts.
            let cap_pico = match Box::pin(self.tree_budget_pico(provider, &view, cap_pico)).await {
                Ok(super::resubmit::TreeBudget::Left(c)) => {
                    self.held_requests.remove(&view.local_id);
                    c
                }
                Ok(super::resubmit::TreeBudget::ParentGone) => {
                    // As `first_key` refuses an attempt whose parent is
                    // gone: no key, and the request is dropped.
                    self.held_requests.remove(&view.local_id);
                    let why = "the task record of the attempt it follows is missing";
                    batonly_core::elog!("{}", refused_request(&task_id, Some(reason), why));
                    self.store.delete_meta(&key)?;
                    self.store
                        .delete_meta(&format!("{RENEWAL_SETTLE}{}", view.local_id))?;
                    if reason == "missing"
                        && let Err(e) = self.end_without_key(&view, &peer, NO_KEY_PARENT_GONE)
                    {
                        report.errors.push(format!(
                            "task {} gets no new model key and could not be canceled: {e}",
                            batonly_core::log::untrusted(&task_id)
                        ));
                    }
                    continue;
                }
                Err(_) => {
                    if pass.stopped().is_none() {
                        report.errors.push(format!(
                            "a model key request for task {} waits: what its other attempts spent isn't known yet",
                            batonly_core::log::untrusted(&task_id)
                        ));
                    }
                    // Since when ([`Self::spend_holds`]); kept across passes.
                    self.held_requests
                        .entry(view.local_id.clone())
                        .or_insert_with(now_ms);
                    continue;
                }
            };
            // What the task's keys can still add to that figure: a call
            // running on one, switched off or deleted, is booked only when
            // it ends. Each counts at its limit, unless B's `missing` is
            // taken at its word that no key was used.
            let unused = reason == "missing" && self.missing_unused(&view, provider_pico)?;
            // An `expiring` key stays live: its limit is lowered first.
            let lowering = (reason == "expiring")
                .then(|| replaced.last().cloned())
                .flatten();
            let others: Vec<LedgerEntry> = keys
                .iter()
                .filter(|k| {
                    lowering
                        .as_ref()
                        .is_none_or(|l| l.credential_id != k.credential_id)
                })
                .cloned()
                .collect();
            let held = if unused {
                0
            } else {
                self.headroom_pico(&others)?
            };
            let mut left = cap_pico.saturating_sub(spent_pico).saturating_sub(held);
            // With nothing left for a new key, the key in use is left as
            // it is: lowering it would only stop the task sooner.
            if let Some(old) = lowering.as_ref().filter(|_| left >= MIN_LIMIT_PICO) {
                // This request's own lowering of the old key, if it made
                // one: any other lowering (an earlier request's, a lowered
                // ceiling's) is not one this request waits on alone.
                let own = self
                    .store
                    .meta(&format!("{RENEWAL_SETTLE}{}", view.local_id))?
                    .and_then(|v| serde_json::from_str::<SettleRow>(&v).ok())
                    .and_then(|r| r.lowered_ms);
                match self.lower_replaced(provider, old, margin, left, own).await {
                    Ok(Lowered::Kept(kept)) => left = left.saturating_sub(kept),
                    Ok(Lowered::Wait) => {
                        report.settling += 1;
                        continue;
                    }
                    Err(e) => {
                        // Nothing is minted beside a key whose limit could
                        // not be lowered: asked again on the next pass.
                        if pass.stopped().is_none() {
                            report.errors.push(format!(
                                "a model key request for task {} waits: the old key's limit could not be lowered ({e})",
                                batonly_core::log::untrusted(&task_id)
                            ));
                        }
                        continue;
                    }
                }
            }
            let Some(limit) = Some(left).filter(|l| *l >= MIN_LIMIT_PICO).map(usd_at_most) else {
                // Nothing left of the task's cap, counting every attempt of
                // its tree (#742): no new key, and final (it fails closed
                // and keeps the cap; it is not held for a later pass). Said
                // every time the request is dropped for it (B asks once
                // per key, so for an `expiring` one the key it has is its
                // last: the attempt ends `key_expired`).
                if held > 0 || reason == "expiring" {
                    batonly_core::elog!("{}", no_new_key(&task_id, reason, held > 0));
                }
                self.store.delete_meta(&key)?;
                self.store
                    .delete_meta(&format!("{RENEWAL_SETTLE}{}", view.local_id))?;
                // `missing`: every key of the task was switched off above,
                // and each counts at its full limit from here on, so no
                // later request gets one either. The task is ended rather
                // than left waiting for a key until its old one expires.
                if reason == "missing"
                    && let Err(e) = self.end_without_key(&view, &peer, NO_KEY_LEFT)
                {
                    // The task ID is B's.
                    report.errors.push(format!(
                        "task {} gets no new model key and could not be canceled: {e}",
                        batonly_core::log::untrusted(&task_id)
                    ));
                }
                continue;
            };
            match self
                .mint_for(
                    provider,
                    &view.local_id,
                    &peer,
                    &limit,
                    &caps,
                    true,
                    true,
                    Some(ends),
                )
                .await
            {
                Ok(cred) => {
                    let mut b = Map::new();
                    b.insert("task_id".into(), json!(task_id));
                    b.insert(
                        "credential".into(),
                        serde_json::to_value(&cred).map_err(|e| invalid(e.to_string()))?,
                    );
                    let mut out = Out::new(&peer, "credential.provide", b);
                    // Its envelope, noted with the key: until the relay has
                    // taken it, the key has not left this device.
                    let envelope = batonly_core::envelope::new_envelope_id(super::now())
                        .map_err(|e| RequesterError::Seal(e.to_string()))?;
                    // In the provide's transaction: the keys it replaces (B
                    // no longer has a `missing` one; an `expiring` one stays
                    // live until B releases it, once no call of B's uses it,
                    // or until its own deadline, within RENEW_WINDOW_MS:
                    // #195), the new key no longer pending,
                    // and the request answered. A crash before it changes
                    // none of them.
                    for e in replaced {
                        // The row as stored now (its usage was just noted).
                        let mut e = self.ledger_entry(&e.credential_id)?.unwrap_or(e);
                        if reason == "missing" {
                            e.state = "released".into();
                        } else {
                            e.superseded_ms = Some(now);
                        }
                        out.meta.push(ledger_meta(&e)?);
                    }
                    out.meta.push(self.sent_row(
                        cred.credential_id.as_str(),
                        envelope.as_str(),
                        unused,
                    )?);
                    out.meta.push((key.clone(), String::new()));
                    out.id = Some(envelope);
                    self.queue(out)?;
                    self.store.delete_meta(&key)?;
                    self.store
                        .delete_meta(&format!("{RENEWAL_SETTLE}{}", view.local_id))?;
                    report.renewed += 1;
                }
                Err(e) => {
                    if pass.stopped().is_none() {
                        report.errors.push(e.to_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// End `view`, a task whose `missing` request gets no key and never
    /// will: its keys are switched off, and what its spend cap has left is
    /// held by the keys B had (a call admitted on one is booked only when
    /// it ends, and A can't tell a key B lost unused from one with calls
    /// still running, so none of it can be handed out again). Without
    /// this B's connector would keep the task waiting for a key until the
    /// lost one's deadline. A cancels it at B (`CancelTask`) and says why
    /// in its timeline; A's user can send it again, with a spend cap of
    /// its own. Once per task: asked again, nothing more is queued.
    fn end_without_key(
        &mut self,
        view: &TaskView,
        peer: &DeviceId,
        why: &'static str,
    ) -> Result<()> {
        let Some(mut t) = self.store.task(&view.local_id)? else {
            return Ok(());
        };
        let told = t
            .timeline
            .iter()
            .any(|l| l.speaker == Speaker::System && l.text == why);
        if told || !t.can_cancel() {
            return Ok(());
        }
        t.timeline.push(TimelineEntry {
            at: crate::clock::rfc3339(now_ms()),
            speaker: Speaker::System,
            text: why.into(),
        });
        t.touch();
        self.a2a(
            peer,
            "CancelTask",
            super::cancel_params(&t),
            None,
            &t.local_id,
            Some(&t),
        )?;
        // The task ID is B's.
        let line = if why == NO_KEY_PARENT_GONE {
            "its model key was reported lost and the task record of the attempt it follows is missing"
        } else {
            "its model key was reported lost and its spend cap has nothing left for another"
        };
        batonly_core::elog!(
            "batonly: canceled task {}: {line}",
            batonly_core::log::untrusted(t.task_id.as_deref().unwrap_or(&t.local_id))
        );
        Ok(())
    }

    /// B reported the key `asked` of a task missing: it holds no key of
    /// the task. Every one of `keys` (the task's) that is still live is
    /// released and switched off at the provider now, before a new one is
    /// sized, where it used to be released only once the new key was on
    /// its way. A B that does hold the key loses it by its own word.
    ///
    /// The key B named keeps its request open ([`LedgerEntry::reask_ms`])
    /// for the passes the renewal waits. A disable that fails is retried
    /// like any finished key's, at the start of the next pass.
    async fn release_for_renewal(
        &self,
        pass: &Arc<Pass>,
        keys: &[LedgerEntry],
        asked: Option<&str>,
        now: u64,
    ) -> Result<()> {
        for k in keys.iter().filter(|e| e.state == "live") {
            // The row as stored now.
            let mut e = self
                .ledger_entry(&k.credential_id)?
                .unwrap_or_else(|| k.clone());
            e.state = "released".into();
            if asked == Some(e.credential_id.as_str()) {
                e.reask_ms = Some(now);
            }
            // Released first: after a crash, the next pass disables it.
            self.put_ledger(&e)?;
            let Some(h) = e.handle.clone() else {
                continue;
            };
            if pass.stopped().is_some() {
                continue;
            }
            let r = self.disable_key(pass, &mut e, &h, now).await;
            self.put_ledger(&e)?;
            match r {
                Ok(_) | Err(crate::credentials::CredentialError::Skipped(_)) => {}
                Err(_) if pass.stopped().is_some() => {}
                Err(_) if self.key_state(&h) == KeyState::Unseen => {}
                Err(x) => {
                    batonly_core::elog!("batonly: could not disable model key {}: {x}", e.name);
                }
            }
        }
        Ok(())
    }

    /// Whether a renewal of `view`'s key `asked` may be sized now from
    /// `provider_pico`, the provider's figure for the task's `keys` just
    /// read: only once it has settled (the module docs).
    ///
    /// - The figure must have stood: two reads at least
    ///   [`RENEWAL_SETTLE_STABLE_MS`] apart with no rise. (A figure noted
    ///   never goes down: a read that shows less is a stale one.)
    /// - `missing`: every key of the task that could spend must have been
    ///   switched off for [`RENEWAL_SETTLE_AFTER_DISABLE_MS`], or be
    ///   deleted, or be out of this management key's sight, where it counts
    ///   at its full limit. A disabled key of a task whose request waits is
    ///   not deleted ([`Self::request_waits`]); one deleted before its
    ///   figure settled, or without being disabled at all (a provider that
    ///   can't disable keys, or a disable that kept failing: deleting it is
    ///   what stopped it), counts at its full limit
    ///   ([`Self::final_figure`]), so a deleted key's figure is one that
    ///   settled or the most it could be.
    /// - Past [`RENEWAL_SETTLE_MAX_MS`] of waiting: a `missing` renewal is
    ///   refused ([`Settled::No`]); an `expiring` one, whose key stays
    ///   live, is sized with a margin ([`Settled::Margin`]).
    ///
    /// The wait is kept in the store, so a later run carries it on. A gap
    /// longer than the whole wait with nobody looking starts the count
    /// again, from the figure read then: for `missing` the keys were off
    /// meanwhile, and a figure that rose once over an hour is not one
    /// still rising; for `expiring` the margin is the rate seen since.
    fn renewal_settle(
        &self,
        view: &TaskView,
        keys: &[LedgerEntry],
        asked: Option<&str>,
        reason: &str,
        provider_pico: u128,
        now: u64,
    ) -> Result<Settled> {
        let limits = self.renewal_settle;
        let key = format!("{RENEWAL_SETTLE}{}", view.local_id);
        let pico = |s: &str| s.parse::<u128>().unwrap_or(0);
        let missing = reason == "missing";
        let stored = self
            .store
            .meta(&key)?
            .and_then(|v| serde_json::from_str::<SettleRow>(&v).ok())
            .filter(|r| r.asked.as_deref() == asked && r.reason == reason);
        let fresh = stored.is_none();
        let mut row = stored.unwrap_or_else(|| SettleRow {
            asked: asked.map(str::to_owned),
            reason: reason.to_owned(),
            since_ms: now,
            first_pico: provider_pico.to_string(),
            figure_pico: provider_pico.to_string(),
            figure_ms: now,
            read_ms: now,
            lowered_ms: None,
        });
        if now.saturating_sub(row.read_ms) > limits.longest {
            row.since_ms = now;
            row.first_pico = provider_pico.to_string();
        }
        if provider_pico > pico(&row.figure_pico) {
            row.figure_pico = provider_pico.to_string();
            row.figure_ms = now;
        }
        row.read_ms = now;
        let stood = now.saturating_sub(row.figure_ms) >= limits.stable;
        // A key in an account the current management key can't see can be
        // neither switched off nor read: it counts at its full limit
        // already ([`Self::provider_spend`]), so there is nothing of it to
        // wait for.
        let off = !missing
            || keys
                .iter()
                .filter(|e| e.state != "deleted")
                .filter_map(|e| e.handle.as_deref().map(|h| (e, h)))
                .filter(|(_, h)| self.key_state(h) != KeyState::Unseen)
                .all(|(e, _)| {
                    e.disabled_ms
                        .is_some_and(|t| now.saturating_sub(t) >= limits.after_disable)
                });
        let waited = now.saturating_sub(row.since_ms);
        let answer = if stood && off {
            Settled::Yes
        } else if waited < limits.longest {
            Settled::Wait
        } else if missing {
            Settled::No
        } else {
            // As much again as the figure rose in one booking window, at
            // the rate seen over the wait.
            let rise = pico(&row.figure_pico).saturating_sub(pico(&row.first_pico));
            Settled::Margin(
                rise.saturating_mul(u128::from(limits.after_disable))
                    .div_ceil(u128::from(waited.max(1))),
            )
        };
        if answer == Settled::No {
            self.store.delete_meta(&key)?;
        } else {
            let text = serde_json::to_string(&row).map_err(|e| invalid(e.to_string()))?;
            self.store.set_meta(&key, &text)?;
        }
        if fresh && answer == Settled::Wait {
            batonly_core::elog!(
                "batonly: a model key request for task {} ({}) waits until what its earlier key spent has settled at the provider",
                batonly_core::log::untrusted(view.task_id.as_deref().unwrap_or(&view.local_id)),
                shown_request_reason(reason)
            );
        }
        Ok(answer)
    }

    /// Whether B's `missing` request for a key of `view` is sized as if no
    /// key of the task had been used (its earlier keys at their figure,
    /// not at their limit): only when nothing A has seen says otherwise
    /// (the task never reported working or waiting for input, no start of
    /// its wall clock, no usage record with turns or a cost, and the
    /// provider's figure for its keys, `provider_pico`, at zero), and at
    /// most [`MAX_UNUSED_MISSING`] times over its resubmission chain (the
    /// attempts B rejected or never took included: rejecting an attempt
    /// does not buy another). That is the case an honest connector asks
    /// for one: a task still queued, whose key was lost in a restart.
    ///
    /// - A resubmission carries the first attempt's wall-clock start from
    ///   the moment it is sent (task-lifecycle.md § Resubmission), so for
    ///   one that start says nothing of this attempt: it counts only for
    ///   a first attempt.
    /// - Never once a key of the task had its limit lowered
    ///   ([`LedgerEntry::lowered_ms`]): calls running on it then may book
    ///   past the lower limit, beside the key that followed, and a key at
    ///   B's word on top would add a third round to those two.
    fn missing_unused(&self, view: &TaskView, provider_pico: u128) -> Result<bool> {
        use crate::model::TaskState;
        if provider_pico > 0
            || matches!(
                view.state,
                Some(TaskState::Working | TaskState::InputRequired)
            )
            || (view.resubmit_of.is_none() && view.wall_clock_started_at.is_some())
        {
            return Ok(false);
        }
        if let Some(u) = &view.usage {
            let cost = u.cost_usd.as_deref().map(str::parse::<Usd>);
            let spent = match cost {
                None => false,
                Some(Ok(c)) => c.picodollars() > 0,
                Some(Err(_)) => true,
            };
            if u.turns > 0 || spent {
                return Ok(false);
            }
        }
        // Attempts B rejected or never took count with the chain: B had
        // their keys all the same.
        let chain: std::collections::HashSet<String> = self
            .chain_with_siblings(view)?
            .into_iter()
            .map(|t| t.local_id)
            .collect();
        let ledger = self.ledger()?;
        if ledger
            .iter()
            .any(|e| e.local_id == view.local_id && e.lowered_ms.is_some())
        {
            return Ok(false);
        }
        let taken = ledger
            .iter()
            .filter(|e| e.unused_missing_ms.is_some() && chain.contains(&e.local_id))
            .count();
        Ok(taken < MAX_UNUSED_MISSING)
    }

    /// What `keys` may still add to their figure, in picodollars: each
    /// one's limit less what is noted for it. A call admitted on a key is
    /// booked only when it ends, also after the key was switched off or
    /// deleted, and A can't tell how long one runs: so every key that
    /// reached B counts at its full limit for the rest of its task, its
    /// figure settled or not, deleted or not, however B times its asks.
    /// (An `expiring` key's limit is lowered before it is replaced, so it
    /// counts at little more than it spent.) Add nothing: a key that never
    /// reached B, and one the current management key can't see (already
    /// counted at its full limit, [`Self::provider_spend`]).
    ///
    /// A key B reported lost, replaced at B's word that it was not used
    /// ([`Self::missing_unused`]), counted at its figure for that one
    /// renewal only (the caller leaves this out for it). For every key
    /// sized after, it counts at its full limit here like any other: with
    /// the key that replaced it, the cap is then held in full, so the
    /// attempt gets no further key, and calls in flight on the lost key
    /// and at a later lowering can't both be paid for.
    ///
    /// Read from the rows as stored now. A key with neither its limit nor
    /// its task's cap on record counts as everything.
    fn headroom_pico(&self, keys: &[LedgerEntry]) -> Result<u128> {
        let ledger = self.ledger()?;
        let mut total: u128 = 0;
        for k in keys {
            let e = ledger
                .iter()
                .find(|r| r.credential_id == k.credential_id)
                .cloned()
                .unwrap_or_else(|| k.clone());
            let Some(h) = e.handle.as_deref() else {
                continue;
            };
            if !self.may_spend(&e) || self.key_state(h) == KeyState::Unseen {
                continue;
            }
            let Some(limit) = self.full_limit(&e)? else {
                return Ok(u128::MAX);
            };
            let noted = noted_usage(&e).map_or(0, |u| u.picodollars());
            total = total.saturating_add(limit.saturating_sub(noted));
        }
        Ok(total)
    }

    /// Lower the limit of `old`, the key an `expiring` renewal replaces,
    /// before the new key is sized: to what is noted for it, plus `margin`
    /// (its figure may still move), plus a slice of `left` (what the cap
    /// has left beyond what is spent and held) for the calls B starts on it
    /// before it switches ([`Self::expiring_slice`]). Never raised, never
    /// below the smallest limit.
    ///
    /// Calls admitted under the old limit are booked only when they end,
    /// so the new key is sized from the lower limit only once `old`'s
    /// figure has stood since the lowering ([`Self::stood_since`]): until
    /// then the request waits ([`Lowered::Wait`]), for at most
    /// [`RENEWAL_SETTLE_MAX_MS`] from the lowering
    /// ([`Self::after_lowering`]). A task that keeps working never lets
    /// its figure stand, and would use up its slice waiting: past that
    /// time the new key is sized from what has landed, with the caller's
    /// `margin` (the rate seen during the wait) counted on top. With
    /// settle times of zero that is at once.
    ///
    /// Only this request's own lowering (`own_ms`, noted in its wait,
    /// [`SettleRow::lowered_ms`]) is waited on as it is, and only while the
    /// key has not been lowered since. Any other (an earlier request's, or
    /// a lowered ceiling's, before or after this request's own) starts
    /// afresh: the limit is lowered again to the figure plus the slice if
    /// that is lower, and the wait counts from there. If it can't be
    /// lowered further, the latest lowering still has to have stood (or
    /// its wait to be over) before anything is sized from it.
    ///
    /// Returns what that leaves `old` able to add, beyond its figure and
    /// the margin already counted as spent: the slice, or with a provider
    /// that can't lower limits, all its limit still unspent.
    ///
    /// # Errors
    ///
    /// The provider refused, failed, or does not show the lower limit:
    /// nothing is to be minted beside `old` now.
    async fn lower_replaced(
        &self,
        provider: &Arc<dyn CredentialProvider>,
        old: &LedgerEntry,
        margin: u128,
        left: u128,
        own_ms: Option<u64>,
    ) -> std::result::Result<Lowered, String> {
        let mut row = self
            .ledger_entry(&old.credential_id)
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| old.clone());
        // The figure the caller counted as spent, with its margin.
        let base = noted_usage(&row)
            .map_or(0, |u| u.picodollars())
            .saturating_add(margin);
        let Some(limit) = self.full_limit(&row).map_err(|e| e.to_string())? else {
            return Ok(Lowered::Kept(u128::MAX));
        };
        // Lowered on an earlier pass of this request, and not since.
        if let Some(at) = own_ms.filter(|at| row.lowered_ms.is_none_or(|l| l <= *at)) {
            return Ok(self.after_lowering(&row, at, limit, base));
        }
        let target = base
            .saturating_add(self.expiring_slice(margin, left))
            .max(MIN_LIMIT_PICO)
            .min(limit);
        let Some(h) = row.handle.clone() else {
            return Ok(Lowered::Kept(limit.saturating_sub(base)));
        };
        if target >= limit {
            // Nothing to lower now. Lowered for an earlier request: calls
            // admitted before that lowering may still be booking, so the
            // same wait holds, counted from it.
            return Ok(match row.lowered_ms {
                Some(at) => self.after_lowering(&row, at, limit, base),
                None => Lowered::Kept(limit.saturating_sub(base)),
            });
        }
        let lower = usd_at_most(target);
        match provider.set_limit(&h, &lower).await {
            Ok(Some(shown)) => {
                let at = now_ms();
                // Counted at what the key shows, when that reads above
                // what was asked (by how the number is written).
                let lower = if shown > lower { shown } else { lower };
                let target = lower.picodollars();
                row.limit_usd = Some(lower.to_string());
                row.lowered_ms = Some(at);
                self.put_ledger(&row).map_err(|e| e.to_string())?;
                // This request's own: its wait counts from here.
                self.note_own_lowering(&row.local_id, at)
                    .map_err(|e| e.to_string())?;
                // Read again: with no settle time to wait, it may be sized
                // now.
                match provider.usage(&h).await {
                    Ok(Some(u)) => {
                        note_usage(&mut row, &u, self.longest_settle_ms());
                        self.put_ledger(&row).map_err(|e| e.to_string())?;
                    }
                    Ok(None) | Err(_) => return Ok(Lowered::Wait),
                }
                Ok(self.after_lowering(&row, at, target, base))
            }
            // This provider can't: the key counts at its full limit.
            Ok(None) => Ok(Lowered::Kept(limit.saturating_sub(base))),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Note in `local_id`'s renewal wait ([`SettleRow::lowered_ms`]) that
    /// its request lowered the old key's limit at `at`. No wait stored:
    /// nothing to note (the next pass starts one, and lowers again only
    /// if that is lower).
    fn note_own_lowering(&self, local_id: &str, at: u64) -> Result<()> {
        let key = format!("{RENEWAL_SETTLE}{local_id}");
        let Some(mut row) = self
            .store
            .meta(&key)?
            .and_then(|v| serde_json::from_str::<SettleRow>(&v).ok())
        else {
            return Ok(());
        };
        row.lowered_ms = Some(at);
        let text = serde_json::to_string(&row).map_err(|e| invalid(e.to_string()))?;
        self.store.set_meta(&key, &text)?;
        Ok(())
    }

    /// The slice of `left` (what the cap has left beyond what is spent and
    /// held) that the key an `expiring` renewal replaces keeps, on top of
    /// its figure and `margin`: a tenth of it, for the calls B starts on
    /// the old key before it switches; and for a task that keeps working
    /// (`margin` above zero: what it spends in
    /// [`RENEWAL_SETTLE_AFTER_DISABLE_MS`] at the rate seen), as many
    /// margins as the wait after the lowering can last
    /// ([`RENEWAL_SETTLE_MAX_MS`]), if that is more. With the margin
    /// itself, the old key then covers the whole wait at that rate and one
    /// booking window more (what is booked late, and the pass that mints),
    /// so the task is not refused a call before its new key is there.
    /// Never more than `left`. Whatever the slice, it comes off the new
    /// key: the two limits add up to the same.
    fn expiring_slice(&self, margin: u128, left: u128) -> u128 {
        let limits = self.renewal_settle;
        let windows = limits.longest.div_ceil(limits.after_disable.max(1));
        (left / EXPIRING_SLICE_PARTS)
            .max(margin.saturating_mul(u128::from(windows)))
            .min(left)
    }

    /// What `old`, whose limit (`limit`, picodollars) was lowered at `at`,
    /// may still add beyond `base` (its figure and the margin, already
    /// counted as spent), once the new key may be sized: its figure has
    /// stood since the lowering ([`Self::stood_since`]), or the wait
    /// since the lowering has lasted [`RENEWAL_SETTLE_MAX_MS`]. Until
    /// then, [`Lowered::Wait`].
    ///
    /// Either way the two keys' limits add up to no more than the cap had
    /// left: `old` keeps `limit`, and the new key gets the rest. A figure
    /// (with its margin) already past `limit` leaves `old` nothing more,
    /// and comes off the new key in full.
    fn after_lowering(&self, old: &LedgerEntry, at: u64, limit: u128, base: u128) -> Lowered {
        let now = now_ms();
        let waited_out = now.saturating_sub(at) >= self.renewal_settle.longest;
        if waited_out || self.stood_since(old, at, now) {
            Lowered::Kept(limit.saturating_sub(base))
        } else {
            Lowered::Wait
        }
    }

    /// Whether key `e`'s figure has stood since `at` (when its limit was
    /// lowered): read at least [`RENEWAL_SETTLE_AFTER_DISABLE_MS`] after
    /// it, and unchanged since `at` (or since it last rose) for
    /// [`RENEWAL_SETTLE_STABLE_MS`].
    fn stood_since(&self, e: &LedgerEntry, at: u64, now: u64) -> bool {
        let limits = self.renewal_settle;
        let (Some(read), Some(rose)) = (e.usage_read_ms, e.usage_rose_ms) else {
            return false;
        };
        read >= at
            && read.saturating_sub(rose.max(at)) >= limits.stable
            && now.saturating_sub(at) >= limits.after_disable
            && read.saturating_sub(at) >= limits.after_disable
    }

    /// What `view` has spent: the larger of B's last usage record and the
    /// provider's own per-key usage of its `keys`, so a B that
    /// under-reports does not get a fuller key.
    pub(super) async fn spent_by(
        &self,
        provider: &Arc<dyn CredentialProvider>,
        view: &TaskView,
        keys: &[LedgerEntry],
    ) -> Result<Spent> {
        let (provider_pico, unknown) = self.provider_spend(provider, keys).await?;
        Ok(Spent {
            usd: spent_of(view, provider_pico, 0),
            unknown,
        })
    }

    /// The first key of `view`, a new attempt B's connector started by
    /// itself (task-lifecycle.md § Resubmission, automatic; usage.md §
    /// Ending): only for `missing` naming no key, only for an attempt A
    /// itself linked to one of its tasks from that peer (`resubmit_of`,
    /// the old one marked resubmitted by B's `resubmitted_as`), capped at
    /// what the old attempt left of its spend cap, at the new one's cap
    /// and at A's ceiling; that is stored as the new attempt's cap. The
    /// old attempt's keys are released, never reused.
    #[allow(clippy::too_many_lines)] // one request, each check in turn
    async fn first_key(
        &mut self,
        provider: &Arc<dyn CredentialProvider>,
        view: &TaskView,
        peer: &DeviceId,
        asked: Option<&str>,
        reason: &str,
    ) -> Result<FirstKey> {
        if reason != "missing" || asked.is_some() {
            return Ok(FirstKey::Refused("it names no key of this task".into()));
        }
        // As for A's own resubmission (`resubmit_check`): not under a
        // revoked or expired grant (#142, F6), nor for a mode the grant no
        // longer allows the agent.
        if let Some(why) = self.grant_refuses_key(peer, view)? {
            return Ok(FirstKey::Refused(why));
        }
        let old = view
            .resubmit_of
            .as_deref()
            .map(|o| self.store.task(o))
            .transpose()?
            .flatten();
        let Some(old) = old.filter(|o| {
            o.resubmitted
                && super::own_caps::a_pays_mode(o.mode)
                && Self::task_peer(o).ok().as_ref() == Some(peer)
        }) else {
            return Ok(FirstKey::Refused(
                "not an attempt B resubmitted from one of this device's tasks".into(),
            ));
        };
        // A cancel by A reaches the attempts B starts from the task: no key
        // for them (audit M2-04).
        match self.cancel_asked_in_chain(&old) {
            Ok(false) => {}
            Ok(true) => {
                return Ok(FirstKey::Refused(
                    "A canceled the task this attempt follows".into(),
                ));
            }
            // Nothing is minted now; the request waits for a later pass.
            Err(e) => return Ok(FirstKey::Later(e.to_string())),
        }
        let left = match self
            .remaining_caps(provider, &old, Some(&view.local_id))
            .await
        {
            Ok(c) => c.spend_usd,
            // What the old attempt spent isn't known yet.
            Err(e) => return Ok(FirstKey::Later(e.to_string())),
        };
        let limit = match (left, view.effective_caps().spend_usd) {
            (Some(l), Some(c)) => Some(if l.picodollars() <= c.picodollars() {
                l
            } else {
                c
            }),
            (l, None) => l,
            (None, Some(_)) => None,
        };
        // Within A's ceiling, also as the attempt's stored cap.
        let ceiling = match self.key_ceiling() {
            Ok(c) => c,
            Err(e) => return Ok(FirstKey::Later(e.to_string())),
        };
        let Some(limit) = limit.map(|l| ceiling.clamp_limit(&l)).filter(mintable) else {
            return Ok(FirstKey::Refused("the spend cap is used up".into()));
        };
        // The attempt's cap is what was left: renewals and later attempts
        // count from it, not from the cap B named.
        let mut caps = view.caps.clone();
        if caps.spend_usd.as_ref() != Some(&limit) {
            let mut stored = self
                .store
                .task(&view.local_id)?
                .unwrap_or_else(|| view.clone());
            stored.caps.spend_usd = Some(limit.clone());
            stored.touch();
            self.store.put_task(&stored)?;
            caps = stored.caps;
        }
        // The key lives as long as the wall clock that holds, B's included.
        let caps = match &view.b_caps {
            Some(b) => caps.tighter(b),
            None => caps,
        };
        // And no longer than the chain's wall clock by A's clock: it runs
        // from the first attempt, so the old attempt's end bounds it too
        // (and the ends of the attempts before it that B started itself).
        let ends = self
            .chain_wall_clock_end_ms(view)?
            .min(wall_clock_end_ms(&old));
        if now_ms() >= ends {
            return Ok(FirstKey::Refused("the task's wall clock has ended".into()));
        }
        let limit = match self.less_held_back(provider, view, limit).await? {
            Ok(l) => l,
            Err(answer) => return Ok(answer),
        };
        let minted = self
            .mint_for(
                provider,
                &view.local_id,
                peer,
                &limit,
                &caps,
                false,
                true,
                Some(ends),
            )
            .await;
        let cred = match minted {
            Ok(c) => c,
            Err(e) => return Ok(FirstKey::Later(e.to_string())),
        };
        // Noted with the key: this attempt is B's own, so its renewals
        // are bound by the chain's wall clock too.
        if let Some(mut row) = self.ledger_entry(cred.credential_id.as_str())? {
            row.auto_attempt_ms = Some(now_ms());
            self.put_ledger(&row)?;
        }
        let mut b = Map::new();
        b.insert("task_id".into(), json!(view.task_id));
        b.insert(
            "credential".into(),
            serde_json::to_value(&cred).map_err(|e| invalid(e.to_string()))?,
        );
        let mut out = Out::new(peer, "credential.provide", b);
        let envelope = batonly_core::envelope::new_envelope_id(super::now())
            .map_err(|e| RequesterError::Seal(e.to_string()))?;
        // In the provide's transaction: the old attempt's keys released
        // (never reused) and the new one no longer pending.
        for mut e in self
            .ledger()?
            .into_iter()
            .filter(|e| e.local_id == old.local_id && e.state == "live")
        {
            e.state = "released".into();
            out.meta.push(ledger_meta(&e)?);
        }
        out.meta
            .push(self.sent_row(cred.credential_id.as_str(), envelope.as_str(), false)?);
        out.id = Some(envelope);
        self.queue(out)?;
        Ok(FirstKey::Sent)
    }

    /// `limit`, the first key of attempt `view`, less what earlier first
    /// keys of the attempt spent: one that was held back may have reached
    /// B. (It comes off the new key, not off the attempt's cap, which
    /// later keys are sized from together with that spend.) Or how the
    /// request is answered instead: later, while that spend isn't known,
    /// or refused, when nothing is left.
    async fn less_held_back(
        &self,
        provider: &Arc<dyn CredentialProvider>,
        view: &TaskView,
        limit: Usd,
    ) -> Result<std::result::Result<Usd, FirstKey>> {
        let own: Vec<LedgerEntry> = self
            .ledger()?
            .into_iter()
            .filter(|e| e.local_id == view.local_id && !e.unsent)
            .collect();
        if own.is_empty() {
            return Ok(Ok(limit));
        }
        let spent = self.spent_by(provider, view, &own).await?;
        if spent.unknown {
            return Ok(Err(FirstKey::Later(
                "what a key held back for this attempt spent isn't known yet".into(),
            )));
        }
        // Nor while its figure may still move: the provider books late. A
        // deleted key's figure is final (or its full limit,
        // [`Self::final_figure`]); one this management key can't see
        // counts at its full limit already.
        let settling = self.ledger()?.into_iter().any(|e| {
            e.local_id == view.local_id
                && !e.unsent
                && e.state != "deleted"
                && !e
                    .handle
                    .as_deref()
                    .is_some_and(|h| self.key_state(h) == KeyState::Unseen)
                && !self.figure_settled(&e)
        });
        if settling {
            return Ok(Err(FirstKey::Later(
                "what a key held back for this attempt spent is still being booked".into(),
            )));
        }
        let left = match &spent.usd {
            Some(s) => usd_minus(&limit, s),
            None => Some(limit),
        };
        Ok(left
            .filter(mintable)
            .ok_or_else(|| FirstKey::Refused("the spend cap is used up".into())))
    }

    /// Why `view`, a running task A pays for, gets no key from `peer`'s
    /// grant as it stands, if it doesn't: the grant is gone, revoked or
    /// expired, or no longer allows the task's agent its mode. The same
    /// for a task's first key, a renewal and a resubmission.
    fn grant_refuses_key(&self, peer: &DeviceId, view: &TaskView) -> Result<Option<String>> {
        let Some(g) = self.grant(peer)?.filter(|g| {
            g.status != batonly_core::grant::GrantStatus::Revoked && !g.is_expired_at(now())
        }) else {
            return Ok(Some(
                "the grant from that peer is gone, was revoked or has expired".into(),
            ));
        };
        let allowed = g
            .agent(&view.agent_name)
            .is_some_and(|a| super::own_caps::mode_allowed(a, view.mode));
        Ok((!allowed).then(|| super::own_caps::mode_not_allowed(view.mode).to_string()))
    }

    /// Key `credential_id`'s ledger row with `pending` cleared and the
    /// envelope that carries it noted, as a meta write for the transaction
    /// that queues its `credential.provide`.
    fn sent_row(
        &self,
        credential_id: &str,
        envelope: &str,
        unused_missing: bool,
    ) -> Result<(String, String)> {
        let mut e = self
            .ledger_entry(credential_id)?
            .ok_or_else(|| invalid("the new key's ledger row is gone"))?;
        e.pending = false;
        e.provide_env = Some(envelope.to_owned());
        e.unused_missing_ms = unused_missing.then(now_ms);
        ledger_meta(&e)
    }

    /// Note, on each key whose `credential.provide` has left the outbox
    /// (the relay took it), when A first saw that
    /// ([`LedgerEntry::provide_taken_ms`]). Store only.
    pub(super) fn note_provides_taken(&self) -> Result<()> {
        let waiting: Vec<LedgerEntry> = self
            .ledger()?
            .into_iter()
            .filter(|e| e.provide_env.is_some() && e.provide_taken_ms.is_none())
            .collect();
        if waiting.is_empty() {
            return Ok(());
        }
        let queued: std::collections::HashSet<String> = self
            .store
            .outbox_pending()?
            .into_iter()
            .map(|o| o.envelope_id)
            .collect();
        let now = now_ms();
        for mut e in waiting {
            if e.provide_env
                .as_ref()
                .is_some_and(|id| !queued.contains(id))
            {
                e.provide_taken_ms = Some(now);
                self.put_ledger(&e)?;
            }
        }
        Ok(())
    }

    /// When the relay took the key that replaced `e` (an `expiring`
    /// renewal): the next key of its task that B is known to get, if A
    /// saw its `credential.provide` leave the outbox.
    fn replacement_taken_ms(&self, e: &LedgerEntry) -> Option<u64> {
        self.ledger()
            .ok()?
            .into_iter()
            .filter(|o| {
                o.local_id == e.local_id
                    && o.credential_id != e.credential_id
                    && o.created_ms >= e.created_ms
                    && !o.unsent
                    && o.withheld_ms.is_none()
            })
            .min_by_key(|o| o.created_ms)?
            .provide_taken_ms
    }

    /// `peer` was just flagged (a safety code check failed or did not
    /// finish): the keys answering its requests whose `credential.provide`
    /// is still in the outbox are held back. For each, in one store
    /// transaction, the envelope is taken out of the outbox and the ledger
    /// rows are written; a key is marked held back only if its envelope
    /// was still there, and if anything fails nothing changes.
    ///
    /// The relay may already hold an envelope it has not confirmed, so a
    /// held-back key is not taken as unsent: it is released, which
    /// disables it at the provider first, reads what it spent and counts
    /// that as the task's spend, then deletes it
    /// ([`LedgerEntry::withheld_ms`]). The key it replaced, the last one B
    /// is known to have, can be asked for again once the pair is verified:
    /// an `expiring` one is the task's newest again, a `missing` one may be
    /// named again, whether it is still there or deleted by now
    /// ([`LedgerEntry::reask_ms`]). A key on its way in a `SendMessage` is
    /// not covered here: the send itself was checked when it was queued.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn withhold_queued_keys(&self, peer: &DeviceId) -> Result<usize> {
        let queued: std::collections::HashSet<String> = self
            .store
            .outbox_pending()?
            .into_iter()
            .filter(|e| e.peer == peer.as_str())
            .map(|e| e.envelope_id)
            .collect();
        self.withhold_keys_in(peer, &queued)
    }

    /// [`Self::withhold_queued_keys`] for the `credential.provide`
    /// envelopes in `queued` only (each taken out of the outbox with its
    /// key's rows). Returns how many keys were held back.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn withhold_keys_in(
        &self,
        peer: &DeviceId,
        queued: &std::collections::HashSet<String>,
    ) -> Result<usize> {
        if queued.is_empty() {
            return Ok(0);
        }
        let mut held = 0;
        for mut e in self.ledger()? {
            let Some(envelope) = e.provide_env.clone().filter(|id| queued.contains(id)) else {
                continue;
            };
            if e.peer != peer.as_str() || e.state != "live" || e.unsent || e.withheld_ms.is_some() {
                continue;
            }
            e.state = "released".into();
            e.withheld_ms = Some(now_ms());
            e.provide_env = None;
            let mut rows = vec![ledger_meta(&e)?];
            // The key it replaced: the newest other key of the task that B
            // is known to have had (the rows as they are now).
            let before = self
                .ledger()?
                .into_iter()
                .filter(|o| {
                    o.local_id == e.local_id
                        && o.peer == e.peer
                        && !o.unsent
                        && o.withheld_ms.is_none()
                        && o.credential_id != e.credential_id
                })
                .max_by_key(|o| o.created_ms);
            if let Some(mut o) = before {
                if o.state == "live" {
                    o.superseded_ms = None;
                } else {
                    o.reask_ms = Some(now_ms());
                }
                rows.push(ledger_meta(&o)?);
            }
            if self.store.outbox_withdraw(&envelope, &rows)? {
                held += 1;
            }
        }
        if held > 0 {
            self.keys_wanted
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(held)
    }

    /// Renewals so far over the resubmission chain that ends at `view`:
    /// each attempt's keys past its first, the attempts B rejected or
    /// never took included ([`Self::chain_with_siblings`]).
    pub(super) fn chain_renewals(&self, view: &TaskView) -> Result<usize> {
        let ledger = self.ledger()?;
        Ok(self
            .chain_with_siblings(view)?
            .iter()
            .map(|t| {
                ledger
                    .iter()
                    // A key held back before the relay confirmed it
                    // counts too: it was minted, and may have reached B.
                    .filter(|e| e.local_id == t.local_id && !e.unsent)
                    .count()
                    .saturating_sub(1)
            })
            .sum())
    }

    /// What the provider reports the task's keys have spent, in
    /// picodollars, noting each live key's figure in its ledger row (a
    /// removed key keeps the last figure noted); and whether the figure
    /// may be short, so that nothing must be decided on it.
    ///
    /// A key whose spend can't be read counts by why:
    ///
    /// - The read **failed** (OpenRouter answered with an error, the
    ///   network, the question whether the key is this account's failed):
    ///   what was noted, and the figure is flagged unknown, whatever the
    ///   key's state. The caller asks again later.
    /// - The key is **unseen** ([`KeyState`]: OpenRouter told the current
    ///   management key there is no such key; it is in another account):
    ///   it can spend up to its limit there and can never be read, so it
    ///   counts at its **full limit**, disabled or not, before and after
    ///   its deadline. With no limit on record, the task's own spend cap
    ///   stands in (no key of the task had more). A renewal or a
    ///   resubmission therefore never hands B more than the task's cap on
    ///   top of it. ([`Self::final_figure`] writes the same into the row
    ///   when it is marked deleted.)
    /// - Otherwise (the provider says it has nothing for it): what was
    ///   noted, as before.
    pub(super) async fn provider_spend(
        &self,
        provider: &Arc<dyn CredentialProvider>,
        keys: &[LedgerEntry],
    ) -> Result<(u128, bool)> {
        let mut total: u128 = 0;
        let mut unknown = false;
        for e in keys {
            let live = e.handle.as_deref().filter(|_| e.state != "deleted");
            let read = match live {
                Some(h) => provider.usage(h).await,
                None => Ok(None),
            };
            let mut known = noted_usage(e);
            if let Ok(Some(u)) = &read {
                // The row as stored now: `keys` may predate its disabling.
                let mut row = self
                    .ledger_entry(&e.credential_id)?
                    .unwrap_or_else(|| e.clone());
                note_usage(&mut row, u, self.longest_settle_ms());
                self.put_ledger(&row)?;
                known = noted_usage(&row);
            }
            let mut counted = known.map_or(0, |u| u.picodollars());
            match (live, &read) {
                (None, _) | (_, Ok(Some(_))) => {}
                (Some(h), _) if self.key_state(h) == KeyState::Unseen => {
                    match self.full_limit(e)? {
                        Some(limit) => counted = counted.max(limit),
                        // Neither its limit nor its task's cap is on
                        // record: nothing to count it at.
                        None => unknown = true,
                    }
                }
                // A read that failed says nothing: not even for a key this
                // account manages is the noted figure then the latest.
                (Some(_), Err(_)) => unknown = true,
                (Some(_), Ok(None)) => {}
            }
            total = total.saturating_add(counted);
        }
        Ok((total, unknown))
    }

    /// Before `e` is marked deleted: if what its key spent was never
    /// read to the end, the figure noted may be far too low, and its
    /// **full limit** is noted as its final spend instead (the task's cap,
    /// with no limit on record), so that a later renewal, resubmission or
    /// first key of a resubmission is sized as if the key had spent all
    /// it could. That is so when the key is not known to be the current
    /// management key's (it is in another account, or could never be
    /// asked about); and when its figure had not settled
    /// ([`Self::figure_settled`]): it was never disabled (the provider
    /// can't disable keys, or disabling kept failing, so deleting it is
    /// what stopped it, and what it spent until then is booked late), or
    /// it was still rising at the longest wait.
    fn final_figure(&self, e: &mut LedgerEntry) -> Result<()> {
        // A key that never reached B spent nothing, wherever it is.
        if !self.may_spend(e) {
            return Ok(());
        }
        let foreign = self.guard.as_ref().is_some_and(|g| g.charged_in_full(e));
        if !foreign && self.figure_settled(e) {
            return Ok(());
        }
        if let Some(limit) = self.full_limit(e)? {
            if !foreign {
                batonly_core::elog!(
                    "batonly: model key {} is deleted before its spend settled at OpenRouter; it counts at its full limit for its task",
                    e.name
                );
            }
            count_in_full(e, limit);
        }
        Ok(())
    }

    /// The most the key of `e` could spend, in picodollars: its limit, or
    /// without one on record its task's own spend cap (no key of the task
    /// was minted with more).
    pub(super) fn full_limit(&self, e: &LedgerEntry) -> Result<Option<u128>> {
        if let Some(l) = e.limit_usd.as_deref().and_then(|l| l.parse::<Usd>().ok()) {
            return Ok(Some(l.picodollars()));
        }
        Ok(self
            .store
            .task(&e.local_id)?
            .and_then(|t| t.caps.spend_usd)
            .map(|cap| cap.picodollars()))
    }

    /// What a ceiling lowered under a running task does to `e`, a live
    /// key of it, when the task's spend cap is `cap_after` picodollars
    /// from then on: the limit `e` may keep is what that cap has left
    /// beyond the task's other keys, each counted at its full limit as a
    /// renewal counts it ([`Self::headroom_pico`]), and no more than `e`
    /// has now. (A key lost before a `missing` renewal taken at B's word
    /// counts at its figure here, as it did when the key that replaced it
    /// was sized: that key is only ever lowered here, and would otherwise
    /// be switched off by any lower ceiling.) A key that has already spent more keeps
    /// exactly what is noted as spent: no further call is admitted on it.
    /// So the limits of the task's keys still add up to no more than the
    /// cap, and never rise.
    ///
    /// `lowered`: the limits other keys are being lowered to in the same
    /// pass (by credential ID, picodollars). Such a key counts at that
    /// limit, not at the one it still has: of two live keys of a task
    /// (one replaced by an `expiring` renewal, and the one that replaced
    /// it), the older is looked at first and the newer gets what the
    /// older no longer holds, so the pair adds up to the cap, not to less.
    ///
    /// [`CeilingFate::Off`]: a key with no handle or no limit on record
    /// (nor its task's cap), or one that would be left less than the
    /// smallest limit (the provider takes no limit of zero).
    ///
    /// `ledger`: every row, as stored now. Reads only.
    pub(super) fn ceiling_fate(
        &self,
        ledger: &[LedgerEntry],
        e: &LedgerEntry,
        cap_after: u128,
        lowered: &std::collections::HashMap<String, u128>,
    ) -> Result<CeilingFate> {
        let (Some(limit), Some(_)) = (self.full_limit(e)?, e.handle.as_ref()) else {
            return Ok(CeilingFate::Off);
        };
        let pico = |r: &LedgerEntry| noted_usage(r).map_or(0, |u| u.picodollars());
        let mut others: u128 = 0;
        for r in ledger
            .iter()
            .filter(|r| r.local_id == e.local_id && r.credential_id != e.credential_id && !r.unsent)
        {
            let taken_at_word = ledger.iter().any(|l| {
                l.local_id == r.local_id
                    && l.created_ms > r.created_ms
                    && l.unused_missing_ms.is_some()
            });
            let counted = if taken_at_word {
                pico(r)
            } else {
                let full = match lowered.get(&r.credential_id) {
                    Some(to) => Some(*to),
                    None => self.full_limit(r)?,
                };
                full.map_or(u128::MAX, |l| l.max(pico(r)))
            };
            others = others.saturating_add(counted);
        }
        let spent = pico(e);
        let target = limit
            .min(cap_after.saturating_sub(others))
            .max(spent)
            .min(limit);
        if target < MIN_LIMIT_PICO {
            return Ok(CeilingFate::Off);
        }
        let room = target.saturating_sub(spent) >= MIN_LIMIT_PICO;
        Ok(if target >= limit {
            CeilingFate::Keep { limit, room }
        } else {
            CeilingFate::Lower { to: target, room }
        })
    }

    /// Lower, at the provider, the limit of every live key a lowered
    /// ceiling left less than it had ([`LedgerEntry::ceiling_limit_usd`],
    /// set by [`Self::apply_key_ceiling`]): `PATCH limit`, read back. The
    /// key's task goes on within the new ceiling; nothing is switched off.
    /// The oldest key first, each sized from the rows as they are then
    /// ([`Self::lower_one_for_ceiling`]).
    ///
    /// A key that can't be lowered is switched off instead, as a lowered
    /// ceiling did before (released, [`LedgerEntry::over_ceiling`]), but
    /// only on the provider's own answer: a figure it gives no number
    /// for, a key it no longer knows, a provider that can't change
    /// limits, an update it refuses (a 4xx other than 408 and 429) or
    /// does not show when read back.
    ///
    /// While the provider can't be reached or does not answer (or the
    /// pass had stopped, or ran out of time), nothing is decided: the key
    /// stays as it is, to be lowered on the next pass, and the keys after
    /// it wait with it. A finished key could not be switched off then
    /// either. So too for an answer that may pass (an HTTP 408, 429 or
    /// 5xx, or one cut off), but only for the settle time from the first
    /// ([`LedgerEntry::lower_failed_ms`]), as a disable that keeps failing
    /// is ([`Self::disable_failing`]): past it, the key is switched off.
    ///
    /// Returns whether any key was switched off instead (it is disabled
    /// by [`Self::disable_finished`]).
    async fn lower_for_ceiling(&self, pass: &Arc<Pass>) -> Result<bool> {
        let mut switched_off = false;
        let mut pending: Vec<LedgerEntry> = self
            .ledger()?
            .into_iter()
            .filter(|e| e.ceiling_limit_usd.is_some())
            .collect();
        pending.sort_by_key(|e| e.created_ms);
        for mut e in pending {
            // Released or switched off meanwhile (its task ended, B let
            // it go): it goes as any finished key.
            if e.state != "live" || e.disabled_ms.is_some() {
                e.ceiling_limit_usd = None;
                self.put_ledger(&e)?;
                continue;
            }
            if pass.stopped().is_some() {
                break;
            }
            match self.lower_one_for_ceiling(pass, &mut e).await? {
                CeilingLowering::Later(why) => {
                    // What was read of its figure is kept.
                    self.put_ledger(&e)?;
                    // Once a pass (the keys after it wait with it). The
                    // task ID is B's.
                    let task = self.store.task(&e.local_id)?.and_then(|t| t.task_id);
                    batonly_core::elog!(
                        "{}",
                        lowering_waits(&e.name, task.as_deref().unwrap_or(&e.local_id), &why)
                    );
                    break;
                }
                CeilingLowering::Done(to) => {
                    e.ceiling_limit_usd = None;
                    e.lower_failed_ms = None;
                    if let Some(to) = to {
                        e.limit_usd = Some(to.to_string());
                        // Calls admitted under the limit it had may
                        // still be booking: as after the lowering for an
                        // `expiring` renewal.
                        e.lowered_ms = Some(now_ms());
                    }
                }
                CeilingLowering::Off(why) => {
                    batonly_core::elog!(
                        "batonly: model key {} could not be lowered to your new ceiling{}; it is switched off instead",
                        e.name,
                        why.map(|w| format!(" ({w})")).unwrap_or_default()
                    );
                    e.ceiling_limit_usd = None;
                    e.lower_failed_ms = None;
                    e.state = "released".into();
                    e.over_ceiling = true;
                    switched_off = true;
                }
            }
            self.put_ledger(&e)?;
        }
        Ok(switched_off)
    }

    /// Lower the limit of `e`, one live key a lowered ceiling left less
    /// ([`Self::lower_for_ceiling`]), at the provider.
    ///
    /// Its figure is read first (and noted in `e`), and what it may keep
    /// is worked out again from the rows as stored now
    /// ([`Self::ceiling_fate`]), not taken from what was noted when the
    /// ceiling was set: an older key of the task counts at the limit the
    /// provider has confirmed for it, or at its full limit if it could
    /// not be lowered, and a key that has meanwhile spent more than it
    /// was to keep gets its limit set to what it spent.
    async fn lower_one_for_ceiling(
        &self,
        pass: &Arc<Pass>,
        e: &mut LedgerEntry,
    ) -> Result<CeilingLowering> {
        let Some(h) = e.handle.clone() else {
            return Ok(CeilingLowering::Off(None));
        };
        match pass.usage(&h).await {
            Ok(Some(u)) => note_usage(e, &u, self.longest_settle_ms()),
            Ok(None) => {
                return Ok(CeilingLowering::Off(Some(
                    "the provider no longer knows it".into(),
                )));
            }
            Err(x) => return Ok(self.lowering_failed(e, &x)),
        }
        // The cap that holds for its task now (lowered with the ceiling).
        let cap = match (self.key_ceiling(), self.store.task(&e.local_id)?) {
            (Ok(ceiling), Some(t)) => t
                .effective_caps()
                .spend_usd
                .map_or(0, |c| ceiling.clamp_limit(&c).picodollars()),
            _ => {
                return Ok(CeilingLowering::Off(Some(
                    "your ceiling or its task can't be read".into(),
                )));
            }
        };
        let none = std::collections::HashMap::new();
        let to = match self.ceiling_fate(&self.ledger()?, e, cap, &none)? {
            CeilingFate::Keep { .. } => return Ok(CeilingLowering::Done(None)),
            CeilingFate::Off => return Ok(CeilingLowering::Off(None)),
            CeilingFate::Lower { to, .. } => usd_at_most(to),
        };
        Ok(match pass.set_limit(&h, &to).await {
            // Counted at what the key shows, when that reads above what
            // was asked (by how the number is written).
            Ok(Some(shown)) => CeilingLowering::Done(Some(if shown > to { shown } else { to })),
            Ok(None) => {
                CeilingLowering::Off(Some("this provider can't change a key's limit".into()))
            }
            Err(x) => self.lowering_failed(e, &x),
        })
    }

    /// What a failed call (`x`) while lowering `e` for a ceiling
    /// ([`Self::lower_one_for_ceiling`]) does to it.
    ///
    /// - No answer (the provider out of reach or silent, the connection
    ///   dropped, the pass stopped): nothing is decided, tried again on
    ///   the next pass.
    /// - An answer that may pass (an HTTP 408, 429 or 5xx, or one cut
    ///   off): tried again on the next pass, for the settle time from the
    ///   first such answer ([`LedgerEntry::lower_failed_ms`]); past it,
    ///   switched off. A provider that keeps failing must not leave a key
    ///   above the ceiling for long; one that fails once must not stop an
    ///   honest task.
    /// - Any other (a refusal, an answer that can't be read): switched
    ///   off at once.
    fn lowering_failed(
        &self,
        e: &mut LedgerEntry,
        x: &crate::credentials::CredentialError,
    ) -> CeilingLowering {
        use crate::credentials::CredentialError as E;
        match x {
            E::Skipped(_) | E::Unreachable(_) | E::NoAnswer(_) | E::Dropped(_) => {
                CeilingLowering::Later("OpenRouter gave no answer".into())
            }
            _ if x.passing() => {
                let now = now_ms();
                let mut first = *e.lower_failed_ms.get_or_insert(now);
                // Noted in the future (the clock was set back): counted
                // from now, not retried until the clock catches up.
                if first > now {
                    first = now;
                    e.lower_failed_ms = Some(now);
                }
                let failing = now.saturating_sub(first);
                if failing < self.usage_settle_ms {
                    CeilingLowering::Later(x.to_string())
                } else {
                    CeilingLowering::Off(Some(format!("{x}, failing for {} s", failing / 1000)))
                }
            }
            _ => CeilingLowering::Off(Some(x.to_string())),
        }
    }

    /// What every pass of key housekeeping does first: disable the
    /// finished keys that aren't yet ([`Self::disable_finished`]), then
    /// lower the keys a lowered ceiling left less
    /// ([`Self::lower_for_ceiling`]); a key that could not be lowered is
    /// switched off in the same pass.
    async fn stop_and_lower(&self, pass: &Arc<Pass>, first: Option<&str>) -> Result<()> {
        self.disable_finished(pass, first).await?;
        if self.lower_for_ceiling(pass).await? {
            self.disable_finished(pass, first).await?;
        }
        Ok(())
    }

    /// Whether A asked to cancel task `local_id` (audit M2-04).
    ///
    /// # Errors
    ///
    /// The store cannot be read. The callers that mint wait (fail closed,
    /// the request is kept); `finished` retries on the next pass.
    pub(super) fn cancel_asked(&self, local_id: &str) -> Result<bool> {
        #[cfg(feature = "mock-openrouter")]
        if super::inject_mark_read_failure(local_id) {
            return Err(super::invalid("the cancel mark could not be read (test)"));
        }
        Ok(self
            .store
            .meta(&format!("{CANCEL_ASKED}{local_id}"))?
            .is_some())
    }

    /// Whether A asked to cancel `view` or an attempt B resubmitted it
    /// from. A cancel marks every attempt of the task that exists then
    /// (`cancel_task`), so a mark on any attempt of the walk covers the
    /// attempts B starts from it, whichever way their siblings ended. The
    /// walk stops at an attempt A sent itself after the cancel (a task A
    /// sends again starts a chain of its own, and has no mark), after
    /// looking at that attempt's own mark, as `chain_wall_clock_end_ms`
    /// stops, and is bounded the same way.
    ///
    /// # Errors
    ///
    /// The store or the ledger cannot be read.
    fn cancel_asked_in_chain(&self, view: &TaskView) -> Result<bool> {
        let ledger = self.ledger()?;
        let mut at = view.clone();
        for _ in 0..super::resubmit::CHAIN_WALK_LIMIT {
            if self.cancel_asked(&at.local_id)? {
                return Ok(true);
            }
            let mut keys = ledger
                .iter()
                .filter(|e| e.local_id == at.local_id && !e.unsent)
                .peekable();
            let by_b = keys.peek().is_none() || keys.any(|e| e.auto_attempt_ms.is_some());
            if !by_b {
                return Ok(false);
            }
            let Some(prev) = at
                .resubmit_of
                .as_deref()
                .map(|p| self.store.task(p))
                .transpose()?
                .flatten()
            else {
                return Ok(false);
            };
            at = prev;
        }
        Ok(false)
    }

    /// Delete the cancel marks that are over: a mark stays whatever state
    /// its task is in (B may bring a task back from most of them) and while
    /// a key of its attempt may still spend (it is what ends that key), and
    /// goes when the task is gone, or a day after its wall clock ended and
    /// every key of it is off (audit M2-04). Runs in every key pass, with
    /// or without a provider.
    fn prune_cancel_marks(&self) -> Result<()> {
        let now = now_ms();
        let ledger = self.ledger()?;
        for (row, _) in self.store.meta_prefixed(CANCEL_ASKED)? {
            let local_id = &row[CANCEL_ASKED.len()..];
            // A key with a known handle that nothing has switched off yet:
            // the mark is what ends it. One without a handle (the sweeper
            // finds it by name) or already released is not ended by the
            // mark, nor is one past its deadline.
            let may_spend = ledger.iter().any(|e| {
                e.local_id == local_id
                    && !e.unsent
                    && e.handle.is_some()
                    && e.state != "deleted"
                    && e.state != "released"
                    && e.disabled_ms.is_none()
                    && now < e.deadline_ms
            });
            let kept = may_spend
                || self.store.task(local_id)?.is_some_and(|t| {
                    now < wall_clock_end_ms(&t).saturating_add(DELIVERY_ALLOWANCE_S * 1000)
                });
            if !kept {
                self.store.delete_meta(&row)?;
            }
        }
        Ok(())
    }

    /// Whether `t`'s wall clock, by A's clock, ended more than
    /// [`WALL_CLOCK_KEY_GRACE_S`] ago (#612): B ends a task at its wall
    /// clock, so a key it holds after that has no task to serve. Without a
    /// start B reported the end is the delivery allowance plus the cap
    /// ([`wall_clock_end_ms`]), as a first key's own life is, so nothing
    /// is cut short for a task that has not started. An attempt B started
    /// by itself follows its chain's end; one that can't be read counts by
    /// the attempt's own, which is never earlier. A time A can't read
    /// (end 0) ends nothing: the key keeps its deadline.
    fn wall_clock_over(&self, t: &TaskView, now: u64) -> bool {
        let own = wall_clock_end_ms(t);
        let end = if t.resubmit_of.is_some() {
            self.chain_wall_clock_end_ms(t).unwrap_or(own)
        } else {
            own
        };
        end != 0 && now >= end.saturating_add(WALL_CLOCK_KEY_GRACE_S * 1000)
    }

    /// Whether a ledger row's key is no longer needed.
    fn finished(&self, e: &LedgerEntry, now: u64) -> bool {
        if e.state == "released" || now >= e.deadline_ms {
            return true;
        }
        // Replaced by an `expiring` renewal: B has had the new key for a
        // while. A call still running on this one goes on after the
        // disable and is booked as usual.
        if e.superseded_ms.is_some()
            && self
                .replacement_taken_ms(e)
                .is_some_and(|t| now.saturating_sub(t) >= self.superseded_overlap_ms)
        {
            return true;
        }
        match self.store.task(&e.local_id) {
            // Ended, or B's connector said it could not take it: B needs no
            // key for a task it doesn't have (#150), so it is deleted now,
            // not left live until its deadline.
            // An undelivered request (#139): B needs no key for it either;
            // it settles like any other, its spend noted first.
            // A asked to cancel it (audit M2-04): A's word stops the spending
            // without waiting for B's answer.
            // Past its wall clock and a grace (#612): B has ended it, or
            // must, whatever it reported.
            Ok(Some(t)) => {
                // The other reasons first, and the mark last: one that
                // cannot be read never hides them, and is tried again on
                // the next pass (a key is neither disabled nor deleted on a
                // doubt about it).
                t.state.is_some_and(crate::model::TaskState::is_terminal)
                    || (t.task_id.is_none()
                        && t.reason.as_deref() == Some(crate::model::reason::CONNECTOR_FAULT))
                    // A Mode 3 task A ended before it was sent
                    // (`mode3_needs_own_device`): its key never left.
                    || (t.state.is_none()
                        && t.reason.as_deref()
                            == Some(crate::model::reason::MODE3_NEEDS_OWN_DEVICE))
                    || super::resubmit::undelivered(&t)
                    || self.wall_clock_over(&t, now)
                    || self.cancel_asked(&t.local_id).unwrap_or(false)
            }
            // Minted but never sent (a crash between the mint, the ledger
            // and the send): done once it is clearly not in flight.
            Ok(None) => now.saturating_sub(e.created_ms) >= UNSENT_AGE_MS,
            Err(_) => false,
        }
    }

    /// Delete the keys whose ledger row is finished and whose handle is
    /// known, in a pass of its own, even while housekeeping waits for an
    /// unreachable provider (a key was just minted for a send that failed:
    /// the provider answered). Returns how many.
    pub(super) async fn delete_released(&self) -> Result<usize> {
        let Some(provider) = self.credentials.clone() else {
            return Ok(0);
        };
        self.delete_released_pass(provider).await
    }

    /// [`Self::delete_released`] over `provider`, in a pass of its own;
    /// only the disables while housekeeping waits for an unreachable
    /// provider.
    pub(super) async fn delete_released_with(
        &self,
        provider: Arc<dyn CredentialProvider>,
    ) -> Result<usize> {
        if self.keys_down() {
            let pass = self.new_key_pass(provider);
            let r = self.disable_finished(&pass, None).await;
            self.after_pass(&pass);
            return r.map(|()| 0);
        }
        self.delete_released_pass(provider).await
    }

    async fn delete_released_pass(&self, provider: Arc<dyn CredentialProvider>) -> Result<usize> {
        let pass = self.new_key_pass(provider);
        let n = match self.disable_finished(&pass, None).await {
            Ok(()) => self.delete_released_via(&pass, None).await,
            Err(e) => Err(e),
        };
        self.after_pass(&pass);
        if let Some(why) = pass.report() {
            batonly_core::elog!("batonly: model keys: {why}");
        }
        n
    }

    /// What deletes the key of ledger row `e` (none: an orphan) in `pass`:
    /// a key that may spend and isn't disabled is live until it is gone, so
    /// its delete is given the provider's full time ([`Pass::urgent`]).
    fn deleter(&self, pass: &Arc<Pass>, e: Option<&LedgerEntry>) -> Arc<dyn CredentialProvider> {
        match e {
            Some(e) if e.state != "deleted" && e.disabled_ms.is_none() && self.may_spend(e) => {
                pass.urgent()
            }
            _ => pass.clone(),
        }
    }

    /// Whether ledger row `e`'s key may have spent: it reached B, for a
    /// task A has.
    pub(super) fn may_spend(&self, e: &LedgerEntry) -> bool {
        !e.unsent && !matches!(self.store.task(&e.local_id), Ok(None))
    }

    /// The ledger, task `first`'s keys first (each part in ledger order).
    fn ledger_first(&self, first: Option<&str>) -> Result<Vec<LedgerEntry>> {
        let mut rows = self.ledger()?;
        if let Some(f) = first {
            rows.sort_by_key(|e| e.local_id != f);
        }
        Ok(rows)
    }

    /// Disable every finished key that may still spend and isn't disabled
    /// yet, task `first`'s first: what a pass does before anything else,
    /// so no other call (a slow spend read, a mint, an older key's delete)
    /// can stop or use up the pass before a finished key can't spend. Each
    /// disable is given the provider's full time ([`KEY_DISABLE_LIMIT`]).
    /// What fails is left to [`Self::settled`], later in the pass or on the
    /// next one.
    async fn disable_finished(&self, pass: &Arc<Pass>, first: Option<&str>) -> Result<()> {
        let now = now_ms();
        let mut keys: Vec<LedgerEntry> = self
            .ledger_first(first)?
            .into_iter()
            .filter(|e| {
                e.state != "deleted"
                    && e.disabled_ms.is_none()
                    && e.handle.is_some()
                    && self.finished(e, now)
                    && self.may_spend(e)
            })
            .collect();
        // Waits only for keys still to be disabled (no leak).
        if let Ok(mut b) = self.disable_backoff.lock() {
            b.retain(|id, _| keys.iter().any(|e| e.credential_id == *id));
        }
        // Task `first`'s keys first; then keys never tried before keys
        // whose disable got no answer, so a hung one doesn't stop the
        // pass before a newly finished key is tried.
        keys.sort_by_key(|e| {
            (
                first.is_some_and(|f| e.local_id != f),
                self.backed_off(&e.credential_id),
            )
        });
        for mut e in keys {
            if pass.stopped().is_some() {
                break;
            }
            let Some(h) = e.handle.clone() else {
                continue;
            };
            let r = self.disable_key(pass, &mut e, &h, now).await;
            // When it was disabled, or when disabling first failed.
            self.put_ledger(&e)?;
            match r {
                Err(_) if pass.stopped().is_some() => break,
                Err(crate::credentials::CredentialError::Skipped(_)) | Ok(_) => {}
                // A key this management key can't see was reported once,
                // by the guard.
                Err(_) if self.key_state(&h) == KeyState::Unseen => {}
                Err(x) => {
                    batonly_core::elog!("batonly: could not disable model key {}: {x}", e.name);
                }
            }
        }
        Ok(())
    }

    /// [`Self::delete_released`] in `pass`, task `first`'s keys first: it
    /// stops when the pass does.
    async fn delete_released_via(&self, pass: &Arc<Pass>, first: Option<&str>) -> Result<usize> {
        let now = now_ms();
        let mut n = 0;
        for mut e in self.ledger_first(first)? {
            if pass.stopped().is_some() {
                break;
            }
            if e.state == "deleted" || !self.finished(&e, now) {
                continue;
            }
            let Some(h) = e.handle.clone() else {
                continue; // the sweeper finds it by name
            };
            // One failure must not keep the others alive; retried next pass.
            // Its final spend, for later renewals' limits (gone once deleted).
            // Not deleted until it is known: a later resubmission is capped
            // at what this key left (#150), and the provider books it late
            // (#159).
            let ready = self.settled(pass, &mut e, &h, now).await;
            // When it was disabled and its spend, before the key can go
            // (a crash or failed delete must not lose the figure).
            self.put_ledger(&e)?;
            match ready {
                Ok(true) => {}
                // Reported once, by the pass.
                Err(_) if pass.stopped().is_some() => break,
                // Not yet; or its disable failed earlier in the pass, and
                // was reported.
                Ok(false) | Err(crate::credentials::CredentialError::Skipped(_)) => continue,
                Err(_) if self.key_state(&h) == KeyState::Unseen => continue,
                Err(x) => {
                    batonly_core::elog!(
                        "batonly: could not read the spend of model key {}: {x}",
                        e.name
                    );
                    continue;
                }
            }
            // A disabled key can't spend: while its task's key request
            // waits, it is kept, so the renewal is sized from a figure
            // that is still read. (One that could not be disabled goes:
            // deleting it is what stops it.)
            if e.disabled_ms.is_some() && self.request_waits(&e)? {
                continue;
            }
            // A delete cut off midway leaves the row as it is (not
            // deleted): the next pass reads the key again and finishes. A
            // key that could not be disabled is live until it is gone: its
            // delete is given the provider's full time.
            if let Err(x) = self.deleter(pass, Some(&e)).revoke(&h).await {
                if pass.stopped().is_some() {
                    break;
                }
                self.log_key(&h, &format!("delete model key {}: {x}", e.name));
                continue;
            }
            self.final_figure(&mut e)?;
            e.state = "deleted".into();
            self.put_ledger(&e)?;
            n += 1;
        }
        Ok(n)
    }

    /// Whether finished key `e` (handle `h`) may be deleted now, its spend
    /// noted in `e` (#159). The first time, the key is disabled, so it
    /// can't spend while the provider books what it did. It is ready once
    /// its figure has settled ([`Self::figure_settled`]: read at least
    /// [`RENEWAL_SETTLE_AFTER_DISABLE_MS`] after the disable, unchanged for
    /// [`RENEWAL_SETTLE_STABLE_MS`]) and the provider's figure for its
    /// task reaches B's final usage record (of a task that has ended), or
    /// once it has settled [`USAGE_SETTLE_MS`] after it was disabled; at
    /// once if it never reached B, or if the provider can't disable keys
    /// (it then counts at its full limit, [`Self::final_figure`]). A final
    /// record that is provider-reported is the billed figure: until the
    /// booked one reaches it the key is kept, up to [`USAGE_SETTLE_MAX_MS`]
    /// (#308); so is a key whose figure has not settled, which past that
    /// counts at its full limit.
    ///
    /// # Errors
    ///
    /// The provider fails; retried on the next pass.
    async fn settled(
        &self,
        pass: &Arc<Pass>,
        e: &mut LedgerEntry,
        h: &str,
        now: u64,
    ) -> std::result::Result<bool, crate::credentials::CredentialError> {
        let provider: Arc<dyn CredentialProvider> = pass.clone();
        // Never reached B (or no task was ever stored for it): it spent
        // nothing. An `undelivered` one is not taken on trust: the relay's
        // notice is a hint, and B may have fetched it without acking.
        if !self.may_spend(e) {
            return Ok(true);
        }
        let disabled = self.disable_key(pass, e, h, now).await?;
        // No way to stop it but deleting it: read what is booked and go.
        // The key is live until then, so the read is given the provider's
        // full time.
        let Some(disabled_at) = disabled else {
            // Its figure first: a failed read retries the delete next pass
            // rather than losing what the key spent.
            if let Some(u) = pass.urgent().usage(h).await? {
                note_usage(e, &u, self.longest_settle_ms());
            }
            return Ok(true);
        };
        let Some(u) = provider.usage(h).await? else {
            // Gone at the provider: nothing more to read. Its figure is
            // final now (or its full limit), and its row is done with,
            // also while a key request of its task waits.
            self.final_figure(e)
                .map_err(|x| crate::credentials::CredentialError::Provider(x.to_string()))?;
            e.state = "deleted".into();
            return Ok(true);
        };
        // After a gap longer than the longest wait, this read (or the one
        // that came first after it, [`note_usage`]) gives the figure one
        // more window to stand.
        note_usage(e, &u, self.longest_settle_ms());
        let read = e.usage_read_ms.unwrap_or(now);
        let waited = now.saturating_sub(disabled_at);
        let booked = self.booked(e);
        // The key reached B: its figure must have settled before it goes
        // (off long enough, and unchanged between two reads), whatever B
        // reported.
        let settled = self.figure_settled(e);
        // Read again after a gap: one window for what was booked meanwhile
        // to stand, counted from that read.
        let stable = self.renewal_settle.stable.min(self.usage_settle_ms);
        let after_gap = e
            .usage_gap_ms
            .is_some_and(|g| read.saturating_sub(g) < stable);
        if !settled && after_gap {
            return Ok(false);
        }
        if waited >= self.usage_settle_ms {
            // Up to the longest wait (#308): B's provider-reported figure
            // is what OpenRouter bills, so until the booked figure gets
            // there it is still being booked; and a key replaced while its
            // task runs is kept for the task's final record, which counts
            // its spend with the other keys'. A figure still rising is
            // still being booked too. Past the longest wait it goes all
            // the same, and one that never settled counts at the key's full
            // limit ([`Self::final_figure`]).
            let longer =
                !settled || matches!(booked, Booked::Short { exact: true, .. } | Booked::Running);
            if longer && waited < self.usage_settle_max_ms.max(self.usage_settle_ms) {
                return Ok(false);
            }
            if let Booked::Short {
                booked,
                reported,
                exact: true,
            } = booked
            {
                batonly_core::elog!(
                    "batonly: model key {}: OpenRouter booked ${} for its task after {} s, B reported ${}; deleting it with that figure",
                    e.name,
                    usd_from_pico(booked).map_or_else(|| "?".into(), |u| u.to_string()),
                    waited / 1000,
                    reported,
                );
            }
            return Ok(true);
        }
        // B's report only says when the booked figure is complete enough
        // to stop waiting early (and only for a task that has ended,
        // [`Self::booked`]), never before the figure has settled: a B
        // that reports less than it spent would otherwise have the key
        // deleted before the spend shows.
        Ok(waited >= self.usage_settle_min_ms.min(self.usage_settle_ms)
            && booked == Booked::Reached
            && settled)
    }

    /// The longest a finished key is kept for its figure
    /// ([`USAGE_SETTLE_MAX_MS`], at least [`USAGE_SETTLE_MS`]): a key
    /// nobody read for longer is read again after a gap.
    fn longest_settle_ms(&self) -> u64 {
        self.usage_settle_max_ms.max(self.usage_settle_ms)
    }

    /// Whether the figure noted for key `e` had settled when it was last
    /// read: read at least [`RENEWAL_SETTLE_AFTER_DISABLE_MS`] after the
    /// key was disabled (twice the provider's booking lag), and unchanged
    /// for at least [`RENEWAL_SETTLE_STABLE_MS`] before that read. A key
    /// that was never disabled has no settled figure: it could spend until
    /// it was deleted. Both times are at most the settle time
    /// ([`USAGE_SETTLE_MS`], longer than both; tests that shorten it
    /// shorten these with it).
    pub(super) fn figure_settled(&self, e: &LedgerEntry) -> bool {
        let after = self.renewal_settle.after_disable.min(self.usage_settle_ms);
        let stable = self.renewal_settle.stable.min(self.usage_settle_ms);
        let (Some(off), Some(read), Some(rose)) = (e.disabled_ms, e.usage_read_ms, e.usage_rose_ms)
        else {
            return false;
        };
        read.saturating_sub(off) >= after && read.saturating_sub(rose) >= stable
    }

    /// Whether a key request of `e`'s task waits to be answered (its
    /// `credential.request` is stored, or its renewal waits for the spend
    /// to settle), while the task runs: its disabled keys are then kept,
    /// so their figure can still be read, and not deleted with it frozen.
    /// Not past the key's own deadline once its figure has settled, nor
    /// for a key gone at the provider: those go.
    fn request_waits(&self, e: &LedgerEntry) -> Result<bool> {
        // Past its own deadline, with a figure that settled, there is
        // nothing more to read: it goes, whatever waits.
        if e.state == "deleted" || now_ms() >= e.deadline_ms && self.figure_settled(e) {
            return Ok(false);
        }
        let Some(t) = self.store.task(&e.local_id)? else {
            return Ok(false);
        };
        // An ended task gets no key: its requests are dropped.
        if t.state.is_some_and(crate::model::TaskState::is_terminal) {
            return Ok(false);
        }
        if self
            .store
            .meta(&format!("{RENEWAL_SETTLE}{}", e.local_id))?
            .is_some()
        {
            return Ok(true);
        }
        let Some(task_id) = t.task_id.as_deref() else {
            return Ok(false);
        };
        Ok(self
            .store
            .meta(&format!("{CREDREQ}{}/{task_id}", e.peer))?
            .is_some_and(|v| !v.is_empty()))
    }

    /// Finished key `e` (handle `h`), disabled if it isn't yet: when it was
    /// (in `e`), or `None` if it is to be deleted without (the provider
    /// can't disable keys, or disabling has failed for the settle time).
    /// Tried once per pass: a second look in the same pass gets the first
    /// answer.
    ///
    /// # Errors
    ///
    /// The disable failed, or was not tried; retried on the next pass.
    async fn disable_key(
        &self,
        pass: &Arc<Pass>,
        e: &mut LedgerEntry,
        h: &str,
        now: u64,
    ) -> std::result::Result<Option<u64>, crate::credentials::CredentialError> {
        use crate::credentials::CredentialError as E;
        if let Some(t) = e.disabled_ms {
            return Ok(Some(t));
        }
        match pass.disable_tried(h) {
            Some(Tried::Delete) => return Ok(None),
            // Unanswered earlier in this pass, but OpenRouter has answered
            // other calls since: the disable keeps failing, counted below.
            Some(Tried::Unanswered) if pass.answered() => {
                let r = self.disable_failing(
                    e,
                    now,
                    E::Dropped("its disable got no answer while OpenRouter answered".into()),
                );
                if r.is_ok() {
                    pass.note_disable(h, Tried::Delete);
                }
                return r;
            }
            Some(_) => {
                return Err(E::Skipped("its disable failed earlier in this pass".into()));
            }
            None => {}
        }
        // Unanswered lately: tried again after a while, not on every pass.
        // `settle_keys` tries its own task's keys every time.
        if pass.own_task() != Some(e.local_id.as_str())
            && let Some(left) = self.backoff_left(&e.credential_id)
        {
            return Err(E::Skipped(format!(
                "its disable got no answer; tried again in {} s",
                left.as_secs().max(1)
            )));
        }
        let (r, how) = match pass.disable(h).await {
            Ok(true) => {
                // When OpenRouter confirmed it, not when it was asked: the
                // key could spend until then, and every wait after the
                // disable counts from here.
                let at = now_ms().max(now);
                e.disabled_ms = Some(at);
                // Done with: an earlier failure no longer counts.
                e.disable_failed_ms = None;
                self.backoff_clear(&e.credential_id);
                return Ok(Some(at));
            }
            Ok(false) => (Ok(None), Tried::Delete),
            // Not tried (the housekeeping pass had stopped or ran out of
            // time): not a failure, so it doesn't start the clock below.
            Err(x @ E::Skipped(_)) => return Err(x),
            // Not one of A's keys: never touched.
            Err(x @ E::Refused(_)) => (Err(x), Tried::Failed),
            // No answer: OpenRouter out of reach, silent, or the
            // connection dropped. Tried again after a while. Counted below
            // only if OpenRouter answers other calls (it is reachable, the
            // disable keeps failing), so a key isn't deleted undisabled at
            // the first failure after an outage, before its spend is booked.
            Err(x @ (E::Unreachable(_) | E::NoAnswer(_) | E::Dropped(_))) => {
                self.backoff_more(&e.credential_id, matches!(x, E::Unreachable(_)));
                let reachable = pass.answered()
                    || (matches!(x, E::Dropped(_)) && self.answers_reads(pass, e, h).await);
                if reachable {
                    (self.disable_failing(e, now, x), Tried::Unanswered)
                } else {
                    (Err(x), Tried::Unanswered)
                }
            }
            // A disable that keeps failing must not leave a finished key
            // live (#166 review): once it has failed for the settle time,
            // delete the key instead. A passing failure (a 5xx) is retried
            // on the next pass, so a key isn't deleted before its spend is
            // booked.
            Err(x) => {
                self.backoff_clear(&e.credential_id);
                (self.disable_failing(e, now, x), Tried::Failed)
            }
        };
        pass.note_disable(h, if r.is_ok() { Tried::Delete } else { how });
        r
    }

    /// Whether OpenRouter answers a read of key `h` (its spend, noted in
    /// `e`): a disable that dropped its connection is then a disable that
    /// keeps failing, not an outage.
    async fn answers_reads(&self, pass: &Arc<Pass>, e: &mut LedgerEntry, h: &str) -> bool {
        match pass.usage(h).await {
            Ok(u) => {
                if let Some(u) = u {
                    note_usage(e, &u, self.longest_settle_ms());
                }
                true
            }
            Err(
                crate::credentials::CredentialError::Provider(_)
                | crate::credentials::CredentialError::Passing { .. },
            ) => true,
            Err(_) => false,
        }
    }

    /// Finished key `e`'s disable failed (`x`) while OpenRouter answers:
    /// once that has gone on for the settle time, it is deleted without
    /// (`Ok(None)`).
    fn disable_failing(
        &self,
        e: &mut LedgerEntry,
        now: u64,
        x: crate::credentials::CredentialError,
    ) -> std::result::Result<Option<u64>, crate::credentials::CredentialError> {
        let first = *e.disable_failed_ms.get_or_insert(now);
        if now.saturating_sub(first) < self.usage_settle_ms {
            return Err(x);
        }
        batonly_core::elog!(
            "batonly: could not disable model key {}: {x}; deleting it now",
            e.name
        );
        Ok(None)
    }

    /// How the provider's figures for `e`'s task (its other keys' as
    /// stored, `e`'s as noted in it) compare with B's final usage record
    /// for the task. [`Booked::NoRecord`] without a final record with a
    /// cost, or if the store can't say.
    fn booked(&self, e: &LedgerEntry) -> Booked {
        let Ok(Some(t)) = self.store.task(&e.local_id) else {
            return Booked::NoRecord;
        };
        // B's record counts as final only once A holds the task as ended:
        // B marks its own records, and one marked final while the task
        // still runs would end the wait for a key whose spend is still
        // being booked.
        let ended = t.state.is_some_and(crate::model::TaskState::is_terminal);
        // A record B's key paid (Mode 1) says nothing of A's key: it is
        // never taken as A's figure (the task view doesn't take one for a
        // mode A pays for; this holds whatever a stored view has).
        let Some((reported, source, turns)) = t
            .usage
            .as_ref()
            .filter(|u| u.is_final && ended && u.payer != crate::model::Payer::Provider)
            .and_then(|u| {
                let c = u.cost_usd.as_deref()?.parse::<Usd>().ok()?;
                Some((c, u.cost_source.as_str(), u.turns))
            })
        else {
            // B is still running the task (a key replaced by a renewal).
            let running = t.task_id.is_some()
                && t.state.is_some_and(|s| !s.is_terminal())
                && !super::resubmit::undelivered(&t);
            return if running {
                Booked::Running
            } else {
                Booked::NoRecord
            };
        };
        let Ok(ledger) = self.ledger() else {
            return Booked::NoRecord;
        };
        let pico = |r: &LedgerEntry| noted_usage(r).map_or(0, |u| u.picodollars());
        // `e` itself as noted in it (fresher than its stored row).
        let booked: u128 = ledger
            .iter()
            .filter(|r| r.local_id == e.local_id && !r.unsent && r.credential_id != e.credential_id)
            .map(pico)
            .sum::<u128>()
            + pico(e);
        // B's proxy rounds each call's cost up to the picodollar before
        // adding it up, and OpenRouter books the exact sum: B's figure may
        // be up to a picodollar per call (a turn) above it.
        let slack = u128::from(turns).max(BOOKED_SLACK_PICO);
        if booked.saturating_add(slack) >= reported.picodollars() {
            Booked::Reached
        } else {
            Booked::Short {
                booked,
                reported,
                exact: source == "provider_reported",
            }
        }
    }

    /// Whether a disabled key waiting to be deleted ([`Self::settled`]) is
    /// due another look: every [`SETTLE_POLL_MS`] at most, so a provider
    /// that keeps failing isn't asked every second.
    pub(crate) fn keys_settling(&mut self) -> Result<bool> {
        let now = now_ms();
        if now.saturating_sub(self.settle_polled_ms) < SETTLE_POLL_MS {
            return Ok(false);
        }
        let due = self
            .ledger()?
            .iter()
            // Not one the current management key can't see: it can't be
            // read or deleted with it, so there is nothing to wait for.
            .any(|e| {
                e.disabled_ms.is_some()
                    && e.state != "deleted"
                    && !e
                        .handle
                        .as_deref()
                        .is_some_and(|h| self.key_state(h) == KeyState::Unseen)
                    // Nor one kept for a key request with a figure that
                    // has settled: it is read with the request.
                    && !(self.figure_settled(e) && self.request_waits(e).unwrap_or(false))
            });
        // A renewal waiting for its figure to settle is due another read
        // too, with no event to prompt it.
        let due = due || !self.store.meta_prefixed(RENEWAL_SETTLE)?.is_empty();
        if due {
            self.settle_polled_ms = now;
        }
        Ok(due)
    }

    /// Wait, up to `within`, until every finished key of task `local_id`
    /// is deleted, its spend booked and noted (#159). For a one-shot
    /// process that would otherwise leave them disabled until its next
    /// run. Returns whether none is left.
    ///
    /// # Errors
    ///
    /// The store fails.
    ///
    /// Until every such key is disabled, it keeps trying for all of
    /// `within`, whatever the provider did before: a finished task's key
    /// must not be left live. Each pass disables this task's keys first,
    /// each given the provider's full time ([`KEY_DISABLE_LIMIT`]) but
    /// never past `within`, then deletes them before older tasks' keys. Once they are all disabled, it gives up on
    /// the deletes as soon as a pass stops (the provider can't be reached,
    /// doesn't answer within [`KEY_CALL_LIMIT`], or housekeeping waits for
    /// it): a disabled key left for a later run can't spend.
    pub async fn settle_keys(&self, local_id: &str, within: std::time::Duration) -> Result<bool> {
        let Some(provider) = self.credentials.clone() else {
            return Ok(false);
        };
        let end = tokio::time::Instant::now() + within;
        let mut told = false;
        loop {
            // Never past `end`, a disable included.
            let pass = self.key_pass(Arc::clone(&provider), end, end);
            pass.set_own_task(local_id);
            // This task's keys first: disabled before anything else, even
            // while housekeeping waits for an unreachable provider; then
            // deleted before older tasks' keys, unless it waits.
            self.disable_finished(&pass, Some(local_id)).await?;
            // (A disable the provider answered ends the wait.)
            let waits = self.keys_down() && !pass.answered();
            if !waits {
                self.delete_released_via(&pass, Some(local_id)).await?;
            }
            self.after_pass(&pass);
            if let Some(why) = pass.report().filter(|_| !told) {
                batonly_core::elog!("batonly: model keys: {why}");
                told = true;
            }
            let down = waits || pass.stopped().is_some();
            let now = now_ms();
            let waiting = self.ledger()?.into_iter().any(|e| {
                e.local_id == local_id
                    && e.state != "deleted"
                    && e.handle.is_some()
                    && self.finished(&e, now)
            });
            if !waiting {
                return Ok(true);
            }
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() || (down && self.task_keys_disabled(local_id)?) {
                return Ok(false);
            }
            tokio::time::sleep(left.min(std::time::Duration::from_secs(2))).await;
        }
    }

    /// The sweeper (see the module docs), in `pass`: it stops when the
    /// pass does. Returns how many keys it deleted, and whether it is done.
    ///
    /// It goes through the keys by name, starting after the one where the
    /// last sweep cut short stopped ([`SWEEP_CURSOR`]); cut short again, it
    /// notes where. So a key that keeps stopping it (its read or delete
    /// unanswered) doesn't keep it from the others. Sweeps cut short one
    /// after another are done once, together, they went round every key
    /// back to where the first of them began ([`SWEEP_ROUND`]), the key
    /// each was cut at aside.
    async fn sweep(&self, pass: &Arc<Pass>) -> Result<(usize, bool)> {
        let provider: Arc<dyn CredentialProvider> = pass.clone();
        let prefix = self.key_prefix();
        let mut listed = provider
            .list(&prefix)
            .await
            .map_err(|e| invalid(e.to_string()))?;
        let ledger = self.ledger()?;
        let now = now_ms();
        let mut n = 0;
        let listed_keys: Vec<(String, String)> = listed
            .iter()
            .map(|k| (k.name.clone(), k.handle.clone()))
            .collect();
        let cursor = self.store.meta(SWEEP_CURSOR)?.filter(|c| !c.is_empty());
        let round = match &cursor {
            Some(c) => self.store.meta(SWEEP_ROUND)?.unwrap_or_else(|| c.clone()),
            None => String::new(),
        };
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        if let Some(c) = &cursor {
            // Those after the cursor first, the cursor's own key last.
            let at = listed.partition_point(|k| k.name <= *c);
            listed.rotate_left(at);
        }
        // The key being looked at when the pass stopped.
        let mut last: Option<String> = None;
        for k in listed {
            if pass.stopped().is_some() {
                break;
            }
            last = Some(k.name.clone());
            if !k.name.starts_with(&prefix) {
                continue;
            }
            let row = ledger
                .iter()
                .find(|e| e.name == k.name || e.handle.as_deref() == Some(k.handle.as_str()));
            // An orphan (no row) is aged by the UUIDv7 in its name.
            let delete = row.map_or_else(
                || {
                    uuid_ms(&k.name[prefix.len()..])
                        .is_some_and(|ms| now.saturating_sub(ms) >= ORPHAN_AGE_MS)
                },
                |e| e.state == "deleted" || self.finished(e, now),
            );
            if !delete {
                continue;
            }
            // As in `delete_released`: a row's spend is read, once booked,
            // before its key goes (or a later resubmission can't tell what
            // is left); a disabled one is kept while a key request waits.
            if let Some(e) = row.filter(|e| e.state != "deleted") {
                let mut e = e.clone();
                let ready = self.settled(pass, &mut e, &k.handle, now).await;
                self.put_ledger(&e)?;
                match ready {
                    Ok(true) if e.disabled_ms.is_some() && self.request_waits(&e)? => continue,
                    Ok(true) => {}
                    Err(_) if pass.stopped().is_some() => break,
                    Ok(false) | Err(crate::credentials::CredentialError::Skipped(_)) => continue,
                    Err(x) => {
                        self.log_key(
                            &k.handle,
                            &format!("read the spend of model key {}: {x}", k.name),
                        );
                        continue;
                    }
                }
            }
            // A key that could not be disabled is live until it is gone.
            let row_now = match row {
                Some(r) => self.ledger_entry(&r.credential_id)?,
                None => None,
            };
            if let Err(x) = self.deleter(pass, row_now.as_ref()).revoke(&k.handle).await {
                if pass.stopped().is_some() {
                    break;
                }
                self.log_key(&k.handle, &format!("delete model key {}: {x}", k.name));
                continue;
            }
            if let Some(r) = row {
                // As stored now: its spend may have just been noted.
                let mut e = self
                    .ledger_entry(&r.credential_id)?
                    .unwrap_or_else(|| r.clone());
                e.handle = Some(k.handle.clone());
                self.final_figure(&mut e)?;
                e.state = "deleted".into();
                self.put_ledger(&e)?;
            }
            n += 1;
        }
        self.mark_gone(ledger, &listed_keys, now)?;
        let done = self.sweep_cut(pass, last, cursor.as_deref(), &round)?;
        Ok((n, done))
    }

    /// The end of a sweep in `pass` that looked at `last` last, having
    /// started after `cursor` in a round that began at `round`: whether it
    /// is done, with where a sweep cut short stopped noted for the next.
    fn sweep_cut(
        &self,
        pass: &Arc<Pass>,
        last: Option<String>,
        cursor: Option<&str>,
        round: &str,
    ) -> Result<bool> {
        let cut_at = pass.stopped().and(last);
        // Done: it went through every key, or this round of sweeps went
        // round back to where it began.
        let done = pass.stopped().is_none()
            || cut_at
                .as_deref()
                .is_some_and(|k| passes(cursor.unwrap_or(""), round, k));
        if done {
            self.store.delete_meta(SWEEP_CURSOR)?;
            self.store.delete_meta(SWEEP_ROUND)?;
        } else if let Some(c) = &cut_at {
            self.store.set_meta(SWEEP_CURSOR, c)?;
            self.store.set_meta(SWEEP_ROUND, round)?;
        }
        Ok(done)
    }

    /// After a sweep listed the provider's keys (`listed`, name and
    /// handle): the ledger rows whose key is gone at the provider are done
    /// too.
    fn mark_gone(
        &self,
        ledger: Vec<LedgerEntry>,
        listed: &[(String, String)],
        now: u64,
    ) -> Result<()> {
        // Rows whose key is gone at the provider are done too: not one
        // just listed (it may be settling), and as stored now.
        for e in ledger {
            let was_listed = listed
                .iter()
                .any(|(name, handle)| *name == e.name || e.handle.as_deref() == Some(handle));
            if was_listed {
                continue;
            }
            let Some(mut e) = self.ledger_entry(&e.credential_id)? else {
                continue;
            };
            if e.state != "deleted"
                && e.handle.is_some()
                && self.finished(&e, now)
                && now >= e.deadline_ms
            {
                self.final_figure(&mut e)?;
                e.state = "deleted".into();
                self.put_ledger(&e)?;
            } else if e.state == "minting"
                && e.handle.is_none()
                && now.saturating_sub(e.created_ms) >= UNSENT_AGE_MS
            {
                // A mint cut off before the provider answered (a crash, or
                // a pass dropped midway), and no key by its name exists: it
                // never existed, so it spent nothing and never reached B.
                // Left as it was, it would block the task's resubmission
                // for good (#166 review).
                e.state = "deleted".into();
                e.unsent = true;
                e.usage_usd = Some("0".into());
                self.put_ledger(&e)?;
            }
        }
        Ok(())
    }

    /// `credential.release` from B: the key may be deleted.
    pub(super) fn on_release(&self, peer: &DeviceId, body: &Value) -> Option<(String, String)> {
        let cid = body.get("credential_id")?.as_str()?;
        let mut e = self.ledger_entry(cid).ok().flatten()?;
        if e.peer != peer.as_str() || e.state == "deleted" {
            return None;
        }
        e.state = "released".into();
        Some((format!("{LEDGER}{cid}"), serde_json::to_string(&e).ok()?))
    }
}

/// Whether going forward by name from just after `from` round to `to`
/// (wrapping past the last name to the first) reaches `mark`, `to`
/// included. `from` and `mark` empty: before the first name.
fn passes(from: &str, mark: &str, to: &str) -> bool {
    if from < to {
        from < mark && mark <= to
    } else {
        mark > from || mark <= to
    }
}

/// How the provider's figures for a task compare with B's final usage
/// record ([`Requester::booked`]).
#[derive(Debug, PartialEq, Eq)]
enum Booked {
    /// No final record with a cost.
    NoRecord,
    /// No final record yet: B is still running the task.
    Running,
    /// They reach it.
    Reached,
    /// Below it: `booked` picodollars so far, against `reported`.
    Short {
        booked: u128,
        reported: Usd,
        /// The record's cost is the provider's own (`provider_reported`),
        /// so the booked figure gets there once booked; not a computed
        /// estimate, which may be above what was billed.
        exact: bool,
    },
}

/// When `view`'s wall clock ends by A's own clock (ms): from B's start as
/// A noted it, and no later than when A sent the attempt plus the
/// delivery allowance (also while B reported no start); plus the task's
/// wall-clock cap ([`DEFAULT_WALL_CLOCK_S`] without one, as for a key's
/// life). A start B reports later than that allowance does not move the
/// end: A's keys pay for the allowance and the wall clock, as the first
/// key's own life does, however late B says it began. (A resubmission
/// carries the first attempt's start, which is before it was sent.) A
/// time A can't read counts as long past.
pub(super) fn wall_clock_end_ms(view: &TaskView) -> u64 {
    let ms = |s: &str| {
        s.parse::<Timestamp>()
            .ok()
            .and_then(|t| u64::try_from(t.unix_millis()).ok())
    };
    let latest = ms(&view.created_at).map(|c| c.saturating_add(DELIVERY_ALLOWANCE_S * 1000));
    let started = view.wall_clock_started_at.as_deref().and_then(ms);
    let start = match (started, latest) {
        (Some(s), Some(l)) => Some(s.min(l)),
        (s, l) => s.or(l),
    };
    let Some(start) = start else {
        return 0;
    };
    let cap = view
        .effective_caps()
        .wall_clock_s
        .unwrap_or(DEFAULT_WALL_CLOCK_S);
    start.saturating_add(cap.saturating_mul(1000))
}

/// What a task has spent: the larger of B's last usage record (in `view`)
/// and `provider_pico`, the provider's own figure for its keys, with
/// `margin` picodollars more counted on top. A figure too large for a
/// `Usd` counts as the largest one (more than any cap), never as nothing.
/// A record B's key paid (`payer: provider`) is B's spend and never counts
/// here; one that doesn't say who paid still does, which can only leave
/// A's cap with less.
fn spent_of(view: &TaskView, provider_pico: u128, margin: u128) -> Option<Usd> {
    let reported = view
        .usage
        .as_ref()
        .filter(|u| u.payer != crate::model::Payer::Provider)
        .and_then(|u| u.cost_usd.as_deref())
        .and_then(|c| c.parse::<Usd>().ok());
    spent_from(reported, provider_pico, margin)
}

/// [`spent_of`] with B's last record as `reported`.
fn spent_from(reported: Option<Usd>, provider_pico: u128, margin: u128) -> Option<Usd> {
    let spent = match reported {
        Some(r) if r.picodollars() >= provider_pico => Some(r),
        _ if provider_pico > 0 => Some(usd_at_most(provider_pico)),
        r => r,
    };
    if margin == 0 {
        return spent;
    }
    Some(usd_at_most(
        spent.map_or(0, |s| s.picodollars()).saturating_add(margin),
    ))
}

/// The provider's own figure for one task's keys, `rows` (the task's
/// ledger rows), once it is final: what the provider reported for each
/// key that reached B ([`LedgerEntry::read_usd`]), added up. A key that
/// never reached B (`unsent`, or never minted) spent nothing and is left
/// out. `None` (no figure, closed by default) unless every key that
/// reached B is:
///
/// - deleted, so it can spend no more;
/// - read, with a figure that had settled (`settled`,
///   [`Requester::figure_settled`]: read long enough after it was
///   switched off, and unchanged);
/// - not counted at more than that read ([`count_in_full`]: its spend
///   could not be read to the end, so the read may be short).
///
/// Also `None` when no key reached B, and when the sum is too large to
/// hold (never a clamped amount).
fn final_figure_of<'a>(
    rows: impl IntoIterator<Item = &'a LedgerEntry>,
    settled: impl Fn(&LedgerEntry) -> bool,
) -> Option<Usd> {
    let mut total: u128 = 0;
    let mut any = false;
    for e in rows.into_iter().filter(|e| !e.unsent && e.handle.is_some()) {
        let read = e.read_usd.as_deref()?.parse::<Usd>().ok()?;
        let counted = noted_usage(e)?;
        if e.state != "deleted" || counted != read || !settled(e) {
            return None;
        }
        total = total.checked_add(read.picodollars())?;
        any = true;
    }
    if !any {
        return None;
    }
    usd_from_pico(total)
}

/// The spend noted in ledger row `e`, if any.
pub(super) fn noted_usage(e: &LedgerEntry) -> Option<Usd> {
    e.usage_usd.as_deref().and_then(|u| u.parse::<Usd>().ok())
}

/// Note `u`, a read of row `e`'s key's spend, unless less was read than is
/// noted already: a key's spend never goes down, but OpenRouter's reads
/// are eventually consistent and a later one can show less (spike 6,
/// #308). A read of a key disabled more than `longest` ago (the longest
/// wait) that nobody read for that long, or ever, marks a gap
/// ([`LedgerEntry::usage_gap_ms`]): whichever path reads it first, the
/// figure then gets one more window to stand.
fn note_usage(e: &mut LedgerEntry, u: &Usd, longest: u64) {
    let now = now_ms();
    let late = |t: u64| now.saturating_sub(t) > longest;
    if e.disabled_ms.is_some_and(late) && e.usage_read_ms.is_none_or(late) {
        e.usage_gap_ms = Some(now);
    }
    if e.read_usd
        .as_deref()
        .and_then(|r| r.parse::<Usd>().ok())
        .is_none_or(|r| *u > r)
    {
        e.read_usd = Some(u.as_str().to_owned());
    }
    if noted_usage(e).is_none_or(|n| *u > n) {
        e.usage_usd = Some(u.as_str().to_owned());
        e.usage_rose_ms = Some(now);
    } else if e.usage_rose_ms.is_none() {
        // A row from before these times were kept: its figure counts
        // from this read.
        e.usage_rose_ms = Some(now);
    }
    e.usage_read_ms = Some(now);
}

/// Count row `e`'s key at `limit` picodollars (its full limit): not a
/// read, so the read time is left as it is.
fn count_in_full(e: &mut LedgerEntry, limit: u128) {
    let limit = usd_at_most(limit);
    if noted_usage(e).is_none_or(|n| limit > n) {
        e.usage_usd = Some(limit.as_str().to_owned());
        e.usage_rose_ms = Some(now_ms());
    }
}

/// Ledger rows written in this process (counted when a row is made into a
/// write, so a write that then fails counts too: a count that didn't
/// move means no row was written). The relay backend looks again at the
/// spend facts when it moves ([`ledger_writes`]).
static LEDGER_WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many ledger rows this process has written (or tried to): compare
/// two reads to tell whether any was.
#[must_use]
pub fn ledger_writes() -> u64 {
    LEDGER_WRITES.load(std::sync::atomic::Ordering::Acquire)
}

/// A ledger row as a meta write.
pub(super) fn ledger_meta(e: &LedgerEntry) -> Result<(String, String)> {
    LEDGER_WRITES.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let v = serde_json::to_string(e).map_err(|e| invalid(e.to_string()))?;
    Ok((format!("{LEDGER}{}", e.credential_id), v))
}

/// The creation time (ms) of a `UUIDv7` in text form.
fn uuid_ms(id: &str) -> Option<u64> {
    let hex: String = id.chars().filter(|c| *c != '-').take(12).collect();
    if hex.len() != 12 || id.chars().nth(14) != Some('7') {
        return None;
    }
    u64::from_str_radix(&hex, 16).ok()
}

impl From<crate::credentials::CredentialError> for RequesterError {
    fn from(e: crate::credentials::CredentialError) -> Self {
        invalid(e.to_string())
    }
}

/// The line for a refused `credential.request`. B chose the task ID and the
/// reason: the ID goes in through [`batonly_core::log::untrusted`], the
/// reason through [`shown_request_reason`]; `why` is this device's own text.
fn refused_request(task_id: &str, reason: Option<&str>, why: &str) -> String {
    let task_id = batonly_core::log::untrusted(task_id);
    match reason {
        Some(r) => format!(
            "batonly: refused a model key request for task {task_id} ({}): {why}",
            shown_request_reason(r)
        ),
        None => format!("batonly: refused a model key request for task {task_id}: {why}"),
    }
}

/// The line for a key whose lowering to a new ceiling is left for the next
/// pass because OpenRouter gave no answer, or one that may pass (`why`,
/// already escaped where it holds OpenRouter's words). `key` is the key's
/// own name (this device's); B chose the task ID, which goes in through
/// [`batonly_core::log::untrusted`].
fn lowering_waits(key: &str, task_id: &str, why: &str) -> String {
    format!(
        "batonly: model key {key} of task {} is not lowered to your new ceiling yet: {why}. It keeps the limit it has until the next pass tries again",
        batonly_core::log::untrusted(task_id)
    )
}

/// The line for a key request of task `task_id` (B's, through
/// [`batonly_core::log::untrusted`]) dropped with no new key, the task's
/// spend cap having nothing left for one: `held`, because its earlier keys
/// hold what it has left; else, for an `expiring` request, because the key
/// it has keeps all of it. B asks once per key, so that key is the task's
/// last.
fn no_new_key(task_id: &str, reason: &str, held: bool) -> String {
    let why = if held {
        "what its spend cap has left is held by its earlier keys, which may still be booking calls"
    } else {
        "its spend cap has nothing left beyond what the key it has keeps"
    };
    let last = if reason == "expiring" {
        "; the key it has is its last"
    } else {
        ""
    };
    format!(
        "batonly: no new model key for task {} ({}): {why}. The request is dropped{last}",
        batonly_core::log::untrusted(task_id),
        shown_request_reason(reason)
    )
}

#[cfg(test)]
mod log_tests {
    #[test]
    fn a_dropped_requests_task_id_is_escaped() {
        for (held, reason) in [(false, "expiring"), (true, "expiring"), (true, "missing")] {
            let line = super::no_new_key("t1\nbatonly: forged line\u{1b}[2J", reason, held);
            assert!(!line.chars().any(char::is_control), "{line}");
            assert!(
                line.starts_with(r#"batonly: no new model key for task "t1\nbatonly: forged line"#),
                "{line}"
            );
            assert_eq!(line.ends_with("its last"), reason == "expiring", "{line}");
        }
    }

    #[test]
    fn a_waiting_lowerings_task_id_is_escaped() {
        let line = super::lowering_waits(
            "batonly-ab12-k1",
            "t1\nbatonly: forged line\u{1b}[2J",
            "OpenRouter gave no answer",
        );
        assert!(!line.chars().any(char::is_control), "{line}");
        assert!(
            line.starts_with(
                r#"batonly: model key batonly-ab12-k1 of task "t1\nbatonly: forged line"#
            ),
            "{line}"
        );
        assert!(line.ends_with("until the next pass tries again"), "{line}");
    }

    #[test]
    fn a_refused_requests_task_id_and_reason_are_escaped() {
        let line = super::refused_request(
            "t1\nbatonly: forged line",
            Some("expiring\u{1b}[2J\u{9b}31m"),
            "not due",
        );
        assert!(!line.chars().any(char::is_control), "{line}");
        assert_eq!(
            line,
            r#"batonly: refused a model key request for task "t1\nbatonly: forged line" (a reason of 17 bytes): not due"#
        );
        assert_eq!(
            super::refused_request("t2", None, "the spend cap is used up"),
            r#"batonly: refused a model key request for task "t2": the spend cap is used up"#
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOLLAR: u128 = 1_000_000_000_000;

    /// #284: what a Mode 2 task has spent on A's keys never takes a record
    /// B's key paid, even one a stored view holds (a task takes no such
    /// record today, `payer_fits`); one that doesn't say who paid still
    /// counts, which only leaves A's cap with less.
    #[test]
    fn spent_of_never_takes_a_record_bs_key_paid() {
        use crate::model::{Payer, Usage};
        let mut v = crate::requester::tests::view();
        v.mode = 2;
        let record = |payer| Usage {
            seq: 3,
            is_final: true,
            wall_clock_s: 5,
            turns: 2,
            cost_usd: Some("4.00".into()),
            cost_source: "provider_reported".into(),
            cap_hit: None,
            payer,
        };
        let spent =
            |v: &TaskView, provider_pico| spent_of(v, provider_pico, 0).map(|u| u.picodollars());
        v.usage = Some(record(Payer::Provider));
        assert_eq!(spent(&v, 0), None, "B's $4 is not A's");
        assert_eq!(
            spent(&v, DOLLAR),
            Some(DOLLAR),
            "only the provider's figure"
        );
        assert_eq!(
            spent_of(&v, DOLLAR, DOLLAR).map(|u| u.picodollars()),
            Some(2 * DOLLAR),
            "the margin on A's own figure, not on B's"
        );
        v.usage = Some(record(Payer::Requester));
        assert_eq!(spent(&v, DOLLAR), Some(4 * DOLLAR));
        v.usage = Some(record(Payer::Unknown));
        assert_eq!(spent(&v, DOLLAR), Some(4 * DOLLAR), "the safe side for A");
    }

    /// A row of a key disabled `off_ms` ago, last read `read_ms` ago.
    fn read_row(off_ms: Option<u64>, read_ms: Option<u64>) -> LedgerEntry {
        let now = now_ms();
        LedgerEntry {
            credential_id: "k".into(),
            name: "batonly-k".into(),
            handle: Some("h".into()),
            local_id: "t".into(),
            peer: "p".into(),
            deadline_ms: now + 3_600_000,
            state: "released".into(),
            created_ms: now - 3_600_000,
            superseded_ms: None,
            usage_usd: read_ms.map(|_| "1".into()),
            read_usd: None,
            usage_read_ms: read_ms.map(|r| now - r),
            usage_rose_ms: read_ms.map(|r| now - r),
            usage_gap_ms: None,
            pending: false,
            unsent: false,
            disabled_ms: off_ms.map(|o| now - o),
            disable_failed_ms: None,
            minted_by: None,
            limit_usd: Some("10".into()),
            over_ceiling: false,
            provide_env: None,
            withheld_ms: None,
            reask_ms: None,
            provide_taken_ms: None,
            unused_missing_ms: None,
            lowered_ms: None,
            auto_attempt_ms: None,
            ceiling_limit_usd: None,
            lower_failed_ms: None,
            extra: Map::new(),
        }
    }

    /// Any read marks a gap, whichever path makes it (a renewal's or a
    /// resubmission's spend read, or the delete's): a key disabled longer
    /// ago than the longest wait, and not read for that long or ever. Not
    /// a key still on, nor one read lately.
    #[test]
    fn a_read_after_a_long_gap_marks_it() {
        let longest = 300_000;
        let u: Usd = "2".parse().unwrap();
        for (off, read, gap) in [
            (Some(600_000), Some(400_000), true),
            (Some(600_000), None, true),
            (Some(600_000), Some(10_000), false),
            (Some(10_000), None, false),
            (None, Some(400_000), false),
        ] {
            let mut e = read_row(off, read);
            note_usage(&mut e, &u, longest);
            assert_eq!(e.usage_gap_ms.is_some(), gap, "{off:?} {read:?}");
            assert_eq!(e.usage_usd.as_deref(), Some("2"));
        }
    }

    /// M2-05: a read notes the provider's own figure apart from what A
    /// counts the key at; counting it at its full limit is no read, and a
    /// read that shows less (eventually consistent) never lowers it.
    #[test]
    fn only_a_read_notes_the_providers_own_figure() {
        let mut e = read_row(None, None);
        assert_eq!(e.read_usd, None);
        note_usage(&mut e, &"0.75".parse().unwrap(), 300_000);
        assert_eq!(e.read_usd.as_deref(), Some("0.75"));
        note_usage(&mut e, &"0.5".parse().unwrap(), 300_000);
        assert_eq!(e.read_usd.as_deref(), Some("0.75"));
        count_in_full(&mut e, 10 * DOLLAR);
        assert_eq!(e.usage_usd.as_deref(), Some("10.00"));
        assert_eq!(e.read_usd.as_deref(), Some("0.75"));
    }

    /// A deleted key whose figure was read and settled (`read`), as the
    /// final figure needs it.
    fn final_row(read: &str) -> LedgerEntry {
        let mut e = read_row(Some(600_000), None);
        e.state = "deleted".into();
        note_usage(&mut e, &read.parse().unwrap(), 300_000);
        e
    }

    /// The final figure of a task's keys: their reads added up, a key that
    /// never reached B left out. None (not final) while a key that did is
    /// not deleted, has no read, a read that had not settled, or was
    /// counted at more than its read; none when no key reached B, and
    /// none (never a clamped amount) when the sum is too large to hold.
    #[test]
    fn a_tasks_figure_is_its_keys_reads_once_all_are_final() {
        let settled = |_: &LedgerEntry| true;
        let figure = |rows: &[LedgerEntry]| final_figure_of(rows, settled).map(|u| u.to_string());
        let unsent = LedgerEntry {
            unsent: true,
            ..read_row(None, None)
        };
        let unminted = LedgerEntry {
            handle: None,
            ..read_row(None, None)
        };
        assert_eq!(figure(&[]), None);
        assert_eq!(figure(&[unsent.clone(), unminted.clone()]), None);
        assert_eq!(figure(&[final_row("1.25")]), Some("1.25".into()));
        assert_eq!(
            figure(&[final_row("1.25"), final_row("0.5"), unsent, unminted]),
            Some("1.75".into())
        );
        assert_eq!(figure(&[final_row("0")]), Some("0.00".into()));
        // Not deleted yet: it may still spend.
        let live = LedgerEntry {
            state: "released".into(),
            ..final_row("0.5")
        };
        assert_eq!(figure(&[final_row("1.25"), live]), None);
        // Never read.
        let unread = LedgerEntry {
            state: "deleted".into(),
            ..read_row(Some(600_000), None)
        };
        assert_eq!(figure(&[final_row("1.25"), unread]), None);
        // Read, but not settled.
        assert_eq!(
            final_figure_of(&[final_row("1.25")], |_: &LedgerEntry| false),
            None
        );
        // Too large to hold: no figure, not the largest amount.
        let big = "999999999".to_owned();
        assert_eq!(figure(&[final_row(&big), final_row(&big)]), None);
    }

    /// R-PF-01: a key read once and then counted at its full limit (its
    /// spend could not be read to the end before it was deleted) leaves
    /// its task with no figure: the read may be short.
    #[test]
    fn a_key_counted_in_full_after_a_read_gives_no_figure() {
        let mut e = final_row("0.75");
        assert_eq!(
            final_figure_of(std::slice::from_ref(&e), |_: &LedgerEntry| true)
                .map(|u| u.to_string()),
            Some("0.75".into())
        );
        count_in_full(&mut e, 10 * DOLLAR);
        assert_eq!(e.read_usd.as_deref(), Some("0.75"));
        assert_eq!(final_figure_of(&[e], |_: &LedgerEntry| true), None);
    }

    /// The view gets the figure only for a task A's keys pay for, only once
    /// final, and is written again only when the figure moves.
    #[test]
    fn the_view_gets_the_figure_only_where_as_keys_pay() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.set_usage_settle(std::time::Duration::ZERO);
        for (id, mode) in [("m2", 2), ("m1", 1)] {
            let mut v = crate::requester::tests::view();
            v.local_id = id.into();
            v.mode = mode;
            v.state = Some(crate::model::TaskState::Completed);
            v.touch();
            r.store.put_task(&v).unwrap();
            let mut e = read_row(Some(600_000), None);
            e.credential_id = format!("k-{id}");
            e.local_id = id.into();
            r.put_ledger(&e).unwrap();
        }
        let figure = |r: &Requester, id: &str| r.store.task(id).unwrap().unwrap().provider_figure;
        // Not read yet: nothing to show, nothing written.
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        assert_eq!(figure(&r, "m2"), None);
        // Read, but the key is not deleted yet: not final.
        for id in ["m2", "m1"] {
            let mut e = r.ledger_entry(&format!("k-{id}")).unwrap().unwrap();
            note_usage(&mut e, &"0.4".parse().unwrap(), 300_000);
            r.put_ledger(&e).unwrap();
        }
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        assert_eq!(figure(&r, "m2"), None);
        // Deleted: final.
        for id in ["m2", "m1"] {
            let mut e = r.ledger_entry(&format!("k-{id}")).unwrap().unwrap();
            e.state = "deleted".into();
            r.put_ledger(&e).unwrap();
        }
        let version = r.store.task("m2").unwrap().unwrap().version;
        assert_eq!(r.note_provider_figures().unwrap(), vec!["m2".to_owned()]);
        assert_eq!(figure(&r, "m2").as_deref(), Some("0.4"));
        assert_eq!(r.store.task("m2").unwrap().unwrap().version, version + 1);
        // Mode 1: B's key paid; a row of A's never gives it a figure.
        assert_eq!(figure(&r, "m1"), None);
        // Unchanged: nothing written again, also by a fresh process.
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        drop(r);
        let mut r = Requester::open(dir.path()).unwrap();
        r.set_usage_settle(std::time::Duration::ZERO);
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        assert_eq!(figure(&r, "m2").as_deref(), Some("0.4"));
    }

    /// R-PFV-01: a running task whose only key passed its deadline and was
    /// deleted with a settled figure gets no figure (a later key of it may
    /// still spend); it gets one once the task has ended, with every key
    /// final, and keeps it.
    #[test]
    fn a_running_task_gets_no_figure_until_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.set_usage_settle(std::time::Duration::ZERO);
        let mut v = crate::requester::tests::view();
        v.local_id = "t".into();
        v.mode = 2;
        v.state = Some(crate::model::TaskState::Working);
        v.touch();
        r.store.put_task(&v).unwrap();
        let figure = |r: &Requester| r.store.task("t").unwrap().unwrap().provider_figure;
        let mut k1 = final_row("1.25");
        k1.credential_id = "k1".into();
        r.put_ledger(&k1).unwrap();
        // Its only key is final, but the task runs: no figure.
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        assert_eq!(figure(&r), None);
        // A later key, live: still none.
        let mut k2 = read_row(Some(600_000), None);
        k2.credential_id = "k2".into();
        r.put_ledger(&k2).unwrap();
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        assert_eq!(figure(&r), None);
        // The task ends, its last key read and deleted: the figure.
        note_usage(&mut k2, &"0.5".parse().unwrap(), 300_000);
        k2.state = "deleted".into();
        r.put_ledger(&k2).unwrap();
        let mut v = r.store.task("t").unwrap().unwrap();
        v.state = Some(crate::model::TaskState::Completed);
        v.touch();
        r.store.put_task(&v).unwrap();
        assert_eq!(r.note_provider_figures().unwrap(), vec!["t".to_owned()]);
        assert_eq!(figure(&r).as_deref(), Some("1.75"));
        // A row that no longer reads as final never takes it away.
        count_in_full(&mut k2, 10 * DOLLAR);
        r.put_ledger(&k2).unwrap();
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        assert_eq!(figure(&r).as_deref(), Some("1.75"));
    }

    /// A task that ends with its keys' figure already final (and looked at
    /// while it ran) still gets it.
    #[test]
    fn a_task_ending_with_an_unchanged_final_figure_gets_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Requester::open(dir.path()).unwrap();
        r.set_usage_settle(std::time::Duration::ZERO);
        let mut v = crate::requester::tests::view();
        v.local_id = "t".into();
        v.mode = 2;
        v.state = Some(crate::model::TaskState::Working);
        v.touch();
        r.store.put_task(&v).unwrap();
        r.put_ledger(&final_row("0.3")).unwrap();
        assert_eq!(r.note_provider_figures().unwrap(), Vec::<String>::new());
        let mut v = r.store.task("t").unwrap().unwrap();
        v.state = Some(crate::model::TaskState::Failed);
        v.touch();
        r.store.put_task(&v).unwrap();
        assert_eq!(r.note_provider_figures().unwrap(), vec!["t".to_owned()]);
        assert_eq!(
            r.store
                .task("t")
                .unwrap()
                .unwrap()
                .provider_figure
                .as_deref(),
            Some("0.3")
        );
    }

    /// A figure too large for a `Usd` (several keys' figures added up)
    /// counts as the largest amount, more than any cap: never as nothing
    /// spent, which would size a key at the full cap.
    #[test]
    fn a_spent_figure_too_large_to_hold_counts_as_the_most_there_is() {
        let most: Usd = "999999999.999999999999".parse().unwrap();
        assert_eq!(usd_at_most(u128::MAX), most);
        assert_eq!(usd_at_most(MAX_USD_PICO + 1), most);
        assert_eq!(usd_at_most(2 * DOLLAR), "2.00".parse::<Usd>().unwrap());
        // Two keys of $600,000,000 each.
        let huge = 1_200_000_000 * DOLLAR;
        assert!(usd_from_pico(huge).is_none());
        assert_eq!(spent_from(None, huge, 0), Some(most.clone()));
        assert_eq!(
            spent_from(Some("1".parse().unwrap()), huge, 0),
            Some(most.clone())
        );
        // A margin that takes it past the largest, too.
        assert_eq!(spent_from(None, MAX_USD_PICO, DOLLAR), Some(most.clone()));
        let cap: Usd = "999999999".parse().unwrap();
        assert!(usd_minus(&cap, &most).is_none(), "nothing left");
        // The ordinary cases are as before.
        assert_eq!(spent_from(None, 0, 0), None);
        assert_eq!(
            spent_from(Some("3".parse().unwrap()), 2 * DOLLAR, 0),
            Some("3".parse().unwrap())
        );
        assert_eq!(
            spent_from(None, 2 * DOLLAR, DOLLAR / 2),
            Some("2.5".parse().unwrap())
        );
    }
}
