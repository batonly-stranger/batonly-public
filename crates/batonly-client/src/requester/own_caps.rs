//! A's own say over the modes A pays for, Modes 2 and 3, where A's model
//! key pays for the tokens (grant.md § Caps; mode3.md § 6, rules 5 and 6),
//! all in one place ([`a_pays`]):
//!
//! - **The mode.** A send runs in a mode A pays for only when it names
//!   that mode. The grant's `default_mode` is what A's app preselects; a
//!   send that names no mode never falls back to Mode 2 or 3
//!   ([`send_mode`]).
//! - **The spend cap.** Such a send carries A's own `spend_usd`, above
//!   zero, within the grant's maximum and A's ceiling ([`own_spend`]). It
//!   is never filled in from the grant.
//! - **A ceiling on every key and every attempt.** A's local
//!   [`KeyCeiling`] bounds, whatever the grant allows:
//!   1. the limit and the lifetime of every key A mints, for any mode (the
//!      mint itself, `mint_for`, knows no mode);
//!   2. what one attempt of a task may spend over all its keys (its first
//!      key and its renewals): an attempt's spend cap counts at no more
//!      than the ceiling wherever a key is sized from it (a send above it
//!      is refused; a renewal gets the smaller of the cap and the ceiling,
//!      minus what the attempt spent; a resubmission, A's or B's, gets
//!      what the earlier attempts left, each one's cap counted at no more
//!      than the ceiling, so the attempts of one task together stay within
//!      it as well).
//!
//!   When the ceiling is set, and once when A's side opens with a ceiling
//!   not applied yet (a store from before it existed, or a pass that
//!   failed), the unfinished tasks' spend caps above it are lowered to it,
//!   and the live keys above it, and every live key of a task whose cap
//!   was lowered, are brought within it: a running task's key has its
//!   limit lowered in place, so the task goes on; a key that can't be
//!   (its life is above the ceiling, nothing would be left it, or the
//!   provider does not take the lower limit) is released, so housekeeping
//!   disables and deletes it ([`Requester::apply_key_ceiling`]).
//! - **Notices.** When a re-issued grant adds Mode 2 or 3 to an agent or raises
//!   a cap over what A last saw for that agent (kept even after the agent
//!   was removed, and carried to a device's new key once A has re-checked
//!   it, [`Requester::carry_grant_notes`]), A is told
//!   ([`Requester::grant_notices`]) until A dismisses it or sends to that
//!   device after it was shown.

use batonly_core::grant::{AgentGrant, Caps, Grant};
use batonly_core::types::{DeviceId, Mode, Usd};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::mode2::CeilingFate;
use super::{Requester, Result, invalid, now_ms};
use crate::model::TaskState;
use crate::store::Store;

/// Where A's [`KeyCeiling`] is kept, in A's store.
const KEY_CEILING: &str = "requester/key_ceiling";
/// The ceiling last applied to the stored tasks and keys.
const KEY_CEILING_APPLIED: &str = "requester/key_ceiling_applied";
/// One notice row per device: `requester/grant_notice/<device id>`.
const GRANT_NOTICE: &str = "requester/grant_notice/";
/// The latest `at_ms` any grant notice was given on this device. Kept when
/// notices are dismissed or forgotten, so a later notice's time is always
/// strictly later than any notice shown before, even with the clock set
/// back.
const GRANT_NOTICE_LAST_MS: &str = "requester/grant_notice_last_ms";
/// What A last saw granted per agent:
/// `requester/grant_seen/<device id>/<agent id>`. Kept when the agent is
/// removed, so its return with more is noticed.
const GRANT_SEEN: &str = "requester/grant_seen/";
/// The most changes a notice keeps (the oldest go first).
pub const MAX_NOTICE_CHANGES: usize = 20;
/// The most `grant_seen` rows kept per device for agents its latest grant
/// no longer shares (the oldest go first). Rows for the agents it shares
/// are always kept.
pub const MAX_SEEN_GONE: usize = 64;

/// The code of a send refused because the stored ceiling can't be read.
pub const CEILING_UNREADABLE: &str = "ceiling_unreadable";
/// The code of a send in a mode A pays for without A's own spend cap.
pub const SPEND_CAP_MISSING: &str = "spend_cap_missing";
/// The code of a send in a mode A pays for whose spend cap is above A's
/// own ceiling.
pub const SPEND_OVER_CEILING: &str = "spend_over_ceiling";

/// The default highest `limit` of one Mode 2 key, USD.
pub const DEFAULT_KEY_SPEND_CEILING_USD: &str = "10.00";
/// The lowest spend ceiling A may set, USD: the smallest key `limit`.
pub const MIN_KEY_SPEND_CEILING_USD: &str = "0.000001";
/// The highest spend ceiling A may set, USD. A bound of this build, so a
/// slip of the hand (or a stored row that was changed) can't lift the
/// ceiling out of sight; nothing in the protocol asks for this number.
pub const MAX_KEY_SPEND_CEILING_USD: &str = "1000.00";
/// The default longest life of one Mode 2 key: the 24 h delivery
/// allowance plus 24 h of running.
pub const DEFAULT_KEY_LIFETIME_CEILING_S: u64 = 48 * 3600;
/// The shortest lifetime ceiling A may set: a key must outlive the 24 h B
/// may take to start the task (the delivery allowance), with a margin to
/// run and to ask for a renewal.
pub const MIN_KEY_LIFETIME_CEILING_S: u64 = 26 * 3600;
/// The longest lifetime ceiling A may set (the longest wall-clock cap
/// plus the delivery allowance).
pub const MAX_KEY_LIFETIME_CEILING_S: u64 = 2_592_000 + 24 * 3600;

/// A's local ceiling on every key it mints (Modes 2 and 3). No grant can
/// raise it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCeiling {
    /// The highest `limit` of one key, USD, and the most one attempt of a
    /// task may spend over all its keys. A send in a mode A pays for with
    /// a higher spend cap is refused.
    pub spend_usd: Usd,
    /// The longest life of one key, seconds from minting. A longer
    /// task asks for a renewal near the end, so a task runs at most this
    /// long × (1 + the renewals allowed).
    pub lifetime_s: u64,
}

impl Default for KeyCeiling {
    fn default() -> Self {
        Self {
            spend_usd: DEFAULT_KEY_SPEND_CEILING_USD
                .parse()
                .unwrap_or_else(|_| unreachable!("a valid amount")),
            lifetime_s: DEFAULT_KEY_LIFETIME_CEILING_S,
        }
    }
}

/// Why a [`KeyCeiling`] can't be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeilingProblem {
    /// The spend ceiling is below [`MIN_KEY_SPEND_CEILING_USD`].
    SpendTooLow,
    /// The spend ceiling is above [`MAX_KEY_SPEND_CEILING_USD`].
    SpendTooHigh,
    /// The lifetime is outside [`MIN_KEY_LIFETIME_CEILING_S`] to
    /// [`MAX_KEY_LIFETIME_CEILING_S`].
    LifetimeOutOfRange,
}

impl CeilingProblem {
    /// The code the app's front end words.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::SpendTooLow => "spend_ceiling_too_low",
            Self::SpendTooHigh => "spend_ceiling_too_high",
            Self::LifetimeOutOfRange => "lifetime_out_of_range",
        }
    }
}

impl KeyCeiling {
    /// What makes the ceiling unusable, if anything.
    #[must_use]
    pub fn problem(&self) -> Option<CeilingProblem> {
        if !super::mode2::mintable(&self.spend_usd) {
            return Some(CeilingProblem::SpendTooLow);
        }
        if self.spend_usd > max_spend() {
            return Some(CeilingProblem::SpendTooHigh);
        }
        if !(MIN_KEY_LIFETIME_CEILING_S..=MAX_KEY_LIFETIME_CEILING_S).contains(&self.lifetime_s) {
            return Some(CeilingProblem::LifetimeOutOfRange);
        }
        None
    }

    /// Whether the ceiling can be used ([`Self::problem`]).
    ///
    /// # Errors
    ///
    /// A message naming the field that is out of range.
    pub fn check(&self) -> Result<()> {
        match self.problem() {
            None => Ok(()),
            Some(CeilingProblem::SpendTooLow) => Err(invalid(format!(
                "the spend ceiling per model key must be at least ${MIN_KEY_SPEND_CEILING_USD}"
            ))),
            Some(CeilingProblem::SpendTooHigh) => Err(invalid(format!(
                "the spend ceiling per model key must be at most ${MAX_KEY_SPEND_CEILING_USD}"
            ))),
            Some(CeilingProblem::LifetimeOutOfRange) => Err(invalid(format!(
                "the lifetime ceiling per model key must be {MIN_KEY_LIFETIME_CEILING_S} to {MAX_KEY_LIFETIME_CEILING_S} seconds"
            ))),
        }
    }

    /// `limit`, or the ceiling if that is lower.
    #[must_use]
    pub fn clamp_limit(&self, limit: &Usd) -> Usd {
        if *limit > self.spend_usd {
            self.spend_usd.clone()
        } else {
            limit.clone()
        }
    }

    /// The ceiling with its bounds, for the app.
    #[must_use]
    pub fn view(&self) -> KeyLimitsView {
        self.view_stored(false)
    }

    /// [`Self::view`], saying whether the stored ceiling couldn't be read
    /// (this is then the default, and sends refuse until it is set again).
    #[must_use]
    pub fn view_stored(&self, stored_unreadable: bool) -> KeyLimitsView {
        KeyLimitsView {
            stored_unreadable,
            spend_usd: self.spend_usd.clone(),
            lifetime_s: self.lifetime_s,
            min_spend_usd: MIN_KEY_SPEND_CEILING_USD.to_owned(),
            max_spend_usd: MAX_KEY_SPEND_CEILING_USD.to_owned(),
            min_lifetime_s: MIN_KEY_LIFETIME_CEILING_S,
            max_lifetime_s: MAX_KEY_LIFETIME_CEILING_S,
            default_spend_usd: DEFAULT_KEY_SPEND_CEILING_USD.to_owned(),
            default_lifetime_s: DEFAULT_KEY_LIFETIME_CEILING_S,
        }
    }
}

/// A's key ceiling as the app's `key_limits` command returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyLimitsView {
    /// The stored ceiling couldn't be read: the fields are the defaults,
    /// and every send A pays for is refused (`ceiling_unreadable`) until
    /// `set_key_limits` writes it again.
    pub stored_unreadable: bool,
    /// The highest `limit` of one model key.
    pub spend_usd: Usd,
    /// The longest life of one key, seconds.
    pub lifetime_s: u64,
    /// The range `spend_usd` may be set in.
    pub min_spend_usd: String,
    pub max_spend_usd: String,
    /// The range `lifetime_s` may be set in.
    pub min_lifetime_s: u64,
    pub max_lifetime_s: u64,
    /// What holds until A sets anything.
    pub default_spend_usd: String,
    pub default_lifetime_s: u64,
}

/// What `set_key_limits` answers: the ceiling as set, and how many
/// running tasks will stop for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyLimitsSet {
    #[serde(flatten)]
    pub limits: KeyLimitsView,
    /// Running tasks that stop: those left no key that can still spend
    /// ([`CeilingReport::tasks_stopping`]). A task whose key is only
    /// lowered in place goes on, and is not counted.
    pub tasks_stopping: usize,
}

/// [`MAX_KEY_SPEND_CEILING_USD`] as an amount.
fn max_spend() -> Usd {
    MAX_KEY_SPEND_CEILING_USD
        .parse()
        .unwrap_or_else(|_| unreachable!("a valid amount"))
}

/// The refusal for a stored ceiling that can't be used.
fn ceiling_unreadable() -> super::RequesterError {
    super::RequesterError::Coded {
        code: CEILING_UNREADABLE,
        params: serde_json::Map::new(),
        message: "your model key ceiling can't be read; set it again (batonly task key-limits)"
            .into(),
    }
}

/// A's [`KeyCeiling`] in `store`: the default until A sets one.
///
/// # Errors
///
/// The store fails, or holds a ceiling that can't be read or is out of
/// range, which `set_key_ceiling` never writes (A is asked to set it again
/// rather than have a default, or a row something else wrote, take its
/// place).
pub fn key_ceiling(store: &Store) -> Result<KeyCeiling> {
    match store.meta(KEY_CEILING)? {
        None => Ok(KeyCeiling::default()),
        Some(s) => serde_json::from_str::<KeyCeiling>(&s)
            .ok()
            .filter(|c| c.problem().is_none())
            .ok_or_else(ceiling_unreadable),
    }
}

/// Whether the limit of the key of ledger row `e` is above `ceiling`'s
/// spend limit. A row with no limit on record is judged by `cap`, its
/// task's spend cap as stored (no key of the task had more), and is
/// above it when that isn't on record either.
fn over_spend(e: &super::LedgerEntry, cap: Option<&Usd>, ceiling: &KeyCeiling) -> bool {
    match e.limit_usd.as_deref().and_then(|l| l.parse::<Usd>().ok()) {
        Some(l) => l > ceiling.spend_usd,
        None => cap.is_none_or(|c| *c > ceiling.spend_usd),
    }
}

/// What [`Requester::apply_key_ceiling`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CeilingReport {
    /// Tasks (local IDs) whose spend cap was lowered to the ceiling.
    pub tasks: Vec<String>,
    /// Live keys released (housekeeping then disables and deletes them):
    /// those a lower limit can't bring within the ceiling (a life above
    /// it, a key of a task that is over, one that would be left nothing).
    pub keys: usize,
    /// Live keys of running tasks whose limit is lowered in place
    /// (housekeeping does it at the provider): above the ceiling, or of a
    /// task whose cap was lowered. Their tasks go on within the ceiling.
    pub keys_lowered: usize,
    /// Running tasks that stop: every live key of theirs was released, or
    /// has already spent what it may keep (its limit is set to what it
    /// spent, so its next call is refused: `key_limit`). As known when
    /// the ceiling is set, from the figures noted then: a key that can't
    /// be lowered after all is switched off instead, and its task stops
    /// too.
    pub tasks_stopping: usize,
}

/// What a re-issued grant offers beyond what A last saw, for one agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantChange {
    /// The agent.
    pub agent_id: String,
    /// `mode2_added`, `mode3_added`, `cap_raised` or `cap_lifted` (no
    /// maximum any more).
    pub change: String,
    /// For a cap: `spend_usd`, `wall_clock_s` or `turns`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// For a cap: the maximum A last saw (a decimal string for
    /// `spend_usd`, an integer otherwise), and the new one (none when
    /// lifted). After several raises, the first `from` and the last `to`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Value>,
}

/// Whether a [`GrantChange`] is a mode A pays for being added.
fn mode_added(change: &str) -> bool {
    change == "mode2_added" || change == "mode3_added"
}

impl GrantChange {
    fn line(&self) -> String {
        let id = &self.agent_id;
        match self.change.as_str() {
            "mode2_added" => {
                return format!("{id} now allows mode 2, where you pay for the tokens");
            }
            "mode3_added" => {
                return format!(
                    "{id} now allows mode 3, where you pay for the tokens and its tools run on your computer"
                );
            }
            _ => {}
        }
        let (what, show): (&str, fn(&Value) -> String) = match self.field.as_deref() {
            Some("spend_usd") => ("spend cap per task", |v| {
                format!("${}", v.as_str().unwrap_or_default())
            }),
            Some("wall_clock_s") => ("time cap per task", |v| format!("{v} s")),
            _ => ("turn cap per task", |v| v.to_string()),
        };
        let from = self.from.as_ref().map(show).unwrap_or_default();
        match &self.to {
            Some(to) => format!("{id}'s {what} rose from {from} to {}", show(to)),
            None => format!("{id}'s {what} of {from} was lifted"),
        }
    }
}

/// A notice that a device's re-issued grant offers more than before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantNotice {
    /// The device that issued the grant.
    pub peer: DeviceId,
    /// Its name, if pairing gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    /// When the latest change arrived (RFC 3339), and in milliseconds.
    pub at: String,
    #[serde(default)]
    pub at_ms: u64,
    /// What changed, oldest first, at most [`MAX_NOTICE_CHANGES`].
    pub changes: Vec<GrantChange>,
}

impl GrantNotice {
    /// The notice as one sentence for A (the CLI's warning, and the
    /// desktop's until warnings are codes).
    #[must_use]
    pub fn text(&self) -> String {
        // C80: never the name the other device announced, nor its ID.
        let who = crate::model::peer_words(self.peer_name.as_deref().unwrap_or(""));
        let mut who = who.chars();
        let who: String = who
            .next()
            .map(|f| f.to_uppercase().chain(who).collect())
            .unwrap_or_default();
        let lines: Vec<String> = self.changes.iter().map(GrantChange::line).collect();
        format!(
            "{who} changed the grant it gives you: {}. Your sends still use only the mode and the spend cap you choose.",
            lines.join("; ")
        )
    }

    /// Add `c`: a repeat of a change already noted (the same agent, and
    /// Mode 2 or the same cap) updates it in place and moves it last; at
    /// most [`MAX_NOTICE_CHANGES`] are kept, Mode 2 additions before any
    /// other.
    fn add(&mut self, c: GrantChange) {
        let same = |o: &GrantChange| {
            o.agent_id == c.agent_id
                && (o.change == c.change || !mode_added(&o.change) && !mode_added(&c.change))
                && o.field == c.field
        };
        if let Some(i) = self.changes.iter().position(same) {
            let mut old = self.changes.remove(i);
            old.change = c.change;
            old.to = c.to;
            self.changes.push(old);
        } else {
            self.changes.push(c);
        }
        // The oldest go first, Mode 2 additions last of all.
        while self.changes.len() > MAX_NOTICE_CHANGES {
            let i = self
                .changes
                .iter()
                .position(|o| !mode_added(&o.change))
                .unwrap_or(0);
            self.changes.remove(i);
        }
    }
}

/// Every [`GrantNotice`] in `store` that is shown now. The notice of a
/// grant from a device's new key that A has not re-checked yet is held,
/// not shown (#958): it is kept, and shows once the re-check matches
/// (merged with the old key's, [`Requester::carry_grant_notes`]), or goes
/// with the key when it is declined.
///
/// # Errors
///
/// The store fails.
pub fn grant_notices(store: &Store) -> Result<Vec<GrantNotice>> {
    let held = held_notices(store)?;
    Ok(store
        .meta_prefixed(GRANT_NOTICE)?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_str::<GrantNotice>(&v).ok())
        .filter(|n| !held.contains(&n.peer))
        .collect())
}

/// The devices whose grant notice is held, not shown (#958): the new keys
/// of key changes A has not re-checked. Not a device that came back to
/// its last verified key: what that key sent is its own.
fn held_notices(store: &Store) -> Result<std::collections::HashSet<DeviceId>> {
    Ok(super::peers::pending_rotations(store)?
        .into_iter()
        .filter(|p| p.old != p.new)
        .map(|p| p.new)
        .collect())
}

/// The latest `at_ms` a grant notice was given in `store` (0 if none).
fn notice_last_ms(store: &Store) -> Result<u64> {
    Ok(store
        .meta(GRANT_NOTICE_LAST_MS)?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0))
}

/// The time for a notice changed now: strictly later than `at_ms` (its
/// time before) and than every notice time given on this device, and not
/// before the clock.
fn next_notice_ms(store: &Store, at_ms: u64) -> Result<u64> {
    Ok(at_ms
        .max(notice_last_ms(store)?)
        .saturating_add(1)
        .max(now_ms()))
}

/// What A last saw granted for one agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    modes: Vec<Mode>,
    caps: Caps,
    /// When A saw it (ms), for dropping the oldest rows of agents no
    /// longer shared; 0 in rows from before it was kept.
    #[serde(default)]
    at_ms: u64,
}

impl Seen {
    fn of(agent: &AgentGrant, grant: &Grant) -> Self {
        Self {
            modes: agent.modes.clone(),
            caps: agent.max_caps(&grant.caps),
            at_ms: now_ms(),
        }
    }
}

impl Requester {
    /// A's [`KeyCeiling`].
    ///
    /// # Errors
    ///
    /// As [`key_ceiling`].
    pub fn key_ceiling(&self) -> Result<KeyCeiling> {
        key_ceiling(&self.store)
    }

    /// Set A's [`KeyCeiling`], then apply it to the stored tasks and keys
    /// ([`Self::apply_key_ceiling`]).
    ///
    /// # Errors
    ///
    /// The ceiling is out of range ([`KeyCeiling::check`]), or the store
    /// fails.
    pub fn set_key_ceiling(&self, ceiling: &KeyCeiling) -> Result<CeilingReport> {
        ceiling.check()?;
        let text = serde_json::to_string(ceiling).map_err(|e| invalid(e.to_string()))?;
        self.store.set_meta(KEY_CEILING, &text)?;
        self.apply_key_ceiling(ceiling)
    }

    /// What [`Self::set_key_ceiling`] would change if `ceiling` were set
    /// now: the same pass over the stored tasks and keys, with nothing
    /// written (no ceiling stored, no key released, no cap lowered, no
    /// housekeeping asked for).
    ///
    /// # Errors
    ///
    /// The ceiling is out of range ([`KeyCeiling::check`]), or the store
    /// fails.
    pub fn preview_key_ceiling(&self, ceiling: &KeyCeiling) -> Result<CeilingReport> {
        ceiling.check()?;
        self.key_ceiling_pass(ceiling, false)
    }

    /// Bring the stored tasks and keys within `ceiling`.
    ///
    /// - Each unfinished Mode 2 or 3 task's spend cap above it is lowered
    ///   to it. Ended tasks are left as they are (touching one would move
    ///   `updated_at`, which times what follows an end, such as B's own
    ///   resubmission): a new attempt of one is sized with its cap counted
    ///   at no more than the ceiling ([`Self::remaining_caps`]).
    /// - Each live key is looked at when its limit or its remaining life
    ///   is above the ceiling, or when its task's cap is lowered here:
    ///   whatever the key's own limit, what the task's other keys count
    ///   for plus that limit is the old cap. A row with no limit on record
    ///   is judged by its task's cap as it was (no key of the task had
    ///   more).
    ///   - A key of a running task whose life fits has its **limit
    ///     lowered in place** ([`Requester::ceiling_fate`]): to what the
    ///     lowered cap leaves it beyond the task's other keys, never
    ///     below what it has spent, never above what it has. The task goes
    ///     on. Here the new limit is only noted in its row
    ///     ([`LedgerEntry::ceiling_limit_usd`]); key housekeeping sets it
    ///     at the provider on its next pass, due at once, and switches
    ///     the key off instead if the provider refuses it, or keeps
    ///     failing for the settle time ([`Requester::lower_for_ceiling`]).
    ///   - Any other key is released, to be disabled and deleted by key
    ///     housekeeping through the guarded provider (only ledger keys,
    ///     so only this device's `batonly-` keys): a life above the
    ///     ceiling (a limit can't shorten it), a task that is over, a key
    ///     that would be left nothing, or one with neither a limit nor a
    ///     cap on record. B may still ask for a `missing` renewal of a
    ///     released key: it is sized from the lowered cap, minus what the
    ///     task spent and what its keys may still add.
    ///
    /// Running it again changes nothing.
    ///
    /// The keys are marked before any cap is lowered, and the ceiling is
    /// marked applied last: after a failure the pass runs again when A's
    /// side next opens ([`Self::apply_key_ceiling_once`]), and still finds
    /// every task whose keys it has to change.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn apply_key_ceiling(&self, ceiling: &KeyCeiling) -> Result<CeilingReport> {
        self.key_ceiling_pass(ceiling, true)
    }

    /// Count `fate`, what a lowered ceiling does to live key `e`
    /// ([`Requester::ceiling_fate`]), in `report`, and with `write` note
    /// it in the key's row: the limit it is to be lowered to, or that it
    /// is released. Returns whether the key can still spend, and whether
    /// anything changes for it (a lower limit already noted by an earlier
    /// pass, and not yet set at the provider, is nothing new).
    ///
    /// `after_older`: an older key of the same task is being lowered in
    /// this pass, and `fate` counts that key at the limit planned for it.
    /// A key that fits as it is on that plan is then marked all the same
    /// (with the limit it has), so that key housekeeping works out what
    /// it may keep again once the older key's lowering is confirmed: the
    /// older key may have booked more by then, or be switched off at its
    /// full limit instead. Not counted as a change: nothing changes for
    /// it if the plan holds.
    fn note_ceiling_fate(
        &self,
        e: &mut super::LedgerEntry,
        fate: CeilingFate,
        after_older: bool,
        write: bool,
        report: &mut CeilingReport,
    ) -> Result<(bool, bool)> {
        match fate {
            CeilingFate::Keep { limit, room } => {
                if after_older && write && e.ceiling_limit_usd.is_none() {
                    e.ceiling_limit_usd = Some(super::mode2::usd_at_most(limit).to_string());
                    self.put_ledger(e)?;
                }
                Ok((room, false))
            }
            CeilingFate::Lower { to, room } => {
                let to = super::mode2::usd_at_most(to).to_string();
                if e.ceiling_limit_usd.as_deref() == Some(to.as_str()) {
                    return Ok((room, false));
                }
                if write {
                    e.ceiling_limit_usd = Some(to);
                    self.put_ledger(e)?;
                }
                report.keys_lowered += 1;
                Ok((room, true))
            }
            CeilingFate::Off => {
                if write {
                    e.state = "released".into();
                    e.over_ceiling = true;
                    e.ceiling_limit_usd = None;
                    self.put_ledger(e)?;
                }
                report.keys += 1;
                Ok((false, true))
            }
        }
    }

    /// The pass of [`Self::apply_key_ceiling`]; with `write` off it only
    /// reports what the pass would change
    /// ([`Self::preview_key_ceiling`]).
    fn key_ceiling_pass(&self, ceiling: &KeyCeiling, write: bool) -> Result<CeilingReport> {
        let mut report = CeilingReport::default();
        let tasks = self.store.tasks()?;
        let ended = |t: &crate::model::TaskView| t.state.is_some_and(TaskState::is_terminal);
        // The spend cap of task `id` as stored before this pass.
        let cap_of = |id: &str| {
            tasks
                .iter()
                .find(|t| t.local_id == id)
                .and_then(|t| t.caps.spend_usd.as_ref())
        };
        let running = |id: &str| tasks.iter().any(|t| t.local_id == id && !ended(t));
        // The unfinished tasks A pays for whose cap is above the ceiling.
        let lowered = |t: &crate::model::TaskView| {
            a_pays_mode(t.mode)
                && !ended(t)
                && t.caps
                    .spend_usd
                    .as_ref()
                    .is_some_and(|s| *s > ceiling.spend_usd)
        };
        // What task `id`'s keys may add up to from here on: the cap that
        // holds for it (B's included), at no more than the ceiling.
        let cap_after = |id: &str| {
            tasks
                .iter()
                .find(|t| t.local_id == id)
                .and_then(|t| t.effective_caps().spend_usd)
                .map_or(0, |c| ceiling.clamp_limit(&c).picodollars())
        };
        let now = now_ms();
        let life_ms = ceiling.lifetime_s.saturating_mul(1000);
        // The tasks with a key changed here, and those left a live key
        // that can still spend.
        let mut changed = std::collections::HashSet::new();
        let mut going_on = std::collections::HashSet::new();
        let ledger = self.ledger()?;
        // The oldest key first: of two live keys of a task, the newer is
        // sized from the limit the older is lowered to here.
        let mut live: Vec<_> = ledger
            .iter()
            .filter(|e| e.state == "live")
            .cloned()
            .collect();
        live.sort_by_key(|e| e.created_ms);
        let mut lowered_to = std::collections::HashMap::new();
        let mut older_lowered = std::collections::HashSet::new();
        for mut e in live {
            let over_limit = over_spend(&e, cap_of(&e.local_id), ceiling);
            let over_life = e.deadline_ms.saturating_sub(now) > life_ms;
            let cap_lowered = tasks.iter().any(|t| t.local_id == e.local_id && lowered(t));
            if !(over_limit || over_life || cap_lowered) {
                going_on.insert(e.local_id.clone());
                continue;
            }
            // A lower limit can't shorten a key's life, and a task that
            // is over needs no key.
            let fate = if over_life || !running(&e.local_id) {
                CeilingFate::Off
            } else {
                self.ceiling_fate(&ledger, &e, cap_after(&e.local_id), &lowered_to)?
            };
            // Whether it was sized from the planned limit of an older key
            // of its task.
            let after_older = older_lowered.contains(&e.local_id);
            if let CeilingFate::Lower { to, .. } = fate {
                lowered_to.insert(e.credential_id.clone(), to);
                older_lowered.insert(e.local_id.clone());
            }
            let (room, change) =
                self.note_ceiling_fate(&mut e, fate, after_older, write, &mut report)?;
            if change {
                changed.insert(e.local_id.clone());
            }
            if room {
                going_on.insert(e.local_id.clone());
            }
        }
        report.tasks_stopping = changed
            .iter()
            .filter(|id| running(id) && !going_on.contains(*id))
            .count();
        if !write {
            report.tasks = tasks
                .iter()
                .filter(|t| lowered(t))
                .map(|t| t.local_id.clone())
                .collect();
            return Ok(report);
        }
        if report.keys > 0 || report.keys_lowered > 0 {
            self.keys_wanted
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        for mut t in tasks.iter().filter(|t| lowered(t)).cloned() {
            t.caps.spend_usd = Some(ceiling.spend_usd.clone());
            t.touch();
            self.store.put_task(&t)?;
            report.tasks.push(t.local_id);
        }
        let text = serde_json::to_string(ceiling).map_err(|e| invalid(e.to_string()))?;
        self.store.set_meta(KEY_CEILING_APPLIED, &text)?;
        Ok(report)
    }

    /// [`Self::apply_key_ceiling`] when A's side opens, if the ceiling now
    /// in force was not applied yet (a store from before the ceiling
    /// existed, or one whose pass failed or was cut short: the mark is
    /// written only by a pass that finished, so it is tried again on every
    /// open until one does).
    ///
    /// # Errors
    ///
    /// The stored ceiling can't be read, or the store fails: nothing is
    /// marked applied.
    pub(super) fn apply_key_ceiling_once(&self) -> Result<CeilingReport> {
        let ceiling = self.key_ceiling()?;
        let text = serde_json::to_string(&ceiling).map_err(|e| invalid(e.to_string()))?;
        if self.store.meta(KEY_CEILING_APPLIED)?.as_deref() == Some(text.as_str()) {
            return Ok(CeilingReport::default());
        }
        self.apply_key_ceiling(&ceiling)
    }

    /// The notices of re-issued grants that add Mode 2 or raise a cap.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn grant_notices(&self) -> Result<Vec<GrantNotice>> {
        grant_notices(&self.store)
    }

    /// Drop `peer`'s grant notice (A dismissed it).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn dismiss_grant_notice(&self, peer: &DeviceId) -> Result<()> {
        // A held notice was never shown: it can't be dismissed (#958).
        if self.grant_notice_held(peer)? {
            return Ok(());
        }
        self.store.delete_meta(&format!("{GRANT_NOTICE}{peer}"))?;
        Ok(())
    }

    /// Whether `peer` has a grant notice held, not shown, until A
    /// re-checks its new key (#958); it can't be dismissed then. False
    /// for such a key with no notice.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn grant_notice_held(&self, peer: &DeviceId) -> Result<bool> {
        Ok(held_notices(&self.store)?.contains(peer)
            && self.store.meta(&format!("{GRANT_NOTICE}{peer}"))?.is_some())
    }

    /// Drop `peer`'s grant notice if A was shown all of it: it changed
    /// last no later than `shown_ms` (a send's `notices_shown_ms`, or the
    /// app's dismiss). `shown_ms` is the `since_ms` of the notice as it
    /// was shown (or, for several at once, the time taken just before the
    /// notices were fetched), never the time they were drawn on screen: a
    /// change stored between the fetch and the drawing would otherwise be
    /// dismissed unseen. Each change gives the notice a strictly later
    /// time, so a notice that grew since is kept, whole, with its newer
    /// time.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub fn dismiss_grant_notice_shown(&self, peer: &DeviceId, shown_ms: u64) -> Result<()> {
        // A held notice was never shown, whatever the time (#958).
        if self.grant_notice_held(peer)? {
            return Ok(());
        }
        // One conditional delete: a newer notice stored meanwhile (by
        // another process on the same store) is never removed.
        self.store
            .delete_meta_at_most(&format!("{GRANT_NOTICE}{peer}"), "$.at_ms", shown_ms)?;
        Ok(())
    }

    /// Drop what A noted of `peer`'s grants: its notice, and what A last
    /// saw granted per agent. For a device A is no longer paired with (a
    /// later pairing starts afresh: its first grant is not compared with
    /// these).
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn forget_grant_notes(&self, peer: &DeviceId) -> Result<()> {
        self.store.delete_meta(&format!("{GRANT_NOTICE}{peer}"))?;
        for (k, _) in self.store.meta_prefixed(&format!("{GRANT_SEEN}{peer}/"))? {
            self.store.delete_meta(&k)?;
        }
        Ok(())
    }

    /// A confirmed key rotation: what A noted of the grants of `old`, the
    /// key that was replaced, goes on under `new`: what A last saw per
    /// agent (where `new` has no row of its own yet), and the notice
    /// waiting, with what was noticed for `new` since added to it. Where
    /// nothing was noted for an agent (a store from before these rows were
    /// kept), the grant held from `old` stands in, before it is forgotten.
    /// The next grant from `new` is then compared with what A last saw,
    /// like any re-issued grant. `old`'s rows are removed as they are
    /// moved. With no notice of `old`'s, a notice of `new`'s own (held
    /// until the re-check, #958) is timed again, so running it again moves
    /// nothing but gives that notice a later time.
    ///
    /// # Errors
    ///
    /// The store fails.
    pub(super) fn carry_grant_notes(&self, old: &DeviceId, new: &DeviceId) -> Result<()> {
        // The same key (the device came back to it): its notes are where
        // they belong, and moving them would only delete them.
        if old == new {
            return Ok(());
        }
        let from = format!("{GRANT_SEEN}{old}/");
        for (key, value) in self.store.meta_prefixed(&from)? {
            let to = format!("{GRANT_SEEN}{new}/{}", &key[from.len()..]);
            if self.store.meta(&to)?.is_none() {
                self.store.set_meta(&to, &value)?;
            }
            self.store.delete_meta(&key)?;
        }
        if let Some(held) = self.grant(old)? {
            for a in &held.agents {
                let to = format!("{GRANT_SEEN}{new}/{}", a.agent_id);
                if self.store.meta(&to)?.is_none() {
                    let text = serde_json::to_string(&Seen::of(a, &held))
                        .map_err(|e| invalid(e.to_string()))?;
                    self.store.set_meta(&to, &text)?;
                }
            }
        }
        let notice = |d: &DeviceId| -> Result<Option<GrantNotice>> {
            Ok(self
                .store
                .meta(&format!("{GRANT_NOTICE}{d}"))?
                .and_then(|v| serde_json::from_str(&v).ok()))
        };
        let Some(mut carried) = notice(old)? else {
            // Only the new key's own notice, held until now (#958): shown
            // from now, so it is timed now, later than anything shown
            // before.
            if let Some(mut held) = notice(new)? {
                held.at_ms = next_notice_ms(&self.store, held.at_ms)?;
                held.at = crate::clock::rfc3339(held.at_ms);
                let text = serde_json::to_string(&held).map_err(|e| invalid(e.to_string()))?;
                self.store.write_meta(
                    &[
                        (format!("{GRANT_NOTICE}{new}"), text),
                        (GRANT_NOTICE_LAST_MS.to_owned(), held.at_ms.to_string()),
                    ],
                    &[],
                )?;
            }
            return Ok(());
        };
        carried.peer = new.clone();
        if let Some(name) = self
            .peers
            .get(new)
            .and_then(|r| r.name.as_deref().and_then(crate::cards::clean_device_name))
        {
            carried.peer_name = Some(name);
        }
        if let Some(since) = notice(new)? {
            for c in since.changes {
                carried.add(c);
            }
            // The merged notice is new to whoever was shown either one:
            // its time is later than both.
            carried.at_ms = next_notice_ms(&self.store, carried.at_ms.max(since.at_ms))?;
            carried.at = crate::clock::rfc3339(carried.at_ms);
        }
        let text = serde_json::to_string(&carried).map_err(|e| invalid(e.to_string()))?;
        let last = notice_last_ms(&self.store)?.max(carried.at_ms);
        self.store.write_meta(
            &[
                (format!("{GRANT_NOTICE}{new}"), text),
                (GRANT_NOTICE_LAST_MS.to_owned(), last.to_string()),
            ],
            &[format!("{GRANT_NOTICE}{old}")],
        )?;
        Ok(())
    }

    /// Keep at most [`MAX_SEEN_GONE`] of `peer`'s `grant_seen` rows for
    /// agents `latest`, its newest grant, doesn't share: the oldest beyond
    /// that are deleted. Rows for the agents it shares stay.
    fn prune_seen(&self, peer: &DeviceId, latest: &Grant) -> Result<()> {
        let prefix = format!("{GRANT_SEEN}{peer}/");
        let mut gone: Vec<(u64, String)> = self
            .store
            .meta_prefixed(&prefix)?
            .into_iter()
            .filter(|(k, _)| latest.agent(&k[prefix.len()..]).is_none())
            .map(|(k, v)| {
                let at = serde_json::from_str::<Seen>(&v).map_or(0, |s| s.at_ms);
                (at, k)
            })
            .collect();
        if gone.len() > MAX_SEEN_GONE {
            gone.sort();
            for (_, key) in gone.drain(..gone.len() - MAX_SEEN_GONE) {
                self.store.delete_meta(&key)?;
            }
        }
        Ok(())
    }

    /// The rows to store with a grant `peer` issued: what A now saw per
    /// agent, and the notice, if `new` adds Mode 2 or raises a cap over
    /// what A last saw for an agent (merged into the notice waiting, if
    /// any). Nothing is noticed for the first grant from a device, unless
    /// the device is the new key of a rotation: its grants are compared
    /// with what A last saw from the key it replaces (those rows, or
    /// without them the grant held from it, are still under the old key
    /// while the rotation waits for A's re-check, and under the new one
    /// after, [`Self::carry_grant_notes`]).
    ///
    /// Rows of agents the new grant no longer shares are kept, so that a
    /// return with more is noticed, but at most [`MAX_SEEN_GONE`] per
    /// device: the oldest beyond that are deleted here.
    pub(super) fn grant_rows(
        &self,
        peer: &DeviceId,
        held: Option<&Grant>,
        new: &Grant,
    ) -> Result<Vec<(String, String)>> {
        let mut rows = Vec::new();
        let mut changes = Vec::new();
        // Where what A last saw may be kept: under this key, and under the
        // key it replaces while its rotation waits for A's re-check.
        let mut known = vec![peer.clone()];
        let replaced = super::peers::pending_rotation(&self.store, peer)?
            .map(|p| p.old)
            .filter(|old| old != peer);
        // The grant held from the key it replaces stands in where nothing
        // was noted per agent.
        let replaced_grant = match &replaced {
            Some(old) => self.grant(old)?,
            None => None,
        };
        known.extend(replaced);
        let mut seen_before = held.is_some() || replaced_grant.is_some();
        for d in &known {
            seen_before = seen_before
                || !self
                    .store
                    .meta_prefixed(&format!("{GRANT_SEEN}{d}/"))?
                    .is_empty();
        }
        for a in &new.agents {
            let key = format!("{GRANT_SEEN}{peer}/{}", a.agent_id);
            let mut last = None;
            for d in &known {
                if last.is_none() {
                    last = self
                        .store
                        .meta(&format!("{GRANT_SEEN}{d}/{}", a.agent_id))?
                        .and_then(|v| serde_json::from_str::<Seen>(&v).ok());
                }
            }
            let last = last.or_else(|| {
                [held, replaced_grant.as_ref()]
                    .into_iter()
                    .flatten()
                    .find_map(|h| h.agent(a.agent_id.as_str()).map(|o| Seen::of(o, h)))
            });
            let now = Seen::of(a, new);
            match &last {
                Some(last) => changes.extend(seen_changes(a.agent_id.as_str(), last, &now)),
                // An agent A never saw, in a later grant: the paid modes
                // it allows.
                None if seen_before => {
                    let none = Seen {
                        modes: Vec::new(),
                        caps: Caps::default(),
                        at_ms: 0,
                    };
                    changes.extend(
                        seen_changes(a.agent_id.as_str(), &none, &now)
                            .into_iter()
                            .filter(|c| mode_added(&c.change)),
                    );
                }
                None => {}
            }
            let text = serde_json::to_string(&now).map_err(|e| invalid(e.to_string()))?;
            rows.push((key, text));
        }
        self.prune_seen(peer, new)?;
        if changes.is_empty() {
            return Ok(rows);
        }
        let key = format!("{GRANT_NOTICE}{peer}");
        let mut notice = self
            .store
            .meta(&key)?
            .and_then(|v| serde_json::from_str::<GrantNotice>(&v).ok())
            .unwrap_or_else(|| GrantNotice {
                peer: peer.clone(),
                peer_name: None,
                at: String::new(),
                at_ms: 0,
                changes: Vec::new(),
            });
        notice.peer_name = self
            .peers
            .get(peer)
            .and_then(|r| r.name.as_deref().and_then(crate::cards::clean_device_name));
        // Every change moves the notice's time strictly forward, past every
        // notice time given on this device (dismissed ones too), even in
        // the millisecond it was last shown or with the clock set back: a
        // `shown_ms` taken from a notice as shown never covers a change
        // made after it.
        notice.at_ms = next_notice_ms(&self.store, notice.at_ms)?;
        notice.at = crate::clock::rfc3339(notice.at_ms);
        for c in changes {
            notice.add(c);
        }
        let text = serde_json::to_string(&notice).map_err(|e| invalid(e.to_string()))?;
        rows.push((key, text));
        rows.push((GRANT_NOTICE_LAST_MS.to_owned(), notice.at_ms.to_string()));
        Ok(rows)
    }
}

/// What `now` offers for agent `id` beyond `last`: Mode 2 added, and
/// maximum caps raised or lifted.
fn seen_changes(id: &str, last: &Seen, now: &Seen) -> Vec<GrantChange> {
    let mut out = Vec::new();
    let change =
        |change: &str, field: Option<&str>, from: Option<Value>, to: Option<Value>| GrantChange {
            agent_id: id.to_owned(),
            change: change.into(),
            field: field.map(str::to_owned),
            from,
            to,
        };
    for (mode, code) in [
        (Mode::APaysTokens, "mode2_added"),
        (Mode::AHostsExecution, "mode3_added"),
    ] {
        if now.modes.contains(&mode) && !last.modes.contains(&mode) {
            out.push(change(code, None, None, None));
        }
    }
    let usd = |u: &Usd| Value::String(u.as_str().to_owned());
    let int = |n: &u64| Value::from(*n);
    let caps: [(&str, Option<Raise>); 3] = [
        (
            "spend_usd",
            raised(
                last.caps.spend_usd.as_ref(),
                now.caps.spend_usd.as_ref(),
                usd,
            ),
        ),
        (
            "wall_clock_s",
            raised(
                last.caps.wall_clock_s.as_ref(),
                now.caps.wall_clock_s.as_ref(),
                int,
            ),
        ),
        (
            "turns",
            raised(last.caps.turns.as_ref(), now.caps.turns.as_ref(), int),
        ),
    ];
    for (field, r) in caps {
        if let Some((from, to)) = r {
            let kind = if to.is_some() {
                "cap_raised"
            } else {
                "cap_lifted"
            };
            out.push(change(kind, Some(field), Some(from), to));
        }
    }
    out
}

/// A cap's `(from, to)`; `to` none when it was lifted.
type Raise = (Value, Option<Value>);

/// The [`Raise`] when `now` is above `was`, or has no maximum where `was`
/// had one.
fn raised<T: Ord>(was: Option<&T>, now: Option<&T>, show: impl Fn(&T) -> Value) -> Option<Raise> {
    match (was, now) {
        (Some(w), Some(n)) if n > w => Some((show(w), Some(show(n)))),
        (Some(w), None) => Some((show(w), None)),
        _ => None,
    }
}

/// Whether A pays for a task in `mode`: its tokens go on a key A mints
/// (Modes 2 and 3; mode3.md § 6).
#[must_use]
pub fn a_pays(mode: Mode) -> bool {
    matches!(mode, Mode::APaysTokens | Mode::AHostsExecution)
}

/// [`a_pays`] for a mode number (the app's requests).
#[must_use]
pub fn a_pays_mode(mode: u8) -> bool {
    Mode::try_from(u64::from(mode)).is_ok_and(a_pays)
}

/// Whether `agent`'s grant still allows a task in mode number `mode`.
#[must_use]
pub fn mode_allowed(agent: &AgentGrant, mode: u8) -> bool {
    Mode::try_from(u64::from(mode)).is_ok_and(|m| agent.modes.contains(&m))
}

/// The message for a task whose mode the grant no longer allows for its
/// agent (`mode_not_allowed {mode}`).
pub(super) fn mode_not_allowed(mode: u8) -> super::RequesterError {
    invalid(format!(
        "the grant no longer allows mode {mode} for this agent; send it as a new task in a mode it allows"
    ))
}

/// The message for a send in a mode A pays for that doesn't carry A's own
/// spend cap.
fn paid_by_you(mode: Mode) -> String {
    let n = mode.number();
    format!(
        "this mode is paid by you: name it with --mode {n} and your own --spend (at least $0.000001, like --spend 0.50)"
    )
}

/// `spend_cap_missing {field, mode}`: a send in a mode A pays for without
/// A's own spend cap above zero. The CLI says which flags to give.
fn spend_cap_missing(mode: Mode) -> super::RequesterError {
    let n = mode.number();
    let mut params = serde_json::Map::new();
    params.insert("field".into(), Value::from("caps.spend_usd"));
    params.insert("mode".into(), Value::from(n));
    super::RequesterError::Coded {
        code: SPEND_CAP_MISSING,
        params,
        message: format!(
            "mode {n} is paid by you, so it needs your own spend cap, above $0 (at least $0.000001)"
        ),
    }
}

/// A grant notice as the app's `grant_notices` command returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantNoticeView {
    pub device_id: String,
    /// B's name as pinned at pairing (untrusted).
    pub peer_name: Option<String>,
    pub changes: Vec<GrantChange>,
    /// When the notice last changed (ms since the epoch; strictly later
    /// at each change): a send with `notices_shown_ms` at or after it
    /// dismisses it. Pass this value back as `shown_ms` / `notices_shown_ms`
    /// to dismiss exactly the notice as shown.
    pub since_ms: u64,
}

/// Every grant notice in `store`, for the app.
///
/// # Errors
///
/// The store fails.
pub fn grant_notice_views(store: &Store) -> Result<Vec<GrantNoticeView>> {
    Ok(grant_notices(store)?
        .into_iter()
        .map(|n| GrantNoticeView {
            device_id: n.peer.as_str().to_owned(),
            peer_name: n.peer_name,
            changes: n.changes,
            since_ms: n.at_ms,
        })
        .collect())
}

/// The mode a send runs in: the one it names, else the agent's default,
/// except that a mode A pays for (2 or 3) is never chosen for A. With
/// such a default, a send that names no mode runs in Mode 1 if the grant
/// allows it, and is refused otherwise.
///
/// # Errors
///
/// An unknown mode, or an agent shared only in modes A pays for and no
/// mode named.
pub(super) fn send_mode(agent: &AgentGrant, asked: Option<u8>) -> Result<Mode> {
    match asked {
        Some(m) => Mode::try_from(u64::from(m)).map_err(|e| invalid(e.to_string())),
        None if !a_pays(agent.default_mode) => Ok(agent.default_mode),
        None if agent.modes.contains(&Mode::BHosts) => Ok(Mode::BHosts),
        None => Err(invalid(paid_by_you(agent.default_mode))),
    }
}

/// The wall-clock cap of a send in a mode A pays for that names none: A's
/// own, what one key of A's covers after the delivery allowance (its
/// lifetime ceiling less [`super::mode2::DELIVERY_ALLOWANCE_S`], 24 h by
/// default), and no more than the grant's maximum `grant_max`. The grant
/// alone never sets it: it can only shorten it.
#[must_use]
pub fn own_wall_clock_s(ceiling: &KeyCeiling, grant_max: Option<u64>) -> u64 {
    let own = ceiling
        .lifetime_s
        .saturating_sub(super::mode2::DELIVERY_ALLOWANCE_S)
        .max(1);
    grant_max.map_or(own, |m| m.min(own))
}

/// The message for a spend cap above A's own ceiling: the same from the
/// requester and from the app's early check
/// ([`crate::validate::check_caps`]).
#[must_use]
pub fn over_ceiling_message(spend: &Usd, ceiling: &Usd) -> String {
    format!("spend cap ${spend} is above your own ceiling of ${ceiling} per model key")
}

/// The parameters of `spend_over_ceiling`: the request field, the spend
/// cap asked for and A's ceiling (decimal strings, USD).
#[must_use]
pub fn over_ceiling_params(spend: &Usd, ceiling: &Usd) -> serde_json::Map<String, Value> {
    let mut params = serde_json::Map::new();
    params.insert("field".into(), Value::from("caps.spend_usd"));
    params.insert("value".into(), Value::from(spend.as_str()));
    params.insert("limit".into(), Value::from(ceiling.as_str()));
    params
}

/// `spend_over_ceiling {field, value, limit}`: a send in a mode A pays
/// for whose spend cap is above A's own ceiling. The CLI shows the
/// message.
fn spend_over_ceiling(spend: &Usd, ceiling: &Usd) -> super::RequesterError {
    super::RequesterError::Coded {
        code: SPEND_OVER_CEILING,
        params: over_ceiling_params(spend, ceiling),
        message: over_ceiling_message(spend, ceiling),
    }
}

/// The spend cap of a send in `mode`, a mode A pays for: A's own, above
/// zero, within the grant's maximum `max` and A's `ceiling`.
///
/// # Errors
///
/// A message for A naming what is wrong; `spend_cap_missing` and
/// `spend_over_ceiling` also as codes.
pub(super) fn own_spend(mode: Mode, caps: &Caps, max: &Caps, ceiling: &KeyCeiling) -> Result<Usd> {
    let spend = caps
        .spend_usd
        .clone()
        .filter(super::mode2::mintable)
        .ok_or_else(|| spend_cap_missing(mode))?;
    if let Some(m) = max.spend_usd.as_ref().filter(|m| spend > **m) {
        return Err(invalid(format!(
            "spend cap ${spend} is above B's limit of ${m}: set it to that or less"
        )));
    }
    if spend > ceiling.spend_usd {
        return Err(spend_over_ceiling(&spend, &ceiling.spend_usd));
    }
    Ok(spend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::requester::mode2::key_lifetime_s;
    use serde_json::json;

    fn usd(s: &str) -> Usd {
        s.parse().unwrap()
    }

    #[test]
    fn a_renewal_or_resubmission_is_minted_within_the_ceiling() {
        let c = KeyCeiling::default();
        assert_eq!(c.clamp_limit(&usd("5000")), usd("10.00"));
        assert_eq!(c.clamp_limit(&usd("0.50")), usd("0.50"));
        let long = Caps {
            wall_clock_s: Some(2_592_000),
            ..Caps::default()
        };
        assert_eq!(key_lifetime_s(&long, &c), DEFAULT_KEY_LIFETIME_CEILING_S);
        assert_eq!(key_lifetime_s(&Caps::default(), &c), 48 * 3600);
        let short = Caps {
            wall_clock_s: Some(600),
            ..Caps::default()
        };
        assert_eq!(key_lifetime_s(&short, &c), 24 * 3600 + 600);
    }

    #[test]
    fn a_ceiling_out_of_range_is_named() {
        let ok = KeyCeiling::default();
        assert_eq!(ok.problem(), None);
        let low = KeyCeiling {
            spend_usd: usd("0"),
            ..ok.clone()
        };
        assert_eq!(
            low.problem().map(CeilingProblem::code),
            Some("spend_ceiling_too_low")
        );
        for s in [
            MIN_KEY_LIFETIME_CEILING_S - 1,
            MAX_KEY_LIFETIME_CEILING_S + 1,
        ] {
            let c = KeyCeiling {
                lifetime_s: s,
                ..ok.clone()
            };
            assert_eq!(c.problem(), Some(CeilingProblem::LifetimeOutOfRange));
        }
        let view = ok.view();
        assert!(!view.stored_unreadable);
        assert!(ok.view_stored(true).stored_unreadable);
        assert_eq!(view.min_lifetime_s, 26 * 3600);
        assert_eq!(
            serde_json::to_value(&view).unwrap()["spend_usd"],
            json!("10.00")
        );
    }

    fn agent(modes: &Value, default_mode: u8) -> AgentGrant {
        serde_json::from_value(json!({
            "agent_id": "research",
            "skills": {},
            "default_skill_policy": "auto",
            "modes": modes,
            "default_mode": default_mode,
        }))
        .unwrap()
    }

    #[test]
    fn mode_2_is_used_only_when_named() {
        assert_eq!(
            send_mode(&agent(&json!([1, 2]), 2), None).unwrap(),
            Mode::BHosts
        );
        assert!(send_mode(&agent(&json!([2]), 2), None).is_err());
        assert_eq!(
            send_mode(&agent(&json!([2]), 2), Some(2)).unwrap(),
            Mode::APaysTokens
        );
        assert_eq!(
            send_mode(&agent(&json!([1, 2]), 1), None).unwrap(),
            Mode::BHosts
        );
        // Mode 3 likewise.
        assert_eq!(
            send_mode(&agent(&json!([1, 3]), 3), None).unwrap(),
            Mode::BHosts
        );
        let e = send_mode(&agent(&json!([3]), 3), None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("name it with --mode 3"), "{e}");
        assert_eq!(
            send_mode(&agent(&json!([3]), 3), Some(3)).unwrap(),
            Mode::AHostsExecution
        );
        assert!(!a_pays(Mode::BHosts) && a_pays_mode(2) && a_pays_mode(3));
    }

    #[test]
    fn a_mode_2_spend_cap_is_as_own_and_within_both_limits() {
        let max = Caps {
            spend_usd: Some(usd("2.00")),
            ..Caps::default()
        };
        let c = KeyCeiling {
            spend_usd: usd("1.00"),
            lifetime_s: DEFAULT_KEY_LIFETIME_CEILING_S,
        };
        let ask = |s: Option<&str>| Caps {
            spend_usd: s.map(usd),
            ..Caps::default()
        };
        for m in [Mode::APaysTokens, Mode::AHostsExecution] {
            match own_spend(m, &ask(None), &max, &c).unwrap_err() {
                super::super::RequesterError::Coded { code, params, .. } => {
                    assert_eq!(code, "spend_cap_missing");
                    assert_eq!(params["mode"], json!(m.number()));
                }
                e => panic!("{e}"),
            }
            assert!(own_spend(m, &ask(Some("0")), &max, &c).is_err());
            assert!(own_spend(m, &ask(Some("2.50")), &max, &c).is_err());
            assert!(own_spend(m, &ask(Some("1.50")), &max, &c).is_err());
            assert_eq!(own_spend(m, &ask(Some("1")), &max, &c).unwrap(), usd("1"));
        }
    }

    fn spend_raise(agent: &str, from: &str, to: &str) -> GrantChange {
        GrantChange {
            agent_id: agent.into(),
            change: "cap_raised".into(),
            field: Some("spend_usd".into()),
            from: Some(json!(from)),
            to: Some(json!(to)),
        }
    }

    #[test]
    fn repeated_changes_collapse_and_the_list_is_bounded() {
        let mut n = GrantNotice {
            peer: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .parse()
                .unwrap(),
            peer_name: Some("Sam".into()),
            at: String::new(),
            at_ms: 0,
            changes: Vec::new(),
        };
        n.add(spend_raise("research", "2.00", "5.00"));
        n.add(spend_raise("research", "5.00", "8.00"));
        assert_eq!(n.changes, [spend_raise("research", "2.00", "8.00")]);
        assert!(
            n.text()
                .contains("research's spend cap per task rose from $2.00 to $8.00"),
            "{}",
            n.text()
        );
        for i in 0..30 {
            n.add(spend_raise(&format!("agent{i}"), "1", "2"));
        }
        assert_eq!(n.changes.len(), MAX_NOTICE_CHANGES);
        assert_eq!(n.changes[MAX_NOTICE_CHANGES - 1].agent_id, "agent29");
        // Mode 2 additions outlast any number of cap changes.
        n.add(GrantChange {
            agent_id: "early".into(),
            change: "mode2_added".into(),
            field: None,
            from: None,
            to: None,
        });
        for i in 0..30 {
            n.add(spend_raise(&format!("late{i}"), "1", "2"));
        }
        assert_eq!(n.changes.len(), MAX_NOTICE_CHANGES);
        assert!(n.changes.iter().any(|c| c.agent_id == "early"));
    }
}
