//! Starter tasks, B's side of admission and counting
//! ([starter-tasks.md](../../../docs/protocol/starter-tasks.md)): the facts
//! admission reads ([`StarterContext`]), the fault classifier for the B-fault
//! refund ([`classify_fault`], spec § 3.1 and § 3.2), the churn bound
//! ([`churn_wait`]) and B's budget day ([`budget_day`]).
//!
//! The ledger itself lives in the task store ([`crate::store::StarterTask`],
//! `store/starter.rs`); nothing here writes.

use batonly_core::protocol::TaskReason;
use batonly_core::types::{Timestamp, Usd};

use crate::clock::Clock;
use crate::store::FaultClass;

/// A requester whose last this many starter tasks were all refunded waits
/// [`STARTER_REFUND_WAIT_S`] before the next starter admission (spec § 3.2).
pub const STARTER_REFUND_STREAK: u64 = 3;

/// The wait after [`STARTER_REFUND_STREAK`] refunds in a row, in seconds
/// (10 minutes), counted from when the last refunded task ended.
pub const STARTER_REFUND_WAIT_S: i64 = 600;

/// How long an ended starter task may wait for its final usage record
/// before its unit settles at the full cap (12Q-P-14c), in seconds.
pub const STARTER_FINAL_WAIT_S: i64 = 600;

/// The environment variable name the documentation gives B's starter key
/// (`[starter] api_key_env`). It is always taken out of children's
/// environments once `[starter]` exists, also when B moved the key to a file
/// and left the variable behind (12Q-B-02).
pub const DEFAULT_KEY_ENV: &str = "BATONLY_STARTER_OPENROUTER_KEY";

/// The most names noted: a bound against a loop over an environment. Larger
/// in tests, which share one list in one process.
const MAX_KEY_ENVS: usize = if cfg!(test) { 256 } else { 32 };

/// The shortest model key matched by exact value ([`note_model_key_envs`]): a
/// `custom` endpoint's key has no fixed shape, and a short one (`1`,
/// `none`) would match unrelated variables. A shorter key is taken out by
/// name only.
const MIN_MATCHED_KEY_LEN: usize = 16;

/// The names of the environment variables B's starter key may be in: the
/// one `[starter] api_key_env` names, [`DEFAULT_KEY_ENV`], and any inherited
/// variable whose value is exactly the bound key ([`note_leftover_key_vars`]); and
/// those of B's Mode 1 model key ([`note_model_key_envs`]). Names only,
/// never a value.
static KEY_ENVS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Record the name of a variable the starter key is (or was) read from, so
/// every child process the connector starts without clearing its
/// environment ([`scrub_env`], [`scrub_env_tokio`]) is started without it.
/// The key itself is read once, in [`crate::mode2::bind`], and lives only
/// in the proxy's memory.
pub fn note_key_env(name: &str) {
    if let Ok(mut v) = KEY_ENVS.lock()
        && !v.iter().any(|n| n == name)
    {
        if v.len() < MAX_KEY_ENVS {
            v.push(name.to_owned());
        } else {
            // Said, never silent: a name not noted reaches children.
            batonly_core::elog!(
                "batonly-connector: warning: the environment variable {name} may hold a key but is not taken out of children's environments (more than {MAX_KEY_ENVS} such variables); unset it"
            );
        }
    }
}

/// The names noted by [`note_key_env`].
#[must_use]
pub fn key_envs() -> Vec<String> {
    KEY_ENVS.lock().map(|v| v.clone()).unwrap_or_default()
}

/// The names of the variables in `vars` whose value is `key`: B moved the
/// key to a file and the old variable is still in this process's
/// environment. Names only.
#[must_use]
pub fn leftover_key_vars(
    key: &str,
    vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<String> {
    vars.filter(|(_, v)| v.to_str() == Some(key))
        .filter_map(|(k, _)| k.into_string().ok())
        .collect()
}

/// [`leftover_key_vars`] over this process's environment, each name noted
/// for the scrub; returns the names (for a warning).
#[must_use]
pub fn note_leftover_key_vars(key: &str) -> Vec<String> {
    let names = leftover_key_vars(key, std::env::vars_os());
    for n in &names {
        note_key_env(n);
    }
    names
}

/// The name the documentation gives B's Mode 1 model key's variable
/// (`[runtime.model] api_key_env`, `--env OPENROUTER_API_KEY`). Taken out of
/// children's environments whenever `[runtime.model]` exists, also when the
/// key moved to `api_key_file` or `api_key_env` names another variable
/// (#1598).
pub const DEFAULT_MODEL_KEY_ENV: &str = "OPENROUTER_API_KEY";

/// Note the variables B's Mode 1 model key may be in (#1598), so
/// [`scrub_env`] takes them out of every child's environment as it does the
/// starter key's: [`DEFAULT_MODEL_KEY_ENV`], the one `api_key_env` names,
/// and, when the bound `key` is given, every variable in `vars` whose value
/// is exactly the key ([`leftover_key_vars`]; only a key of at least
/// [`MIN_MATCHED_KEY_LEN`] characters). The model key is held only by the
/// Mode 1 proxy ([`crate::mode2::mode1_upstream`]); no child the connector
/// starts needs it. Returns the names found by exact value (names only,
/// never a value).
pub fn note_model_key_envs(
    api_key_env: Option<&str>,
    key: Option<&str>,
    vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<String> {
    note_key_env(DEFAULT_MODEL_KEY_ENV);
    if let Some(n) = api_key_env {
        note_key_env(n);
    }
    // A short key would match unrelated variables (an empty one, every
    // empty variable).
    let found = match key {
        Some(k) if k.len() >= MIN_MATCHED_KEY_LEN => leftover_key_vars(k, vars),
        _ => Vec::new(),
    };
    for n in &found {
        note_key_env(n);
    }
    found
}

/// Take the starter key's and the Mode 1 model key's variables
/// ([`note_key_env`], [`note_model_key_envs`]) out of `cmd`'s environment. Called on
/// every child the connector starts that inherits its environment; a child
/// whose environment is cleared does not need it (and keeps no other
/// secret of B's either).
pub fn scrub_env(cmd: &mut std::process::Command) -> &mut std::process::Command {
    for n in key_envs() {
        cmd.env_remove(n);
    }
    cmd
}

/// [`scrub_env`] for a `tokio` command.
pub fn scrub_env_tokio(cmd: &mut tokio::process::Command) -> &mut tokio::process::Command {
    for n in key_envs() {
        cmd.env_remove(n);
    }
    cmd
}

/// A made-up Mode 1 model config noted through [`note_model_key_envs`], and
/// the check every child's command is held to (#1598): no name the model
/// key may be in reaches it. Test values only.
#[cfg(test)]
pub(crate) mod model_key_check {
    /// A custom `[runtime.model] api_key_env` name.
    pub(crate) const CUSTOM_ENV: &str = "BATONLY_TEST_MODEL_KEY_VAR_1598";
    /// A variable of another name whose value is exactly the key.
    pub(crate) const SAME_VALUE_ENV: &str = "BATONLY_TEST_SAME_VALUE_VAR_1598";
    /// A made-up key.
    pub(crate) const FAKE_KEY: &str = "made-up-model-key-1598-not-real";

    /// Note the made-up config as `run` does (the name it gives, the
    /// default, and a variable found by its exact value); the names a child must
    /// not get.
    pub(crate) fn note() -> [&'static str; 3] {
        use std::ffi::OsString;
        let vars = [
            (SAME_VALUE_ENV, FAKE_KEY),
            ("BATONLY_TEST_UNRELATED_VAR_1598", "unrelated"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let found = super::note_model_key_envs(Some(CUSTOM_ENV), Some(FAKE_KEY), vars.into_iter());
        assert_eq!(found, [SAME_VALUE_ENV]);
        [super::DEFAULT_MODEL_KEY_ENV, CUSTOM_ENV, SAME_VALUE_ENV]
    }

    /// The names of [`note`] that `cmd` does not take out of the child's
    /// environment (empty when the scrub covers the model key).
    pub(crate) fn left(cmd: &std::process::Command) -> Vec<&'static str> {
        let names = note();
        let removed: Vec<_> = cmd
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_owned())
            .collect();
        names
            .into_iter()
            .filter(|n| !removed.iter().any(|r| r == std::ffi::OsStr::new(n)))
            .collect()
    }

    /// [`left`] is empty for the command `build` makes (one of the
    /// connector's children), built after the made-up config is noted (the
    /// scrub reads the names when the command is built). Names only in the
    /// message.
    pub(crate) fn assert_scrubbed(build: impl FnOnce() -> std::process::Command) {
        note();
        let left = left(&build());
        assert!(
            left.is_empty(),
            "a child keeps the model key's variable(s): {left:?}"
        );
    }
}

/// What admission needs to know of B's starter side, filled by the
/// orchestrator from the ledger under the admission lock. The default is
/// "unavailable, nothing left".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts, not a state machine
pub struct StarterContext {
    /// B configured a starter key and the proxy holds it (set from the
    /// bound key, never from the parsed `[starter]` alone).
    pub configured: bool,
    /// B paused starter tasks (`daily_budget_usd = "0"` or the app).
    pub paused: bool,
    /// B's starter key failed and B has not acted.
    pub key_failed: bool,
    /// Today's budget can hold one more `starter.spend_usd`.
    pub day_fits: bool,
    /// The requester waits out the churn bound ([`churn_wait`]).
    pub churn_wait: bool,
    /// Free units left for this requester and agent
    /// (`tasks - counted - reserved`, never below 0).
    pub remaining: u64,
    /// The task being re-checked already has a stored `starter` block (a
    /// re-check after approval or a wait): it is always evaluated as a
    /// starter task, and never admits a new unit.
    pub stored: bool,
}

/// What the connector knows of why a starter task ended, as typed facts
/// (never the runtime's text).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts
pub struct FaultEvidence {
    /// The proxy saw the task's last upstream call fail with a starter-key
    /// failure (401, 402, or a 403 naming the key limit or a budget).
    pub starter_key_failure: bool,
    /// The proxy saw it fail to reach or finish upstream
    /// (`upstream_unreachable`, `upstream_failed`).
    pub upstream_failed: bool,
    /// The connector traced the end to the task's own input (a runtime that
    /// fails on this task's input, a rate limit hit by this requester's own
    /// tasks, a moderated prompt or context overflow).
    pub traced_to_input: bool,
}

impl FaultEvidence {
    /// What the proxy's typed record of the session's last failed model call
    /// says (never the response text). Only the class and the status are
    /// read; the 404 classes, which are derived from OpenRouter's message
    /// sentences, mean nothing here (12Q-P-10).
    ///
    /// - A call that never got an answer, a server error or a timeout is B's
    ///   side (`upstream_failed`).
    /// - A refused request (400) or a refusal that is not a key failure (a
    ///   403 when B's key did not fail: moderation, a guardrail) is traced to
    ///   the task's own input. With `key_failed` set the 403 belongs to the
    ///   key, not to the input.
    #[must_use]
    pub fn with_upstream(
        mut self,
        failure: Option<(Option<u16>, batonly_proxy::upstream::UpstreamErrorClass)>,
        key_failed: bool,
    ) -> Self {
        use batonly_proxy::upstream::UpstreamErrorClass as C;
        self.starter_key_failure |= key_failed;
        if let Some((_, class)) = failure {
            match class {
                C::Unreachable | C::ServerError | C::Timeout => self.upstream_failed = true,
                C::BadRequest => self.traced_to_input = true,
                C::Forbidden if !key_failed => self.traced_to_input = true,
                _ => {}
            }
        }
        self
    }
}

/// Who is at fault for a starter task's end with `reason`, from spec § 3.1
/// and § 3.2. Only a `FAILED` task with $0 spent is ever refunded, and only
/// for a B fault; the store checks both. The input rule wins.
#[must_use]
pub fn classify_fault(reason: TaskReason, ev: FaultEvidence) -> FaultClass {
    match reason {
        // B's runtime, unless the connector traced the end to the
        // requester's own input or tasks (12Q-P-14b, [`crate::orchestrator`]).
        TaskReason::Interrupted | TaskReason::RuntimeNotReady | TaskReason::RuntimeRateLimited => {
            if ev.traced_to_input {
                FaultClass::Input
            } else {
                FaultClass::BRuntime
            }
        }
        TaskReason::RuntimeError => {
            if ev.traced_to_input {
                FaultClass::Input
            } else if ev.starter_key_failure {
                FaultClass::BKey
            } else if ev.upstream_failed {
                FaultClass::BProxy
            } else {
                // A cause the connector did not class: the unit is used.
                FaultClass::None
            }
        }
        _ => FaultClass::None,
    }
}

/// Whether a requester with `streak` refunds in a row, the last ending at
/// `last_refund_ended_at`, must wait at `now` (spec § 3.2, last bullets).
/// Delays admissions only; it never refunds less.
#[must_use]
pub fn churn_wait(streak: u64, last_refund_ended_at: Option<Timestamp>, now: Timestamp) -> bool {
    streak >= STARTER_REFUND_STREAK
        && last_refund_ended_at.is_some_and(|t| {
            now.unix_millis() < t.plus_seconds(STARTER_REFUND_WAIT_S).unix_millis()
        })
}

/// The budget day (`YYYY-MM-DD`) of `now` for B's local clock: `offset_s` is
/// the local offset from UTC in seconds, or `None` when it cannot be read,
/// which falls back to UTC rather than failing. Security does not depend on
/// the offset: the day only moves forward in the store.
#[must_use]
pub fn budget_day(now: Timestamp, offset_s: Option<i64>) -> String {
    let secs = now.unix_millis().div_euclid(1000) + offset_s.unwrap_or(0);
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// When B's budget day after `now`'s begins (the next local midnight), for
/// B's status (`starter_budget.resets_at`).
#[must_use]
pub fn next_day_start(now: Timestamp, offset_s: Option<i64>) -> Timestamp {
    let off = offset_s.unwrap_or(0);
    let local = now.unix_millis().div_euclid(1000) + off;
    let next_local = (local.div_euclid(86_400) + 1) * 86_400;
    Timestamp::from_unix_millis((next_local - off) * 1000)
}

/// An amount in picodollars as a USD string with at least two decimals and
/// no trailing zeros beyond them (`"0.25"`, `"2.00"`, `"0.0068778"`).
#[must_use]
pub fn format_pico(pico: u128) -> String {
    let int = pico / 1_000_000_000_000;
    let frac = pico % 1_000_000_000_000;
    let mut f = format!("{frac:012}");
    while f.len() > 2 && f.ends_with('0') {
        f.pop();
    }
    format!("{int}.{f}")
}

/// `+hhmm` or `-hhmm` (`date +%z`) as seconds east of UTC.
#[must_use]
pub fn parse_utc_offset(z: &str) -> Option<i64> {
    let z = z.trim();
    let (sign, rest) = match z.as_bytes().first()? {
        b'+' => (1, &z[1..]),
        b'-' => (-1, &z[1..]),
        _ => return None,
    };
    if rest.len() != 4 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: i64 = rest[..2].parse().ok()?;
    let mm: i64 = rest[2..].parse().ok()?;
    (hh <= 14 && mm < 60).then_some(sign * (hh * 3600 + mm * 60))
}

/// How long a read of the operating system's offset may take.
#[cfg(unix)]
const OFFSET_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a read of the offset is kept (a daylight-saving change is
/// followed within this).
const OFFSET_KEEP_S: i64 = 600;

/// What was last read of B's local offset.
#[derive(Debug, Clone, Copy, Default)]
struct OffsetCache {
    /// When it was read (unix seconds).
    at: i64,
    /// What was read; `None`: it could not be.
    off: Option<i64>,
    /// A read is running.
    reading: bool,
    /// A read has finished at least once.
    known: bool,
}

static OFFSET: std::sync::Mutex<OffsetCache> = std::sync::Mutex::new(OffsetCache {
    at: 0,
    off: None,
    reading: false,
    known: false,
});

/// Read the offset from the operating system (`date +%z`, absolute path,
/// cleared environment but for `TZ`, no input), stopped after
/// [`OFFSET_READ_TIMEOUT`]. `None` where it cannot be read.
#[cfg(unix)]
fn read_offset() -> Option<i64> {
    ["/bin/date", "/usr/bin/date"].iter().find_map(|p| {
        let mut cmd = std::process::Command::new(p);
        cmd.arg("+%z")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        // A cleared environment drops B's zone: keep it, or `date` books by
        // the system's.
        if let Some(tz) = std::env::var_os("TZ") {
            cmd.env("TZ", tz);
        }
        let mut child = cmd.spawn().ok()?;
        let deadline = std::time::Instant::now() + OFFSET_READ_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let mut out = String::new();
                    if status.success()
                        && let Some(mut o) = child.stdout.take()
                    {
                        use std::io::Read as _;
                        let _ = o.by_ref().take(64).read_to_string(&mut out);
                    }
                    return parse_utc_offset(&out);
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    })
}

#[cfg(not(unix))]
fn read_offset() -> Option<i64> {
    None
}

/// Read the offset now and keep it. Called once at start, before anything
/// is admitted, so the first budget day is B's own.
pub fn prime_local_offset(now: Timestamp) {
    let off = read_offset();
    let mut c = OFFSET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *c = OffsetCache {
        at: now.unix_millis().div_euclid(1000),
        off,
        reading: false,
        known: true,
    };
}

/// B's local offset from UTC, in seconds, from the operating system's time
/// zone; `None` where it cannot be read (the budget day is then UTC, never a
/// failure; Windows is not read in this build). **Never blocks**: it answers
/// from what was last read ([`prime_local_offset`]) and, when that is older
/// than ten minutes, starts a read in the background for the next call, so
/// a stuck `date` cannot stall an admission (this runs under the admission
/// lock).
#[must_use]
pub fn local_utc_offset_s(now: Timestamp) -> Option<i64> {
    let at = now.unix_millis().div_euclid(1000);
    let mut c = OFFSET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let stale = !c.known || (at - c.at).abs() >= OFFSET_KEEP_S;
    if stale && !c.reading {
        c.reading = true;
        drop(c);
        let spawned = std::thread::Builder::new()
            .name("starter-offset".to_owned())
            .spawn(move || {
                let off = read_offset();
                let mut c = OFFSET
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *c = OffsetCache {
                    at,
                    off,
                    reading: false,
                    known: true,
                };
            });
        if spawned.is_err() {
            // The OS cannot make a thread now: keep what was last read and
            // let the next call try again.
            OFFSET
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reading = false;
        }
        let c = OFFSET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        return c.off;
    }
    c.off
}

/// [`budget_day`] on an injected clock and offset source.
#[must_use]
pub fn budget_day_now(clock: &dyn Clock, offset: &dyn Fn() -> Option<i64>) -> String {
    budget_day(clock.now(), offset())
}

/// Days since 1970-01-01 as a proleptic Gregorian date (Hinnant's
/// algorithm).
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The daily budget fit check (spec § 7): spent plus reserved plus one more
/// task's share must stay within the budget. Amounts in picodollars. A
/// budget of 0 never fits (starter tasks are paused).
#[must_use]
pub fn day_fits(spent_pico: u64, reserved_pico: u64, cap: &Usd, budget: &Usd) -> bool {
    let need = u128::from(spent_pico) + u128::from(reserved_pico) + cap.picodollars();
    budget.picodollars() > 0 && need <= budget.picodollars()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 826-02: a variable that holds the bound key is found by its value
    /// (names only), and a noted name is taken out of a child's environment.
    #[cfg(unix)]
    #[test]
    fn a_leftover_variable_is_found_by_value_and_scrubbed() {
        use std::ffi::OsString;
        let vars = [
            ("OLD_NAME", "sk-or-v1-FAKELEFTOVER"),
            ("OTHER", "something else"),
            ("COPY", "sk-or-v1-FAKELEFTOVER"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let found = leftover_key_vars("sk-or-v1-FAKELEFTOVER", vars.into_iter());
        assert_eq!(found, ["OLD_NAME", "COPY"]);
        note_key_env("BATONLY_TEST_SCRUBBED_NAME_826");
        let mut c = std::process::Command::new("/usr/bin/env");
        c.env("BATONLY_TEST_SCRUBBED_NAME_826", "leftover")
            .env("BATONLY_TEST_KEPT_NAME_826", "kept");
        scrub_env(&mut c);
        let out = String::from_utf8(c.output().unwrap().stdout).unwrap();
        assert!(!out.contains("BATONLY_TEST_SCRUBBED_NAME_826"), "{out}");
        assert!(out.contains("BATONLY_TEST_KEPT_NAME_826=kept"), "{out}");
    }

    /// Spec § 3.1 and § 3.2, row by row: (reason, evidence, fault).
    #[test]
    fn the_fault_table() {
        let none = FaultEvidence::default();
        let key = FaultEvidence {
            starter_key_failure: true,
            ..none
        };
        let up = FaultEvidence {
            upstream_failed: true,
            ..none
        };
        let input = FaultEvidence {
            traced_to_input: true,
            ..none
        };
        let key_and_input = FaultEvidence {
            traced_to_input: true,
            ..key
        };
        let up_and_input = FaultEvidence {
            traced_to_input: true,
            ..up
        };
        let rows = [
            (TaskReason::Interrupted, none, FaultClass::BRuntime),
            (TaskReason::Interrupted, input, FaultClass::Input),
            (TaskReason::RuntimeNotReady, none, FaultClass::BRuntime),
            (TaskReason::RuntimeNotReady, input, FaultClass::Input),
            (TaskReason::RuntimeRateLimited, none, FaultClass::BRuntime),
            (TaskReason::RuntimeRateLimited, input, FaultClass::Input),
            (TaskReason::RuntimeError, key, FaultClass::BKey),
            (TaskReason::RuntimeError, up, FaultClass::BProxy),
            // The input rule wins, also over a mid-stream upstream failure.
            (TaskReason::RuntimeError, key_and_input, FaultClass::Input),
            (TaskReason::RuntimeError, up_and_input, FaultClass::Input),
            (TaskReason::RuntimeError, input, FaultClass::Input),
            // A cause the connector did not class: the unit is used.
            (TaskReason::RuntimeError, none, FaultClass::None),
            (TaskReason::CapSpend, key, FaultClass::None),
            (TaskReason::InputTimeout, none, FaultClass::None),
            (TaskReason::ApprovalDenied, none, FaultClass::None),
            (TaskReason::CanceledByRequester, up, FaultClass::None),
            (TaskReason::RuntimeUnavailable, none, FaultClass::None),
        ];
        for (reason, ev, want) in rows {
            assert_eq!(classify_fault(reason, ev), want, "{reason:?} {ev:?}");
        }
    }

    /// 12Q-P-10, 12Q-P-14b: only typed classes count; a 404 class gives no
    /// refund and no key-failure meaning.
    #[test]
    fn upstream_evidence_reads_typed_classes_only() {
        use batonly_proxy::upstream::UpstreamErrorClass as C;
        let ev = |class, key| FaultEvidence::default().with_upstream(Some((Some(500), class)), key);
        assert!(ev(C::ServerError, false).upstream_failed);
        assert!(ev(C::Unreachable, false).upstream_failed);
        assert!(ev(C::Timeout, false).upstream_failed);
        assert!(ev(C::BadRequest, false).traced_to_input);
        assert!(ev(C::Forbidden, false).traced_to_input);
        // The key failed: the 403 is the key's, not the input's.
        let k = ev(C::Forbidden, true);
        assert!(k.starter_key_failure && !k.traced_to_input);
        for c in [
            C::NoEndpointForTools,
            C::NoEndpointForDataPolicy,
            C::NoAllowedProviders,
            C::NoEndpoint,
            C::NotFound,
            C::Other,
            C::RateLimited,
        ] {
            assert_eq!(ev(c, false), FaultEvidence::default(), "{c:?}");
        }
        assert_eq!(
            FaultEvidence::default().with_upstream(None, false),
            FaultEvidence::default()
        );
    }

    /// Walk `text` from byte `from`, skipping string and char literals, and
    /// return the end of what was read: the first `;` outside any bracket
    /// (when `stop_at_semicolon`), or the `}` (any closer) that closes the
    /// block `from` is in.
    fn walk_to_end(text: &str, from: usize, stop_at_semicolon: bool) -> usize {
        let b = text.as_bytes();
        let mut depth = 0i32;
        let mut i = from;
        while i < b.len() {
            match b[i] {
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                }
                // `'x'` and `'\x'` (an escaped quote included).
                b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
                b'\'' if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') => i += 3,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth < 0 {
                        return i;
                    }
                }
                b';' if depth == 0 && stop_at_semicolon => return i + 1,
                _ => {}
            }
            i += 1;
        }
        text.len()
    }

    /// The text of the statement that starts at byte `from` of `text`: up to
    /// the first `;` outside any bracket, or up to the `}` that closes the
    /// enclosing block (a tail expression has no `;`), so a later statement
    /// is never read (12Q-B-16).
    fn statement_from(text: &str, from: usize) -> &str {
        &text[from..walk_to_end(text, from, true)]
    }

    /// `text` up to the `}` that closes the block it starts in (12Q-B-19).
    fn rest_of_block(text: &str) -> &str {
        &text[..walk_to_end(text, 0, false)]
    }

    /// `text` with line and block comments removed (newlines kept, so line
    /// numbers hold); string and char literals are left alone (12Q-B-22).
    fn strip_comments(text: &str) -> String {
        let b = text.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if let Some(n) = raw_string_len(b, i) {
                out.extend_from_slice(&b[i..i + n]);
                i += n;
                continue;
            }
            match b[i] {
                b'"' => {
                    out.push(b[i]);
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        let n = if b[i] == b'\\' { 2 } else { 1 };
                        out.extend_from_slice(&b[i..(i + n).min(b.len())]);
                        i += n;
                    }
                    if i < b.len() {
                        out.push(b'"');
                        i += 1;
                    }
                }
                b'\'' if b.get(i + 2) == Some(&b'\'') => {
                    out.extend_from_slice(&b[i..i + 3]);
                    i += 3;
                }
                b'\'' if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') => {
                    out.extend_from_slice(&b[i..i + 4]);
                    i += 4;
                }
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                        if b[i] == b'\n' {
                            out.push(b'\n');
                        }
                        i += 1;
                    }
                    i = (i + 2).min(b.len());
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Byte offsets of `pat` in `text` that do not continue a longer name.
    fn tokens(text: &str, pat: &str) -> Vec<usize> {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        text.match_indices(pat)
            .map(|(k, _)| k)
            .filter(|&k| !text[..k].chars().next_back().is_some_and(ident))
            .collect()
    }

    /// Brace depth of `text` at byte `upto` (string and char literals are
    /// skipped): 0 is the block `text` starts in, more is inside a nested
    /// block (an `if`, a `match`, a closure body).
    fn depth_at(text: &str, upto: usize) -> i32 {
        let b = text.as_bytes();
        let mut depth = 0i32;
        let mut i = 0;
        while i < b.len() && i < upto {
            match b[i] {
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                }
                b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
                b'\'' if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') => i += 3,
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        depth
    }

    /// Whether `s` (a command's call chain or statement) puts the process's
    /// environment back after clearing it: the whole environment, or a
    /// single variable read from it (#796 B-22).
    fn restores_env(s: &str) -> bool {
        [
            "env::vars",
            "vars_os(",
            "env::var(",
            "env::var_os(",
            "getenv",
        ]
        .iter()
        .any(|p| s.contains(p))
    }

    /// The method calls chained from byte `from` of `text` (just after a
    /// command's name or its `new(..)` call): their names, and the text
    /// they span. A chain ends at the first thing that is not `.name(..)`
    /// (or `.name::<..>(..)`), so a later statement is never read.
    fn call_chain(text: &str, from: usize) -> (Vec<&str>, &str) {
        let b = text.as_bytes();
        let mut i = from;
        let mut names = Vec::new();
        loop {
            let mut j = i;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if b.get(j) != Some(&b'.') {
                break;
            }
            j += 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            let start = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            if j == start {
                break;
            }
            let name = &text[start..j];
            if text[j..].starts_with("::<") {
                // Skip the turbofish.
                let mut d = 0;
                while j < b.len() {
                    match b[j] {
                        b'<' => d += 1,
                        b'>' => {
                            d -= 1;
                            if d == 0 {
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
            }
            if b.get(j) != Some(&b'(') {
                // A field, not a call: the chain ends.
                break;
            }
            j = walk_to_end(text, j + 1, false) + 1;
            names.push(name);
            i = j;
        }
        (names, &text[from..i.min(text.len())])
    }

    /// Whether the bytes of `text` before `at` end with a call to
    /// `scrub_env` / `scrub_env_tokio` (by any path) that takes `&mut` of
    /// what follows, at the start of its statement.
    fn wrapped_in_scrub(text: &str, at: usize) -> bool {
        let start = text[..at].rfind([';', '{', '}']).map_or(0, |k| k + 1);
        let pre = text[start..at].trim();
        let Some(pre) = pre.strip_suffix("&mut").map(str::trim_end) else {
            return false;
        };
        let Some(path) = pre.strip_suffix('(') else {
            return false;
        };
        let path = path.trim();
        let last = path.rsplit("::").next().unwrap_or("");
        (last == "scrub_env" || last == "scrub_env_tokio")
            && path
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
    }

    /// Whether the command bound to `name` is cleared or scrubbed, in the
    /// block `text` that follows its binding: the first use of the name at
    /// the block's own level (not inside an `if`, a `match` or a closure
    /// body) is either a call chain that has `env_clear` (and puts nothing
    /// of the environment back), or the argument of one unconditional
    /// `scrub_env` call (12Q-B-16, #796 B-22). A use inside a nested block
    /// does not count, and must not start the child before that.
    fn bound_command_cleared(text: &str, name: &str) -> bool {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut uses: Vec<(usize, bool)> = tokens(text, &format!("{name}."))
            .into_iter()
            .map(|k| (k, false))
            .collect();
        uses.extend(
            tokens(text, &format!("&mut {name}"))
                .into_iter()
                .filter(|&k| !text[k + 5 + name.len()..].starts_with(ident))
                .map(|k| (k, true)),
        );
        uses.sort_unstable();
        let starts_child = |s: &str| {
            ["spawn", "output", "status", "exec"]
                .iter()
                .any(|m| s.contains(m))
        };
        for (k, by_ref) in uses {
            if depth_at(text, k) > 0 {
                // Conditional: no cover, and it must not run the child.
                if starts_child(statement_from(text, k)) {
                    return false;
                }
                continue;
            }
            if by_ref {
                return wrapped_in_scrub(text, k + 5);
            }
            let start = text[..k].rfind([';', '{', '}']).map_or(0, |i| i + 1);
            let pre = text[start..k].trim();
            let begins = pre.is_empty()
                || (pre.starts_with("let ") && pre.ends_with('=') && !pre.contains("if "));
            if !begins {
                return false;
            }
            let (names, chain) = call_chain(text, k + name.len());
            return names.contains(&"env_clear")
                && !restores_env(chain)
                && !later_restore(text, name);
        }
        false
    }

    /// Whether any later statement on the bound `name` puts the environment
    /// back.
    fn later_restore(text: &str, name: &str) -> bool {
        tokens(text, &format!("{name}."))
            .into_iter()
            .any(|k| restores_env(statement_from(text, k)))
    }

    /// Whether a line is a `#[cfg(..test..)]` attribute that is not a
    /// feature or a `not(test)` one.
    fn is_test_attr(l: &str) -> bool {
        let l = l.trim_start();
        l.starts_with("#[cfg(")
            && l.contains("test")
            && !l.contains("not(test)")
            && !l.contains("feature")
    }

    /// `text` with its `#[cfg(test)]` items removed (the lines kept empty).
    fn without_tests(text: &str) -> String {
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::with_capacity(lines.len());
        let mut skip_to = 0;
        for (n, l) in lines.iter().enumerate() {
            if n >= skip_to && is_test_attr(l) {
                skip_to = item_end(&lines, n) + 1;
            }
            out.push(if n < skip_to { "" } else { l });
        }
        out.join("\n")
    }

    /// The names a child process is started by: `Command`, and every name
    /// it is given (`use .. Command as X`, `type X = ..Command;`, and in
    /// turn aliases of those), read over all `texts` (an alias may be used
    /// in another file). The flag is `true` for `Command` itself, which is
    /// matched anywhere in a path.
    fn spawn_names(texts: &[&str]) -> Vec<(String, bool)> {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut names = vec![("Command".to_owned(), true)];
        loop {
            let mut found: Vec<String> = Vec::new();
            for text in texts {
                for (n, _) in &names {
                    for part in text.split(&format!("{n} as ")).skip(1) {
                        found.push(part.chars().take_while(|c| ident(*c)).collect());
                    }
                }
                // `type X = path::Command;` on one line (generics on X are
                // skipped).
                for line in text.lines() {
                    let l = line.trim_start();
                    // Any visibility: `pub`, `pub(crate)`, `pub(in a::b)`.
                    let l = l.strip_prefix("pub").map_or(l, |r| {
                        let r = r.trim_start();
                        let r = if r.starts_with('(') {
                            r.find(')').map_or(r, |k| &r[k + 1..])
                        } else {
                            r
                        };
                        r.trim_start()
                    });
                    let Some(def) = l.strip_prefix("type ") else {
                        continue;
                    };
                    let Some((lhs, rhs)) = def.split_once('=') else {
                        continue;
                    };
                    let rhs = rhs.split(';').next().unwrap_or("").trim();
                    let last = rhs.rsplit("::").next().unwrap_or("");
                    let lhs: String = lhs.trim().chars().take_while(|c| ident(*c)).collect();
                    if names.iter().any(|(n, _)| n == last) && !lhs.is_empty() {
                        found.push(lhs);
                    }
                }
            }
            let before = names.len();
            for f in found {
                if !f.is_empty() && !names.iter().any(|(n, _)| *n == f) {
                    names.push((f, false));
                }
            }
            if names.len() == before {
                return names;
            }
        }
    }

    /// Every place in `text` (comments already stripped; `#[cfg(test)]`
    /// items skipped) that starts a child process without clearing or
    /// scrubbing its environment: (1-based line numbers, spawn sites seen).
    /// Every command on a line is checked; `Command::new` or `::from` used
    /// as a function value (not called there) cannot be followed and is
    /// reported (#796 B-22).
    fn bare_spawns(text: &str, names: &[(String, bool)]) -> (Vec<usize>, usize) {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let lines: Vec<&str> = text.lines().collect();
        let (mut bare, mut seen) = (Vec::new(), 0);
        let mut skip_to = 0;
        for (n, l) in lines.iter().enumerate() {
            if n < skip_to {
                continue;
            }
            if is_test_attr(l) {
                skip_to = item_end(&lines, n) + 1;
                continue;
            }
            // (Offset, called) of every site on the line.
            let mut sites: Vec<(usize, bool)> = Vec::new();
            for (alias, plain) in names {
                for f in ["::new", "::from", ">::new", ">::from"] {
                    let pat = format!("{alias}{f}");
                    for (k, _) in l.match_indices(&pat) {
                        if !*plain && l[..k].chars().next_back().is_some_and(ident) {
                            continue;
                        }
                        let after = &l[k + pat.len()..];
                        if after.starts_with(ident) {
                            continue;
                        }
                        sites.push((k, after.trim_start().starts_with('(')));
                    }
                }
            }
            sites.sort_unstable();
            sites.dedup_by_key(|s| s.0);
            if sites.is_empty() {
                continue;
            }
            // The text from this line on (built only for a line with a site:
            // joining it for every line made the scan quadratic).
            let rest = lines[n..].join("\n");
            let mut flagged = false;
            for (at, called) in sites {
                seen += 1;
                if !called {
                    flagged = true;
                    continue;
                }
                if !site_covered(&rest, at) {
                    flagged = true;
                }
            }
            if flagged {
                bare.push(n + 1);
            }
        }
        (bare, seen)
    }

    /// Whether the command started at byte `at` of `rest` is cleared or
    /// scrubbed: in its own call chain, wrapped in `scrub_env`, or bound
    /// to a name that is, right after.
    fn site_covered(rest: &str, at: usize) -> bool {
        let open = at + rest[at..].find('(').unwrap_or(0);
        let end = walk_to_end(rest, open + 1, false);
        let (names, chain) = call_chain(rest, (end + 1).min(rest.len()));
        let stmt = statement_from(rest, at);
        if names.contains(&"env_clear") && !restores_env(chain) {
            return true;
        }
        if wrapped_in_scrub(rest, at) {
            return true;
        }
        // `let [mut] name = Command::new(..);` and then the name.
        let stmt_start = rest[..at].rfind([';', '{', '}']).map_or(0, |k| k + 1);
        let pre = rest[stmt_start..at].trim();
        let name = pre
            .strip_prefix("let ")
            .map(|r| r.trim_start_matches("mut ").trim_start())
            .and_then(|r| r.split([' ', ':', '=']).next())
            .filter(|n| !n.is_empty());
        if let Some(name) = name {
            // After this statement, to the end of its own block.
            let after = rest_of_block(&rest[at + stmt.len()..]);
            if bound_command_cleared(after, name) {
                return true;
            }
        }
        // A command another function built and cleared
        // (`gateway_command`, which clears it).
        rest[stmt_start..at + stmt.len()].contains("Command::from(")
            && stmt.contains("gateway_command(")
    }

    /// The length in bytes of the raw string (`r".."`, `r#".."#`, `br#".."#`)
    /// that starts at byte `i` of `b`, to its closing quote and hashes (or
    /// to the end if it never closes); `None` if none starts there.
    fn raw_string_len(b: &[u8], i: usize) -> Option<usize> {
        if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
            return None;
        }
        let prefix = match (b.get(i), b.get(i + 1)) {
            (Some(b'r'), _) => 1,
            (Some(b'b'), Some(b'r')) => 2,
            _ => return None,
        };
        let rest = &b[i + prefix..];
        let hashes = rest.iter().take_while(|c| **c == b'#').count();
        if rest.get(hashes) != Some(&b'"') {
            return None;
        }
        let body = i + prefix + hashes + 1;
        let mut close = vec![b'"'];
        close.extend(std::iter::repeat_n(b'#', hashes));
        let end = b[body..]
            .windows(close.len())
            .position(|w| w == close.as_slice())
            .map_or(b.len(), |k| body + k + close.len());
        Some(end - i)
    }

    /// The first `{`..`}` item after line `n`, as the index of its last line
    /// (string and char literals are skipped, across lines); `n` itself if a
    /// `;` ends the item first (`mod tests;`).
    fn item_end(lines: &[&str], n: usize) -> usize {
        let text = lines[n + 1..].join("\n");
        let b = text.as_bytes();
        let (mut depth, mut seen, mut i) = (0i32, false, 0);
        let mut line = n + 1;
        let end = loop {
            if i >= b.len() {
                break lines.len() - 1;
            }
            if let Some(n) = raw_string_len(b, i) {
                line += text[i..i + n].matches('\n').count();
                i += n;
                continue;
            }
            match b[i] {
                b'\n' => line += 1,
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        if b[i] == b'\\' {
                            i += 1;
                        }
                        if b.get(i) == Some(&b'\n') {
                            line += 1;
                        }
                        i += 1;
                    }
                }
                b'\'' if b.get(i + 2) == Some(&b'\'') => i += 2,
                b'\'' if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') => i += 3,
                b'{' => {
                    depth += 1;
                    seen = true;
                }
                b'}' => {
                    depth -= 1;
                    if seen && depth <= 0 {
                        break line;
                    }
                }
                b';' if !seen && depth == 0 => break line,
                _ => {}
            }
            i += 1;
        };
        // A `;` on the attribute's own line ends nothing: the item is below.
        end.min(lines.len() - 1)
    }

    /// 12Q-B-16: the scan's helpers read one statement or one call, never a
    /// later one.
    #[test]
    fn the_spawn_scan_reads_only_its_own_statement() {
        // A tail expression ends at its block's `}`, so the later
        // statement's `env_clear` does not cover it.
        let t = "Command::new(\"x\").spawn()\n}\nfn g() { Command::new(\"y\").env_clear(); }";
        assert!(!statement_from(t, 0).contains("env_clear"));
        let t = "Command::new(\"x\")\n    .env_clear()\n    .spawn();\nlet z = 1;";
        assert!(statement_from(t, 0).contains("env_clear"));
        // A `;` inside a string or a bracket does not end it.
        let t = "f(\";\", [1; 2]).env_clear();";
        assert!(statement_from(t, 0).contains("env_clear"));
        // A bound name: its own chain, or one scrub call that takes it.
        assert!(bound_command_cleared("c.env_clear().arg(1);", "c"));
        assert!(!bound_command_cleared("c.arg(1);\nother.env_clear();", "c"));
        assert!(bound_command_cleared("scrub_env(&mut c);\nc.arg(1);", "c"));
        assert!(bound_command_cleared(
            "crate::starter::scrub_env(&mut c).arg(1);",
            "c"
        ));
        // A scrub of another name, or a call that only mentions the name
        // after another statement used it, does not count.
        assert!(!bound_command_cleared(
            "scrub_env(&mut d);\nrun(&mut c);",
            "c"
        ));
        assert!(!bound_command_cleared("c.arg(1);\nscrub_env(&mut c);", "c"));
        assert!(!bound_command_cleared(
            "scrub_env(&mut cc);\nc.spawn();",
            "c"
        ));
        // The name's own block only: a later function that clears a command
        // of the same name does not cover a command handed on by value
        // (12Q-B-19).
        let two = "let mut c = Command::new(\"x\");\nhand_on(c)\n}\nfn g() {\nlet mut c = Command::new(\"y\");\nc.env_clear();\n}";
        let first = two.find(';').unwrap() + 1;
        assert!(!bound_command_cleared(rest_of_block(&two[first..]), "c"));
        assert_eq!(rest_of_block(&two[first..]), "\nhand_on(c)\n");
        // Comments, and an escaped quote in a char literal.
        assert_eq!(
            strip_comments("a // env_clear\nb /* x\ny */ c"),
            "a \nb \n c"
        );
        assert_eq!(strip_comments("\"//\" '\"' // z"), "\"//\" '\"' ");
        let t = "f('\\\"').spawn();\nx.env_clear();";
        assert!(!statement_from(t, 0).contains("env_clear"));
        // Names do not match inside longer names.
        assert_eq!(tokens("xc.a c.b", "c."), vec![5]);
    }

    /// #796 B-22: what the scan lets through and what it flags, on snippets.
    #[test]
    fn the_spawn_scan_catches_its_residuals() {
        let scan = |t: &str| {
            let t = strip_comments(t);
            bare_spawns(&t, &spawn_names(&[&without_tests(&t)])).0
        };
        let ok = |t: &str| assert_eq!(scan(t), Vec::<usize>::new(), "{t}");
        let bad = |t: &str| assert!(!scan(t).is_empty(), "{t}");
        // Cleared in the chain, wrapped, or cleared right after binding.
        ok("fn f() { Command::new(\"x\").env_clear().spawn(); }");
        ok("fn f() { Command::new(\"x\")\n.arg(1)\n.env_clear()\n.spawn(); }");
        ok("fn f() { crate::starter::scrub_env(&mut Command::new(\"x\")).spawn(); }");
        ok("fn f() {\nlet mut c = Command::new(\"x\");\nc.env_clear();\nc.spawn();\n}");
        ok("fn f() {\nlet mut c = Command::new(\"x\");\nscrub_env(&mut c);\nc.spawn();\n}");
        // A conditional clear before an unconditional scrub still covers.
        ok(
            "fn f() {\nlet mut c = Command::new(\"x\");\nif a {\nc.env_clear();\n}\nscrub_env(&mut c);\nc.spawn();\n}",
        );
        bad("fn f() { Command::new(\"x\").spawn(); }");
        // Command::new as a function value.
        bad("fn f() { let m = Command::new; }");
        bad("fn f() { names.iter().map(Command::new).for_each(go); }");
        bad("fn f() { let m = std::process::Command::from; }");
        // Type aliases, and aliases of aliases, are the command.
        bad("type Cmd = std::process::Command;\nfn f() { Cmd::new(\"x\").spawn(); }");
        bad("type Cmd = Command;\ntype Cmd2 = Cmd;\nfn f() { Cmd2::new(\"x\").spawn(); }");
        bad("use std::process::Command as C;\ntype D = C;\nfn f() { D::new(\"x\").spawn(); }");
        ok("type Cmd = tokio::process::Command;\nfn f() { Cmd::new(\"x\").env_clear().spawn(); }");
        // A clear or scrub inside an `if` or a closure is no cover.
        bad("fn f() {\nlet mut c = Command::new(\"x\");\nif a {\nc.env_clear();\n}\nc.spawn();\n}");
        bad(
            "fn f() {\nlet mut c = Command::new(\"x\");\nif a {\nscrub_env(&mut c);\n}\nc.spawn();\n}",
        );
        bad(
            "fn f() {\nlet mut c = Command::new(\"x\");\nmatch a {\n_ => {\nc.env_clear();\n}\n}\nc.spawn();\n}",
        );
        bad("fn f() {\nlet mut c = Command::new(\"x\");\nlet g = || c.env_clear();\nc.spawn();\n}");
        bad("fn f() {\nlet mut c = Command::new(\"x\");\nif a {\nc.spawn();\n}\nc.env_clear();\n}");
        // Every command on a line is checked, not only the first.
        bad("fn f() { let a = Command::new(\"x\").env_clear(); let b = Command::new(\"y\"); }");
        bad(
            "fn f() { let a = Command::new(\"x\").env_clear().spawn(); Command::new(\"y\").spawn(); }",
        );
        ok(
            "fn f() { let a = Command::new(\"x\").env_clear(); let b = Command::new(\"y\").env_clear(); }",
        );
        // A cleared environment put back is no clear.
        bad("fn f() { Command::new(\"x\").env_clear().envs(std::env::vars()).spawn(); }");
        bad("fn f() { Command::new(\"x\").env_clear().envs(env::vars_os()).spawn(); }");
        bad(
            "fn f() { Command::new(\"x\").env_clear().env(K, std::env::var(K).unwrap()).spawn(); }",
        );
        bad(
            "fn f() {\nlet mut c = Command::new(\"x\");\nc.env_clear();\nc.envs(std::env::vars());\nc.spawn();\n}",
        );
        bad(
            "fn f() {\nlet mut c = Command::new(\"x\");\nc.env_clear().envs(std::env::vars());\nc.spawn();\n}",
        );
        // `pub(crate)` and `pub(in ..)` aliases, and `<Command>::new`.
        bad("pub(crate) type Cmd = Command;\nfn f() { Cmd::new(\"x\").spawn(); }");
        bad(
            "pub(in crate::a) type Cmd = std::process::Command;\nfn f() { Cmd::new(\"x\").spawn(); }",
        );
        bad("fn f() { <Command>::new(\"x\").spawn(); }");
        ok("fn f() { <Command>::new(\"x\").env_clear().spawn(); }");
        // A raw string with a quote and `//` in a test item does not hide the
        // production code after it (#822 R-02), nor does a byte raw string.
        for raw in ["r#\"a \" // b\"#", "br#\"a \" // b\"#", "r\"x // y\""] {
            bad(&format!(
                "#[cfg(test)]\nmod t {{\nconst X: &str = {raw};\n}}\nfn f() {{ Command::new(\"x\").spawn(); }}\n"
            ));
        }
        // `#[cfg(test)]` items are skipped.
        ok("#[cfg(test)]\nmod t {\nfn f() { Command::new(\"x\").spawn(); }\n}\n");
    }

    /// 12Q-P-11a, 12Q-B-03: every place the connector, or a crate it links,
    /// starts a child process (`std` or `tokio` `Command::new` or
    /// `Command::from`) either clears that command's environment or takes the
    /// starter key's variable out of it ([`scrub_env`]), in the same
    /// statement or, for a command bound to a name, on that name right after.
    /// Only `#[cfg(test)]` items are skipped (an item, or a `mod x;` and its
    /// file); a neighbour's `env_clear` covers nothing.
    #[test]
    #[allow(clippy::too_many_lines)] // one scan
    fn every_child_the_connector_starts_clears_or_scrubs_its_environment() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for e in rd {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        for c in [
            "batonly-connector",
            "batonly-proxy",
            "batonly-core",
            "batonly-relay-client",
            "batonly-winjob",
            "batonly-winpipe",
            // Not `batonly-cli`: its spawns are one-shot commands, not a
            // runtime: update.rs starts the newly installed `batonly` with
            // `--version`, and `kill`/`taskkill` (#822 R-05); logs/redact.rs
            // runs `scutil` on macOS. The service manager spawn is in this
            // crate (`service.rs`) and is scrubbed.
        ] {
            walk(&crates.join(c).join("src"), &mut files);
        }
        // Files that are `#[cfg(test)] mod x;`.
        let mut test_files = std::collections::HashSet::new();
        let texts: Vec<(std::path::PathBuf, String)> = files
            .iter()
            .map(|f| {
                (
                    f.clone(),
                    strip_comments(&std::fs::read_to_string(f).unwrap()),
                )
            })
            .collect();
        for (f, text) in &texts {
            let lines: Vec<&str> = text.lines().collect();
            for (n, l) in lines.iter().enumerate() {
                if !is_test_attr(l) {
                    continue;
                }
                let next = lines[n + 1..]
                    .iter()
                    .find(|l| !l.trim_start().starts_with("#["))
                    .map_or("", |l| l.trim());
                if let Some(rest) = next
                    .strip_prefix("mod ")
                    .or_else(|| next.strip_prefix("pub mod "))
                    .or_else(|| next.strip_prefix("pub(crate) mod "))
                    && let Some(name) = rest.strip_suffix(';')
                {
                    let dir = f.parent().unwrap();
                    let stem = f.file_stem().unwrap().to_string_lossy();
                    test_files.insert(dir.join(format!("{name}.rs")));
                    test_files.insert(dir.join(name).join("mod.rs"));
                    test_files.insert(dir.join(&*stem).join(format!("{name}.rs")));
                }
            }
        }
        let mut bare = Vec::new();
        let mut seen = 0;
        let kept: Vec<String> = texts.iter().map(|(_, t)| without_tests(t)).collect();
        let all: Vec<&str> = kept.iter().map(String::as_str).collect();
        let names = spawn_names(&all);
        for (f, text) in &texts {
            if test_files.contains(f) {
                continue;
            }
            let (lines, n) = bare_spawns(text, &names);
            seen += n;
            bare.extend(lines.into_iter().map(|l| format!("{}:{l}", f.display())));
        }
        assert!(seen >= 10, "the scan saw only {seen} spawn site(s)");
        assert!(
            bare.is_empty(),
            "children that inherit the environment: {bare:#?}"
        );
        // #1598: a scrub is enough only if it also takes out B's Mode 1
        // model key, under every name it may be in, and only if the
        // connector notes those names before it starts any child.
        let left = scrub_misses_model_key(&|c| {
            scrub_env(c);
        });
        assert!(left.is_empty(), "scrub_env leaves {left:?}");
        model_key_check::note();
        let mut t = tokio::process::Command::new("child");
        scrub_env_tokio(&mut t);
        let left = model_key_check::left(t.as_std());
        assert!(left.is_empty(), "scrub_env_tokio leaves {left:?}");
        let read = |p: &str| strip_comments(&std::fs::read_to_string(crates.join(p)).unwrap());
        let problems = model_key_wiring_problems(
            &read("batonly-connector/src/daemon/config.rs"),
            &read("batonly-connector/src/daemon/mod.rs"),
        );
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// The names of the made-up model config ([`model_key_check::note`])
    /// that a child started with `scrub` would still get.
    fn scrub_misses_model_key(scrub: &dyn Fn(&mut std::process::Command)) -> Vec<&'static str> {
        model_key_check::note();
        let mut c = std::process::Command::new("child");
        scrub(&mut c);
        model_key_check::left(&c)
    }

    /// Where the model key's names are noted, as the scan reads the source
    /// (comments stripped): `ConnectorConfig::load` notes them by name, and
    /// `run` notes the variables whose value is exactly the key before the first child
    /// (`leave_openclaw_copies` runs the OpenClaw CLI).
    fn model_key_wiring_problems(config_rs: &str, daemon_rs: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        let load = config_rs
            .split_once("pub fn load(path: &Path)")
            .and_then(|(_, rest)| rest.split_once("\n    }\n"))
            .map_or("", |(body, _)| body);
        if !load.contains("note_model_key_envs(") {
            out.push("ConnectorConfig::load does not note the model key's variables");
        }
        let noted = daemon_rs.find("note_model_key_vars(&cfg);");
        let first_child = daemon_rs.find("leave_openclaw_copies(");
        if !matches!((noted, first_child), (Some(n), Some(c)) if n < c) {
            out.push("run does not note the model key's variables before its first child");
        }
        out
    }

    /// #1598: the model key check fails on a scrub that leaves the key: one
    /// that takes out only the starter key's variables (the scrub before
    /// #1598), and one that does nothing. A wiring that notes nothing fails
    /// too.
    #[test]
    fn the_lint_fails_on_a_scrub_that_leaves_the_model_key() {
        let starter_only = scrub_misses_model_key(&|c| {
            c.env_remove(DEFAULT_KEY_ENV);
        });
        assert_eq!(
            starter_only,
            [
                DEFAULT_MODEL_KEY_ENV,
                model_key_check::CUSTOM_ENV,
                model_key_check::SAME_VALUE_ENV
            ]
        );
        assert_eq!(scrub_misses_model_key(&|_| {}).len(), 3);
        // Only the custom name missed: still a failure.
        let partial = scrub_misses_model_key(&|c| {
            c.env_remove(DEFAULT_MODEL_KEY_ENV)
                .env_remove(model_key_check::SAME_VALUE_ENV);
        });
        assert_eq!(partial, [model_key_check::CUSTOM_ENV]);
        assert_eq!(
            model_key_wiring_problems(
                "pub fn load(path: &Path) -> R {\n        Ok(cfg)\n    }\n",
                "leave_openclaw_copies(&cfg);\n    note_model_key_vars(&cfg);\n"
            )
            .len(),
            2
        );
    }

    /// #1598: a child started with [`scrub_env`] gets none of the model
    /// key's variables (the default name, a custom `api_key_env`, a
    /// variable of another name whose value is exactly the key), and keeps the
    /// rest. Made-up values, set on the command, not this process.
    #[cfg(unix)]
    #[test]
    fn a_child_gets_none_of_the_model_keys_variables() {
        let names = model_key_check::note();
        let mut c = std::process::Command::new("/usr/bin/env");
        for n in names {
            c.env(n, model_key_check::FAKE_KEY);
        }
        c.env("BATONLY_TEST_KEPT_NAME_1598", "kept");
        scrub_env(&mut c);
        let out = String::from_utf8(c.output().unwrap().stdout).unwrap();
        let kept: Vec<&str> = names.into_iter().filter(|n| out.contains(n)).collect();
        assert!(kept.is_empty(), "the child got {kept:?}");
        assert!(!out.contains(model_key_check::FAKE_KEY));
        assert!(out.contains("BATONLY_TEST_KEPT_NAME_1598=kept"));
    }

    /// #1598: the names come from the config (a custom `api_key_env`), the
    /// default, and the value; an empty key matches no variable.
    #[test]
    fn the_model_keys_names_are_noted_by_name_and_value() {
        use std::ffi::OsString;
        let vars = || {
            [
                ("EMPTY_ONE_1598", ""),
                ("OTHER_1598", "x"),
                ("SHORT_1598", "1"),
            ]
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .into_iter()
        };
        assert_eq!(
            note_model_key_envs(Some("BATONLY_TEST_CUSTOM_1598"), Some(""), vars()),
            Vec::<String>::new()
        );
        assert_eq!(
            note_model_key_envs(None, None, vars()),
            Vec::<String>::new()
        );
        // A short `custom` key is matched by name only.
        assert_eq!(
            note_model_key_envs(None, Some("1"), vars()),
            Vec::<String>::new()
        );
        let noted = key_envs();
        assert!(noted.iter().any(|n| n == DEFAULT_MODEL_KEY_ENV));
        assert!(noted.iter().any(|n| n == "BATONLY_TEST_CUSTOM_1598"));
        assert!(
            !noted
                .iter()
                .any(|n| n == "EMPTY_ONE_1598" || n == "SHORT_1598")
        );
    }

    #[test]
    fn a_utc_offset_is_parsed_from_date_z() {
        assert_eq!(parse_utc_offset("+0000\n"), Some(0));
        assert_eq!(parse_utc_offset("+0800"), Some(8 * 3600));
        assert_eq!(parse_utc_offset("-0530"), Some(-(5 * 3600 + 1800)));
        for bad in ["", "0800", "+08", "+0860", "+1500", "+08:00", "+08000", "-"] {
            assert_eq!(parse_utc_offset(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_churn_bound() {
        let at = Timestamp::from_unix_seconds(1_000);
        let t = |s: i64| Timestamp::from_unix_seconds(1_000 + s);
        assert!(!churn_wait(2, Some(at), t(0)));
        assert!(!churn_wait(3, None, t(0)));
        assert!(churn_wait(3, Some(at), t(0)));
        assert!(churn_wait(7, Some(at), t(599)));
        assert!(!churn_wait(3, Some(at), t(600)));
    }

    #[test]
    fn the_budget_day_uses_the_offset_and_falls_back_to_utc() {
        // 2026-11-27T23:30:00Z
        let now = Timestamp::from_unix_seconds(1_795_822_200);
        assert_eq!(budget_day(now, None), "2026-11-27");
        assert_eq!(budget_day(now, Some(0)), "2026-11-27");
        assert_eq!(budget_day(now, Some(3600)), "2026-11-28");
        assert_eq!(budget_day(now, Some(-8 * 3600)), "2026-11-27");
        assert_eq!(
            budget_day(Timestamp::from_unix_seconds(0), None),
            "1970-01-01"
        );
        // 2028-02-29T12:00:00Z, a leap day.
        assert_eq!(
            budget_day(Timestamp::from_unix_seconds(1_835_438_400), None),
            "2028-02-29"
        );
        let clock = crate::clock::ManualClock::new(now);
        assert_eq!(budget_day_now(&clock, &|| Some(3600)), "2026-11-28");
        assert_eq!(budget_day_now(&clock, &|| None), "2026-11-27");
    }

    #[test]
    fn the_day_fit_uses_the_agents_share() {
        let cap: Usd = "0.25".parse().unwrap();
        let b: Usd = "2.00".parse().unwrap();
        let zero: Usd = "0".parse().unwrap();
        let p = |d: &str| u64::try_from(d.parse::<Usd>().unwrap().picodollars()).unwrap();
        assert!(day_fits(p("1.50"), 0, &cap, &b));
        assert!(!day_fits(p("1.50"), p("0.50"), &cap, &b));
        assert!(day_fits(p("1.00"), p("0.75"), &cap, &b));
        assert!(!day_fits(0, 0, &cap, &zero));
    }
    #[test]
    fn amounts_and_the_next_budget_day() {
        assert_eq!(format_pico(0), "0.00");
        assert_eq!(format_pico(250_000_000_000), "0.25");
        assert_eq!(format_pico(2_000_000_000_000), "2.00");
        assert_eq!(format_pico(6_877_800_000), "0.0068778");
        assert_eq!(format_pico(1_000_000), "0.000001");
        assert_eq!(format_pico(123_456_789_012_345_678), "123456.789012345678");
        // The round trip the status relies on.
        for t in ["0.01", "1.50", "0.25"] {
            let u: Usd = t.parse().unwrap();
            assert_eq!(format_pico(u.picodollars()), t);
        }
        // The next budget day starts at the next local midnight.
        let now: Timestamp = "2026-11-27T10:30:00Z".parse().unwrap();
        assert_eq!(
            next_day_start(now, None),
            "2026-11-28T00:00:00Z".parse().unwrap()
        );
        // Seven hours east: it is already the 27th, 17:30; the day ends at
        // 17:00 UTC.
        assert_eq!(
            next_day_start(now, Some(7 * 3600)),
            "2026-11-27T17:00:00Z".parse().unwrap()
        );
        // West of UTC across the date line of the UTC day.
        let late: Timestamp = "2026-11-27T02:00:00Z".parse().unwrap();
        assert_eq!(
            next_day_start(late, Some(-5 * 3600)),
            "2026-11-27T05:00:00Z".parse().unwrap()
        );
        assert_eq!(budget_day(late, Some(-5 * 3600)), "2026-11-26");
    }
}
