//! Keeping the daemon's long-running tasks alive (#289 PR 1).
//!
//! Eight tasks run for the life of the daemon: the relay loop, the inbox
//! loop, the command loop, the ticker, the safety tick, the key change
//! task (`rotation`, #279), its wipe task (`rotation_wipe`) and the Mode 2
//! event pump. A panic
//! used to end one of them for good, with nothing but a line on stderr:
//! a dead inbox loop left A's cancels, unpairings and key rotations
//! accepted and never acted on, while `ready` stayed true.
//!
//! * Each task runs under [`supervise`]: one that ends while the daemon is
//!   not stopping is logged, counted, reported in [`HEALTH_KEY`] (and so in
//!   `batonly connector doctor` and the activity view), and started again
//!   after a backoff that doubles up to a cap, so a task that dies at once
//!   restarts at most about once a minute. While it is down the daemon is
//!   not ready ([`super::Daemon::wait_ready`]).
//! * An inbox row whose handler panics is retried, with a durable attempt
//!   count, and set aside after [`ROW_ATTEMPTS`] panics ([`poison`]).
//!
//! Shutdown is unchanged: it sets `stop` and joins every supervisor, which
//! joins its task. Nothing here aborts a running task of a live process.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use batonly_relay_client::device_dir::DataDir;

use super::lanes::PanicVerdict;
use super::{DaemonError, Shared, connector_dir, is_running};

/// Wire-store meta: the supervisor's report ([`Health`], as JSON), written
/// whenever a task goes down or comes back and when a row is set aside.
pub const HEALTH_KEY: &str = "daemon/health";

/// Wire-store meta prefix: one entry per inbox row set aside as poisoned
/// (`inbox/poisoned/<n>` = `<unix ms> <kind> <device id>`). An entry for an
/// unpairing or key change ([`is_critical`]) stays until that device is no
/// longer paired or B clears it (`batonly connector clear-set-aside`); the
/// others are dropped after [`POISONED_KEEP_MS`] when the daemon starts. At
/// most [`POISONED_CAP`] entries are kept.
pub(super) const POISONED_PREFIX: &str = "inbox/poisoned/";

/// Wire-store meta prefix: the durable count of panics of an inbox row
/// (`inbox/tries/<n>`). Gone when the row is finished.
const TRIES_PREFIX: &str = "inbox/tries/";

/// The wire-store meta key of the panic count of inbox row `n`.
pub(super) fn tries_meta_key(n: i64) -> String {
    format!("{TRIES_PREFIX}{n}")
}

/// How many times a row's handler may panic before the row is set aside.
pub const ROW_ATTEMPTS: u64 = 3;

/// How long a poisoned row of another kind is remembered (and warned about).
const POISONED_KEEP_MS: i64 = 7 * 24 * 3600 * 1000;

/// The most set-aside records kept (the oldest go first).
const POISONED_CAP: usize = 50;

/// After this many set-aside rows from one device (still remembered), its
/// next panicking row is set aside on the first panic: a device that makes
/// the handler panic on purpose costs one run per row, not three.
const REPEAT_OFFENDER_AFTER: usize = 3;

/// The wire-store meta op that forgets every set-aside record (B's
/// `batonly connector clear-set-aside`).
pub const OP_CLEAR_SET_ASIDE: &str = "inbox.clear_set_aside";

/// A set-aside row of these kinds means a change the device asked for was
/// not applied (an unpairing; a key change), so its record is kept until
/// the device is unpaired or B clears it.
fn is_critical(kind: &str) -> bool {
    matches!(kind, "pair.remove" | "identity.update")
}

/// First wait before a task is restarted.
const RESTART_MIN: Duration = Duration::from_secs(1);
/// Longest wait before a task is restarted: the cap on the restart rate.
const RESTART_MAX: Duration = Duration::from_secs(60);
/// A task that ran this long before it ended starts the backoff over.
const HEALTHY_AFTER: Duration = Duration::from_secs(600);

/// The wait before the restart after this one, and whether this one starts
/// the backoff over: `ran_for` is how long the task ran before it ended.
fn next_backoff(current: Duration, ran_for: Duration) -> (Duration, Duration) {
    let this = if ran_for >= HEALTHY_AFTER {
        RESTART_MIN
    } else {
        current
    };
    (this, (this * 2).min(RESTART_MAX))
}

/// What the supervisor reports, as seen by the doctor and the activity view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// How many times a daemon task was restarted since this daemon
    /// started.
    #[serde(default)]
    pub restarts: u64,
    /// The tasks that are down now, waiting to be restarted.
    #[serde(default)]
    pub down: Vec<String>,
    /// How many times a step of the safety task panicked (the step is
    /// contained and tried again at the next pass, so the task is not
    /// restarted and the daemon stays ready: a step that always panics
    /// shows here).
    #[serde(default)]
    pub step_panics: u64,
    /// The safety steps that have panicked since start.
    #[serde(default)]
    pub panicked_steps: Vec<String>,
    /// How many inbox rows and deliveries were set aside after panicking.
    #[serde(default)]
    pub poisoned: u64,
    /// Which: the payload kind and the sending device.
    #[serde(default)]
    pub set_aside: Vec<SetAside>,
    /// CLI commands waiting or running on the urgent worker (a live
    /// daemon's own count; zero when none runs).
    #[serde(default)]
    pub commands_urgent: u64,
    /// CLI commands waiting or running on the slow workers.
    #[serde(default)]
    pub commands_slow: u64,
    /// How long the oldest waiting CLI command has waited (ms).
    #[serde(default)]
    pub oldest_command_wait_ms: u64,
}

/// An inbox row that was set aside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAside {
    /// The payload kind (`pair.remove`, ...).
    pub kind: String,
    /// The sending device's ID (not content).
    pub device: String,
}

/// The kind of a set-aside record for a delivery whose receive panicked
/// three times (#866); its "device" field holds the envelope ID.
pub(super) const DELIVERY_KIND: &str = "delivery";
/// Most such records kept (the oldest go first).
const DELIVERY_KEEP: usize = 20;

/// Record a delivery set aside after repeated receive panics, durably
/// (`inbox/poisoned/delivery/<envelope id>` = `<unix ms> delivery <id>`),
/// so `batonly connector doctor` lists it. The ID only, never content; one
/// that is not a valid envelope ID is written as `unknown`. At most
/// [`DELIVERY_KEEP`] records are kept.
pub(super) fn record_delivery_set_aside(
    wire: &super::wire::WireStore,
    id: &str,
    now_ms: i64,
) -> Result<(), super::wire::WireError> {
    let id = id
        .parse::<batonly_core::types::Uuid7>()
        .map_or_else(|_| "unknown".to_owned(), |u| u.as_str().to_owned());
    let prefix = format!("{POISONED_PREFIX}{DELIVERY_KIND}/");
    wire.set_meta(
        &format!("{prefix}{id}"),
        &format!("{now_ms} {DELIVERY_KIND} {id}"),
    )?;
    // The record above is durable: a failed read for the cap is not a failure
    // to record, so it is not reported as one (the cap is applied next time).
    let Ok(mut rows) = wire.meta_prefixed(&prefix) else {
        return Ok(());
    };
    if rows.len() > DELIVERY_KEEP {
        let ms = |v: &str| v.split(' ').next().and_then(|t| t.parse::<i64>().ok());
        rows.sort_by_key(|(_, v)| ms(v).unwrap_or(0));
        for (k, _) in rows.iter().take(rows.len() - DELIVERY_KEEP) {
            let _ = wire.delete_meta(k);
        }
    }
    Ok(())
}

impl SetAside {
    /// How a record reads in the health line and in `doctor`.
    #[must_use]
    pub fn describe(&self) -> String {
        if self.kind == DELIVERY_KIND {
            format!("a delivery (envelope {})", self.device)
        } else {
            format!("{} from {}", self.kind, self.device)
        }
    }

    /// `<unix ms> <kind> <device>`.
    fn parse(record: &str) -> Option<Self> {
        let mut it = record.split(' ');
        let _ms = it.next()?;
        Some(Self {
            kind: it.next()?.to_owned(),
            device: it.next()?.to_owned(),
        })
    }
}

impl Health {
    /// Whether there is anything to warn about.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.restarts == 0 && self.down.is_empty() && self.step_panics == 0 && self.poisoned == 0
    }

    /// The report stored as `json` (missing or unreadable: clean) with the
    /// poisoned count from the entries under [`POISONED_PREFIX`].
    fn from_parts(json: Option<&str>, set_aside: Vec<SetAside>) -> Self {
        let mut h: Self = json
            .and_then(|j| serde_json::from_str(j).ok())
            .unwrap_or_default();
        h.poisoned = set_aside.len() as u64;
        h.set_aside = set_aside;
        h
    }

    /// One line for people, or `None` when clean.
    #[must_use]
    pub fn line(&self) -> Option<String> {
        if self.is_clean() {
            return None;
        }
        let mut parts = Vec::new();
        if !self.down.is_empty() {
            parts.push(format!("down now: {}", self.down.join(", ")));
        }
        parts.push(format!("{} task restart(s) since start", self.restarts));
        if self.step_panics > 0 {
            parts.push(format!(
                "{} panic(s) in safety step(s) ({}), tried again each pass",
                self.step_panics,
                self.panicked_steps.join(", ")
            ));
        }
        parts.push(format!("{} inbox row(s) set aside", self.poisoned));
        for a in &self.set_aside {
            parts.push(format!("{} not handled", a.describe()));
        }
        Some(format!("connector health: {}", parts.join("; ")))
    }
}

/// The supervisor's report for the connector on `data_dir`, read from its
/// wire store without opening it for writing. `restarts` and `down` belong
/// to a running daemon, so they are zero when none runs; `poisoned` is kept
/// across runs. Missing store or meta: clean.
///
/// # Errors
///
/// The wire store cannot be read.
pub fn health(data_dir: &Path) -> Result<Health, DaemonError> {
    use rusqlite::OptionalExtension as _;
    let path = connector_dir(data_dir).join("wire.sqlite");
    if !path.exists() {
        return Ok(Health::default());
    }
    // Tried again for a moment when the first read can't open the `-wal`
    // or `-shm` file beside a running connector (#1337).
    let read =
        |conn: &rusqlite::Connection| -> Result<(Option<String>, Vec<String>), rusqlite::Error> {
            let has_meta: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
            [],
            |r| r.get(0),
        )?;
            if !has_meta {
                return Ok((None, Vec::new()));
            }
            let json = conn
                .query_row("SELECT value FROM meta WHERE key = ?1", [HEALTH_KEY], |r| {
                    r.get(0)
                })
                .optional()?;
            let mut stmt =
                conn.prepare("SELECT value FROM meta WHERE substr(key, 1, ?2) = ?1 ORDER BY key")?;
            let records = stmt
                .query_map(
                    rusqlite::params![
                        POISONED_PREFIX,
                        i64::try_from(POISONED_PREFIX.len()).unwrap_or(i64::MAX)
                    ],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((json, records))
        };
    let (json, records) = crate::sqlite_open::read_only(&path, &crate::sqlite_open::DEFAULT, read)
        .map_err(|e| DaemonError::from(super::WireError::from(e)))?;
    // An unpairing or key change set aside for a device that is no longer
    // paired is done: B finished it (`batonly pair remove`).
    let dir = DataDir::new(data_dir);
    let set_aside = records
        .iter()
        .filter_map(|r| SetAside::parse(r))
        .filter(|a| {
            !is_critical(&a.kind)
                || a.device
                    .parse::<batonly_core::types::DeviceId>()
                    .ok()
                    // Hidden only when the pin file is gone: a read error
                    // is not "not paired".
                    .is_none_or(|d| !matches!(dir.load_peer(&d), Ok(None)))
        })
        .collect();
    let mut h = Health::from_parts(json.as_deref(), set_aside);
    if !is_running(data_dir) {
        h.restarts = 0;
        h.down.clear();
        h.commands_urgent = 0;
        h.commands_slow = 0;
        h.oldest_command_wait_ms = 0;
        h.step_panics = 0;
        h.panicked_steps.clear();
    }
    Ok(h)
}

/// What the supervisor knows, in memory.
pub(super) struct State {
    /// Start-up (reconciliation) has finished. The loops wait on this, in
    /// every run, not on `ready` (which is false while a task is down).
    started: tokio::sync::watch::Sender<bool>,
    /// Tasks that are down now.
    down: Mutex<BTreeSet<&'static str>>,
    /// Restarts since this daemon started.
    restarts: AtomicU64,
    /// Panics of safety steps since this daemon started, and which steps.
    step_panics: AtomicU64,
    panicked_steps: Mutex<BTreeSet<&'static str>>,
    /// One report writer at a time, so a stale `down` list is not stored
    /// over a newer one.
    publish: Mutex<()>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            started: tokio::sync::watch::channel(false).0,
            down: Mutex::new(BTreeSet::new()),
            restarts: AtomicU64::new(0),
            step_panics: AtomicU64::new(0),
            panicked_steps: Mutex::new(BTreeSet::new()),
            publish: Mutex::new(()),
        }
    }
}

impl State {
    /// Restarts, tasks down now and safety-step panics, from memory only
    /// (`status.get`'s `health` counts, #387 PR F2).
    pub(super) fn counts(&self) -> (u64, u64, u64) {
        let down = self
            .down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        (
            self.restarts.load(Ordering::SeqCst),
            down as u64,
            self.step_panics.load(Ordering::SeqCst),
        )
    }
}

impl Shared {
    /// A receiver that is true once start-up has finished.
    pub(super) fn started_rx(&self) -> tokio::sync::watch::Receiver<bool> {
        self.supervision.started.subscribe()
    }

    /// The report as it stands now, from this daemon's own store.
    pub(super) fn health_now(&self) -> Health {
        self.health_read().0
    }

    /// [`Self::health_now`], and whether the set-aside rows could be read:
    /// a failed read shows none, which the caller may not take for "none".
    pub(super) fn health_read(&self) -> (Health, bool) {
        let rows = self.sealer.wire.meta_prefixed(POISONED_PREFIX);
        let read_ok = rows.is_ok();
        let set_aside: Vec<SetAside> = rows
            .map(|v| v.iter().filter_map(|(_, r)| SetAside::parse(r)).collect())
            .unwrap_or_default();
        let counters = self
            .command_counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .map(|f| f())
            .unwrap_or_default();
        let health = Health {
            commands_urgent: counters.urgent,
            commands_slow: counters.slow,
            oldest_command_wait_ms: counters.oldest_wait_ms,
            restarts: self.supervision.restarts.load(Ordering::SeqCst),
            down: self
                .supervision
                .down
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            step_panics: self.supervision.step_panics.load(Ordering::SeqCst),
            panicked_steps: self
                .supervision
                .panicked_steps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            poisoned: set_aside.len() as u64,
            set_aside,
        };
        (health, read_ok)
    }

    /// A safety step panicked and was contained ([`super::guarded`]):
    /// counted and reported. The report is written the first time a step
    /// panics and then every 32nd panic, so a step that always panics does
    /// not write the store at every pass.
    pub(super) fn step_panicked(&self, step: &'static str) {
        let n = self.supervision.step_panics.fetch_add(1, Ordering::SeqCst) + 1;
        let first = self
            .supervision
            .panicked_steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(step);
        if first || n.is_multiple_of(32) {
            self.publish_health();
        }
    }

    /// Start-up has finished: the daemon is ready unless a task is down.
    pub(super) fn mark_started(&self) {
        self.supervision.started.send_replace(true);
        self.refresh_ready();
    }

    /// `ready` is "start-up done and no task down".
    fn refresh_ready(&self) {
        let down = self
            .supervision
            .down
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ready = *self.supervision.started.borrow() && down.is_empty();
        self.ready.send_replace(ready);
    }

    /// Write the report ([`HEALTH_KEY`]). A store that cannot be written is
    /// logged and does not stop the supervisor.
    pub(super) fn publish_health(&self) {
        let _one_at_a_time = self
            .supervision
            .publish
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let h = self.health_now();
        match serde_json::to_string(&h) {
            Ok(j) => {
                if let Err(e) = self.sealer.wire.set_meta(HEALTH_KEY, &j) {
                    batonly_core::elog!("batonly-connector: writing the health report: {e}");
                }
            }
            Err(e) => batonly_core::elog!("batonly-connector: the health report: {e}"),
        }
    }

    /// At start: a fresh report for this run. Set-aside records of an
    /// unpairing or key change stay until the device is unpaired or B clears
    /// them; the others go after a week.
    pub(super) fn reset_health(&self) {
        let cut = self.now().unix_millis() - POISONED_KEEP_MS;
        if let Ok(rows) = self.sealer.wire.meta_prefixed(POISONED_PREFIX) {
            for (k, v) in rows {
                let at = v
                    .split(' ')
                    .next()
                    .and_then(|t| t.parse::<i64>().ok())
                    .unwrap_or(0);
                let drop_it = match SetAside::parse(&v) {
                    Some(a) if is_critical(&a.kind) => a
                        .device
                        .parse::<batonly_core::types::DeviceId>()
                        // Only when the pin file is gone (`Ok(None)`): a pin
                        // not loaded yet (a file another program holds) or
                        // a read error is never "not paired".
                        .is_ok_and(|d| matches!(self.sealer.dir.load_peer(&d), Ok(None))),
                    _ => at <= cut,
                };
                if drop_it {
                    let _ = self.sealer.wire.delete_meta(&k);
                }
            }
        }
        self.publish_health();
    }

    /// The unpairing of `device` has finished (its pin is forgotten): the
    /// set-aside records of an unpairing or key change that were kept for
    /// it are done. Deleted here, not at the next start, so pairing the
    /// same device again before a restart does not show the old record.
    pub(super) fn forget_set_aside(&self, device: &batonly_core::types::DeviceId) {
        let mut any = false;
        for kind in ["pair.remove", "identity.update"] {
            let key = format!("{POISONED_PREFIX}{kind}/{device}");
            if matches!(self.sealer.wire.meta(&key), Ok(Some(_))) {
                any |= self.sealer.wire.delete_meta(&key).is_ok();
            }
        }
        if any {
            self.publish_health();
        }
    }

    /// B's `batonly connector clear-set-aside`: forget every record.
    pub(super) fn clear_set_aside(&self) -> usize {
        let rows = self
            .sealer
            .wire
            .meta_prefixed(POISONED_PREFIX)
            .unwrap_or_default();
        for (k, _) in &rows {
            let _ = self.sealer.wire.delete_meta(k);
        }
        self.publish_health();
        rows.len()
    }

    fn task_down(&self, name: &'static str) {
        self.supervision
            .down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name);
        self.supervision.restarts.fetch_add(1, Ordering::SeqCst);
        self.refresh_ready();
        self.publish_health();
    }

    fn task_up(&self, name: &'static str) {
        self.supervision
            .down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
        self.refresh_ready();
        self.publish_health();
    }

    /// How many panics of one row's handler are allowed before it is set
    /// aside: [`ROW_ATTEMPTS`], or one for a device that already has
    /// [`REPEAT_OFFENDER_AFTER`] rows set aside. Never cut for an unpairing
    /// or a key change ([`is_critical`]): at most three runs of a small
    /// handler is the price of not losing one.
    fn attempts_for(&self, device: &str, kind: &str) -> u64 {
        if is_critical(kind) {
            return ROW_ATTEMPTS;
        }
        let n = self
            .sealer
            .wire
            .meta_prefixed(POISONED_PREFIX)
            .map_or(0, |rows| {
                rows.iter()
                    .filter_map(|(_, r)| SetAside::parse(r))
                    .filter(|a| a.device == device)
                    .count()
            });
        if n >= REPEAT_OFFENDER_AFTER {
            1
        } else {
            ROW_ATTEMPTS
        }
    }

    /// Judge a panic of the handler of inbox row `n` (`panics` is the
    /// number of panics of this run of it so far): [`PanicVerdict::Retry`]
    /// it, or [`PanicVerdict::Finish`] it once it is set aside after
    /// [`ROW_ATTEMPTS`] panics ([`poison`]), or [`PanicVerdict::Leave`] it
    /// when the daemon is stopping (the row stays for the next start, its
    /// count kept).
    ///
    /// A panic is logged with the row number and kind, never its content.
    /// The attempt count is durable (`inbox/tries/<n>`), so a row that
    /// panics at every start is set aside after three panics in all, not
    /// three per start (a count that cannot be written counts in memory for
    /// this call). A row is not finished on its first panic: an unpairing or
    /// a key rotation lost that way could not be sent again. The lane
    /// executor runs the tries at once, one after the other.
    pub(super) fn panic_verdict(
        &self,
        n: i64,
        kind: &str,
        device: &str,
        envelope_id: &str,
        panics: u64,
    ) -> PanicVerdict {
        let allowed = self.attempts_for(device, kind);
        let tries_key = tries_meta_key(n);
        #[cfg(any(test, feature = "test-util"))]
        let counter_fails = self.faults.as_ref().is_some_and(|f| f.counter_fails());
        #[cfg(not(any(test, feature = "test-util")))]
        let counter_fails = false;
        // The durable count, but never less than this call's own count (a
        // counter that fails and then recovers must not restart it).
        let tries = if counter_fails {
            panics
        } else {
            self.sealer
                .wire
                .next_counter(&tries_key)
                .map_or(panics, |d| d.max(panics))
        };
        if tries >= allowed {
            self.poison(n, kind, device);
            let _ = self.sealer.wire.delete_meta(&tries_key);
            // A request is answered, so A does not wait for ever.
            if kind == "a2a.request"
                && let Ok(Some(Ok(row))) = self.sealer.wire.inbox_row(n)
            {
                self.answer_fault(&row.peer, envelope_id, &row.body);
            }
            return PanicVerdict::Finish;
        }
        batonly_core::elog!(
            "batonly-connector: inbox row {n} ({kind}) panicked (attempt {tries} of {allowed}); trying it again"
        );
        if self.stopped() {
            PanicVerdict::Leave
        } else {
            PanicVerdict::Retry
        }
    }

    /// The small JSON-RPC error that answers an `a2a.request` whose handler
    /// panicked and was set aside.
    fn answer_fault(
        &self,
        peer: &batonly_core::types::DeviceId,
        envelope_id: &str,
        body: &serde_json::Map<String, serde_json::Value>,
    ) {
        use batonly_core::a2a::{JsonRpcResponse, codes};
        let id = super::echoed_id(body.get("rpc").and_then(|r| r.get("id")));
        let resp = JsonRpcResponse::err(id, codes::INTERNAL_ERROR, "connector_fault", None);
        let mut b = serde_json::Map::new();
        b.insert("rpc".into(), serde_json::json!(resp));
        let _ = self.sealer.send(
            peer,
            None,
            "a2a.response",
            b,
            super::Cause::Answer(envelope_id),
        );
    }

    /// Set the row aside: it is finished by the caller and the daemon
    /// reports it with its kind and the device ([`Health::set_aside`]).
    /// Nothing is sent to the device but the answer to a request.
    fn poison(&self, n: i64, kind: &str, device: &str) {
        let now = self.now().unix_millis();
        // One record per (kind, device) for an unpairing or key change (a
        // repeat overwrites), so these are bounded by the paired devices and
        // the cap only ever drops other kinds; one per row for the rest.
        let key = if is_critical(kind) {
            format!("{POISONED_PREFIX}{kind}/{device}")
        } else {
            format!("{POISONED_PREFIX}{n}")
        };
        if let Err(e) = self
            .sealer
            .wire
            .set_meta(&key, &format!("{now} {kind} {device}"))
        {
            batonly_core::elog!("batonly-connector: recording poisoned row {n}: {e}");
        }
        self.cap_set_aside();
        batonly_core::elog!(
            "batonly-connector: inbox row {n} ({kind}) from {device} panicked; set aside after its tries{}",
            if is_critical(kind) {
                ": the unpairing or key change was NOT applied; finish an unpairing with `batonly pair remove <device>`"
            } else {
                ""
            }
        );
        self.publish_health();
    }

    /// Keep at most [`POISONED_CAP`] records: the oldest of the
    /// non-critical kinds go first, then the oldest.
    fn cap_set_aside(&self) {
        let Ok(mut rows) = self.sealer.wire.meta_prefixed(POISONED_PREFIX) else {
            return;
        };
        if rows.len() <= POISONED_CAP {
            return;
        }
        let ms = |v: &str| v.split(' ').next().and_then(|t| t.parse::<i64>().ok());
        rows.sort_by_key(|(_, v)| {
            (
                SetAside::parse(v).is_some_and(|a| is_critical(&a.kind)),
                ms(v).unwrap_or(0),
            )
        });
        for (k, v) in rows.iter().take(rows.len() - POISONED_CAP) {
            // The kind and the device (a validated ID, already logged
            // elsewhere), never more of the record.
            batonly_core::elog!(
                "batonly-connector: too many set-aside records; forgetting the oldest ({})",
                v.split(' ').skip(1).take(2).collect::<Vec<_>>().join(" ")
            );
            let _ = self.sealer.wire.delete_meta(k);
        }
    }

    fn restart_wait(&self, backoff: Duration) -> Duration {
        #[cfg(any(test, feature = "test-util"))]
        if self.faults.is_some() {
            return Duration::ZERO;
        }
        backoff
    }
}

/// Run the task `make()` under supervision. The returned handle ends when
/// the daemon stops and the task has returned.
pub(super) fn supervise<F, Fut>(shared: Arc<Shared>, name: &'static str, make: F) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut restarted = false;
        let mut backoff = RESTART_MIN;
        loop {
            let started = std::time::Instant::now();
            // Aborted if the supervisor itself is aborted (`kill`); never
            // aborted by the supervisor while the daemon lives.
            let mut task = super::AbortOnDrop(tokio::spawn(make()));
            if restarted {
                shared.task_up(name);
            }
            let ended = (&mut task.0).await;
            if shared.stopped() {
                return;
            }
            let how = match &ended {
                Ok(()) => "returned",
                Err(e) if e.is_panic() => "panicked",
                Err(_) => "was cancelled",
            };
            let (this, next) = next_backoff(backoff, started.elapsed());
            backoff = next;
            let wait = shared.restart_wait(this);
            batonly_core::elog!(
                "batonly-connector: the {name} task {how} while the daemon runs; restarting it in {}s",
                wait.as_secs()
            );
            if name == "relay" {
                // The dead loop's connection is gone: the orchestrator
                // must not count on the relay stream, nor `connected`.
                shared.connected.send_replace(false);
                super::relay::connection_ended(&shared);
            }
            shared.task_down(name);
            shared.sleep_or_stop(wait).await;
            #[cfg(any(test, feature = "test-util"))]
            if let Some(f) = &shared.faults {
                f.wait_for_restart_release(&shared).await;
            }
            if shared.stopped() {
                return;
            }
            restarted = true;
        }
    })
}

/// The wire-store meta key of the panic count of inbox row `n` (tests).
#[cfg(any(test, feature = "test-util"))]
#[doc(hidden)]
#[must_use]
pub fn tries_key(n: i64) -> String {
    format!("{TRIES_PREFIX}{n}")
}

/// Fault injection for tests (`test-util` feature; not built in release).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
pub struct Faults {
    dispatch: Mutex<Vec<(String, u32)>>,
    tasks: Mutex<Vec<(&'static str, u32)>>,
    hold: tokio::sync::watch::Sender<bool>,
    hold_retries: tokio::sync::watch::Sender<bool>,
    fail_counter: std::sync::atomic::AtomicBool,
    fail_issue_meta: std::sync::atomic::AtomicBool,
    skip_finish: Mutex<Option<BTreeSet<i64>>>,
    item_hold: tokio::sync::watch::Sender<Option<String>>,
    items_held: std::sync::atomic::AtomicUsize,
    command_gates: tokio::sync::watch::Sender<BTreeSet<String>>,
    /// Named points in the daemon's own code that wait while held
    /// ([`Faults::hold_point`]).
    points: tokio::sync::watch::Sender<BTreeSet<String>>,
    command_log: Mutex<Vec<String>>,
    ticker_gate: Gate,
    safety_gate: Gate,
    /// While set, the key change task does not start steps 3a and 3b by
    /// itself ([`Faults::hold_rotation_send`]).
    rotation_send_held: std::sync::atomic::AtomicBool,
    /// While set, the key change task does not run step 6a by itself.
    rotation_supersede_held: std::sync::atomic::AtomicBool,
    receive_panics: std::sync::atomic::AtomicU32,
}

/// A test gate at the top of a loop pass: while held, the loop waits.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
struct Gate {
    hold: tokio::sync::watch::Sender<bool>,
    parked: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "test-util"))]
impl Gate {
    fn new() -> Self {
        Self {
            hold: tokio::sync::watch::channel(false).0,
            parked: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    async fn park(&self, shared: &Shared) {
        struct Parked<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Parked<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if !*self.hold.borrow() {
            return;
        }
        self.parked.fetch_add(1, Ordering::SeqCst);
        let _parked = Parked(&self.parked);
        let mut rx = self.hold.subscribe();
        let mut stop = shared.stop.subscribe();
        tokio::select! {
            _ = rx.wait_for(|h| !*h) => {}
            () = super::until_set(&mut stop) => {}
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl Faults {
    /// A fresh set: no faults, restarts and retries without waiting.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            dispatch: Mutex::new(Vec::new()),
            tasks: Mutex::new(Vec::new()),
            hold: tokio::sync::watch::channel(false).0,
            hold_retries: tokio::sync::watch::channel(false).0,
            fail_counter: std::sync::atomic::AtomicBool::new(false),
            fail_issue_meta: std::sync::atomic::AtomicBool::new(false),
            skip_finish: Mutex::new(None),
            item_hold: tokio::sync::watch::channel(None).0,
            items_held: std::sync::atomic::AtomicUsize::new(0),
            command_gates: tokio::sync::watch::channel(BTreeSet::new()).0,
            points: tokio::sync::watch::channel(BTreeSet::new()).0,
            command_log: Mutex::new(Vec::new()),
            ticker_gate: Gate::new(),
            safety_gate: Gate::new(),
            rotation_send_held: std::sync::atomic::AtomicBool::new(false),
            rotation_supersede_held: std::sync::atomic::AtomicBool::new(false),
            receive_panics: std::sync::atomic::AtomicU32::new(0),
        })
    }

    /// The next `times` handlers of inbox rows of this payload `kind` panic.
    pub fn panic_dispatch(&self, kind: &str, times: u32) {
        self.dispatch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((kind.to_owned(), times));
    }

    /// The next `times` receives panic after they took A's key and stream
    /// secret into memory and before they stored the envelope (#866).
    pub fn panic_receive(&self, times: u32) {
        self.receive_panics.store(times, Ordering::SeqCst);
    }

    /// Whether this receive is to panic now (counts one down).
    pub(super) fn take_receive_panic(&self) -> bool {
        self.receive_panics
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }

    /// The next `times` runs of the loop `name` (`inbox`, `ticker`,
    /// `safety`, `commands`, `relay`, `mode2_events`) panic at the top of an
    /// iteration. `inbox_lanes`: the inbox's lane executor loses its
    /// dispatcher and fast worker (the inbox task notices and ends, and is
    /// restarted). `command_workers`: the command executor's workers are
    /// aborted (the command loop notices, ends and is restarted).
    pub fn panic_task(&self, name: &'static str, times: u32) {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((name, times));
    }

    /// While held, the ticker waits at the top of its pass (before the
    /// runtime-calling `orch.tick()`), as a pass that hangs or keeps
    /// panicking does: nothing after it in the ticker runs. The safety task
    /// must carry on regardless.
    pub fn hold_ticker(&self, hold: bool) {
        self.ticker_gate.hold.send_replace(hold);
    }

    /// Whether the ticker is waiting at the gate of [`Self::hold_ticker`]
    /// now (so a test knows the hold took effect).
    #[must_use]
    pub fn ticker_parked(&self) -> bool {
        self.ticker_gate.parked.load(Ordering::SeqCst) > 0
    }

    /// While held, the safety task waits at the top of each pass, as a
    /// start that is slow to reach its first pass does. A test that waits
    /// for "the first passes" must wait for this task too.
    pub fn hold_safety(&self, hold: bool) {
        self.safety_gate.hold.send_replace(hold);
    }

    /// Whether the safety task is waiting at the gate of
    /// [`Self::hold_safety`] now.
    #[must_use]
    pub fn safety_parked(&self) -> bool {
        self.safety_gate.parked.load(Ordering::SeqCst) > 0
    }

    /// While held, the key change task does not stop serving and send the
    /// notices (steps 3a and 3b) by itself when every peer is allowlisted:
    /// a test drives them by hand (`rotation_send`,
    /// `rotation_queue_for_test`).
    pub fn hold_rotation_send(&self, hold: bool) {
        self.rotation_send_held.store(hold, Ordering::SeqCst);
    }

    /// While held, the key change does not run step 6a (supersede) by
    /// itself: a test sets `supersede_done` by hand
    /// (`rotation_supersede_done_for_test`) or lets it run.
    pub fn hold_rotation_supersede(&self, hold: bool) {
        self.rotation_supersede_held.store(hold, Ordering::SeqCst);
    }

    /// While held, a task that ended is not restarted (the daemon stays
    /// not ready until released), so a test can look at the down state.
    pub fn hold_restarts(&self, hold: bool) {
        self.hold.send_replace(hold);
    }

    /// While held, a row whose handler panicked waits (until released or
    /// the daemon stops) before its next try.
    pub fn hold_retries(&self, hold: bool) {
        self.hold_retries.send_replace(hold);
    }

    /// While set, the durable attempt count cannot be written (the count
    /// then lives in memory for this call).
    pub fn fail_counter(&self, fail: bool) {
        self.fail_counter.store(fail, Ordering::SeqCst);
    }

    /// Open the gate `name`: the `test.hold` commands that name it (and the
    /// ones that come later) run on. Gates are closed until opened. Needs
    /// `DaemonOptions::test_commands`.
    pub fn open_command_gate(&self, name: &str) {
        self.command_gates.send_modify(|g| {
            g.insert(name.to_owned());
        });
    }

    /// Hold the named point of the daemon's own code: the code that reaches
    /// it waits there (logged as `start:<name>`) until [`Self::release_point`].
    /// Points: `revoke_committed` (a revoke's commit is made and its job not
    /// started), `revoke_result` (a revoke's job ended and its result is not
    /// yet written), `sweep_copies` (the copies' sweep),
    /// `revoke_after_owed_look` and `revoke_before_commit` (a revoke between
    /// its first look at a key change's journal and its commit, and between
    /// its read of the grant and the commit), and the key change's own
    /// points (`rotation_*`, `issue_before_store`); B's own `pair.remove`:
    /// `pair_remove_push` (just before each push of it) and
    /// `pair_remove_row_done` (the relay took it and its row is marked
    /// done); an erase's `erase_told_read` (its look at one `pair.remove`,
    /// between its read of the outbox and its read of the notes) and
    /// `erase_told` (it has counted the devices told). Needs
    /// `DaemonOptions::test_commands`.
    pub fn hold_point(&self, name: &str) {
        self.points.send_modify(|p| {
            p.insert(name.to_owned());
        });
    }

    /// Let the code waiting at the point `name` go on, and any later one.
    pub fn release_point(&self, name: &str) {
        self.points.send_modify(|p| {
            p.remove(name);
        });
    }

    pub(super) async fn pass_point(&self, name: &str) {
        if !self.points.borrow().contains(name) {
            return;
        }
        let log = |what: &str| {
            self.command_log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{what}:{name}"));
        };
        log("start");
        let mut rx = self.points.subscribe();
        let _ = rx.wait_for(|p| !p.contains(name)).await;
        log("end");
    }

    /// The `test.hold` commands' progress, in the order it happened:
    /// `start:<gate>` when one starts waiting, `end:<gate>` when it leaves
    /// its gate.
    #[must_use]
    pub fn command_log(&self) -> Vec<String> {
        self.command_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) async fn pass_command_gate(&self, name: &str) {
        let log = |what: &str| {
            self.command_log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{what}:{name}"));
        };
        log("start");
        let mut rx = self.command_gates.subscribe();
        let _ = rx.wait_for(|g| g.contains(name)).await;
        log("end");
    }

    /// While set, every slow-lane inbox item of this device (a peer's ID as
    /// text) waits, after its row is read and before it is acted on, until
    /// this is cleared (`None`). A stop does not release it: the item is
    /// held the way a long start is, and is not aborted. For tests of what
    /// happens while a device's slow lane is busy.
    pub fn hold_slow_items_of(&self, peer: Option<&str>) {
        self.item_hold.send_replace(peer.map(str::to_owned));
    }

    /// How many items are held by [`Self::hold_slow_items_of`] now.
    #[must_use]
    pub fn slow_items_held(&self) -> usize {
        self.items_held.load(Ordering::SeqCst)
    }

    pub(super) async fn hold_item(&self, peer: &str, slow: bool) {
        struct Held<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if !slow || self.item_hold.borrow().as_deref() != Some(peer) {
            return;
        }
        self.items_held.fetch_add(1, Ordering::SeqCst);
        let _held = Held(&self.items_held);
        let mut rx = self.item_hold.subscribe();
        let _ = rx.wait_for(|h| h.as_deref() != Some(peer)).await;
    }

    /// While on, the first finish of every inbox row does nothing (and
    /// says it worked): a crash between a row's handler and its finish, so
    /// the row is read again and every handler runs a second time.
    pub fn skip_first_finishes(&self, on: bool) {
        *self
            .skip_finish
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = on.then(BTreeSet::new);
    }

    pub(super) fn finish_skipped(&self, n: i64) -> bool {
        self.skip_finish
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .is_some_and(|seen| seen.insert(n))
    }

    /// Once set, the next grant issue's read of the grant pointer fails
    /// (and the flag clears).
    pub fn fail_issue_meta_once(&self) {
        self.fail_issue_meta.store(true, Ordering::SeqCst);
    }

    pub(super) fn take_issue_meta_failure(&self) -> bool {
        self.fail_issue_meta.swap(false, Ordering::SeqCst)
    }

    fn counter_fails(&self) -> bool {
        self.fail_counter.load(Ordering::SeqCst)
    }

    pub(super) fn dispatch_hit(&self, kind: &str) -> bool {
        take(
            self.dispatch
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter_mut()
                .find(|(k, n)| k == kind && *n > 0)
                .map(|(_, n)| n),
        )
    }

    pub(super) fn task_hit(&self, name: &str) -> bool {
        take(
            self.tasks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter_mut()
                .find(|(k, n)| *k == name && *n > 0)
                .map(|(_, n)| n),
        )
    }

    pub(super) async fn wait_for_retry_release(&self, shared: &Shared) {
        let mut rx = self.hold_retries.subscribe();
        let mut stop = shared.stop.subscribe();
        tokio::select! {
            _ = rx.wait_for(|h| !*h) => {}
            () = super::until_set(&mut stop) => {}
        }
    }

    async fn wait_for_restart_release(&self, shared: &Shared) {
        let mut rx = self.hold.subscribe();
        let mut stop = shared.stop.subscribe();
        tokio::select! {
            _ = rx.wait_for(|h| !*h) => {}
            () = super::until_set(&mut stop) => {}
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
fn take(n: Option<&mut u32>) -> bool {
    n.is_some_and(|n| {
        *n -= 1;
        true
    })
}

impl Shared {
    /// Test fault: panic at the top of an iteration of the loop `name`.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn fault_task(&self, name: &str) {
        assert!(
            !self.faults.as_ref().is_some_and(|f| f.task_hit(name)),
            "injected: the {name} loop panics"
        );
    }

    /// Whether a test holds steps 3a and 3b back from the key change task
    /// ([`Faults::hold_rotation_send`]); always `false` in a release build.
    pub(super) fn rotation_send_held(&self) -> bool {
        #[cfg(any(test, feature = "test-util"))]
        if let Some(f) = &self.faults {
            return f.rotation_send_held.load(Ordering::SeqCst);
        }
        false
    }

    /// Whether a test holds step 6a back ([`Faults::hold_rotation_supersede`]);
    /// always `false` in a release build.
    pub(super) fn rotation_supersede_held(&self) -> bool {
        #[cfg(any(test, feature = "test-util"))]
        if let Some(f) = &self.faults {
            return f.rotation_supersede_held.load(Ordering::SeqCst);
        }
        false
    }

    /// Test fault: wait while the ticker is held ([`Faults::hold_ticker`]).
    #[cfg(any(test, feature = "test-util"))]
    pub(super) async fn fault_ticker_gate(&self) {
        if let Some(f) = &self.faults {
            f.ticker_gate.park(self).await;
        }
    }

    /// Test fault: wait while the safety task is held
    /// ([`Faults::hold_safety`]).
    #[cfg(any(test, feature = "test-util"))]
    pub(super) async fn fault_safety_gate(&self) {
        if let Some(f) = &self.faults {
            f.safety_gate.park(self).await;
        }
    }

    /// Test fault: panic in the handler of an inbox row of this kind.
    #[cfg(any(test, feature = "test-util"))]
    pub(super) fn fault_dispatch(&self, kind: &str) {
        assert!(
            !self.faults.as_ref().is_some_and(|f| f.dispatch_hit(kind)),
            "injected: the handler of a {kind} row panics"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A delivery set aside after repeated receive panics is a durable
    /// record that `health` (what `doctor` reads) lists, survives a reopen
    /// of the store, is bounded and is described by its envelope ID.
    #[test]
    fn a_delivery_set_aside_is_listed_by_health_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let cdir = connector_dir(dir.path());
        std::fs::create_dir_all(&cdir).unwrap();
        let path = cdir.join("wire.sqlite");
        let id = "01890000-0000-7000-8000-000000000001";
        {
            let wire = super::super::wire::WireStore::open(&path).unwrap();
            record_delivery_set_aside(&wire, id, 1_000).unwrap();
        }
        // A restart: the store is opened again; the reader sees the record.
        let _again = super::super::wire::WireStore::open(&path).unwrap();
        let h = health(dir.path()).unwrap();
        assert_eq!(h.poisoned, 1);
        assert_eq!(
            h.set_aside[0].describe(),
            format!("a delivery (envelope {id})")
        );
        assert!(h.line().unwrap().contains(id));
        // Bounded: the 20 newest stay.
        let wire = super::super::wire::WireStore::open(&path).unwrap();
        for n in 2..=30_i64 {
            let id = format!("01890000-0000-7000-8000-{n:012}");
            record_delivery_set_aside(&wire, &id, n * 1000).unwrap();
        }
        assert_eq!(health(dir.path()).unwrap().poisoned, 20);
        // Not an ID: written as `unknown`, nothing from it is kept.
        record_delivery_set_aside(&wire, "evil id\nx", 99_000).unwrap();
        assert!(
            health(dir.path())
                .unwrap()
                .set_aside
                .iter()
                .any(|a| a.device == "unknown")
        );
    }

    #[test]
    fn a_panicking_safety_step_is_not_clean_and_is_named() {
        let h = Health::from_parts(
            Some(r#"{"step_panics":3,"panicked_steps":["safety.pins"]}"#),
            vec![],
        );
        assert!(!h.is_clean());
        let line = h.line().unwrap();
        assert!(
            line.contains("3 panic(s) in safety step(s) (safety.pins)"),
            "{line}"
        );
        assert!(Health::from_parts(Some("{}"), vec![]).is_clean());
    }

    #[test]
    fn a_clean_report_says_nothing_and_a_dirty_one_names_what_is_wrong() {
        assert_eq!(Health::default().line(), None);
        let aside = SetAside::parse("1 pair.remove DEV1").unwrap();
        let h = Health::from_parts(Some(r#"{"restarts":2,"down":["ticker"]}"#), vec![aside]);
        let line = h.line().unwrap();
        assert!(line.contains("pair.remove from DEV1"), "{line}");
        assert!(line.contains("down now: ticker"), "{line}");
        assert!(line.contains("2 task restart"), "{line}");
        assert!(line.contains("1 inbox row"), "{line}");
        // Unreadable stored text is a clean report, not an error.
        assert!(Health::from_parts(Some("{"), Vec::new()).is_clean());
    }

    #[test]
    fn the_restart_wait_doubles_to_the_cap_and_starts_over_after_a_long_run() {
        let short = Duration::from_secs(1);
        let mut cur = RESTART_MIN;
        let mut waits = Vec::new();
        for _ in 0..9 {
            let (this, next) = next_backoff(cur, short);
            waits.push(this.as_secs());
            cur = next;
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        // A run of ten minutes starts it over.
        let (this, next) = next_backoff(cur, HEALTHY_AFTER);
        assert_eq!((this, next), (RESTART_MIN, 2 * RESTART_MIN));
        // Just under does not.
        let (this, _) = next_backoff(cur, Duration::from_secs(599));
        assert_eq!(this, RESTART_MAX);
    }

    #[test]
    fn only_unpairings_and_key_changes_are_critical() {
        assert!(is_critical("pair.remove") && is_critical("identity.update"));
        assert!(!is_critical("peer.ping") && !is_critical("a2a.request"));
    }
}
