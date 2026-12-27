//! The connector's status for `status.get` and its change events (#387
//! PR F2; ui-contract.md § 5.4, § 5.5).
//!
//! The [`StatusBoard`] keeps what only the running connector knows, in
//! memory: where the relay connection is (set by the relay loop), the last
//! runtime readiness the orchestrator saw, and the warnings. The ticker
//! hands it, once a tick, what it reads from the connector's own memory
//! and stores (health and command counts, the pairing lock, the pairs, the
//! agents with their holders and copies, `restart_needed`); the board
//! compares each with what it saw last and emits an event only when a
//! value changed. The first look primes it without an event: `status.get`
//! is what gives a reader the starting values.
//!
//! From #387 PR G1 the board also keeps the grants as it last saw them and
//! emits `grant.changed` ([`StatusBoard::look_grants`]): a look runs after
//! each grant write the task store commits, and at each tick (an expiry is
//! no write).
//!
//! [`read`] builds `status.get`'s members for the control socket, off the
//! async threads, from the board, the connector's memory and read-only
//! stores: nothing here writes a store.
//!
//! **Only codes, numbers, times and B's own IDs.** A runtime's reason
//! ([`Readiness::Unavailable`]'s text) is mapped to a code and dropped; a
//! relay failure is a code ([`relay_cause`]), never the relay's text.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use batonly_core::types::Timestamp;
use batonly_relay_client::client::ClientError;
use serde_json::{Map, Value, json};

use super::events::EventLog;
use crate::clock::Clock;
use crate::runtime::Readiness;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------- relay ----------

/// Where the relay connection is (`relay.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayState {
    /// Signed in.
    Connected,
    /// A connection attempt is under way.
    Connecting,
    /// Waiting before the next attempt (`retry_at`, when it is known).
    Retrying,
    /// A pairing on this device holds the pairing lock: the connector
    /// stays off the relay meanwhile (Q7).
    OffForPairing,
    /// No relay is set: nothing is paired yet.
    NoRelay,
}

impl RelayState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Connecting => "connecting",
            Self::Retrying => "retrying",
            Self::OffForPairing => "off_for_pairing",
            Self::NoRelay => "no_relay",
        }
    }
}

/// `relay.cause`: the connect timed out.
pub(crate) const CAUSE_NO_ANSWER: &str = "no_answer";
/// `relay.cause`: the network failed (no route, refused, TLS, closed).
pub(crate) const CAUSE_NETWORK: &str = "network";
/// `relay.cause`: the relay URL is not `wss://` and not this computer, so
/// the connector does not dial it (the same at every look).
pub(crate) const CAUSE_NOT_TLS: &str = "relay_not_tls";
/// `relay.cause`: this device's key change closed the old ID's session
/// for good, so it may not sign in as that ID.
pub(crate) const CAUSE_SIGN_IN_BARRED: &str = "sign_in_barred";

/// The `relay.cause` code of a failed connect: the relay's own code
/// (`relay.auth_failed`, …), or one of the connector's own. Never the
/// relay's text.
pub(crate) fn relay_cause(e: &ClientError) -> &'static str {
    match e {
        ClientError::Relay { code, .. } => code.as_str(),
        ClientError::Timeout(_) => CAUSE_NO_ANSWER,
        ClientError::Cleartext(_) => CAUSE_NOT_TLS,
        // A socket, close or protocol failure, and any kind added later.
        _ => CAUSE_NETWORK,
    }
}

/// The relay members of `status.get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayStatus {
    pub(crate) state: RelayState,
    /// When this state began.
    pub(crate) since: Timestamp,
    /// When the next attempt is due (`retrying` only).
    pub(crate) retry_at: Option<Timestamp>,
    pub(crate) cause: Option<&'static str>,
}

impl RelayStatus {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("state".into(), json!(self.state.as_str()));
        m.insert("since".into(), json!(self.since));
        if let Some(t) = self.retry_at {
            m.insert("retry_at".into(), json!(t));
        }
        if let Some(c) = self.cause {
            m.insert("cause".into(), json!(c));
        }
        Value::Object(m)
    }
}

// ---------- runtime ----------

/// `runtimes[].code` for a runtime that is not running or not reachable.
pub(crate) const RUNTIME_UNAVAILABLE: &str = "runtime_unavailable";
/// `runtimes[].code` for a runtime the lockdown refused (its reason starts
/// [`crate::runtime::LOCKDOWN_PREFIX`]): that does not fix itself.
pub(crate) const RUNTIME_REFUSED: &str = "runtime_refused";
/// `runtimes[].code` for OpenClaw's gateway that does not answer (C87, #1772): down, still starting or hung. It
/// fixes itself when the gateway answers; `runtimes[].copies` says whether the friends' copies are on.
pub(crate) const RUNTIME_GATEWAY_NOT_ANSWERING: &str = "openclaw_gateway_not_answering";

/// The runtime's readiness as `status.get` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeStatus {
    /// `ready`, `warming_up` or `unavailable`.
    pub(crate) readiness: &'static str,
    /// Ready: the runtime's start; otherwise when the connector first saw
    /// this readiness.
    pub(crate) since: Timestamp,
    /// For `unavailable`: [`RUNTIME_UNAVAILABLE`] or [`RUNTIME_REFUSED`].
    pub(crate) code: Option<&'static str>,
    /// For [`RUNTIME_REFUSED`]: which refusal
    /// ([`crate::runtime::refusal_cause`], C61): what the window's paused
    /// words say.
    pub(crate) cause: Option<&'static str>,
}

/// `r` as codes, its text dropped; `since` is `now` unless it is ready.
pub(crate) fn runtime_status(r: &Readiness, now: Timestamp) -> RuntimeStatus {
    match r {
        Readiness::Ready { since } => RuntimeStatus {
            readiness: "ready",
            since: *since,
            code: None,
            cause: None,
        },
        Readiness::WarmingUp => RuntimeStatus {
            readiness: "warming_up",
            since: now,
            code: None,
            cause: None,
        },
        Readiness::Unavailable(why) => RuntimeStatus {
            readiness: "unavailable",
            since: now,
            code: Some(if why.starts_with(crate::runtime::LOCKDOWN_PREFIX) {
                RUNTIME_REFUSED
            } else if crate::runtime::gateway_not_answering(why) {
                RUNTIME_GATEWAY_NOT_ANSWERING
            } else {
                RUNTIME_UNAVAILABLE
            }),
            cause: crate::runtime::refusal_cause(why),
        },
    }
}

/// The connector's own status codes (errors.md § Connector status codes):
/// the relay causes that are not a relay code, and the runtime codes.
#[cfg(test)]
pub(crate) const CODES: &[&str] = &[
    CAUSE_NO_ANSWER,
    CAUSE_NETWORK,
    CAUSE_NOT_TLS,
    CAUSE_SIGN_IN_BARRED,
    RUNTIME_UNAVAILABLE,
    RUNTIME_REFUSED,
    RUNTIME_GATEWAY_NOT_ANSWERING,
    // `runtimes[].cause` of a refusal (C61, `runtime::refusal_cause`).
    crate::runtime::CAUSE_SETTING_ON,
    crate::runtime::CAUSE_RELEASE_UNREVIEWED,
    crate::runtime::CAUSE_ENTRY_CHANGED,
    crate::runtime::CAUSE_CONFIG_CHANGED,
];

// ---------- counts ----------

/// `status.get`'s `health`: counts only (no task, step or sender names).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HealthCounts {
    pub(crate) restarts: u64,
    /// Daemon tasks down now.
    pub(crate) down: u64,
    pub(crate) step_panics: u64,
    /// Inbox rows set aside.
    pub(crate) poisoned: u64,
}

impl HealthCounts {
    fn to_json(self) -> Value {
        json!({"restarts": self.restarts, "down": self.down,
            "step_panics": self.step_panics, "poisoned": self.poisoned})
    }
}

/// `status.get`'s `commands`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Commands {
    pub(crate) urgent: u64,
    pub(crate) slow: u64,
    pub(crate) oldest_wait_ms: u64,
}

impl Commands {
    fn to_json(self) -> Value {
        json!({"urgent": self.urgent, "slow": self.slow, "oldest_wait_ms": self.oldest_wait_ms})
    }

    /// What counts as a change: the waiting and running numbers, not the
    /// wait, which grows every millisecond a command waits.
    fn key(self) -> (u64, u64) {
        (self.urgent, self.slow)
    }
}

/// What the daemon's memory says now (no store read): the command counts
/// and the health counts but `poisoned`, which is read from the store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Live {
    pub(crate) commands: Commands,
    pub(crate) health: HealthCounts,
}

// ---------- agents ----------

/// One of B's configured agents, as it is set at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentInfo {
    pub(crate) id: String,
    /// The mode numbers it is offered in.
    pub(crate) modes: Vec<u64>,
    /// `isolation = "per_requester"` (a copy per requester).
    pub(crate) per_requester: bool,
}

/// What is set at start and does not change while the connector runs
/// (config is read at start: Q5).
#[derive(Debug, Clone, Default)]
pub(crate) struct Fixed {
    pub(crate) runtime_kind: String,
    pub(crate) agents: Vec<AgentInfo>,
    pub(crate) multiple_requesters: bool,
}

/// `agents[]`, in configured order, each with its value: `holders[]` for a
/// shared agent (each live grant on it), `instances` for a per-requester
/// one (`states` are the unpurged copies' agent and state), `crowded`.
pub(crate) fn agents_json(
    fixed: &Fixed,
    grants: &crate::sharing::Grants,
    states: &[(String, &'static str)],
    now: Timestamp,
) -> Vec<(String, Value)> {
    let per: BTreeSet<&str> = fixed
        .agents
        .iter()
        .filter(|a| a.per_requester)
        .map(|a| a.id.as_str())
        .collect();
    let crowded: BTreeSet<String> = grants
        .crowded_except(&|a| per.contains(a))
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    fixed
        .agents
        .iter()
        .map(|a| {
            let mut m = Map::new();
            m.insert("agent_id".into(), json!(a.id));
            m.insert("runtime".into(), json!(fixed.runtime_kind));
            m.insert("modes".into(), json!(a.modes));
            if a.per_requester {
                m.insert("isolation".into(), json!("per_requester"));
                let mut by_state: BTreeMap<&str, u64> = BTreeMap::new();
                for (_, s) in states.iter().filter(|(id, _)| *id == a.id) {
                    *by_state.entry(s).or_default() += 1;
                }
                let count: u64 = by_state.values().sum();
                m.insert(
                    "instances".into(),
                    json!({"count": count, "by_state": by_state}),
                );
            } else {
                m.insert("isolation".into(), json!("shared"));
                let holders: Vec<Value> = grants
                    .live_on(&a.id)
                    .map(|g| {
                        json!({
                            "peer": g.requester.as_str(),
                            "grant_id": g.grant_id.to_string(),
                            "holder_state": holder_state(grants, g, now),
                            "retried_by_connector": grants.retried_by_connector(&g.grant_id),
                        })
                    })
                    .collect();
                m.insert("holders".into(), Value::Array(holders));
            }
            m.insert("crowded".into(), json!(crowded.contains(&a.id)));
            (a.id.clone(), Value::Object(m))
        })
        .collect()
}

// ---------- grants ----------

/// `holder_state`'s values (#387 PR G1): `active`, `active_expired` (active
/// past its expiry, still holding its agents), `revoking` (its revocation
/// started and has not finished) and `released` (revoked and finished: it
/// holds nothing).
#[cfg(test)]
pub(crate) const HOLDER_STATES: &[&str] = &["active", "active_expired", "revoking", "released"];

/// How grant `g` holds its agents at `now` (`status.get`'s
/// `holders[].holder_state`, `grants.list`, `grant.changed`).
pub(crate) fn holder_state(
    grants: &crate::sharing::Grants,
    g: &batonly_core::grant::Grant,
    now: Timestamp,
) -> &'static str {
    if grants.is_revoking(&g.grant_id) {
        "revoking"
    } else if !grants.is_live(g) {
        "released"
    } else if g.is_expired_at(now) {
        "active_expired"
    } else {
        "active"
    }
}

/// A grant's `status` as the wire names it.
pub(crate) fn grant_status(g: &batonly_core::grant::Grant) -> &'static str {
    match g.status {
        batonly_core::grant::GrantStatus::Active => "active",
        batonly_core::grant::GrantStatus::Revoked => "revoked",
    }
}

/// What the board compares for one grant (`grant.changed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantSeen {
    /// The requester's device ID.
    pub(crate) peer: String,
    pub(crate) revision: u64,
    pub(crate) status: &'static str,
    pub(crate) holder_state: &'static str,
}

/// Every stored grant as the board compares it, by grant ID.
pub(crate) fn grants_seen(
    grants: &crate::sharing::Grants,
    now: Timestamp,
) -> BTreeMap<String, GrantSeen> {
    grants
        .all()
        .iter()
        .map(|g| {
            (
                g.grant_id.to_string(),
                GrantSeen {
                    peer: g.requester.to_string(),
                    revision: g.revision,
                    status: grant_status(g),
                    holder_state: holder_state(grants, g, now),
                },
            )
        })
        .collect()
}

/// Reads the grants for a look ([`StatusBoard::look_grants`]); `None`: the
/// stores could not be read, nothing is compared.
pub(crate) type GrantsReader = Arc<dyn Fn() -> Option<BTreeMap<String, GrantSeen>> + Send + Sync>;

// ---------- pairs ----------

/// `peer.changed`'s `change` values.
#[cfg(test)]
pub(crate) const PEER_CHANGES: &[&str] = &[
    "paired",
    "unpaired",
    "key_rotated",
    "key_invalid",
    "key_valid",
    "confirmed",
    "unverified",
    // C49: sent by `peer.name` and by a pause, not by the ticker.
    "named",
    "paused",
];

/// What the board compares for one pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerSeen {
    /// The pinned encryption key (public).
    pub(crate) enc_key: String,
    pub(crate) key_invalid: bool,
    pub(crate) unverified: bool,
}

/// The changes from `before` to `now`, as `peer.changed` codes.
fn peer_changes(before: Option<&PeerSeen>, now: Option<&PeerSeen>) -> Vec<&'static str> {
    match (before, now) {
        (None, Some(_)) => vec!["paired"],
        (Some(_), None) => vec!["unpaired"],
        (Some(b), Some(n)) => {
            let mut out = Vec::new();
            if b.enc_key != n.enc_key {
                out.push("key_rotated");
            }
            if b.key_invalid != n.key_invalid {
                out.push(if n.key_invalid {
                    "key_invalid"
                } else {
                    "key_valid"
                });
            }
            if b.unverified != n.unverified {
                out.push(if n.unverified {
                    "unverified"
                } else {
                    "confirmed"
                });
            }
            out
        }
        (None, None) => Vec::new(),
    }
}

// ---------- the program file ----------

/// The program file the connector was started from, to tell when it was
/// replaced since (`restart_needed`, ui-contract.md § 5.9 item 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExeId {
    path: PathBuf,
    /// Device and inode (Unix; zero elsewhere).
    node: (u64, u64),
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl ExeId {
    fn of(path: &Path) -> Option<Self> {
        let m = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        let node = {
            use std::os::unix::fs::MetadataExt as _;
            (m.dev(), m.ino())
        };
        #[cfg(not(unix))]
        let node = (0, 0);
        Some(Self {
            path: path.to_path_buf(),
            node,
            len: m.len(),
            modified: m.modified().ok(),
        })
    }

    pub(crate) fn current() -> Option<Self> {
        Self::of(&std::env::current_exe().ok()?)
    }

    fn replaced(&self) -> bool {
        Self::of(&self.path).as_ref() != Some(self)
    }
}

// ---------- the board ----------

/// What the ticker reads once a tick ([`Shared::observe_status`]); a
/// member left `None` could not be read this tick and is not compared.
#[derive(Debug, Clone, Default)]
pub(crate) struct Observed {
    pub(crate) health: Option<HealthCounts>,
    pub(crate) commands: Option<Commands>,
    pub(crate) pairing: Option<bool>,
    pub(crate) peers: Option<BTreeMap<String, PeerSeen>>,
    pub(crate) agents: Option<Vec<(String, Value)>>,
    pub(crate) warnings: Option<Vec<Value>>,
}

struct State {
    relay: RelayStatus,
    runtime: Option<RuntimeStatus>,
    warnings: Vec<Value>,
    // What the ticker saw last; `None` until its first look.
    health: Option<HealthCounts>,
    commands: Option<Commands>,
    restart_needed: Option<bool>,
    pairing: Option<bool>,
    peers: Option<BTreeMap<String, PeerSeen>>,
    agents: Option<BTreeMap<String, Value>>,
    warnings_seen: bool,
}

/// The status board ([module docs](self)).
pub(crate) struct StatusBoard {
    events: Arc<EventLog>,
    clock: Arc<dyn Clock>,
    fixed: Fixed,
    exe: Option<ExeId>,
    /// The daemon's memory-only counts, set once the daemon exists.
    live: OnceLock<Arc<dyn Fn() -> Live + Send + Sync>>,
    state: Mutex<State>,
    /// Reads the grants for a look (#387 PR G1), set once the daemon exists.
    grants_reader: OnceLock<GrantsReader>,
    /// The grants as the last look saw them (`None` until the first).
    /// Held across a whole look (read, compare, emit), so looks run one at
    /// a time and each compares a read taken after the one before it: an
    /// older read never follows a newer one.
    grants: Mutex<Option<BTreeMap<String, GrantSeen>>>,
    /// A look asked for after a grant write and not started yet: more
    /// writes meanwhile ask for no other one (that look reads them).
    grants_look_pending: AtomicBool,
}

impl StatusBoard {
    pub(crate) fn new(
        events: Arc<EventLog>,
        clock: Arc<dyn Clock>,
        fixed: Fixed,
        exe: Option<ExeId>,
    ) -> Self {
        let now = clock.now();
        Self {
            events,
            clock,
            fixed,
            exe,
            live: OnceLock::new(),
            state: Mutex::new(State {
                relay: RelayStatus {
                    state: RelayState::Connecting,
                    since: now,
                    retry_at: None,
                    cause: None,
                },
                runtime: None,
                warnings: Vec::new(),
                health: None,
                commands: None,
                restart_needed: None,
                pairing: None,
                peers: None,
                agents: None,
                warnings_seen: false,
            }),
            grants_reader: OnceLock::new(),
            grants: Mutex::new(None),
            grants_look_pending: AtomicBool::new(false),
        }
    }

    /// Where a look reads the grants from (once), and the first look, which
    /// primes the board without an event: call it before any command runs.
    pub(crate) fn set_grants_reader(&self, read: GrantsReader) {
        let _ = self.grants_reader.set(read);
        self.look_grants();
    }

    /// Read the grants and emit a `grant.changed` for each one whose
    /// revision, status or holder state changed since the last look (the
    /// first look primes without an event). A grant no longer stored (set
    /// aside: it does not parse) sends none. Called by the ticker (an
    /// expiry is no write: the ticker's look sees it) and, through
    /// [`Self::grants_written`], after each grant write the task store
    /// commits.
    pub(crate) fn look_grants(&self) {
        let Some(read) = self.grants_reader.get() else {
            return;
        };
        let mut last = lock(&self.grants);
        // Cleared before the read: a write after this asks for a new look.
        self.grants_look_pending
            .store(false, AtomicOrdering::SeqCst);
        let Some(now) = read() else {
            return;
        };
        if let Some(before) = last.as_ref() {
            for (id, g) in &now {
                if before.get(id) != Some(g) {
                    self.events.grant_changed(&g.peer, id, g);
                }
            }
        }
        *last = Some(now);
    }

    /// The task store committed a grant write: look at the grants off the
    /// async threads, soon (one look for writes close together). Without a
    /// tokio runtime here, the ticker's next look sees it.
    pub(crate) fn grants_written(self: &Arc<Self>) {
        if self.grants_reader.get().is_none()
            || self.grants_look_pending.swap(true, AtomicOrdering::SeqCst)
        {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.grants_look_pending
                .store(false, AtomicOrdering::SeqCst);
            return;
        };
        let me = Arc::clone(self);
        drop(rt.spawn_blocking(move || me.look_grants()));
    }

    pub(crate) fn fixed(&self) -> &Fixed {
        &self.fixed
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Where the memory-only counts come from (once).
    pub(crate) fn set_live(&self, f: Arc<dyn Fn() -> Live + Send + Sync>) {
        let _ = self.live.set(f);
    }

    fn live(&self) -> Live {
        self.live.get().map(|f| f()).unwrap_or_default()
    }

    /// The program file was replaced since start: restart to finish the
    /// update.
    pub(crate) fn restart_needed(&self) -> bool {
        self.exe.as_ref().is_some_and(ExeId::replaced)
    }

    /// The relay loop's state now; `health.changed {relay}` when it
    /// changed. `since` stays while the state does.
    pub(crate) fn set_relay(
        &self,
        state: RelayState,
        wait: Option<Duration>,
        cause: Option<&'static str>,
    ) {
        let now = self.now();
        let retry_at = wait.map(|w| {
            Timestamp::from_unix_millis(
                now.unix_millis()
                    .saturating_add(i64::try_from(w.as_millis()).unwrap_or(i64::MAX)),
            )
        });
        let mut st = lock(&self.state);
        let r = &st.relay;
        if r.state == state && r.cause == cause && r.retry_at == retry_at {
            return;
        }
        let since = if r.state == state { r.since } else { now };
        st.relay = RelayStatus {
            state,
            since,
            retry_at,
            cause,
        };
        let mut data = Map::new();
        data.insert("relay".into(), st.relay.to_json());
        self.events.health_changed(data);
    }

    /// When the last readiness seen says OpenClaw's gateway does not answer ([`RUNTIME_GATEWAY_NOT_ANSWERING`]), since
    /// when, and whether the friends' copies are on: what the daemon's looks at it wait on (C87).
    pub(crate) fn gateway_down(&self) -> Option<(Timestamp, bool)> {
        lock(&self.state)
            .runtime
            .as_ref()
            .filter(|r| r.code == Some(RUNTIME_GATEWAY_NOT_ANSWERING))
            .map(|r| (r.since, self.fixed.agents.iter().any(|a| a.per_requester)))
    }

    /// A readiness the orchestrator saw (at start and at each task start);
    /// `health.changed {runtimes}` when it changed.
    pub(crate) fn saw_readiness(&self, r: &Readiness) {
        let mut seen = runtime_status(r, self.now());
        let mut st = lock(&self.state);
        if let Some(before) = &st.runtime
            && before.readiness == seen.readiness
            && before.code == seen.code
            && before.cause == seen.cause
        {
            // Not ready since then: `since` stays. Ready: a new `since` is
            // a runtime restart, a change.
            if seen.readiness != "ready" {
                seen.since = before.since;
            }
            if *before == seen {
                return;
            }
        }
        st.runtime = Some(seen);
        let mut data = Map::new();
        data.insert("runtimes".into(), self.runtimes_json(&st));
        self.events.health_changed(data);
    }

    fn runtimes_json(&self, st: &State) -> Value {
        let mut m = Map::new();
        m.insert("kind".into(), json!(self.fixed.runtime_kind));
        if let Some(r) = &st.runtime {
            m.insert("readiness".into(), json!(r.readiness));
            m.insert("since".into(), json!(r.since));
            if let Some(c) = r.code {
                m.insert("code".into(), json!(c));
                // C87: the friends' copies are on: the card of a friend waits for OpenClaw (the copies' start is tried
                // again), where without them a card's start fails.
                if c == RUNTIME_GATEWAY_NOT_ANSWERING {
                    m.insert(
                        "copies".into(),
                        json!(self.fixed.agents.iter().any(|a| a.per_requester)),
                    );
                }
            }
            if let Some(c) = r.cause {
                m.insert("cause".into(), json!(c));
            }
        }
        json!([Value::Object(m)])
    }

    /// Compare the ticker's look with the last one and emit what changed:
    /// one `health.changed` with the changed members, `pairing.changed`,
    /// a `peer.changed` per change of a pair, an `agents.changed` per
    /// agent whose value changed, `warnings.changed`. The first look of
    /// each member primes it without an event.
    pub(crate) fn observe(&self, o: Observed) {
        let restart_needed = self.restart_needed();
        let mut st = lock(&self.state);
        let mut health = Map::new();
        if let Some(h) = o.health {
            if st.health.is_some_and(|b| b != h) {
                health.insert("health".into(), h.to_json());
            }
            st.health = Some(h);
        }
        if let Some(c) = o.commands {
            if st.commands.is_some_and(|b| b.key() != c.key()) {
                health.insert("commands".into(), c.to_json());
            }
            st.commands = Some(c);
        }
        if st.restart_needed.is_some_and(|b| b != restart_needed) {
            health.insert(
                "connector".into(),
                json!({"restart_needed": restart_needed}),
            );
        }
        st.restart_needed = Some(restart_needed);
        self.events.health_changed(health);
        if let Some(p) = o.pairing {
            if st.pairing.is_some_and(|b| b != p) {
                self.events.pairing_changed(p);
            }
            st.pairing = Some(p);
        }
        if let Some(now) = o.peers {
            if let Some(before) = &st.peers {
                let ids: BTreeSet<&String> = before.keys().chain(now.keys()).collect();
                for id in ids {
                    for c in peer_changes(before.get(id), now.get(id)) {
                        self.events.peer_changed(id, c);
                    }
                }
            }
            st.peers = Some(now);
        }
        if let Some(now) = o.agents {
            let now: BTreeMap<String, Value> = now.into_iter().collect();
            if let Some(before) = &st.agents {
                for (id, v) in &now {
                    if before.get(id) != Some(v) {
                        self.events.agents_changed(id);
                    }
                }
            }
            st.agents = Some(now);
        }
        if let Some(w) = o.warnings {
            if st.warnings_seen && st.warnings != w {
                self.events.warnings_changed(&w);
            }
            st.warnings = w;
            st.warnings_seen = true;
        }
    }

    /// The members the board holds, for `status.get`.
    fn snapshot(&self) -> (Value, Value, Value) {
        let st = lock(&self.state);
        (
            st.relay.to_json(),
            self.runtimes_json(&st),
            json!(st.warnings),
        )
    }
}

/// `status.get`'s members (without `seq`), from the board, the connector's
/// memory and read-only stores (`wire`: the socket's own connection). Runs
/// off the async threads; never writes.
///
/// # Errors
///
/// A store cannot be read (the text is for the connector's log only).
pub(crate) fn read(
    board: &StatusBoard,
    data_dir: &Path,
    wire: &super::wire::WireStore,
) -> Result<Map<String, Value>, String> {
    let fixed = board.fixed();
    let live = board.live();
    let poisoned = wire
        .meta_prefixed(super::supervise::POISONED_PREFIX)
        .map_err(|e| e.to_string())?
        .len() as u64;
    let health = HealthCounts {
        poisoned,
        ..live.health
    };
    let now = board.now();
    // The task store read-only (never migrated under the connector), with
    // the socket's own wire connection: the grants and the copies.
    let store = if fixed.agents.is_empty() {
        None
    } else {
        super::task_store_read_only(&super::connector_dir(data_dir)).map_err(|e| e.to_string())?
    };
    let (grants, states) = match &store {
        None => (crate::sharing::Grants::default(), Vec::new()),
        Some(store) => {
            let grants =
                super::peers::sharing_grants(store, wire, now).map_err(|e| e.to_string())?;
            let states = if fixed.agents.iter().any(|a| a.per_requester) {
                store
                    .unpurged_instances()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .map(|r| (r.agent_id, r.state.as_str()))
                    .collect()
            } else {
                Vec::new()
            };
            (grants, states)
        }
    };
    let agents: Vec<Value> = agents_json(fixed, &grants, &states, now)
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    let pairing = batonly_relay_client::device_dir::DataDir::new(data_dir).pairing_in_progress();
    let (relay, runtimes, warnings) = board.snapshot();
    let mut m = Map::new();
    m.insert("relay".into(), relay);
    m.insert("pairing".into(), json!({"in_progress": pairing}));
    m.insert("runtimes".into(), runtimes);
    m.insert("agents".into(), Value::Array(agents));
    m.insert("commands".into(), live.commands.to_json());
    m.insert("health".into(), health.to_json());
    m.insert("warnings".into(), warnings);
    m.insert(
        "multiple_requesters".into(),
        json!(fixed.multiple_requesters),
    );
    Ok(m)
}

impl super::Shared {
    /// The memory-only counts ([`Live`]).
    pub(super) fn live_counts(&self) -> Live {
        let c = self
            .command_counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .map(|f| f())
            .unwrap_or_default();
        let (restarts, down, step_panics) = self.supervision.counts();
        Live {
            commands: Commands {
                urgent: c.urgent,
                slow: c.slow,
                oldest_wait_ms: c.oldest_wait_ms,
            },
            health: HealthCounts {
                restarts,
                down,
                step_panics,
                poisoned: 0,
            },
        }
    }

    /// The ticker's look ([`StatusBoard::observe`]): the counts, the
    /// pairing lock, the pairs, the agents and the warnings. A read that
    /// fails leaves its member out this tick.
    pub(super) fn observe_status(&self) {
        // The grants (G1): an expiry, or a change no grant write told of
        // (a revocation retry the wire store holds), shows here.
        self.status.look_grants();
        // A failed read of the set-aside rows leaves `health` out this tick
        // (it would read as none, and back again a tick later).
        let (h, health_read) = self.health_read();
        let peers = self
            .sealer
            .peer_ids()
            .into_iter()
            .filter_map(|id| {
                let r = self.sealer.peer(&id)?;
                Some((
                    id.to_string(),
                    PeerSeen {
                        enc_key: r.enc_key.enc_pk.clone(),
                        key_invalid: r.enc_key_invalid(),
                        unverified: self.sealer.unverified(&id),
                    },
                ))
            })
            .collect();
        let fixed = self.status.fixed();
        let agents = super::peers::sharing_grants(self.orch.store(), &self.sealer.wire, self.now())
            .ok()
            .and_then(|g| {
                let states = if fixed.agents.iter().any(|a| a.per_requester) {
                    self.orch
                        .store()
                        .unpurged_instances()
                        .ok()?
                        .into_iter()
                        .map(|r| (r.agent_id, r.state.as_str()))
                        .collect()
                } else {
                    Vec::new()
                };
                Some(agents_json(fixed, &g, &states, self.now()))
            });
        // The starter warnings, then the owner's about friends' cards (C16
        // part 4, from memory). When the budget can't be read the list is
        // not observed this tick (the last one stays), as before: a list
        // without the starter warnings would take them away and back.
        let warnings = self.orch.starter_budget_view().ok().map(|v| {
            [
                self.starter_warnings(&v),
                super::friends_check::warnings(
                    self.friends_check.as_deref(),
                    self.orch.owner_key_failed(),
                ),
            ]
            .concat()
        });
        self.status.observe(Observed {
            health: observed_health(&h, health_read),
            commands: Some(Commands {
                urgent: h.commands_urgent,
                slow: h.commands_slow,
                oldest_wait_ms: h.oldest_command_wait_ms,
            }),
            pairing: Some(self.sealer.dir.pairing_in_progress()),
            peers: Some(peers),
            agents,
            warnings,
        });
    }
}

/// The counts the ticker reports for this look: none when the set-aside
/// rows could not be read, so the earlier counts stand.
fn observed_health(h: &super::supervise::Health, read_ok: bool) -> Option<HealthCounts> {
    read_ok.then_some(HealthCounts {
        restarts: h.restarts,
        down: h.down.len() as u64,
        step_panics: h.step_panics,
        poisoned: h.poisoned,
    })
}

#[cfg(test)]
#[path = "status_gateway_tests.rs"]
mod gateway_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use crate::sharing::tests::{dev, grant};
    use batonly_core::grant::GrantStatus;

    fn board(fixed: Fixed) -> (Arc<EventLog>, StatusBoard) {
        let log = Arc::new(EventLog::new(
            Arc::new(SystemClock),
            fixed
                .agents
                .iter()
                .map(|a| a.id.clone())
                .collect::<Vec<_>>(),
        ));
        let b = StatusBoard::new(Arc::clone(&log), Arc::new(SystemClock), fixed, None);
        (log, b)
    }

    fn types(log: &EventLog) -> Vec<String> {
        log.kept()
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect()
    }

    fn agent(id: &str, per_requester: bool) -> AgentInfo {
        AgentInfo {
            id: id.into(),
            modes: vec![1, 2],
            per_requester,
        }
    }

    /// A grant's holder state, each value from the grant and the grants
    /// being revoked; a look emits `grant.changed` for a changed grant only,
    /// and the first look primes.
    #[test]
    fn status_grant_holder_states_and_looks() {
        let now = Timestamp::from_unix_seconds(2_000_000_000);
        let mut active = grant(&dev(1), &["a"], GrantStatus::Active);
        active.expires_at = None;
        let mut expired = grant(&dev(2), &["b"], GrantStatus::Active);
        expired.expires_at = Some(Timestamp::from_unix_seconds(1_000_000_000));
        let revoking = grant(&dev(3), &["c"], GrantStatus::Revoked);
        let released = grant(&dev(4), &["d"], GrantStatus::Revoked);
        let gs = crate::sharing::Grants::new(
            vec![
                active.clone(),
                expired.clone(),
                revoking.clone(),
                released.clone(),
            ],
            [revoking.grant_id.clone()],
            Vec::new(),
        );
        let got: Vec<&str> = [&active, &expired, &revoking, &released]
            .into_iter()
            .map(|g| holder_state(&gs, g, now))
            .collect();
        assert_eq!(got, HOLDER_STATES);
        let (log, b) = board(Fixed::default());
        let reads = Arc::new(Mutex::new(vec![
            grants_seen(&gs, now),
            grants_seen(&gs, now),
            grants_seen(
                &crate::sharing::Grants::new(
                    vec![active.clone(), expired, revoking, released],
                    Vec::new(),
                    Vec::new(),
                ),
                now,
            ),
        ]));
        b.set_grants_reader({
            let reads = Arc::clone(&reads);
            Arc::new(move || {
                let mut r = reads.lock().unwrap();
                (!r.is_empty()).then(|| r.remove(0))
            })
        });
        assert!(types(&log).is_empty(), "the first look primed");
        b.look_grants();
        assert!(types(&log).is_empty(), "nothing changed");
        b.look_grants();
        let kept = log.kept();
        assert_eq!(types(&log), ["grant.changed"]);
        assert_eq!(kept[0]["peer"], dev(3).as_str());
        assert_eq!(kept[0]["data"]["holder_state"], "released");
        // A read that fails compares nothing.
        b.look_grants();
        assert_eq!(log.kept().len(), 1);
    }

    /// errors.md's status codes are exactly the ones the connector emits.
    #[test]
    fn status_documented_codes_are_the_ones_emitted() {
        const DOC: &str = include_str!("../../../../docs/protocol/errors.md");
        let section = DOC
            .split("\n## Connector status codes (B only)")
            .nth(1)
            .expect("errors.md has the connector status codes section");
        let section = section.split("\n## ").next().unwrap_or(section);
        let mut documented: Vec<&str> = section
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| l.split_once("` |").map(|(code, _)| code))
            .collect();
        documented.sort_unstable();
        let mut emitted = CODES.to_vec();
        emitted.sort_unstable();
        assert_eq!(documented, emitted);
    }

    /// Every relay state has its code; a failed connect's cause is a code,
    /// never the relay's text.
    #[test]
    fn status_relay_state_codes() {
        use batonly_relay_client::frames::ErrorCode;
        for (s, want) in [
            (RelayState::Connected, "connected"),
            (RelayState::Connecting, "connecting"),
            (RelayState::Retrying, "retrying"),
            (RelayState::OffForPairing, "off_for_pairing"),
            (RelayState::NoRelay, "no_relay"),
        ] {
            assert_eq!(s.as_str(), want);
        }
        let relay = ClientError::Relay {
            code: ErrorCode::AuthFailed,
            message: "relay said: go away".into(),
            retry_after_ms: Some(5),
        };
        assert_eq!(relay_cause(&relay), "relay.auth_failed");
        assert_eq!(
            relay_cause(&ClientError::Timeout(Duration::from_secs(1))),
            "no_answer"
        );
        assert_eq!(relay_cause(&ClientError::Closed(Some(1006))), "network");
        assert_eq!(
            relay_cause(&ClientError::Protocol("the relay's text".into())),
            "network"
        );
        assert_eq!(
            relay_cause(&ClientError::Cleartext("evil.example".into())),
            "relay_not_tls"
        );
        // The board: a state set twice is one event; `since` stays while
        // the state does; retrying carries `retry_at` and the cause.
        let (log, b) = board(Fixed::default());
        b.set_relay(RelayState::NoRelay, None, None);
        b.set_relay(RelayState::NoRelay, None, None);
        assert_eq!(types(&log), ["health.changed"]);
        b.set_relay(
            RelayState::Retrying,
            Some(Duration::from_secs(30)),
            Some(relay_cause(&relay)),
        );
        let e = log.kept().pop().unwrap();
        let r = &e["data"]["relay"];
        assert_eq!(r["state"], "retrying", "{e}");
        assert_eq!(r["cause"], "relay.auth_failed", "{e}");
        assert!(r["retry_at"].is_string(), "{e}");
        assert_eq!(e["data"].as_object().unwrap().len(), 1, "only relay: {e}");
        b.set_relay(RelayState::Connected, None, None);
        let (relay, _, _) = b.snapshot();
        assert_eq!(relay["state"], "connected");
        assert!(relay.get("cause").is_none() && relay.get("retry_at").is_none());
        assert_eq!(log.kept().len(), 3);
    }

    /// Readiness maps to codes without the runtime's text; the same
    /// readiness seen again is no event, a new one is.
    #[test]
    fn status_runtime_readiness_maps_without_text() {
        let now = Timestamp::from_unix_seconds(1_800_000_000);
        let down = runtime_status(
            &Readiness::Unavailable("the gateway said: secret path /Users/b".into()),
            now,
        );
        assert_eq!(
            (down.readiness, down.code),
            ("unavailable", Some("runtime_unavailable"))
        );
        let refused = runtime_status(
            &Readiness::Unavailable(format!("{}tools on", crate::runtime::LOCKDOWN_PREFIX)),
            now,
        );
        assert_eq!(refused.code, Some("runtime_refused"));
        let warm = runtime_status(&Readiness::WarmingUp, now);
        assert_eq!((warm.readiness, warm.code), ("warming_up", None));
        let since = Timestamp::from_unix_seconds(1_700_000_000);
        let ready = runtime_status(&Readiness::Ready { since }, now);
        assert_eq!((ready.readiness, ready.since), ("ready", since));
        let (log, b) = board(Fixed {
            runtime_kind: "hermes".into(),
            ..Fixed::default()
        });
        b.saw_readiness(&Readiness::Ready { since });
        b.saw_readiness(&Readiness::Ready { since });
        assert_eq!(log.kept().len(), 1);
        b.saw_readiness(&Readiness::Unavailable("boom: /private/x".into()));
        b.saw_readiness(&Readiness::Unavailable("another text".into()));
        assert_eq!(log.kept().len(), 2, "a new text is not a change");
        let e = log.kept().pop().unwrap();
        assert_eq!(
            e["data"]["runtimes"],
            json!([{"kind": "hermes", "readiness": "unavailable",
                "since": e["data"]["runtimes"][0]["since"], "code": "runtime_unavailable"}])
        );
        assert!(!e.to_string().contains("boom"), "{e}");
        // The runtime restarted: ready with a new `since` is a change.
        b.saw_readiness(&Readiness::Ready { since });
        b.saw_readiness(&Readiness::Ready {
            since: Timestamp::from_unix_seconds(1_700_000_100),
        });
        assert_eq!(log.kept().len(), 4);
    }

    /// Holders of a shared agent with their states, `crowded`, and a
    /// per-requester agent's copy counts.
    #[test]
    fn status_agents_holders_and_crowded() {
        let now = Timestamp::from_unix_seconds(1_800_000_000);
        let (a, b, c) = (dev(1), dev(2), dev(3));
        let g_a = grant(&a, &["research"], GrantStatus::Active);
        let mut g_b = grant(&b, &["research"], GrantStatus::Active);
        g_b.expires_at = Some(Timestamp::from_unix_seconds(1_700_000_000));
        let g_c = grant(&c, &["research"], GrantStatus::Revoked);
        let g_gone = grant(&dev(4), &["research"], GrantStatus::Revoked);
        let grants = crate::sharing::Grants::new(
            vec![g_a.clone(), g_b.clone(), g_c.clone(), g_gone],
            [g_c.grant_id.clone()],
            Vec::<(batonly_core::types::Uuid7, batonly_core::types::DeviceId)>::new(),
        )
        .with_unpaired([g_c.grant_id.clone()]);
        let fixed = Fixed {
            runtime_kind: "openclaw".into(),
            agents: vec![
                agent("research", false),
                agent("copies", true),
                agent("quiet", false),
            ],
            multiple_requesters: false,
        };
        let states = [
            ("copies".to_owned(), "ready"),
            ("copies".to_owned(), "ready"),
            ("copies".to_owned(), "retained"),
            ("other".to_owned(), "ready"),
        ];
        let out = agents_json(&fixed, &grants, &states, now);
        let ids: Vec<&str> = out.iter().map(|(i, _)| i.as_str()).collect();
        assert_eq!(ids, ["research", "copies", "quiet"]);
        let research = &out[0].1;
        assert_eq!(research["isolation"], "shared");
        assert_eq!(research["crowded"], true);
        assert_eq!(research["runtime"], "openclaw");
        assert_eq!(research["modes"], json!([1, 2]));
        let holders = research["holders"].as_array().unwrap();
        let state_of = |d: &batonly_core::types::DeviceId| {
            holders
                .iter()
                .find(|h| h["peer"] == d.as_str())
                .map(|h| (h["holder_state"].clone(), h["retried_by_connector"].clone()))
        };
        assert_eq!(state_of(&a), Some((json!("active"), json!(false))));
        assert_eq!(state_of(&b), Some((json!("active_expired"), json!(false))));
        assert_eq!(state_of(&c), Some((json!("revoking"), json!(true))));
        assert_eq!(holders.len(), 3, "a finished revocation holds nothing");
        assert!(research.get("instances").is_none());
        let copies = &out[1].1;
        assert_eq!(copies["isolation"], "per_requester");
        assert_eq!(
            copies["instances"],
            json!({"count": 3, "by_state": {"ready": 2, "retained": 1}})
        );
        assert!(copies.get("holders").is_none());
        assert_eq!(copies["crowded"], false);
        assert_eq!(out[2].1["holders"], json!([]));
        assert_eq!(out[2].1["crowded"], false);
    }

    /// The ticker's counts are left out when the set-aside rows could not
    /// be read, and are the report's counts otherwise.
    #[test]
    fn the_ticker_leaves_health_out_when_the_read_failed() {
        let h = super::super::supervise::Health {
            poisoned: 3,
            restarts: 2,
            ..Default::default()
        };
        assert_eq!(observed_health(&h, false), None);
        let c = observed_health(&h, true).expect("read ok");
        assert_eq!((c.restarts, c.poisoned), (2, 3));
    }

    /// A look without `health` (the ticker's read was skipped) keeps the
    /// earlier counts, and the next good look is no change.
    #[test]
    fn a_skipped_health_read_is_no_change_and_a_zero_would_have_been() {
        let fixed = Fixed {
            runtime_kind: "openclaw".into(),
            agents: vec![agent("research", false)],
            multiple_requesters: false,
        };
        let (log, b) = board(fixed);
        let look = |health: Option<u64>| Observed {
            health: health.map(|restarts| HealthCounts {
                restarts,
                poisoned: 3,
                ..HealthCounts::default()
            }),
            commands: Some(Commands {
                urgent: 0,
                slow: 0,
                oldest_wait_ms: 0,
            }),
            pairing: Some(false),
            peers: Some(std::collections::BTreeMap::default()),
            agents: Some(vec![("research".into(), json!({"holders": []}))]),
            warnings: Some(vec![]),
        };
        // Primed with a non-zero count: a failed read (`None`) keeps it, and
        // the next good look with the same count is no change.
        b.observe(look(Some(1)));
        b.observe(look(None));
        b.observe(look(Some(1)));
        assert!(
            log.kept().is_empty(),
            "a skipped health read is no change: {:?}",
            log.kept()
        );
        // The count stood through the skipped read (it was not cleared): a
        // later look with the counts at zero is a change from it.
        b.observe(look(None));
        b.observe(look(Some(0)));
        assert_eq!(types(&log), vec!["health.changed"], "{:?}", log.kept());
    }

    /// Events fire on a real change only, `health.changed` carries only
    /// the members that changed, and the first look primes silently.
    #[test]
    #[allow(clippy::too_many_lines)] // one board through every kind of change
    fn status_events_fire_on_a_change_and_not_without_one() {
        let fixed = Fixed {
            runtime_kind: "openclaw".into(),
            agents: vec![agent("research", false)],
            multiple_requesters: false,
        };
        let (log, b) = board(fixed);
        let peer = dev(1).to_string();
        let seen = |unverified| PeerSeen {
            enc_key: "k1".into(),
            key_invalid: false,
            unverified,
        };
        let look = |health: u64,
                    urgent: u64,
                    wait: u64,
                    pairing: bool,
                    peers: Vec<(String, PeerSeen)>,
                    agent: Value,
                    warnings: Vec<Value>| Observed {
            health: Some(HealthCounts {
                restarts: health,
                ..HealthCounts::default()
            }),
            commands: Some(Commands {
                urgent,
                slow: 0,
                oldest_wait_ms: wait,
            }),
            pairing: Some(pairing),
            peers: Some(peers.into_iter().collect()),
            agents: Some(vec![("research".into(), agent)]),
            warnings: Some(warnings),
        };
        b.observe(look(0, 0, 0, false, vec![], json!({"holders": []}), vec![]));
        assert!(
            log.kept().is_empty(),
            "the first look primes: {:?}",
            log.kept()
        );
        // The same again, and a wait that only grew: nothing.
        b.observe(look(0, 0, 0, false, vec![], json!({"holders": []}), vec![]));
        b.observe(look(
            0,
            0,
            900,
            false,
            vec![],
            json!({"holders": []}),
            vec![],
        ));
        assert!(log.kept().is_empty(), "{:?}", log.kept());
        // One command waits: `commands` only.
        b.observe(look(
            0,
            1,
            900,
            false,
            vec![],
            json!({"holders": []}),
            vec![],
        ));
        let e = log.kept().pop().unwrap();
        assert_eq!(e["type"], "health.changed");
        assert_eq!(
            e["data"],
            json!({"commands": {"urgent": 1, "slow": 0, "oldest_wait_ms": 900}})
        );
        // A restart: `health` only.
        b.observe(look(
            1,
            1,
            950,
            false,
            vec![],
            json!({"holders": []}),
            vec![],
        ));
        let e = log.kept().pop().unwrap();
        assert_eq!(
            e["data"],
            json!({"health": {"restarts": 1, "down": 0, "step_panics": 0, "poisoned": 0}})
        );
        // Pairing, a new pair, a holder, a warning: one event each.
        let n = log.kept().len();
        let w = vec![json!({"code": "starter_key_failed", "params": {"status": 401}})];
        b.observe(look(
            1,
            1,
            950,
            true,
            vec![(peer.clone(), seen(true))],
            json!({"holders": [1]}),
            w.clone(),
        ));
        let got: Vec<Value> = log.kept().split_off(n);
        let kinds: Vec<&str> = got.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "pairing.changed",
                "peer.changed",
                "agents.changed",
                "warnings.changed"
            ]
        );
        assert_eq!(got[0]["data"], json!({"in_progress": true}));
        assert_eq!(got[1]["peer"], peer.as_str());
        assert_eq!(got[1]["data"], json!({"change": "paired"}));
        assert_eq!(got[2]["agent_id"], "research");
        assert!(got[2].get("data").is_none());
        assert_eq!(got[3]["data"], json!(w));
        // The pair confirmed, then gone.
        b.observe(look(
            1,
            1,
            950,
            true,
            vec![(peer.clone(), seen(false))],
            json!({"holders": [1]}),
            w.clone(),
        ));
        b.observe(look(
            1,
            1,
            950,
            true,
            vec![],
            json!({"holders": [1]}),
            w.clone(),
        ));
        let changes: Vec<Value> = log
            .kept()
            .iter()
            .filter(|e| e["type"] == "peer.changed")
            .map(|e| e["data"]["change"].clone())
            .collect();
        assert_eq!(
            changes,
            [json!("paired"), json!("confirmed"), json!("unpaired")]
        );
        for c in &changes {
            assert!(PEER_CHANGES.contains(&c.as_str().unwrap()), "{c}");
        }
        // A member that could not be read is not compared.
        let n = log.kept().len();
        b.observe(Observed::default());
        assert_eq!(log.kept().len(), n);
        assert_eq!(
            peer_changes(
                Some(&PeerSeen {
                    enc_key: "a".into(),
                    key_invalid: false,
                    unverified: false
                }),
                Some(&PeerSeen {
                    enc_key: "b".into(),
                    key_invalid: true,
                    unverified: true
                }),
            ),
            ["key_rotated", "key_invalid", "unverified"]
        );
        assert_eq!(
            peer_changes(
                Some(&PeerSeen {
                    enc_key: "b".into(),
                    key_invalid: true,
                    unverified: false
                }),
                Some(&PeerSeen {
                    enc_key: "b".into(),
                    key_invalid: false,
                    unverified: false
                }),
            ),
            ["key_valid"]
        );
    }
}
