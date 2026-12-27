//! Hermes per-requester copies (instances.md § 3.2, #425 PR 5): an
//! [`InstanceRuntime`] that gives each copy its own connector-owned
//! `HERMES_HOME` and, while it runs, its own supervised gateway.
//!
//! **The home** (§ 2.3): `<data>/connector/batonly-shared/instances/hermes/
//! <instance id>/`, built fresh from the lockdown template by
//! [`HermesHome::write_instance`], never copied from the shared home or
//! another copy's (no `state.db`, `a2a_conversations/`, `.env`, `auth.json`,
//! `gateway.pid` or spawn record of another home):
//! - `config.yaml`: the shared agent's template, with the model `custom`,
//!   `base_url` the payer's proxy and `api_key` the copy's own proxy profile
//!   token (§ 5.3), never a model key;
//! - `.env`: exactly `A2A_HOST=127.0.0.1`, the copy's current `A2A_PORT`,
//!   `A2A_PEER_TOKENS` with the connector's control token and, once the
//!   manager adds it, the requester's task token under the peer name
//!   `<instance id>` (nothing else), the turn and drain timeouts, and no
//!   model key;
//! - `SOUL.md`: the copy's per-grant approved skills as #427 writes the
//!   shared home's, recorded as `<instance id>.soul.sha256` beside the home (written by
//!   `write_shared_skills`, again whenever the skills change, so not part of what
//!   `template_fingerprint` holds);
//! - the gateway runs with `HOME` and `TMPDIR` inside the home
//!   ([`HermesHome::gateway_command`]).
//!
//! **The lockdown** ([`check_home`]): the template's checks
//! ([`HermesHome::verify`]), the `.env`'s tokens, the `SOUL.md` record, the
//! model record, and [`key_scan`]: no model key anywhere in a home (B's
//! Mode 1 key lives only in the proxy's memory, § 5.4).
//!
//! **An upgrade** does not write an existing copy's home again (a start checks it), so a change to the
//! template above needs the release rule in docs/dev/connector.md ("The Hermes copy template and an
//! upgrade"); `template_fingerprint` (a test) fails with it when the template changes.
//!
//! **The pool** ([`pool`]): one [`GatewaySupervisor`] per running copy,
//! started lazily at the copy's first task on a fresh loopback port and
//! stopped when idle, under the § 7.2 guards.
//!
//! **Owner-only.** On Unix every directory above a home and the home itself
//! are `0700`, and the connector's files `0600` ([`HermesHome::write_instance`]);
//! the directories inside the home follow the process umask, and the `0700`
//! home keeps other users out of them. On
//! Windows, as for the shared home and Mode 3's homes, a home is created
//! inside the connector's data folder and inherits its access list; the
//! data folder itself gets the owner-only list (the user and `SYSTEM`) with
//! #668, before the Windows beta, which then covers every copy's home.
//! Until #668 lands, copies are refused on Windows
//! ([`per_requester_supported`]). An
//! export ([`InstanceRuntime::export`]) writes into the directory the
//! instance manager made and checked (`out_dir_unsafe`), and inherits its
//! list the same way.
//!
//! **Not wired.** Nothing here is called by the daemon: every agent is still
//! served `shared`. A copy's turns run in [`copy_adapter::HermesCopyAdapter`]
//! (12c PR 6a2 B4a) started by [`router::HermesCopyRouter`] (B4b); the lift
//! (B5) builds them ([`HermesInstances`]'s docs list the calls the router
//! makes).
//!
//! [`GatewaySupervisor`]: super::supervisor::GatewaySupervisor

pub mod copy_adapter;
pub mod pool;
pub mod probes;
pub mod router;

// Copies are refused on Windows until #668 ([`per_requester_supported`]):
// the tests that build copies run where copies are allowed, and Windows
// checks the refusal.
#[cfg(all(test, not(windows)))]
mod tests;

#[cfg(all(test, unix))]
mod home_rewrite_tests;

// The release rule for the copy template (#425, B5f): its own file, so it can be run by name.
#[cfg(all(test, not(windows)))]
mod template_fingerprint;

#[cfg(all(test, windows))]
mod windows_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::instances::CarriedSkills;

    /// Until #668, a copy is refused on Windows before anything is
    /// written.
    #[tokio::test]
    async fn copies_are_refused_on_windows_until_668() {
        assert_eq!(per_requester_supported(), Err("hermes_copies_windows_acl"));
        let dir = tempfile::tempdir().unwrap();
        let connector = dir.path().join("connector");
        std::fs::create_dir_all(&connector).unwrap();
        let rt = HermesInstances::new(
            HermesInstancesConfig {
                connector_dir: connector.clone(),
                agent: "research".into(),
                hermes_bin: connector.join("hermes.exe"),
                version_gate: None,
                supervisor: SupervisorConfig::default(),
                settings: InstanceSettings::default(),
                provider: None,
                requester: None,
                model_keys: Vec::new(),
                start_attempt_timeout: Duration::from_secs(5),
                port_attempts: 3,
                probe: Arc::new(SystemProbe),
                clock: Arc::new(crate::clock::SystemClock),
                lookup: None,
            },
            Arc::new(|_| {}),
        );
        let id = InstanceId::mint();
        let spec = InstanceSpec {
            instance_id: id.clone(),
            agent_id: "research".into(),
            dir: HermesHome::instance_root_for(&connector, id.as_str()).unwrap(),
            payer: Payer::Provider,
            skills: CarriedSkills::default(),
        };
        assert_eq!(
            rt.create(&spec).await.unwrap_err(),
            RuntimeError::Write {
                detail_code: "hermes_copies_windows_acl".into()
            }
        );
        assert!(!spec.dir.exists(), "nothing written");
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_proxy::{ProfileId, ProfileSpec, ProxyError, Secret};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::profile::{
    CONNECTOR_PEER_NAME, GatewayEnv, HERMES_INSTANCE_HOMES_DIR, HERMES_MAX_TURNS_CAP,
    HERMES_PROVIDER_CUSTOM, HermesHome, ModelEndpoint, PeerToken, ProfileError, SharedProfile,
};
use super::supervisor::{SupervisorConfig, VersionGate};
use crate::clock::Clock;
use crate::instances::runtime::{
    InstanceRuntime, InstanceSpec, NamespaceEntry, RuntimeError, RuntimeRecord, RuntimeToken,
};
use crate::instances::{InstanceId, InstanceSettings, Payer};
use crate::shared_skills::SharedSkill;

#[cfg(all(any(test, feature = "test-util"), not(windows)))]
pub use pool::FakeStart;
pub use pool::{
    GatewayCause, GatewaysBusy, HermesGuards, InstanceGateway, PoolEvent, ProcessState, StartState,
    WaitingOn,
};
pub use probes::{HostProbe, SystemProbe};

/// The `RuntimeRecord.data` kind of a Hermes copy.
pub const RECORD_KIND: &str = "hermes";

/// `A2A_REPLY_TIMEOUT` of a copy's gateway, as the shared home's: the core
/// enforces its own wall-clock caps.
const REPLY_TIMEOUT_S: u64 = 21_600;
/// `HERMES_RESTART_DRAIN_TIMEOUT` of a copy's gateway.
const DRAIN_TIMEOUT_S: u64 = 30;

/// Longest home path on Windows: Hermes's deepest own paths under the home
/// (`home\AppData\Local\...`, its venv caches, `cache\...`) need about 100
/// more characters within the 260 of `MAX_PATH`.
pub const WINDOWS_HOME_PATH_MAX: usize = 160;

/// Whether per-requester Hermes copies may be served on this platform.
/// **Windows: not until #668.** A copy's home is owner-only on Windows only
/// through the access list it inherits from the connector's data folder,
/// and that folder gets an owner-only list (the user and `SYSTEM`) with
/// #668. Until then PR 6 refuses `per_requester` for a Hermes agent on
/// Windows (the agent stays `shared`), and [`HermesInstances::create`]
/// refuses too. #668 lifts it by setting this to `true` for Windows in the
/// same change that makes the data folder owner-only.
pub const PER_REQUESTER_ON_WINDOWS: bool = false;

/// [`PER_REQUESTER_ON_WINDOWS`] for this platform: `Err` with the code to
/// show (`hermes_copies_windows_acl`) where copies may not be served.
///
/// # Errors
///
/// On Windows until #668.
pub fn per_requester_supported() -> Result<(), &'static str> {
    if cfg!(windows) && !PER_REQUESTER_ON_WINDOWS {
        Err("hermes_copies_windows_acl")
    } else {
        Ok(())
    }
}

/// How a copy's model calls reach the connector's proxy for one payer
/// (§ 5.3: one loopback proxy per payer).
#[derive(Clone)]
pub struct ProxyRoute {
    /// `http://127.0.0.1:<port>/v1`.
    pub base_url: String,
    /// The model the copy asks for.
    pub model: String,
    /// The proxy's profile map. (Each copy's readiness probe carries its
    /// own probe secret, minted when its profile is registered:
    /// [`probe_text`].)
    pub profiles: Arc<dyn ProxyProfiles>,
}

impl std::fmt::Debug for ProxyRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRoute")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

/// The calls a copy makes on its payer's proxy (`batonly-proxy`, PR 3).
#[async_trait]
pub trait ProxyProfiles: Send + Sync + 'static {
    /// [`batonly_proxy::Proxy::add_profile`]: starts disabled.
    ///
    /// # Errors
    ///
    /// The proxy's.
    fn add_profile(&self, id: ProfileId, spec: ProfileSpec) -> Result<(), ProxyError>;
    /// [`batonly_proxy::Proxy::set_profile_enabled`].
    ///
    /// # Errors
    ///
    /// The proxy's.
    fn set_profile_enabled(&self, id: &ProfileId, enabled: bool) -> Result<(), ProxyError>;
    /// Whether profile `id` runs a session or has a call in flight now (from
    /// the proxy's own per-profile state; `false` for no such profile).
    fn profile_busy(&self, id: &ProfileId) -> bool;
    /// [`batonly_proxy::Proxy::remove_profile`]: returns once no call with
    /// the token is in flight.
    ///
    /// # Errors
    ///
    /// The proxy's.
    async fn remove_profile(&self, id: &ProfileId) -> Result<(), ProxyError>;
}

#[async_trait]
impl ProxyProfiles for batonly_proxy::Proxy {
    fn add_profile(&self, id: ProfileId, spec: ProfileSpec) -> Result<(), ProxyError> {
        Self::add_profile(self, id, spec)
    }
    fn set_profile_enabled(&self, id: &ProfileId, enabled: bool) -> Result<(), ProxyError> {
        Self::set_profile_enabled(self, id, enabled)
    }
    async fn remove_profile(&self, id: &ProfileId) -> Result<(), ProxyError> {
        Self::remove_profile(self, id).await.map(|_| ())
    }
    fn profile_busy(&self, id: &ProfileId) -> bool {
        // A known profile with no idle time runs a session.
        self.profile_calls(id)
            .is_some_and(|calls| calls > 0 || self.profile_idle_for(id).is_none())
    }
}

/// What the Hermes copies are built from.
#[derive(Clone)]
pub struct HermesInstancesConfig {
    /// `<data dir>/connector` (absolute).
    pub connector_dir: PathBuf,
    /// The shared agent the copies are of (its approved skills, #427).
    pub agent: String,
    /// The `hermes` executable (absolute; the gateway's `PATH` is cleared).
    pub hermes_bin: PathBuf,
    /// The release check before every start (`None` in unit tests only).
    pub version_gate: Option<VersionGate>,
    /// Supervisor timings.
    pub supervisor: SupervisorConfig,
    /// The `[instances]` guards (§ 7.2).
    pub settings: InstanceSettings,
    /// B-paid copies' proxy (Mode 1), if B has a Mode 1 model.
    pub provider: Option<ProxyRoute>,
    /// A-paid copies' proxy (Mode 2), if `[mode2]` is set.
    pub requester: Option<ProxyRoute>,
    /// Model keys that must never be in a home ([`key_scan`]): B's Mode 1
    /// key, held otherwise only in the proxy's memory.
    pub model_keys: Vec<Secret>,
    /// How long one start attempt may take to become ready (the first probe
    /// turn after a start took 20 to 40 s in spike #2).
    pub start_attempt_timeout: Duration,
    /// Starts on a fresh port before a copy's start counts as failed
    /// (`gateway_start_failed`, § 3.2: 3).
    pub port_attempts: u32,
    /// Memory and RSS readings.
    pub probe: Arc<dyn HostProbe>,
    /// The clock `waiting_until` is read from.
    pub clock: Arc<dyn Clock>,
    /// The agent's lookups (C62): how the lookup tool is started for the
    /// shared agent when they are on. Each copy gets the same tool,
    /// counting for the copy ([`Self::copy_lookup`]). `None`: off.
    pub lookup: Option<crate::lookup::give::Launch>,
}

impl std::fmt::Debug for HermesInstancesConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesInstancesConfig")
            .field("connector_dir", &self.connector_dir)
            .field("agent", &self.agent)
            .field("hermes_bin", &self.hermes_bin)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl HermesInstancesConfig {
    /// The lookup tool of copy `id`, when the agent's lookups are on: it
    /// counts the pages it opens for that copy (C62).
    #[must_use]
    pub fn copy_lookup(&self, id: &InstanceId) -> Option<crate::lookup::give::Launch> {
        self.lookup.as_ref().map(|l| l.for_agent(id.as_str()))
    }

    /// The tools a copy's model requests may offer through the proxy: the
    /// lookup tool's tools alone with the agent's lookups on (C62, C63),
    /// else none.
    #[must_use]
    pub fn proxy_tools_allowed(&self) -> Vec<String> {
        self.lookup
            .iter()
            .flat_map(|_| crate::lookup::give::hermes_tools())
            .collect()
    }

    pub(super) fn route(&self, payer: Payer) -> Result<&ProxyRoute, RuntimeError> {
        match payer {
            Payer::Provider => self.provider.as_ref(),
            Payer::Requester => self.requester.as_ref(),
        }
        .ok_or_else(|| write_err(&format!("no_proxy_for_{}", payer.as_str())))
    }
}

/// What [`HermesInstances::soul_check`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoulCheck {
    /// It is what the connector wrote.
    Intact,
    /// It differs from what the connector wrote.
    Changed,
    /// It could not be read (an I/O error, not a difference).
    Unreadable,
}

/// The Hermes copies of one shared agent: an [`InstanceRuntime`] over the
/// gateway [`pool`].
///
/// **What a router calls** ([`router::HermesCopyRouter`] does, still behind the refusal at `connector run`):
/// - the [`InstanceRuntime`] calls, through the instance manager;
/// - at connector start, [`Self::register_profile`] for every copy that
///   has a home (the proxy holds profiles in memory only);
/// - per task: [`Self::ensure_running`] until it says
///   [`StartState::Ready`] (its `Waiting` says `waiting_on:
///   runtime_starting` or `runtime_busy` with `waiting_until`, its
///   `Unavailable` fails the task `runtime_unavailable`, and with
///   `gateway_start_failed` moves the copy to `failed`); then
///   [`Self::check_before_turn`] (a mismatch is `skills_changed_outside`);
///   then [`Self::task_started`] before the turn goes to the gateway
///   (which enables the copy's proxy profile, and returns the gateway the
///   turn must use), and [`Self::task_ended`] when the task ends (the last
///   one disables it, § 5.3); **the task's proxy session
///   (`start_session_for`) is opened only after `task_started` returned**,
///   so a gateway start (which may register the profile again with a new
///   probe secret, only while no session runs) never ends a session;
///   [`Self::forget_waiter`] when a waiting task ends otherwise;
/// - every minute or so, [`Self::tick`] (idle stop, RSS restart);
/// - [`Self::guards`] for the control API's `guards.hermes`, and the pool's
///   events ([`PoolEvent`]) for `instance.process_changed` and the
///   warnings.
pub struct HermesInstances {
    cfg: HermesInstancesConfig,
    pool: pool::Pool,
    /// Per copy, the SHA-256 of the proxy token registered for it (never
    /// the token): the lockdown checks the home's `model.api_key` against
    /// it.
    tokens: Arc<Mutex<BTreeMap<InstanceId, Registered>>>,
}

/// What the connector holds in memory for a copy's proxy profile: never
/// the token (only its hash, for the lockdown), and the profile's own
/// readiness-probe secret, minted at each registration (the proxy answers
/// a probe carrying it itself, and it proves nothing about the model).
pub(super) struct Registered {
    pub(super) token_sha256: String,
    pub(super) probe: Secret,
}

/// The Hermes readiness probe's text for a copy, carrying its probe secret
/// (the format of [`crate::mode2::ProxyEndpoint::hermes_probe_text`]).
#[must_use]
pub fn probe_text(secret: &str) -> String {
    format!("Batonly connector readiness check {secret}. Reply with the single word: ready")
}

impl std::fmt::Debug for HermesInstances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HermesInstances")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

pub(super) fn write_err(code: &str) -> RuntimeError {
    RuntimeError::Write {
        detail_code: code.to_owned(),
    }
}

fn profile_err(e: &ProfileError) -> RuntimeError {
    let code = match e {
        ProfileError::Io { source, .. } => format!("io_{:?}", source.kind()).to_lowercase(),
        ProfileError::Value { .. } => "value".to_owned(),
        _ => "home".to_owned(),
    };
    write_err(&code)
}

fn verify_err(fields: &[&str]) -> RuntimeError {
    RuntimeError::Verify {
        fields: fields.iter().map(|s| (*s).to_owned()).collect(),
    }
}

pub(super) fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().fold(String::new(), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A free loopback port, as the OS hands one out (Mode 3's attempt homes
/// pick theirs the same way; that module is Unix-only).
///
/// # Errors
///
/// No port can be bound.
pub fn free_loopback_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

/// The proxy profile of instance `id`.
///
/// # Errors
///
/// Never for an instance ID (they fit [`ProfileId`]).
pub fn profile_id(id: &InstanceId) -> Result<ProfileId, RuntimeError> {
    ProfileId::new(id.as_str()).map_err(|_| write_err("profile_id"))
}

/// Whether `root` fits Windows's path budget for a Hermes home
/// ([`WINDOWS_HOME_PATH_MAX`]). Checked on Windows only.
#[must_use]
pub fn windows_home_path_ok(root: &str) -> bool {
    root.len() <= WINDOWS_HOME_PATH_MAX
}

/// The model key in a copy's `config.yaml` (`model.api_key`), if any.
pub(super) fn config_api_key(home: &HermesHome) -> Option<String> {
    let text = std::fs::read_to_string(home.config_path()).ok()?;
    if !text.starts_with(super::profile::CONFIG_HEADER) {
        return None;
    }
    let doc = yaml_rust2::YamlLoader::load_from_str(&text).ok()?;
    doc.first()?["model"]["api_key"].as_str().map(str::to_owned)
}

/// The approved skills (#427) a copy carries, read and hash-checked against
/// the record's pins (§ 2.4). A pin with no matching approved skill, or one
/// whose file changed, is `skill_copy_failed`.
///
/// # Errors
///
/// [`RuntimeError::SkillCopy`] naming the skill.
pub fn carried_skills(
    connector_dir: &Path,
    agent: &str,
    carried: &crate::instances::CarriedSkills,
) -> Result<Vec<SharedSkill>, RuntimeError> {
    if carried.skills.is_empty() {
        return Ok(Vec::new());
    }
    let approved = crate::shared_skills::approved(connector_dir, agent).map_err(|_| {
        RuntimeError::SkillCopy {
            skill: carried.skills[0].name.clone(),
        }
    })?;
    let mut out = Vec::new();
    for pin in &carried.skills {
        let found = approved.skills.iter().find(|s| {
            s.name == pin.name
                && s.sha256.strip_prefix("sha256:").unwrap_or(&s.sha256) == pin.sha256
                && sha256_hex(s.text.as_bytes()) == pin.sha256
        });
        match found {
            Some(s) => out.push(s.clone()),
            None => {
                return Err(RuntimeError::SkillCopy {
                    skill: pin.name.clone(),
                });
            }
        }
    }
    Ok(out)
}

/// Lockdown: no model key anywhere in `home` (instances.md § 5.4, `key_scan`
/// per home). Every regular file under the home is read, symlinks are never
/// followed (and refused: a copy's home holds none), and any of `keys` found
/// anywhere is a finding. The connector's own files (`config.yaml`, `.env`
/// and the files at the home's root that look like config, credential or
/// key-store copies) are also refused if they hold an OpenAI-, Anthropic-
/// or OpenRouter-style key (`sk-` prefixes), so a key the connector does
/// not know is caught where a key would be written. Returns the relative
/// paths of the findings, sorted.
///
/// # Errors
///
/// I/O errors reading the home.
pub fn key_scan(home: &Path, keys: &[&str]) -> std::io::Result<Vec<String>> {
    let keys: Vec<&[u8]> = keys
        .iter()
        .filter(|k| k.len() >= 8)
        .map(|k| k.as_bytes())
        .collect();
    let longest = keys.iter().map(|k| k.len()).max().unwrap_or(0);
    let mut found = BTreeSet::new();
    let mut stack = vec![home.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                // Removed meanwhile by a running gateway.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let path = entry.path();
            let rel = path
                .strip_prefix(home)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let m = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if m.file_type().is_symlink() {
                found.insert(format!("{rel} (symlink)"));
                continue;
            }
            if m.is_dir() {
                stack.push(path);
                continue;
            }
            if !m.is_file() {
                continue;
            }
            let at_root = dir.as_path() == home;
            let config_like = at_root && looks_like_config(&rel);
            if file_holds(&path, &keys, longest, config_like)? {
                found.insert(rel);
            }
        }
    }
    Ok(found.into_iter().collect())
}

/// Files at a home's root where a key would be written: the connector's
/// `config.yaml` and `.env`, Hermes's `auth.json`, and copies of any of
/// them.
fn looks_like_config(name: &str) -> bool {
    name == "config.yaml"
        || name.starts_with("config.yaml.")
        || name == ".env"
        || name.starts_with(".env.")
        || name.starts_with("auth.json")
        || name == ".op.env"
}

/// Key prefixes refused in config-like files ([`key_scan`]).
const KEY_PREFIXES: &[&[u8]] = &[b"sk-or-", b"sk-ant-", b"sk-proj-"];

/// Whether the file at `path` holds one of `keys` (or, when `config_like`,
/// a [`KEY_PREFIXES`] prefix), read in chunks that overlap by `longest`.
fn file_holds(
    path: &Path,
    keys: &[&[u8]],
    longest: usize,
    config_like: bool,
) -> std::io::Result<bool> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        // Removed meanwhile (a running gateway's temporary file).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let overlap = longest.max(16);
    let mut buf = vec![0u8; 64 * 1024 + overlap];
    let mut kept = 0usize;
    loop {
        let n = f.read(&mut buf[kept..])?;
        if n == 0 {
            return Ok(false);
        }
        let hay = &buf[..kept + n];
        let hit = keys.iter().any(|k| contains(hay, k))
            || (config_like && KEY_PREFIXES.iter().any(|p| contains(hay, p)));
        if hit {
            return Ok(true);
        }
        let keep = overlap.min(hay.len());
        let from = hay.len() - keep;
        buf.copy_within(from..kept + n, 0);
        kept = keep;
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// What [`check_home`] checks a copy's home against.
#[derive(Debug, Clone)]
pub struct HomeExpectations<'a> {
    /// The copy.
    pub instance_id: &'a InstanceId,
    /// Its proxy route (the model and base URL in `config.yaml`).
    pub route: &'a ProxyRoute,
    /// SHA-256 of the copy's proxy token, when known.
    pub token_sha256: Option<&'a str>,
    /// The skills it carries (`None`: only the `SOUL.md` record is
    /// checked).
    pub skills: Option<&'a [SharedSkill]>,
    /// Model keys that must be nowhere in it.
    pub model_keys: &'a [&'a str],
}

/// B5k: before the lockdown, point copy `id`'s home at the proxy's current
/// address ([`HermesHome::rewrite_model_address`]), the one value a restart
/// changes (a Mode 1 proxy binds a new port each start). Writes nothing when
/// the address is unchanged. The value written comes from `route`, never
/// from the home. What is recorded: the copy's ID and the key name; no
/// file content, no path. Run [`check_home`] right after: it still fails
/// for every other difference.
///
/// # Errors
///
/// [`RuntimeError::Verify`] (`config`) for a home that is a link, or whose
/// `config.yaml` or model record is missing, unreadable or does not parse;
/// nothing is written then.
pub fn refresh_model_address(
    home: &HermesHome,
    id: &InstanceId,
    route: &ProxyRoute,
) -> Result<(), RuntimeError> {
    let done = home
        .rewrite_model_address(&route.base_url)
        .map_err(|_| verify_err(&["config"]))?;
    if done.config {
        batonly_core::elog!(
            "batonly-connector: Hermes copy {id}: model.base_url updated to the proxy's current address"
        );
    }
    if done.record {
        batonly_core::elog!(
            "batonly-connector: Hermes copy {id}: the model record's base_url updated to the proxy's current address"
        );
    }
    Ok(())
}

/// The copy's lockdown (instances.md § 3.2, § 5.3, § 5.4): fails with the
/// fields that differ.
/// - `config`: the template's checks ([`HermesHome::verify`]: lockdown,
///   switches, model record, `.env` shape, no `.op.env`);
/// - `model`: `custom` at the route's proxy and model, keyed by the copy's
///   own proxy token (when its hash is known), which is no model key;
/// - `env`: `.env`'s `A2A_PEER_TOKENS` holds the connector's control token
///   and at most the copy's own task token (`<instance id>`), nothing else;
/// - `soul`: `SOUL.md` is exactly the carried skills' text and matches its
///   record;
/// - `key_scan`: no model key anywhere in the home ([`key_scan`]).
///
/// # Errors
///
/// [`RuntimeError::Verify`] naming every failed field.
pub fn check_home(home: &HermesHome, want: &HomeExpectations<'_>) -> Result<(), RuntimeError> {
    let mut bad = Vec::new();
    if home.verify(&[]).is_err() {
        bad.push("config");
    }
    let model_ok = (|| {
        let text = std::fs::read_to_string(home.config_path()).ok()?;
        let doc = yaml_rust2::YamlLoader::load_from_str(&text).ok()?;
        let m = &doc.first()?["model"];
        let key = m["api_key"].as_str()?;
        let ok = m["provider"].as_str() == Some(HERMES_PROVIDER_CUSTOM)
            && m["base_url"].as_str() == Some(want.route.base_url.as_str())
            && m["default"].as_str() == Some(want.route.model.as_str())
            && want
                .token_sha256
                .is_none_or(|h| sha256_hex(key.as_bytes()) == h)
            && !want.model_keys.contains(&key);
        Some(ok)
    })()
    .unwrap_or(false);
    if !model_ok {
        bad.push("model");
    }
    let tokens = home.peer_tokens();
    let control = tokens
        .iter()
        .filter(|t| t.name == CONNECTOR_PEER_NAME)
        .count();
    let own = tokens
        .iter()
        .filter(|t| t.name == want.instance_id.as_str())
        .count();
    if control != 1 || own > 1 || control + own != tokens.len() {
        bad.push("env");
    }
    if want
        .skills
        .is_some_and(|sk| home.check_shared_skills(sk).is_err())
        || home.check_soul_record().is_err()
    {
        bad.push("soul");
    }
    match key_scan(home.root(), want.model_keys) {
        Ok(f) if f.is_empty() => {}
        _ => bad.push("key_scan"),
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(verify_err(&bad))
    }
}

impl HermesInstances {
    /// The copies' runtime. Call it inside a Tokio runtime.
    #[must_use]
    pub fn new(cfg: HermesInstancesConfig, events: Arc<dyn Fn(PoolEvent) + Send + Sync>) -> Self {
        let tokens = Arc::new(Mutex::new(BTreeMap::new()));
        let pool = pool::Pool::new(cfg.clone(), events, Arc::clone(&tokens));
        Self { cfg, pool, tokens }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &HermesInstancesConfig {
        &self.cfg
    }

    /// The home of copy `id` (not read or checked).
    ///
    /// # Errors
    ///
    /// A bad data directory.
    pub fn home(&self, id: &InstanceId) -> Result<HermesHome, RuntimeError> {
        HermesHome::instance_at(&self.cfg.connector_dir, id.as_str())
            .map(|h| h.with_lookup(self.cfg.copy_lookup(id)))
            .map_err(|e| profile_err(&e))
    }

    /// Where the copies' homes live.
    #[must_use]
    pub fn homes_root(&self) -> PathBuf {
        let mut p = self.cfg.connector_dir.clone();
        p.extend(HERMES_INSTANCE_HOMES_DIR.split('/'));
        p
    }

    fn model_keys(&self) -> Vec<&str> {
        self.cfg.model_keys.iter().map(Secret::expose).collect()
    }

    fn token_hash(&self, id: &InstanceId) -> Option<String> {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(|r| r.token_sha256.clone())
    }

    fn payer_of(rec: &RuntimeRecord) -> Option<Payer> {
        match rec.data.get("payer")?.as_str()? {
            "provider" => Some(Payer::Provider),
            "requester" => Some(Payer::Requester),
            _ => None,
        }
    }

    /// Register copy `rec`'s proxy profile from its home (the token in its
    /// `config.yaml`), disabled: at connector start, since the proxy keeps
    /// profiles in memory only. Once per copy and process.
    ///
    /// # Errors
    ///
    /// Already registered (`already_registered`: a running copy's profile is
    /// never swapped under it), no home, no token in it, a model key in its
    /// place, no proxy for its payer, or the proxy's refusal.
    pub fn register_profile(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        let payer = Self::payer_of(rec).ok_or_else(|| write_err("no_payer"))?;
        let home = self.home(&rec.instance_id)?;
        let token = config_api_key(&home).ok_or_else(|| write_err("no_proxy_token"))?;
        // A model key there is never registered as the copy's token.
        if self.model_keys().contains(&token.as_str()) {
            return Err(write_err("model_key_in_home"));
        }
        let route = self.cfg.route(payer)?;
        let pid = profile_id(&rec.instance_id)?;
        let probe = Secret::generate_probe();
        // Recorded first (a start reads it), and only once.
        {
            let mut map = self
                .tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.contains_key(&rec.instance_id) {
                return Err(write_err("already_registered"));
            }
            map.insert(
                rec.instance_id.clone(),
                Registered {
                    token_sha256: sha256_hex(token.as_bytes()),
                    probe: probe.clone(),
                },
            );
        }
        let added = route.profiles.add_profile(
            pid,
            ProfileSpec {
                token: Secret::new(token),
                payer: proxy_payer(payer),
                refuse_tools: true,
                allowed_tools: self.cfg.proxy_tools_allowed(),
                probe_secret: Some(probe),
                // A Hermes gateway fails the turn on a 403.
                idle_refusal: batonly_proxy::IdleRefusal::Forbidden,
            },
        );
        if added.is_err() {
            self.tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&rec.instance_id);
            return Err(write_err("proxy_add_profile"));
        }
        self.pool.set_payer(&rec.instance_id, payer);
        Ok(())
    }

    /// The lockdown on copy `id`'s home ([`check_home`]), with the skills
    /// it carries.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Verify`] naming the failed fields.
    pub async fn check(
        &self,
        id: &InstanceId,
        payer: Payer,
        skills: Vec<SharedSkill>,
    ) -> Result<(), RuntimeError> {
        let home = self.home(id)?;
        let route = self.cfg.route(payer)?.clone();
        let hash = self.token_hash(id);
        let keys: Vec<String> = self.model_keys().into_iter().map(str::to_owned).collect();
        let id = id.clone();
        // It reads every file of the home: off the async threads.
        tokio::task::spawn_blocking(move || {
            let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
            check_home(
                &home,
                &HomeExpectations {
                    instance_id: &id,
                    route: &route,
                    token_sha256: hash.as_deref(),
                    skills: Some(&skills),
                    model_keys: &keys,
                },
            )
        })
        .await
        .map_err(|_| write_err("check_task"))?
    }

    /// Before every turn (§ 2.4): the copy's `SOUL.md` is still the text the
    /// connector wrote (its record). A mismatch is `skills_changed_outside
    /// {files: ["SOUL.md"]}`: the runtime can't write it, so something else
    /// did.
    ///
    /// # Errors
    ///
    /// The files that changed.
    pub fn check_before_turn(&self, id: &InstanceId) -> Result<(), Vec<String>> {
        let home = self.home(id).map_err(|_| vec!["SOUL.md".to_owned()])?;
        home.check_soul_record()
            .map_err(|_| vec!["SOUL.md".to_owned()])
    }

    /// Whether copy `id`'s `SOUL.md` is what the connector wrote, distinguishing
    /// a file that differs from one that could not be read.
    #[must_use]
    pub fn soul_check(&self, id: &InstanceId) -> SoulCheck {
        let Ok(home) = self.home(id) else {
            return SoulCheck::Unreadable;
        };
        match home.check_soul_record() {
            Ok(()) => SoulCheck::Intact,
            Err(ProfileError::Io { .. }) => SoulCheck::Unreadable,
            Err(_) => SoulCheck::Changed,
        }
    }

    /// Start (or find) copy `id`'s gateway for task `task_id`, under the
    /// § 7.2 guards; see [`pool::Pool::ensure_running`].
    pub async fn ensure_running(&self, id: &InstanceId, task_id: &str) -> StartState {
        self.pool.ensure_running(id, task_id).await
    }

    /// Wait for [`Self::ensure_running`] to settle (tests and the contract
    /// suite; PR 6 polls it instead, to report `waiting_on`).
    pub async fn wait_running(
        &self,
        id: &InstanceId,
        task_id: &str,
        within: Duration,
    ) -> StartState {
        self.pool.wait_running(id, task_id, within).await
    }

    /// Task `task_id` of copy `id` now runs (§ 5.3): its proxy profile is
    /// enabled before the turn goes to the gateway, and the gateway isn't
    /// idle. Returns the gateway to send this task's turn through: **PR 6
    /// uses this handle only**, never one kept from an earlier task (after a
    /// restart the copy has a new gateway; [`InstanceGateway`]).
    ///
    /// # Errors
    ///
    /// The copy has no running gateway (it stopped, or a lifecycle step
    /// holds it), or the proxy refused; nothing changed then.
    pub fn task_started(
        &self,
        id: &InstanceId,
        task_id: &str,
    ) -> Result<InstanceGateway, RuntimeError> {
        self.pool.task_started(id, task_id)
    }

    /// A task of copy `id` ended: the last one disables its proxy profile
    /// (§ 5.3), and the gateway's idle time starts.
    pub async fn task_ended(&self, id: &InstanceId) {
        self.pool.task_ended(id).await;
    }

    /// A task that waited ended otherwise (canceled, failed elsewhere).
    pub fn forget_waiter(&self, task_id: &str) {
        self.pool.forget_waiter(task_id);
    }

    /// Idle stop and RSS restart (§ 7.2); PR 6 runs it every minute.
    pub async fn tick(&self) {
        self.pool.tick().await;
    }

    /// Tests (feature `test-util`): start gateways with no process, as
    /// `start` says.
    #[cfg(all(any(test, feature = "test-util"), not(windows)))]
    pub fn set_fake_start(&self, f: FakeStart) {
        self.pool.set_fake_start(f);
    }

    /// `guards.hermes` (§ 9).
    pub async fn guards(&self) -> HermesGuards {
        self.pool.guards().await
    }

    /// Close the pool for good, at once (no await): no gateway starts after
    /// this, whoever asks. [`Self::shutdown`] closes it too.
    pub fn close(&self) {
        self.pool.close();
    }

    /// Stop every running copy gateway (connector shutdown). The pool is
    /// closed for good first: no gateway starts after this, whoever asks.
    pub async fn shutdown(&self) {
        self.pool.stop_all().await;
    }

    /// Copy `id`'s running gateway, if any.
    #[must_use]
    pub fn gateway(&self, id: &InstanceId) -> Option<InstanceGateway> {
        self.pool.gateway(id)
    }

    /// A copy failed to start: let the next task try again (B's retry).
    pub fn clear_failure(&self, id: &InstanceId) {
        self.pool.clear_failure(id);
    }

    /// Why copy `id`'s gateway start failed (the starts tried, what failed
    /// last), while it stays failed: until [`Self::clear_failure`], which a
    /// passing [`InstanceRuntime::verify`] (B's `instance retry`) does.
    #[must_use]
    pub fn start_failure(&self, id: &InstanceId) -> Option<(u32, String)> {
        self.pool.start_failure(id)
    }

    /// Make copy `id` carry exactly `want` (its approved skills as they are
    /// today, § 2.4): its `SOUL.md` and the record beside it are rewritten,
    /// with no gateway running on the home and none starting meanwhile. A
    /// copy with no home carries nothing yet (its create writes the set);
    /// a pin that cannot be carried (the file changed since the approval)
    /// is [`RuntimeError::SkillCopy`], and the copy is failed or left
    /// unsynced by the caller.
    ///
    /// # Errors
    ///
    /// As [`carried_skills`], or the home could not be written.
    pub async fn sync_skills(
        &self,
        id: &InstanceId,
        want: &crate::instances::CarriedSkills,
    ) -> Result<(), RuntimeError> {
        self.sync_skills_with(id, want, || async {}).await
    }

    /// [`Self::sync_skills`], running `during` once the gateway is stopped
    /// and fenced and before the home is written (tests look at what a start
    /// does then).
    async fn sync_skills_with<F, Fut>(
        &self,
        id: &InstanceId,
        want: &crate::instances::CarriedSkills,
        during: F,
    ) -> Result<(), RuntimeError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let skills = carried_skills(&self.cfg.connector_dir, &self.cfg.agent, want)?;
        let _fence = self.stop_gone(id).await?;
        during().await;
        let home = self.home(id)?;
        // No link followed: a root that is a link, or not a directory, is
        // never written through.
        match std::fs::symlink_metadata(home.root()) {
            Ok(m) if m.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            _ => return Err(write_err("home")),
        }
        home.write_shared_skills(&skills).map_err(|e| match e {
            ProfileError::Value { .. } => RuntimeError::SkillCopy {
                skill: skills.first().map_or_else(String::new, |s| s.name.clone()),
            },
            other => profile_err(&other),
        })
    }

    /// Rewrite `.env`'s tokens: the connector's control token kept, the
    /// task token set to `task` (or removed).
    fn write_tokens(home: &HermesHome, task: Option<&str>) -> Result<(), RuntimeError> {
        let facts = home.gateway_facts().map_err(|e| profile_err(&e))?;
        let peers = task
            .map(|t| {
                vec![PeerToken {
                    name: home.agent().to_owned(),
                    token: t.to_owned(),
                }]
            })
            .unwrap_or_default();
        let env = GatewayEnv {
            port: facts.port,
            connector: PeerToken {
                name: CONNECTOR_PEER_NAME.into(),
                token: facts.connector_token,
            },
            peers,
            max_turns: HERMES_MAX_TURNS_CAP,
            reply_timeout_s: REPLY_TIMEOUT_S,
            drain_timeout_s: DRAIN_TIMEOUT_S,
        };
        home.write_env(&env).map_err(|e| profile_err(&e))
    }

    /// Stop the gateway of copy `id` (pool first, then a gateway an earlier
    /// connector left on the home, by its spawn record only) and check
    /// nothing serves the home any more.
    ///
    /// Returns the fence that keeps the pool from starting a gateway on the
    /// home ([`pool::Fence`]): the caller holds it while it rewrites `.env`
    /// or deletes the home, so no start races the step.
    async fn stop_gone(&self, id: &InstanceId) -> Result<pool::Fence, RuntimeError> {
        let fence = self.pool.fence(id);
        self.pool.stop(id, GatewayCause::Lifecycle).await;
        let home = self.home(id)?;
        // Even with the home gone (the instance sweep may have quarantined
        // it, gateway and all): the spawn record lies beside it, out of the
        // gateway's reach. On Unix the copy's own rule applies
        // (`stop_copy_group`): a group proven the copy's is stopped; a group
        // that is gone, or provably not ours (recorded in another boot), has
        // its record cleared; anything else (not proven either way, an
        // unreadable record, a group that survives) is never reported gone.
        #[cfg(unix)]
        if let Err(group) =
            super::supervisor::stop_copy_group(&home, self.cfg.supervisor.stop_grace).await
        {
            match group {
                Some(group) => batonly_core::elog!(
                    "batonly-connector: Hermes copy {id}: its gateway (process group {group}) may still be running after a stop; it is tried again, and B can check it (`ps -g {group}`) and stop it with `kill -KILL -- -{group}` (instances.md § 4.8)"
                ),
                None => batonly_core::elog!(
                    "batonly-connector: Hermes copy {id}: its spawn record ({}) can't be read, so its gateway may still be running; it is tried again (instances.md § 4.8)",
                    home.spawn_record_path().display()
                ),
            }
            return Err(write_err("gateway_still_running"));
        }
        #[cfg(not(unix))]
        pool::stop_leftover(&home, self.cfg.supervisor.stop_grace).await;
        if pool::still_serving(&home).await {
            batonly_core::elog!(
                "batonly-connector: Hermes copy {id}: a gateway still answers on its home's control channel after a stop; it is tried again"
            );
            return Err(write_err("gateway_still_running"));
        }
        Ok(fence)
    }
}

pub(super) fn proxy_payer(p: Payer) -> batonly_proxy::Payer {
    match p {
        Payer::Provider => batonly_proxy::Payer::Provider,
        Payer::Requester => batonly_proxy::Payer::Requester,
    }
}

/// Bytes under `p`, not following symlinks.
fn dir_size(p: &Path) -> std::io::Result<u64> {
    dir_size_at(p, 0)
}

/// Deepest tree a measure walks: a copy's tree is never this deep, and a
/// loop the walk cannot see (a mount, a bind) must end in an error, not a
/// stack overflow (B1B-07).
const MEASURE_MAX_DEPTH: u32 = 64;

fn dir_size_at(p: &Path, depth: u32) -> std::io::Result<u64> {
    if depth > MEASURE_MAX_DEPTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the copy's tree is nested too deep to measure",
        ));
    }
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    if m.is_dir() {
        let mut total = 0u64;
        // A directory (or an entry) that vanished since the look above is
        // zero, as a vanished file is (B3A-06): the walk reads a tree an
        // agent may be changing.
        let rd = match std::fs::read_dir(p) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        for e in rd {
            match e {
                Ok(e) => {
                    total = total.saturating_add(dir_size_at(&e.path(), depth + 1)?);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    } else if m.is_file() {
        Ok(m.len())
    } else {
        Ok(0)
    }
}

/// Copy `from` (a file or a directory tree) to `to`, never following a
/// symlink. Returns the bytes copied.
fn copy_plain(from: &Path, to: &Path) -> std::io::Result<u64> {
    let m = match std::fs::symlink_metadata(from) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    if m.is_dir() {
        crate::instances::paths::make_private_dir(to, false)?;
        let mut total = 0;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            total += copy_plain(&e.path(), &to.join(e.file_name()))?;
        }
        Ok(total)
    } else if m.is_file() {
        std::fs::copy(from, to)
    } else {
        Ok(0)
    }
}

/// What an export of a copy holds (§ 4.8): Hermes's session store and its
/// A2A conversation logs.
const EXPORTED: &[&str] = &[
    "state.db",
    "state.db-wal",
    "state.db-shm",
    "state.db-journal",
    "a2a_conversations",
];

#[async_trait]
impl InstanceRuntime for HermesInstances {
    #[allow(clippy::too_many_lines)] // one sequence, in order
    async fn create(&self, spec: &InstanceSpec) -> Result<RuntimeRecord, RuntimeError> {
        let id = &spec.instance_id;
        let home_root = HermesHome::instance_root_for(&self.cfg.connector_dir, id.as_str())
            .map_err(|e| profile_err(&e))?;
        if spec.dir != home_root {
            return Err(write_err("dir_mismatch"));
        }
        per_requester_supported().map_err(write_err)?;
        if cfg!(windows) && !windows_home_path_ok(&home_root.to_string_lossy()) {
            return Err(write_err("path_too_long"));
        }
        let skills = carried_skills(&self.cfg.connector_dir, &self.cfg.agent, &spec.skills)?;
        let route = self.cfg.route(spec.payer)?.clone();
        // No gateway runs on the home while it is (re)written, and none
        // starts (the fence).
        let _fence = self.stop_gone(id).await?;
        // A re-run after a crash keeps the tokens the home already has (the
        // proxy profile is registered again below), unless the payer
        // changed: then the copy gets a new proxy token, and the old one is
        // dropped from both proxies below. The task token is the manager's
        // to add, so it is dropped here.
        let existing = HermesHome::instance_at(&self.cfg.connector_dir, id.as_str())
            .ok()
            .map(|h| h.with_lookup(self.cfg.copy_lookup(id)));
        let same_route = existing.as_ref().is_some_and(|h| {
            std::fs::read_to_string(h.config_path())
                .ok()
                .and_then(|t| yaml_rust2::YamlLoader::load_from_str(&t).ok())
                .and_then(|d| {
                    d.first()?["model"]["base_url"]
                        .as_str()
                        .map(|u| u == route.base_url)
                })
                .unwrap_or(false)
        });
        let old_key = existing
            .as_ref()
            .and_then(config_api_key)
            .filter(|_| same_route);
        let old_ctl = existing.as_ref().and_then(|h| {
            h.peer_tokens()
                .into_iter()
                .find(|t| t.name == CONNECTOR_PEER_NAME)
        });
        let proxy_token = old_key
            .filter(|k| !self.model_keys().contains(&k.as_str()))
            .map_or_else(Secret::generate, Secret::new);
        let port = free_loopback_port()
            .map_err(|e| write_err(&format!("port_{:?}", e.kind()).to_lowercase()))?;
        let profile = SharedProfile {
            name: id.as_str().to_owned(),
            model: ModelEndpoint {
                provider: HERMES_PROVIDER_CUSTOM.into(),
                model: route.model.clone(),
                base_url: Some(route.base_url.clone()),
                api_key: Some(proxy_token.expose().to_owned()),
            },
            extra_toolsets: Vec::new(),
            lookup: self.cfg.copy_lookup(id),
        };
        let env = GatewayEnv {
            port,
            connector: old_ctl.unwrap_or_else(|| PeerToken::mint(CONNECTOR_PEER_NAME)),
            peers: Vec::new(),
            max_turns: HERMES_MAX_TURNS_CAP,
            reply_timeout_s: REPLY_TIMEOUT_S,
            drain_timeout_s: DRAIN_TIMEOUT_S,
        };
        let home = HermesHome::write_instance(&self.cfg.connector_dir, &profile, &env)
            .map_err(|e| profile_err(&e))?;
        home.write_shared_skills(&skills).map_err(|e| match e {
            ProfileError::Value { .. } => RuntimeError::SkillCopy {
                skill: skills.first().map_or_else(String::new, |s| s.name.clone()),
            },
            other => profile_err(&other),
        })?;
        // The proxy profile: a fresh registration with this home's token,
        // after any earlier one is gone from both proxies (a payer change
        // leaves no old token live in the other).
        let pid = profile_id(id)?;
        for r in [&self.cfg.provider, &self.cfg.requester]
            .into_iter()
            .flatten()
        {
            match r.profiles.remove_profile(&pid).await {
                Ok(()) | Err(ProxyError::UnknownProfile(_)) => {}
                Err(_) => return Err(write_err("proxy_remove_profile")),
            }
        }
        let probe = Secret::generate_probe();
        route
            .profiles
            .add_profile(
                pid,
                ProfileSpec {
                    token: proxy_token.clone(),
                    payer: proxy_payer(spec.payer),
                    refuse_tools: true,
                    allowed_tools: self.cfg.proxy_tools_allowed(),
                    probe_secret: Some(probe.clone()),
                    // A Hermes gateway fails the turn on a 403.
                    idle_refusal: batonly_proxy::IdleRefusal::Forbidden,
                },
            )
            .map_err(|_| write_err("proxy_add_profile"))?;
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                id.clone(),
                Registered {
                    token_sha256: sha256_hex(proxy_token.expose().as_bytes()),
                    probe,
                },
            );
        self.pool.set_payer(id, spec.payer);
        Ok(RuntimeRecord {
            instance_id: id.clone(),
            data: json!({
                "kind": RECORD_KIND,
                "home": home.root(),
                "payer": spec.payer.as_str(),
                "spawn_record": home.spawn_record_path(),
            }),
        })
    }

    /// The copy's whole lockdown, and what a connector start needs of it
    /// (B1B-05): its proxy profile is registered (a copy the process has
    /// not seen yet is registered here, so a retried copy needs nothing
    /// more than `create` and `verify`), its home and skills pass
    /// [`check_home`], and a gateway start that failed is given another
    /// chance by the next task, **only once the lockdown has passed**.
    ///
    /// The registration comes **before** the check, as the start registers
    /// every copy with a home: a home that then fails the lockdown stays
    /// registered (disabled) for the rest of the process, and on that first
    /// pass the token-hash part of the check is trivially true (the hash was
    /// just taken from the same file). An unregistered copy with no token
    /// fails as a write error, not a verify error with field names.
    async fn verify(&self, rec: &RuntimeRecord, spec: &InstanceSpec) -> Result<(), RuntimeError> {
        let skills = carried_skills(&self.cfg.connector_dir, &self.cfg.agent, &spec.skills)?;
        if self.token_hash(&rec.instance_id).is_none() {
            self.register_profile(rec)?;
        }
        {
            let home = self.home(&rec.instance_id)?;
            let route = self.cfg.route(spec.payer)?.clone();
            let id = rec.instance_id.clone();
            tokio::task::spawn_blocking(move || refresh_model_address(&home, &id, &route))
                .await
                .map_err(|_| write_err("refresh_task"))??;
        }
        self.check(&rec.instance_id, spec.payer, skills).await?;
        self.pool.clear_failure(&rec.instance_id);
        Ok(())
    }

    async fn add_token(
        &self,
        rec: &RuntimeRecord,
        token: &RuntimeToken,
    ) -> Result<(), RuntimeError> {
        // The gateway reads `.env` at start: stop it, and the next task
        // starts it with the new token (§ 3.3: that copy only).
        let _fence = self.stop_gone(&rec.instance_id).await?;
        let home = self.home(&rec.instance_id)?;
        Self::write_tokens(&home, Some(token.expose()))
    }

    async fn remove_token(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        if let Ok(pid) = profile_id(&rec.instance_id) {
            for route in [&self.cfg.provider, &self.cfg.requester]
                .into_iter()
                .flatten()
            {
                let _ = route.profiles.set_profile_enabled(&pid, false);
            }
        }
        let _fence = self.stop_gone(&rec.instance_id).await?;
        let home = self.home(&rec.instance_id)?;
        if !home.dotenv_path().exists() {
            return Ok(());
        }
        Self::write_tokens(&home, None)
    }

    async fn abort_sessions(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        // A copy's sessions run in its gateway alone: stopping it (drain,
        // then the group killed after the grace) ends them.
        self.stop_gone(&rec.instance_id).await.map(drop)
    }

    async fn purge(&self, rec: &RuntimeRecord) -> Result<(), RuntimeError> {
        // § 4.8: stop only the group of the copy's own spawn record, check
        // it is gone, then delete the home (no start meanwhile: the fence).
        let _fence = self.stop_gone(&rec.instance_id).await?;
        let pid = profile_id(&rec.instance_id)?;
        for route in [&self.cfg.provider, &self.cfg.requester]
            .into_iter()
            .flatten()
        {
            match route.profiles.remove_profile(&pid).await {
                Ok(()) | Err(ProxyError::UnknownProfile(_)) => {}
                Err(_) => return Err(write_err("proxy_remove_profile")),
            }
        }
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&rec.instance_id);
        self.pool.forget(&rec.instance_id);
        let home = self.home(&rec.instance_id)?;
        for p in home.sibling_records() {
            match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(write_err(&format!("io_{:?}", e.kind()).to_lowercase()));
                }
                _ => {}
            }
        }
        // No live token is left by the purge on its own (the sweep may call
        // it before the manager's own token removal): the gateway is gone
        // (above), and the home goes with its `.env`, by the namespace's
        // rules (no symlink followed, nothing outside it).
        let io = |e: std::io::Error| write_err(&format!("io_{:?}", e.kind()).to_lowercase());
        crate::instances::Namespace::with_sibling_orphans(self.homes_root())
            .and_then(|ns| ns.remove_instance_dir(&rec.instance_id))
            .map_err(io)?;
        Ok(())
    }

    async fn export(&self, rec: &RuntimeRecord, out: &Path) -> Result<u64, RuntimeError> {
        let home = self.home(&rec.instance_id)?;
        let mut total = 0;
        for name in EXPORTED {
            total += copy_plain(&home.root().join(name), &out.join(name))
                .map_err(|e| write_err(&format!("io_{:?}", e.kind()).to_lowercase()))?;
        }
        Ok(total)
    }

    async fn list_namespace(&self) -> Result<Vec<NamespaceEntry>, RuntimeError> {
        let mut ids: BTreeSet<InstanceId> = self.pool.ids().into_iter().collect();
        ids.extend(
            self.tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .cloned(),
        );
        // A gateway an earlier connector left on a home (§ 4.9 step 4: by
        // its spawn record only).
        // Homes, and the spawn records beside them (a home the sweep
        // quarantined leaves its record, and its gateway may still run).
        let root = self.homes_root();
        let suffix = format!(".{}", super::profile::SPAWN_RECORD);
        let names: Vec<String> = tokio::task::spawn_blocking(move || {
            std::fs::read_dir(&root)
                .map(|rd| {
                    rd.flatten()
                        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        let mut found = BTreeSet::new();
        for n in names {
            let id = n.strip_suffix(&suffix).unwrap_or(&n);
            if let Ok(id) = id.parse::<InstanceId>() {
                found.insert(id);
            }
        }
        for id in found {
            if let Ok(home) = self.home(&id)
                && pool::still_serving(&home).await
            {
                ids.insert(id);
            }
        }
        Ok(ids
            .into_iter()
            .map(|instance_id| NamespaceEntry { instance_id })
            .collect())
    }

    async fn remove_orphan(&self, id: &InstanceId) -> Result<(), RuntimeError> {
        let _fence = self.stop_gone(id).await?;
        let pid = profile_id(id)?;
        for route in [&self.cfg.provider, &self.cfg.requester]
            .into_iter()
            .flatten()
        {
            match route.profiles.remove_profile(&pid).await {
                Ok(()) | Err(ProxyError::UnknownProfile(_)) => {}
                Err(_) => return Err(write_err("proxy_remove_profile")),
            }
        }
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
        self.pool.forget(id);
        // The gateway is gone: its records beside the home go too (the
        // directory is the sweep's, quarantined or not).
        let home = self.home(id)?;
        for p in home.sibling_records() {
            match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(write_err(&format!("io_{:?}", e.kind()).to_lowercase()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn measure(&self, rec: &RuntimeRecord) -> Result<u64, RuntimeError> {
        // Q2 (#597): the home minus Hermes's bundled `skills/`.
        let home = self.home(&rec.instance_id)?;
        let io = |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                // The depth bound ([`MEASURE_MAX_DEPTH`]), the one error
                // of this kind the walk makes.
                write_err("tree_too_deep")
            } else {
                write_err(&format!("io_{:?}", e.kind()).to_lowercase())
            }
        };
        // The walk reads every file's size: off the async threads (links
        // are never followed).
        let root = home.root().to_path_buf();
        let (all, bundled) = tokio::task::spawn_blocking(move || {
            let all = dir_size(&root)?;
            Ok::<_, std::io::Error>((all, dir_size(&root.join("skills"))?))
        })
        .await
        .map_err(|_| write_err("io_join"))?
        .map_err(io)?;
        Ok(all.saturating_sub(bundled))
    }
}
