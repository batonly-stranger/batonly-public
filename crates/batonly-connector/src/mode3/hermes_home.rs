//! A Hermes attempt's throwaway home and gateway ([mode3.md § 7.2] step 4),
//! its teardown and the orphan sweep (§ 7.6).
//!
//! Each Hermes attempt runs in its own `HERMES_HOME` at
//! `<data>/mode3/<task>/hermes/`, built from B's approved template
//! ([`super::template`]), with its own gateway process, deleted when the
//! attempt ends.
//!
//! **No file from the sandbox reaches this home, and none is parsed on this
//! machine.** The home is where the gateway reads its config, `.env`,
//! `SOUL.md`, skills, plugins, hooks and (as its working directory) project
//! context files. Hermes still records its own data there (transcripts,
//! `state.db`, logs), tool output included as text in them; it never copies
//! a sandbox file in, and never hands one to a parser here:
//! - its SSH backend would copy the remote `~/.hermes` tree back when it
//!   retires an environment (spike #5, finding 7). The `ssh` wrapper refuses
//!   that copy-back ([`super::wrapper::check_hermes_command`]) and any Hermes
//!   call whose output or error stream is a file
//!   ([`super::wrapper::output_is_a_file`]), so the sync-back fails; the
//!   config also sets `terminal.sync_back_max_bytes: -1`, so Hermes would
//!   skip extracting one anyway. The upload of the approved skills to the
//!   sandbox still runs;
//! - a reply naming a sandbox file as media would be fetched into
//!   `cache/documents/`; the gateway runs with media delivery strict
//!   (`HERMES_MEDIA_DELIVERY_STRICT=1` and `gateway.strict: true`), which
//!   turns that fetch off;
//! - a tool result over Hermes's size threshold (or a model step's results
//!   over its turn budget) would be saved whole in `cache/spillover/`
//!   (`tools/tool_result_storage.py`), a terminal command's output over
//!   `tool_output.max_bytes` teed to `cache/terminal-output/`
//!   (`tools/environments/base_output.py`), and an oversized command saved
//!   as a script in `cache/blocked-scripts/` (`tools/approval_floors.py`).
//!   The connector puts an empty regular file at each of those paths
//!   ([`OUTPUT_BLOCKS`]), so Hermes can't create the directory: its write
//!   fails, and it keeps the result in the sandbox's temp directory or
//!   truncates it, as it does for any failed write. The check refuses the
//!   home unless each file is still there, empty;
//! - the `file` toolset, whose `read_file` would parse a sandbox file in the
//!   gateway process, is off (see "No `file` toolset" below).
//!
//! The checks below are the second line: they find a home that changed
//! anyway, before the gateway reads it again.
//!
//! [`AttemptHome::build`]:
//! - re-checks the template against B's approval
//!   ([`super::template::mode3_template_ok`]) and copies `SOUL.md` and
//!   `skills/` (never the template's `config.yaml`), hashing every byte it
//!   copies against the approval;
//! - writes the connector's own `config.yaml` ([`AttemptConfig`]):
//!   `terminal.backend: ssh` to `rh-<attempt>` as `batonly` with the
//!   attempt's key, `cwd: /home/batonly/work`, `home_mode: profile`, an empty
//!   `env_passthrough`, the § 7.4 toolset allowlist
//!   (`platform_toolsets.a2a: [terminal]`) with every other known or
//!   registered toolset in `agent.disabled_toolsets`, the Mode 2 proxy as the
//!   model (the attempt's own token, [`AttemptProxy`], through
//!   `model.key_env`), memory, tool search and side
//!   model calls off, and the Mode 3 convention in the A2A platform hint;
//! - puts the attempt's secrets, `API_SERVER_KEY`, the per-attempt peer
//!   token (`A2A_PEER_TOKENS`) and the Mode 2 proxy token
//!   ([`PROXY_TOKEN_VAR`]), in the gateway's environment
//!   ([`AttemptSecrets`]), never in a file in the home: Hermes reads each of
//!   them from its process environment when `.env` doesn't set it. `.env`
//!   is the header line alone ([`DOTENV_TEXT`]): Hermes loads it on every
//!   turn, `PATH` included (PR #370, wiring requirement 1), so
//!   [`check_attempt_dotenv`] refuses any key in it. (It stays a regular
//!   file so the managed-scope path under it is never a directory.) The
//!   full check runs before every gateway start,
//!   crash restarts included (the supervisor's precheck), and is
//!   [`AttemptHome::check_before_turn`]: the whole home tree holds only the
//!   expected entries, each of its type, with no symbolic link anywhere
//!   ([`precheck_home`]); `.env` and `config.yaml` (and its backups) are
//!   byte for byte as written, `config.yaml` also read strictly
//!   ([`check_attempt_config`]); `SOUL.md` and every template file have
//!   the bytes B approved; the shims are there;
//! - writes the attempt's `ssh`/`scp` shims
//!   ([`super::wrapper::write_hermes_shims`]), whose directory is first on
//!   the gateway's `PATH` (then the system directories only), in a cleared
//!   environment with `HOME` and `TMPDIR` inside the home and no
//!   `SSH_AUTH_SOCK` ([`HermesHome::gateway_command`]). Non-secret listener
//!   settings (ports, limits) go in that environment, never in `.env`.
//!
//! The gateway runs under the existing [`GatewaySupervisor`] (own process
//! group, spawn record). [`AttemptHome::live_attempt`] fills the wrapper's
//! record with `local_root` = this home (wiring requirement 2).
//! [`AttemptHome::teardown`] and [`sweep`] stop the gateway's group, remove
//! `<data>/mode3-bin/<attempt>/` (wiring requirement 3) and the attempt's
//! directory, and touch nothing outside `<data>/mode3/` and
//! `<data>/mode3-bin/`: never B's own Hermes home.
//!
//! **Wiring ([`super::host`]).** The attempt host calls
//! [`AttemptHome::check_before_turn`] before every submit to the attempt's
//! gateway (through the orchestrator's check before a turn): it runs the home
//! check (which the supervisor also runs before every gateway start) and
//! requires the gateway's A2A port to be shown its own for the current start,
//! which the supervisor checks after every start, crash restarts included
//! (M3-09). It registers the attempt's own proxy token with
//! [`AttemptProxy::register`] before the build and ends it with
//! [`AttemptProxy::end`] (#454 item 4), calls [`AttemptHome::teardown`] at the
//! end of every attempt, and runs [`sweep`] at connector start and every 10
//! minutes, with a live set that includes the attempts still being built
//! (their `<data>/mode3/<task>/` exists before the home does).
//!
//! **Toolset keys (pinned Hermes `b5f15a6d`).** `platform_toolsets.<platform>`
//! is the explicit list `hermes_cli/tools_config.py` `_get_platform_tools`
//! starts from (the A2A platform's key is `a2a`), and `agent.disabled_toolsets`
//! is subtracted last, at tool granularity (`model_tools._select_tool_names`).
//! With both, the pinned Hermes resolves the `terminal` toolset only:
//! `terminal` and `process_manage` (`toolsets.py`). Without
//! `platform_toolsets` the `a2a` platform falls back to the `hermes-a2a`
//! composite, which `disabled_toolsets` then has to cut down.
//!
//! **No `file` toolset.** Its tools run part of their work in the gateway
//! process, on this machine: `read_file` fetches a document-like file's
//! bytes from the sandbox and parses them here (SQLite, zip and XML, a
//! native document converter, `pdftotext`), and `write_file`/`patch` parse
//! what they read back. A sandbox file must never be input to a parser on
//! B, and Hermes has no setting that turns that extraction off (and
//! disables tools only a toolset at a time), so the whole toolset stays
//! off: the agent reads and writes files with `terminal` in the sandbox,
//! where the output is text.
//!
//! [mode3.md § 7.2]: ../../../../docs/protocol/mode3.md

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_proxy::Secret;
use sha2::Digest as _;
use yaml_rust2::Yaml;

use super::dirfd::Pinned;
use super::registry::{FileRegistry, LiveAttempt};
use super::template::{self, CONVENTION, WORK_DIR};
use super::{AttemptName, CallLimits, Mode3Runtime, SSH_USER, trust, wrapper};
use crate::lockdown::HERMES_KNOWN_TOOLSETS;
use crate::runtime::hermes::profile::{
    A2A_HINT_APPEND, AUXILIARY_OFF, CONNECTOR_PEER_NAME, HERMES_MAX_TURNS_CAP, HermesHome,
    Mode3Launch, OP_DOTENV, PeerToken, own_hermes_homes, plain_name, random_hex, remove_any,
    write_private, yaml_str,
};
use crate::runtime::hermes::supervisor::{
    GatewaySupervisor, SupervisorConfig, VersionGate, group_alive, recorded_group,
    stop_recorded_gateway,
};

/// Attempt directories live in `<data>/mode3/`.
pub const ATTEMPTS_DIR: &str = "mode3";
/// The Hermes home inside an attempt directory.
pub const HOME_DIR: &str = "hermes";
/// The file in an attempt directory naming its attempt, so the sweep can
/// find its shims.
pub const ATTEMPT_MARKER: &str = "attempt.name";
/// The variable holding the Mode 2 proxy token, named by
/// `model.key_env` (`hermes_cli/runtime_provider_custom.py`
/// `_model_cfg_key_env_for`: read only for the configured `model.base_url`).
pub const PROXY_TOKEN_VAR: &str = "MODE2_PROXY_TOKEN";
/// The attempt's secrets, in the gateway's environment ([`AttemptSecrets`]),
/// in order. Never in the home.
pub const SECRET_VARS: &[&str] = &["API_SERVER_KEY", "A2A_PEER_TOKENS", PROXY_TOKEN_VAR];
/// The only line of an attempt's `.env`.
pub const DOTENV_HEADER: &str = "# Written by the Batonly connector (Mode 3 attempt). No values: the gateway's secrets are in its environment.";
/// The whole of an attempt's `.env`.
pub const DOTENV_TEXT: &str = concat!(
    "# Written by the Batonly connector (Mode 3 attempt). No values: the gateway's secrets are in its environment.",
    "\n"
);
/// The first line of an attempt's `config.yaml`.
pub const CONFIG_HEADER: &str = "# Written by the Batonly connector (Mode 3 attempt). Do not edit.";
/// The Hermes platform the connector submits on.
pub const PLATFORM: &str = "a2a";
/// The toolsets a Mode 3 attempt has (§ 7.4). Never `file`: see the
/// module docs.
pub const ALLOWED_TOOLSETS: &[&str] = &["terminal"];
/// Where the reviewed Hermes would write tool output (or an oversized
/// command) on this machine during a turn: an oversized tool result
/// (`tools/tool_result_storage.py` `SPILLOVER_SUBDIR`), a terminal
/// command's overflowing output (`tools/environments/base_output.py`), a
/// command too large to run inline (`tools/approval_floors.py`). The
/// connector writes an empty regular file at each, so the directory can
/// never be made; Hermes treats the failed write as any other and keeps
/// the output in the sandbox or truncates it.
pub const OUTPUT_BLOCKS: &[&str] = &[
    "cache/spillover",
    "cache/terminal-output",
    "cache/blocked-scripts",
];
/// Hermes's opt-out marker for bundled-skill seeding
/// (`tools/skills_sync.py` `NO_BUNDLED_SKILLS_MARKER`): only its essential
/// skill is seeded into `skills/`, which is uploaded to A.
pub const NO_BUNDLED_SKILLS: &str = ".no-bundled-skills";

/// Why an attempt home can't be built, checked or removed.
#[derive(Debug, thiserror::Error)]
pub enum AttemptError {
    /// The template isn't approved as it is now.
    #[error(transparent)]
    Template(#[from] template::TemplateRefusal),
    /// A bad value or an unsafe place.
    #[error("Mode 3 Hermes attempt: {0}")]
    Refused(String),
    /// I/O.
    #[error("Mode 3 Hermes attempt: {path}: {source}")]
    Io {
        /// Where.
        path: PathBuf,
        /// What.
        source: io::Error,
    },
}

fn refused(why: impl Into<String>) -> AttemptError {
    AttemptError::Refused(why.into())
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> AttemptError + '_ {
    move |source| AttemptError::Io {
        path: path.to_owned(),
        source,
    }
}

/// `<data>/mode3/<task>/`, for a task ID that is a safe file name (the
/// [`AttemptName`] rules: a UUID passes).
///
/// # Errors
///
/// A relative data directory or a bad task ID.
pub fn attempt_dir(data_dir: &Path, task: &str) -> Result<PathBuf, AttemptError> {
    if !data_dir.is_absolute() {
        return Err(refused("the data directory must be absolute"));
    }
    AttemptName::new(task).map_err(|_| refused(format!("{task:?} is not a usable task ID")))?;
    Ok(data_dir.join(ATTEMPTS_DIR).join(task))
}

/// The Mode 2 proxy as an attempt's model: the loopback base URL, the model
/// and the attempt's own token (#454 item 4, audit M3-07).
///
/// Outside tests the only way to get one is [`AttemptProxy::register`],
/// which mints a token for this attempt alone and registers it with the
/// proxy as a profile of its own; the long-lived Mode 2 profile token never
/// reaches an attempt's gateway, so a token taken from one attempt is
/// worthless once [`AttemptProxy::end`] has run.
#[derive(Clone)]
pub struct ProxyModel {
    /// `http://127.0.0.1:<port>/v1`.
    pub base_url: String,
    /// The model ID.
    pub model: String,
    /// The attempt's own token.
    token: Secret,
}

impl std::fmt::Debug for ProxyModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyModel")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl ProxyModel {
    /// A model with any token, for tests that run no proxy (`test-util`).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn for_tests(base_url: impl Into<String>, model: impl Into<String>, token: Secret) -> Self {
        Self {
            base_url: base_url.into(),
            model: model.into(),
            token,
        }
    }

    /// The token the gateway presents ([`PROXY_TOKEN_VAR`]).
    #[must_use]
    pub fn token(&self) -> &Secret {
        &self.token
    }
}

/// An attempt's own profile on the Mode 2 proxy (instances.md § 5.3; #454
/// item 4, audit M3-07): a token minted for this attempt alone, registered
/// with the proxy at assign and removed with the attempt.
///
/// The profile starts disabled ([`batonly_proxy::Proxy::add_profile`]): its
/// token gets what an idle one gets until the attempt flow enables it and
/// starts the task's session on it, right before it hands the turn to the
/// gateway.
///
/// **A guard.** Dropping it without [`Self::end`] still ends the token:
/// the drop removes the profile at once, so the token gets 401 from then
/// on, and its drain runs on the proxy's own runtime
/// ([`batonly_proxy::ProfileRemover::remove_detached`]). An attempt flow
/// that unwinds or forgets cannot leave a live token behind.
///
/// The attempt host calls [`Self::register`] before [`AttemptHome::build`]
/// (passing [`Self::model`] as [`AttemptSpec::proxy`]); the orchestrator's
/// Mode 2 session for the task then runs on this profile
/// (`ProxyMode2::attach_attempt`, `Proxy::set_profile_enabled(profile, true)`
/// and `Proxy::start_session_for(profile, ..)`, right before the first
/// turn); [`Self::end`] runs at every end of the attempt (§ 7.6), and the
/// handle is kept alive until then.
#[derive(Debug)]
pub struct AttemptProxy {
    profile: batonly_proxy::ProfileId,
    model: ProxyModel,
    remover: batonly_proxy::ProfileRemover,
    ended: bool,
}

impl AttemptProxy {
    /// Mint the attempt's token and register it with `proxy` as the
    /// profile named after `attempt` (A pays: [`batonly_proxy::Payer::Requester`],
    /// tools allowed, no readiness probe). `model` is the model the
    /// attempt asks for (`[mode2] model`).
    ///
    /// # Errors
    ///
    /// [`AttemptError::Refused`] when the proxy refuses the profile (the
    /// attempt already has one, or the proxy is a Mode 1 one).
    pub fn register(
        proxy: &batonly_proxy::Proxy,
        model: &str,
        attempt: &AttemptName,
    ) -> Result<Self, AttemptError> {
        // A Hermes gateway fails the turn on a 403.
        Self::register_with(proxy, model, attempt, batonly_proxy::IdleRefusal::Forbidden)
    }

    /// [`Self::register`] with the status an idle token gets
    /// (`idle_refusal`): an OpenClaw attempt asks for a 400, because
    /// OpenClaw holds a 401 or 403 against a provider's key as a cooldown
    /// (instances.md § 5.3).
    ///
    /// # Errors
    ///
    /// As [`Self::register`].
    pub fn register_with(
        proxy: &batonly_proxy::Proxy,
        model: &str,
        attempt: &AttemptName,
        idle_refusal: batonly_proxy::IdleRefusal,
    ) -> Result<Self, AttemptError> {
        let profile =
            batonly_proxy::ProfileId::new(attempt.as_str()).map_err(|e| refused(e.to_string()))?;
        let token = Secret::generate();
        proxy
            .add_profile(
                profile.clone(),
                batonly_proxy::ProfileSpec {
                    token: token.clone(),
                    payer: batonly_proxy::Payer::Requester,
                    refuse_tools: false,
                    allowed_tools: Vec::new(),
                    probe_secret: None,
                    idle_refusal,
                },
            )
            .map_err(|e| refused(format!("the Mode 2 proxy refused the attempt's token: {e}")))?;
        Ok(Self {
            profile,
            model: ProxyModel {
                base_url: proxy.base_url(),
                model: model.to_owned(),
                token,
            },
            remover: proxy.remover(),
            ended: false,
        })
    }

    /// The attempt's profile on the proxy.
    #[must_use]
    pub fn profile(&self) -> &batonly_proxy::ProfileId {
        &self.profile
    }

    /// The model the attempt's gateway uses, with the attempt's token.
    #[must_use]
    pub fn model(&self) -> &ProxyModel {
        &self.model
    }

    /// End the attempt's token: remove its profile from the proxy it was
    /// registered with, which ends a session still running on it and waits
    /// for its calls in flight ([`batonly_proxy::Proxy::remove_profile`]).
    /// From then on the token gets 401. Returns that session's final usage
    /// record, if one ran.
    ///
    /// # Errors
    ///
    /// [`AttemptError::Refused`] when the proxy has no such profile, or its
    /// drain did not finish.
    pub async fn end(mut self) -> Result<Option<batonly_proxy::UsageRecord>, AttemptError> {
        self.ended = true;
        self.remover
            .remove(&self.profile)
            .await
            .map_err(|e| refused(format!("ending the attempt's proxy token: {e}")))
    }
}

impl Drop for AttemptProxy {
    fn drop(&mut self) {
        if !self.ended {
            self.remover.remove_detached(&self.profile);
        }
    }
}

/// What a secret's value may be: `[A-Za-z0-9_-]`, 1 to 512 characters.
fn secret_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An attempt's secrets, passed in its gateway's environment. `Debug`
/// shows no value.
#[derive(Clone)]
pub struct AttemptSecrets {
    /// `API_SERVER_KEY`.
    pub api_server_key: String,
    /// The connector's per-attempt token (`A2A_PEER_TOKENS`, named
    /// [`CONNECTOR_PEER_NAME`]).
    pub peer: PeerToken,
    /// The Mode 2 proxy token ([`PROXY_TOKEN_VAR`]).
    pub proxy_token: Secret,
}

impl std::fmt::Debug for AttemptSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttemptSecrets { .. }")
    }
}

impl AttemptSecrets {
    /// Fresh per-attempt secrets around `proxy_token`.
    #[must_use]
    pub fn mint(proxy_token: Secret) -> Self {
        Self {
            api_server_key: random_hex(),
            peer: PeerToken::mint(CONNECTOR_PEER_NAME),
            proxy_token,
        }
    }

    /// The variables, [`SECRET_VARS`] in order.
    ///
    /// # Errors
    ///
    /// A value outside `[A-Za-z0-9_-]{1,512}` (the reason names the
    /// variable, never the value).
    pub fn vars(&self) -> Result<Vec<(String, String)>, AttemptError> {
        let vars = [
            self.api_server_key.clone(),
            format!("{}:{}", self.peer.name, self.peer.token),
            self.proxy_token.expose().to_owned(),
        ];
        let ok = [
            secret_token(&self.api_server_key),
            self.peer.name == CONNECTOR_PEER_NAME && secret_token(&self.peer.token),
            secret_token(self.proxy_token.expose()),
        ];
        let mut out = Vec::new();
        for ((k, v), ok) in SECRET_VARS.iter().zip(vars).zip(ok) {
            if !ok {
                return Err(refused(format!(
                    "{k} has a value the connector does not pass"
                )));
            }
            out.push(((*k).to_owned(), v));
        }
        Ok(out)
    }
}

/// The check of an attempt's `.env`, before every gateway start and every
/// turn: exactly [`DOTENV_TEXT`], the header line and nothing else (the
/// secrets are in the gateway's environment). A key in it is refused, and
/// `PATH`, `BATONLY_*`, `HERMES_*` and the secrets' names by name: Hermes
/// would load it over the environment. Reasons name keys and lines, never
/// values.
///
/// # Errors
///
/// Why it isn't the connector's.
pub fn check_attempt_dotenv(text: &str) -> Result<(), String> {
    if let Some(i) = text
        .bytes()
        .position(|b| b != b'\n' && !(0x20..=0x7e).contains(&b))
    {
        let n = text[..i].matches('\n').count() + 1;
        return Err(format!(
            ".env line {n} has a control or non-ASCII character"
        ));
    }
    let Some(body) = text.strip_suffix('\n') else {
        return Err(".env does not end with a line end".into());
    };
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.first() != Some(&DOTENV_HEADER) {
        return Err(".env line 1 is not the connector's header".into());
    }
    if let Some(line) = lines.get(1) {
        let n = 2;
        let key = line
            .split_once('=')
            .map_or(*line, |(k, _)| k)
            .trim()
            .trim_start_matches("export ")
            .trim();
        if key == "PATH"
            || key.starts_with("BATONLY_")
            || key.starts_with("HERMES_")
            || SECRET_VARS.contains(&key)
        {
            return Err(format!(".env line {n} sets {key}, which it may never hold"));
        }
        return Err(format!(".env line {n} is more than the connector writes"));
    }
    Ok(())
}

/// An attempt's `config.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptConfig {
    /// The Mode 2 proxy: `http://127.0.0.1:<port>/v1`.
    pub base_url: String,
    /// The model.
    pub model: String,
    /// The attempt.
    pub attempt: AttemptName,
    /// The attempt's private key (absolute).
    pub key_path: PathBuf,
    /// Toolsets the running Hermes registers beyond
    /// [`HERMES_KNOWN_TOOLSETS`] (from its card): all disabled.
    pub extra_toolsets: Vec<String>,
}

impl AttemptConfig {
    /// Every toolset to disable: all known and registered ones but
    /// [`ALLOWED_TOOLSETS`].
    #[must_use]
    pub fn disabled_toolsets(&self) -> Vec<String> {
        let mut all: BTreeSet<&str> = HERMES_KNOWN_TOOLSETS.iter().copied().collect();
        all.extend(self.extra_toolsets.iter().map(String::as_str));
        all.into_iter()
            .filter(|t| !ALLOWED_TOOLSETS.contains(t))
            .map(str::to_owned)
            .collect()
    }

    /// The text.
    ///
    /// # Errors
    ///
    /// A value the template can't hold.
    pub fn render(&self) -> Result<String, AttemptError> {
        let q = |f: &'static str, v: &str| yaml_str(f, v).map_err(|e| refused(e.to_string()));
        if !self.base_url.starts_with("http://127.0.0.1:") {
            return Err(refused("the model's base URL must be the loopback proxy"));
        }
        if !self.key_path.is_absolute() {
            return Err(refused("the key path must be absolute"));
        }
        let key = self
            .key_path
            .to_str()
            .ok_or_else(|| refused("the key path is not UTF-8"))?;
        let mut y = format!("{CONFIG_HEADER}\nmodel:\n");
        let _ = writeln!(y, "  provider: \"custom\"");
        let _ = writeln!(y, "  default: {}", q("model.model", &self.model)?);
        let _ = writeln!(y, "  model: {}", q("model.model", &self.model)?);
        let _ = writeln!(y, "  base_url: {}", q("model.base_url", &self.base_url)?);
        let _ = writeln!(y, "  key_env: \"{PROXY_TOKEN_VAR}\"");
        y.push_str("agent:\n  disabled_toolsets:\n");
        for t in self.disabled_toolsets() {
            plain_name("toolset", &t).map_err(|e| refused(e.to_string()))?;
            let _ = writeln!(y, "  - {}", q("toolset", &t)?);
        }
        let _ = writeln!(y, "platform_toolsets:\n  {PLATFORM}:");
        for t in ALLOWED_TOOLSETS {
            let _ = writeln!(y, "  - \"{t}\"");
        }
        y.push_str("memory:\n  memory_enabled: false\n  user_profile_enabled: false\n");
        y.push_str("terminal:\n  backend: \"ssh\"\n");
        let _ = writeln!(
            y,
            "  ssh_host: {}",
            q("terminal.ssh_host", &self.attempt.host())?
        );
        let _ = writeln!(y, "  ssh_user: \"{SSH_USER}\"");
        let _ = writeln!(y, "  ssh_key: {}", q("terminal.ssh_key", key)?);
        let _ = writeln!(y, "  cwd: \"{WORK_DIR}\"");
        y.push_str("  home_mode: \"profile\"\n  env_passthrough: []\n");
        // Hermes skips extracting a sync-back download larger than this:
        // with -1, every one (none should get through the wrapper).
        y.push_str("  sync_back_max_bytes: -1\n");
        y.push_str("tools:\n  tool_search:\n    enabled: \"off\"\n");
        y.push_str("skills:\n  inline_shell: false\n  project_discovery: false\n");
        y.push_str(AUXILIARY_OFF);
        let _ = writeln!(
            y,
            "platform_hints:\n  a2a:\n    append: {}",
            q("platform_hints.a2a.append", &hint_append())?
        );
        // Media delivery strict: Hermes never fetches a file the reply
        // names from the sandbox into the home (`gateway/media_fetch.py`).
        y.push_str("gateway:\n  strict: true\n");
        // Every first-touch hint the gateway could latch, already seen, so
        // Hermes never rewrites this file and it can be compared byte for
        // byte (`agent/onboarding.py`).
        y.push_str("onboarding:\n  profile_build: \"off\"\n  seen:\n");
        for flag in ONBOARDING_SEEN {
            let _ = writeln!(y, "    {flag}: true");
        }
        Ok(y)
    }
}

/// Hermes's first-touch hint latches (`agent/onboarding.py`), all written
/// as seen.
pub const ONBOARDING_SEEN: &[&str] = &[
    "busy_input_prompt",
    "openclaw_residue_cleanup",
    "profile_build_offered",
    "tool_progress_prompt",
];

/// The A2A platform hint of an attempt: the connector's reply-format rule,
/// its skill disclosure rule (#424; in Mode 3 the approved skill files are
/// in A's sandbox by design, so here it only discourages pasting the
/// persona and instructions into a reply) and the Mode 3 convention
/// (§ 7.1).
#[must_use]
pub fn hint_append() -> String {
    format!("{A2A_HINT_APPEND} {CONVENTION}")
}

/// The strict reading of an attempt's `config.yaml`: Hermes reads it with a
/// YAML 1.1 reader and the connector with `yaml_rust2` (YAML 1.2), so
/// anything the two could read differently is refused before the content
/// is looked at: characters that are line breaks or unreadable to one and
/// not the other ([`crate::lockdown::yaml_dialect_gap_char`]), tags,
/// anchors and aliases on any node (keys included),
/// unquoted YAML 1.1 boolean-like scalars, and a repeated key
/// (`yaml_rust2` refuses it while parsing). Reasons never quote the file.
fn strict_config_yaml(text: &str) -> Result<Yaml, String> {
    let mut docs = crate::lockdown::strict_hermes_yaml(text)?;
    let (Some(root), true) = (docs.pop(), docs.is_empty()) else {
        return Err("config.yaml is not one YAML document".into());
    };
    if !matches!(root, Yaml::Hash(_)) {
        return Err("config.yaml is not a mapping".into());
    }
    Ok(root)
}

/// A key as it may appear in a reason: a short printable name, or a
/// placeholder (the file is not the connector's to quote).
fn shown_key(k: &Yaml) -> String {
    match k.as_str() {
        Some(s) if plain_name("key", s).is_ok() => s.to_owned(),
        _ => "(a key that is not a plain name)".to_owned(),
    }
}

/// The key tree of [`AttemptConfig::render`]'s output, for
/// [`check_attempt_config`] to compare against.
fn reference_config() -> Yaml {
    let text = AttemptConfig {
        base_url: "http://127.0.0.1:1/v1".into(),
        model: "m".into(),
        attempt: AttemptName::new("a").unwrap_or_else(|_| unreachable!()),
        key_path: PathBuf::from("/k"),
        extra_toolsets: Vec::new(),
    }
    .render()
    .unwrap_or_else(|_| unreachable!());
    yaml_rust2::YamlLoader::load_from_str(&text)
        .ok()
        .and_then(|mut d| d.pop())
        .unwrap_or_else(|| unreachable!())
}

/// Every mapping of `got` has exactly the keys of the same mapping in
/// `want`, and every value has the same YAML type.
fn key_tree_problems(want: &Yaml, got: &Yaml, path: &str, out: &mut Vec<String>) {
    let at = |k: &str| {
        if path.is_empty() {
            k.to_owned()
        } else {
            format!("{path}.{k}")
        }
    };
    match (want, got) {
        (Yaml::Hash(w), Yaml::Hash(g)) => {
            for (k, v) in g {
                match w.get(k) {
                    Some(wv) => key_tree_problems(wv, v, &at(&shown_key(k)), out),
                    None => out.push(format!("{} is not allowed", at(&shown_key(k)))),
                }
            }
            for k in w.keys().filter(|k| !g.contains_key(*k)) {
                out.push(format!("{} is missing", at(&shown_key(k))));
            }
        }
        (Yaml::Array(_), Yaml::Array(_))
        | (Yaml::String(_), Yaml::String(_))
        | (Yaml::Integer(_), Yaml::Integer(_))
        | (Yaml::Boolean(_), Yaml::Boolean(_)) => {}
        _ => out.push(format!(
            "{} is not of the type the connector writes",
            if path.is_empty() { "the root" } else { path }
        )),
    }
}

/// The shape check of an attempt's `config.yaml`, before every gateway
/// start and every turn (the full check, [`AttemptHome::check_before_turn`],
/// also compares it byte for byte with what the connector wrote): a strict
/// YAML reading (no tags, anchors, aliases, repeated keys or YAML 1.1
/// boolean-like plain scalars), exactly the keys the connector writes at
/// every level with the types it writes, and the values: the § 7.2
/// terminal settings, sync-back extraction off, media delivery strict, the
/// § 7.4 toolsets, the proxy model with its key in the environment, memory
/// and tool search off, the convention and the skill disclosure rule (#424)
/// in the hint, every onboarding latch seen.
///
/// # Errors
///
/// Every problem found, joined.
pub fn check_attempt_config(text: &str) -> Result<(), String> {
    let root = strict_config_yaml(text)?;
    let root = &root;
    let mut problems = Vec::new();
    key_tree_problems(&reference_config(), root, "", &mut problems);
    for (what, ok) in terminal_checks(&root["terminal"])
        .into_iter()
        .chain(toolset_checks(root))
        .chain(other_checks(root))
    {
        if !ok {
            problems.push(format!("{what} is not what the connector writes"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("config.yaml: {}", problems.join("; ")))
    }
}

fn text_of(y: &Yaml) -> Option<&str> {
    y.as_str()
}

fn terminal_checks(term: &Yaml) -> Vec<(&'static str, bool)> {
    vec![
        ("terminal.backend", text_of(&term["backend"]) == Some("ssh")),
        (
            "terminal.ssh_host",
            text_of(&term["ssh_host"]).is_some_and(|h| AttemptName::from_host(h).is_ok()),
        ),
        (
            "terminal.ssh_user",
            text_of(&term["ssh_user"]) == Some(SSH_USER),
        ),
        ("terminal.cwd", text_of(&term["cwd"]) == Some(WORK_DIR)),
        (
            "terminal.home_mode",
            text_of(&term["home_mode"]) == Some("profile"),
        ),
        (
            "terminal.ssh_key",
            text_of(&term["ssh_key"]).is_some_and(|k| k.starts_with('/')),
        ),
        (
            "terminal.env_passthrough",
            matches!(&term["env_passthrough"], Yaml::Array(a) if a.is_empty()),
        ),
        (
            "terminal.credential_files",
            term["credential_files"].is_badvalue(),
        ),
        (
            "terminal.sync_back_max_bytes",
            term["sync_back_max_bytes"].as_i64() == Some(-1),
        ),
    ]
}

fn string_list(y: &Yaml) -> Option<Vec<String>> {
    y.as_vec()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn toolset_checks(root: &Yaml) -> Vec<(&'static str, bool)> {
    let mut allowed = string_list(&root["platform_toolsets"][PLATFORM]).unwrap_or_default();
    allowed.sort();
    let disabled: BTreeSet<String> = string_list(&root["agent"]["disabled_toolsets"])
        .unwrap_or_default()
        .into_iter()
        .collect();
    let known_off = HERMES_KNOWN_TOOLSETS
        .iter()
        .filter(|t| !ALLOWED_TOOLSETS.contains(t))
        .all(|t| disabled.contains(*t));
    let none_allowed = ALLOWED_TOOLSETS.iter().all(|t| !disabled.contains(*t));
    vec![
        ("platform_toolsets.a2a", allowed == ALLOWED_TOOLSETS),
        (
            "platform_toolsets",
            root["platform_toolsets"]
                .as_hash()
                .is_some_and(|h| h.len() == 1),
        ),
        ("agent.disabled_toolsets", known_off && none_allowed),
        (
            "agent",
            root["agent"].as_hash().is_some_and(|h| h.len() == 1),
        ),
    ]
}

fn other_checks(root: &Yaml) -> Vec<(&'static str, bool)> {
    let model = &root["model"];
    let memory = &root["memory"];
    vec![
        (
            "model.provider",
            text_of(&model["provider"]) == Some("custom"),
        ),
        (
            "model.base_url",
            text_of(&model["base_url"]).is_some_and(|u| u.starts_with("http://127.0.0.1:")),
        ),
        (
            "model.key_env",
            text_of(&model["key_env"]) == Some(PROXY_TOKEN_VAR),
        ),
        ("model.api_key", model["api_key"].is_badvalue()),
        (
            "memory",
            memory["memory_enabled"].as_bool() == Some(false)
                && memory["user_profile_enabled"].as_bool() == Some(false),
        ),
        (
            "skills",
            root["skills"]["inline_shell"].as_bool() == Some(false)
                && root["skills"]["project_discovery"].as_bool() == Some(false)
                && root["skills"].as_hash().is_some_and(|h| h.len() == 2),
        ),
        (
            "tools.tool_search",
            text_of(&root["tools"]["tool_search"]["enabled"]) == Some("off"),
        ),
        (
            "platform_hints.a2a.append",
            // Exactly the connector's hint: its reply-format rule, the
            // skill disclosure rule (#424) and the convention.
            text_of(&root["platform_hints"]["a2a"]["append"]).is_some_and(|a| a == hint_append()),
        ),
        (
            "gateway.strict",
            root["gateway"]["strict"].as_bool() == Some(true),
        ),
        (
            "onboarding.seen",
            ONBOARDING_SEEN
                .iter()
                .all(|f| root["onboarding"]["seen"][*f].as_bool() == Some(true)),
        ),
    ]
}

/// Every skill file under `<home>/skills` (any `*.md`, any case,
/// [`template::is_skill_text`]) passes [`template::check_skill_frontmatter`],
/// and there is no symbolic link or special file there, at most
/// [`template::MAX_TEMPLATE_ENTRIES`] entries and no skill file over
/// [`MAX_SKILL_TEXT_BYTES`]. Hermes seeds its essential skill there,
/// beside the template's skills (which [`AttemptHome::check_before_turn`]
/// also hashes).
#[cfg(test)]
fn check_home_skills(root: &Path, r: &Reads<'_>) -> Result<(), String> {
    check_home_skills_in(&open_home(root)?, r)
}

/// [`check_home_skills`] in the home `home` the check holds open.
fn check_home_skills_in(home: &Pinned, r: &Reads<'_>) -> Result<(), String> {
    fn walk(
        dir: &Pinned,
        rel: &str,
        r: &Reads<'_>,
        seen: &mut usize,
        out: &mut Vec<String>,
    ) -> io::Result<()> {
        for os_name in dir.names()? {
            *seen += 1;
            if *seen > template::MAX_TEMPLATE_ENTRIES {
                out.push(format!(
                    "skills holds more than {} entries",
                    template::MAX_TEMPLATE_ENTRIES
                ));
                return Ok(());
            }
            let name = os_name.to_string_lossy().into_owned();
            let rel = format!("{rel}/{name}");
            let m = r.now_in(dir, &os_name)?;
            let Some(m) = m else {
                continue;
            };
            if m.file_type().is_symlink() {
                out.push(format!("{rel} is a symbolic link"));
            } else if m.is_dir() {
                if let Some(sub) = dir.child(&os_name, &m)? {
                    walk(&sub, &rel, r, seen, out)?;
                }
                if *seen > template::MAX_TEMPLATE_ENTRIES {
                    return Ok(());
                }
            } else if !m.is_file() {
                out.push(format!("{rel} is not a regular file"));
            } else if template::is_skill_text(&name) {
                if m.len() > MAX_SKILL_TEXT_BYTES {
                    out.push(format!("{rel} is larger than {MAX_SKILL_TEXT_BYTES} bytes"));
                    continue;
                }
                // Through the directory, never following a link.
                let Some(bytes) = dir.read(&os_name, MAX_SKILL_TEXT_BYTES, false)? else {
                    continue;
                };
                let text = String::from_utf8_lossy(&bytes);
                if let Err(why) = template::check_skill_frontmatter(&text) {
                    out.push(format!("{rel}: {why}"));
                }
            }
        }
        Ok(())
    }
    match fs::symlink_metadata(home.path().join("skills")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("skills: {e}")),
        Ok(m) if !m.is_dir() => return Err("skills is not a directory".into()),
        Ok(_) => {}
    }
    let mut out = Vec::new();
    let mut seen = 0;
    let Some(pin) = home.dir_rel("skills").map_err(|e| format!("skills: {e}"))? else {
        return Ok(());
    };
    walk(&pin, "skills", r, &mut seen, &mut out).map_err(|e| format!("skills: {e}"))?;
    if out.is_empty() {
        Ok(())
    } else {
        Err(out.join("; "))
    }
}

/// The largest skill file the per-turn check reads.
pub const MAX_SKILL_TEXT_BYTES: u64 = 4 * 1024 * 1024;

/// What an entry in an attempt home must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A regular file with one link.
    File,
    /// A directory whose entries each match their own [`HOME_TREE`] line.
    Dir,
    /// An empty directory: a place Hermes would load code, instructions or
    /// queued input from, which it creates (if at all) empty.
    Empty,
    /// A socket.
    Socket,
    /// A directory of Hermes's own records (logs, transcripts, scratch
    /// space): anything below it is a directory, a regular file with one
    /// link or a socket, never a symbolic link, a FIFO or a device.
    Records,
}

/// Every path an attempt home may hold, as `/`-separated patterns relative
/// to the home, with what each must be: what the connector writes
/// ([`AttemptHome::build`]) and what the pinned Hermes (`b5f15a6d`) creates
/// there running the attempt's A2A gateway, its turns and its tools (the
/// `terminal` toolset on the SSH backend, the only one an attempt has:
/// [`ALLOWED_TOOLSETS`]). A pattern segment is
/// a name, `<hex16>` (16 lower-case hex digits), `*` (a [`record_name`]),
/// a name ending in `*` (that prefix, then a [`record_name`]) or a name
/// holding `<pid>` (a process ID there: 1 to 10 digits, no leading zero;
/// not combined with `*`).
///
/// Anything else (another name, another type, a symbolic link) is refused
/// before every gateway start and every turn: a Hermes that creates
/// something new fails closed until it is reviewed here. Nothing here may
/// hold what Hermes loads code, instructions, credentials or input from
/// beyond the connector's own files: no profiles, credential pool,
/// dependency environment (`installs/<key>/facts.json`), MCP or plugin
/// installs, scripts, jobs, pairings or project context files (the
/// gateway's working directory is the home).
const HOME_TREE: &[(&str, Kind)] = &[
    // The connector's.
    (".env", Kind::File),
    ("config.yaml", Kind::File),
    ("SOUL.md", Kind::File),
    (NO_BUNDLED_SKILLS, Kind::File),
    // Also hashed and checked skill by skill (`check_home_skills`), and
    // every file in it is one B approved or the reviewed Hermes's essential
    // skill (`check_skill_files`).
    ("skills", Kind::Records),
    ("tmp", Kind::Records),
    // The gateway's HOME: the connector's empty repository (its two files
    // compared byte for byte) and the gateway's lock record, nothing else.
    // No per-user configuration (git's, uv's, `.netrc`) can be planted
    // here, and the gateway's environment points git's and uv's elsewhere
    // anyway ([`LAUNCH_ENV`]).
    ("home", Kind::Dir),
    ("home/.git", Kind::Dir),
    ("home/.git/HEAD", Kind::File),
    ("home/.git/config", Kind::File),
    ("home/.git/objects", Kind::Empty),
    ("home/.git/refs", Kind::Dir),
    ("home/.git/refs/heads", Kind::Empty),
    ("home/.git/refs/tags", Kind::Empty),
    ("home/.local", Kind::Dir),
    ("home/.local/state", Kind::Dir),
    ("home/.local/state/hermes", Kind::Dir),
    ("home/.local/state/hermes/gateway-locks", Kind::Dir),
    (
        "home/.local/state/hermes/gateway-locks/host-gateway.json",
        Kind::File,
    ),
    (
        "home/.local/state/hermes/gateway-locks/host-gateway.lock",
        Kind::File,
    ),
    // Where Hermes loads code, instructions or input from: empty.
    ("hooks", Kind::Empty),
    ("plugins", Kind::Empty),
    ("memories", Kind::Empty),
    ("checkpoints", Kind::Empty),
    ("lsp", Kind::Empty),
    ("pairing", Kind::Empty),
    ("pending_messages", Kind::Empty),
    ("audio_cache", Kind::Empty),
    ("image_cache", Kind::Empty),
    ("platforms", Kind::Dir),
    ("platforms/pairing", Kind::Empty),
    // Hermes's records.
    ("a2a_conversations", Kind::Records),
    ("logs", Kind::Records),
    ("sessions", Kind::Records),
    ("telemetry", Kind::Records),
    ("terminal-sessions", Kind::Records),
    // Copies of config.yaml, compared with the connector's
    // (`check_as_written`): Hermes falls back to them.
    ("backups", Kind::Dir),
    ("backups/config", Kind::Dir),
    ("backups/config/config.yaml.good.*", Kind::File),
    // Caches. Media fetched from the sandbox would land in
    // `cache/documents`; the gateway runs with media delivery strict, so
    // nothing does. Oversized tool results would land in `cache/spillover`,
    // which is the connector's empty file instead of a directory.
    ("cache", Kind::Dir),
    ("cache/spillover", Kind::File),
    ("cache/terminal-output", Kind::File),
    ("cache/blocked-scripts", Kind::File),
    ("cache/audio", Kind::Empty),
    ("cache/documents", Kind::Empty),
    ("cache/images", Kind::Empty),
    ("cache/screenshots", Kind::Empty),
    ("cache/videos", Kind::Empty),
    ("cache/scratch", Kind::Records),
    ("cache/model_catalog.json", Kind::File),
    ("cache/openrouter_curated_catalog.json", Kind::File),
    ("cache/plugin_toolset_keys.json", Kind::File),
    ("cache/reasoning_caps.json", Kind::File),
    ("cache/schema_columns.json", Kind::File),
    ("cache/tool_discovery_cache.json", Kind::File),
    // The cron ticker's own state; never jobs (the cron toolset is off).
    ("cron", Kind::Dir),
    ("cron/output", Kind::Empty),
    ("cron/.jobs.lock", Kind::File),
    ("cron/.tick.lock", Kind::File),
    ("cron/executions.db", Kind::File),
    ("cron/executions.db-journal", Kind::File),
    ("cron/executions.db-shm", Kind::File),
    ("cron/executions.db-wal", Kind::File),
    ("cron/ticker_heartbeat", Kind::File),
    ("cron/ticker_last_success", Kind::File),
    // The launcher's bootstrap record; never `facts.json` or `inputs/`.
    ("installs", Kind::Dir),
    ("installs/<hex16>", Kind::Dir),
    ("installs/<hex16>/.install.lock", Kind::File),
    ("installs/<hex16>/bootstrap", Kind::Dir),
    ("installs/<hex16>/bootstrap/default.json", Kind::File),
    ("kanban", Kind::Dir),
    ("kanban/.dispatcher.lock", Kind::File),
    ("plugin-update-checks", Kind::Dir),
    ("plugin-update-checks/last-run", Kind::File),
    ("plugin-update-checks/results.json", Kind::File),
    ("runtime", Kind::Dir),
    ("runtime/active_sessions.json", Kind::File),
    ("runtime/active_sessions.lock", Kind::File),
    ("runtime/bot_live_delivery", Kind::Dir),
    ("runtime/bot_live_delivery/.lock", Kind::File),
    ("state", Kind::Dir),
    ("state/dashboard_clients.heartbeat", Kind::File),
    ("state/gateway.heartbeat", Kind::File),
    // The gateway loop's liveness witness, served by the loop itself while
    // the gateway runs, when the path fits a socket address (pinned
    // `gateway/shutdown_watchdog.py` `get_loop_tick_socket_path`); named
    // after the gateway's process ID.
    ("state/gateway.loop-tick.<pid>.sock", Kind::Socket),
    ("state/gateway.lifecycle.json", Kind::File),
    (".clean_shutdown", Kind::File),
    // The planned-restart notice marker Hermes writes when the supervisor
    // stops it in-band (`gateway/restart_notice.py`); read back only for a
    // "back online" message.
    (".restart_pending.json", Kind::File),
    (".install_id.lock", Kind::File),
    (".skills_prompt_snapshot.json", Kind::File),
    (".sync.lock", Kind::File),
    ("a2a_audit.jsonl", Kind::File),
    ("auth.lock", Kind::File),
    ("channel_directory.json", Kind::File),
    ("gateway-starts.log", Kind::File),
    // The start log's next version, renamed into place at every gateway
    // start (`gateway/status.py` `record_start_and_check_storm`).
    ("gateway-starts.tmp", Kind::File),
    ("gateway.lock", Kind::File),
    ("gateway.log", Kind::File),
    ("gateway.pid", Kind::File),
    ("gateway_state.json", Kind::File),
    // The control socket, or (when the home's path is too long for one) a
    // file naming it in the temp directory.
    ("gateway.sock", Kind::Socket),
    ("gateway.sock.path", Kind::File),
    ("install_id", Kind::File),
    ("kanban.db", Kind::File),
    ("kanban.db-journal", Kind::File),
    ("kanban.db-shm", Kind::File),
    ("kanban.db-wal", Kind::File),
    ("kanban.db.dispatch.lock", Kind::File),
    ("kanban.db.init.lock", Kind::File),
    ("processes.json", Kind::File),
    ("processes.json.lock", Kind::File),
    ("response_store.db", Kind::File),
    ("response_store.db-journal", Kind::File),
    ("response_store.db-shm", Kind::File),
    ("response_store.db-wal", Kind::File),
    ("state.db", Kind::File),
    ("state.db-journal", Kind::File),
    ("state.db-shm", Kind::File),
    ("state.db-wal", Kind::File),
    ("state.db.fts_rebuild.lock", Kind::File),
    ("state.db.quarantine.lock", Kind::File),
];

/// The [`HOME_TREE`] files that are the connector's, not Hermes's: Hermes
/// never rewrites them, so nothing is staged beside them
/// ([`home_staging`]).
const CONNECTOR_FILES: &[&str] = &[
    ".env",
    "config.yaml",
    "SOUL.md",
    NO_BUNDLED_SKILLS,
    "home/.git/HEAD",
    "home/.git/config",
    "cache/spillover",
    "cache/terminal-output",
    "cache/blocked-scripts",
];

/// Temporary files the reviewed Hermes stages beside files of its own with
/// a prefix of its choosing, before renaming them into place: the
/// directory (a [`HOME_TREE`] pattern), the prefix and the suffix. The
/// name is the prefix, [`STAGING_RANDOM_LEN`] characters of `[a-z0-9_]`
/// (Python's `tempfile`) and the suffix.
///
/// [`STAGING_RANDOM_LEN`]: super::hermes_pinned::STAGING_RANDOM_LEN
const HOME_STAGING: &[(&str, &str, &str)] = &[
    // `install_id` (`hermes_cli/install_identity.py`).
    ("", ".install_id-", ".tmp"),
    // `gateway.sock.path` (`gateway/control_socket.py`).
    ("", ".gateway.sock.path.", ""),
    // `cache/schema_columns.json` (`hermes_state_schema.py`).
    ("cache", ".schema_columns.", ""),
    // The cron ticker's heartbeat files (`cron/jobs.py` `_write_marker`).
    ("cron", ".hb_", ".tmp"),
];

/// Whether `rest` is the random part of a staging name
/// ([`STAGING_RANDOM_LEN`](super::hermes_pinned::STAGING_RANDOM_LEN)
/// characters of `[a-z0-9_]`) followed by exactly `suffix`.
fn staging_tail(rest: &str, suffix: &str) -> bool {
    rest.strip_suffix(suffix).is_some_and(|r| {
        r.len() == super::hermes_pinned::STAGING_RANDOM_LEN
            && r.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
    })
}

/// Whether the name `name`, in the home directory `dir` (home-relative,
/// empty for the root), is a temporary file the reviewed Hermes stages
/// there before renaming it over one of its own files. Hermes rewrites its
/// state files that way while the gateway runs, so a check can come across
/// one; it must be a regular file with one link ([`walk_home`]), and Hermes
/// reads no file by such a name. The names, each with the random part of
/// Python's `tempfile` (see [`staging_tail`]):
/// - `.<stem>_<random>.tmp` beside a file of Hermes's on [`HOME_TREE`],
///   `<stem>` being that file's name without its last extension
///   ([`python_stem`]; `utils.py` `atomic_json_write` and the writers that
///   follow it, as for `gateway_state.json` and `state/gateway.heartbeat`);
/// - `.tmp_<random>.tmp` in a directory that holds a file of Hermes's
///   (`utils.py` `atomic_write_text`, without a prefix);
/// - the [`HOME_STAGING`] names.
///
/// Never beside the connector's own files ([`CONNECTOR_FILES`]), and never
/// in a directory that must stay empty.
fn home_staging(dir: &str, name: &str) -> bool {
    let dir_segs: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    let in_dir = |pat_dir: &[&str]| {
        pat_dir.len() == dir_segs.len()
            && pat_dir
                .iter()
                .zip(&dir_segs)
                .all(|(p, s)| segment_matches(p, s))
    };
    let listed = HOME_STAGING.iter().any(|(pat_dir, prefix, suffix)| {
        let pat_dir: Vec<&str> = pat_dir.split('/').filter(|p| !p.is_empty()).collect();
        in_dir(&pat_dir)
            && name
                .strip_prefix(prefix)
                .is_some_and(|rest| staging_tail(rest, suffix))
    });
    listed
        || HOME_TREE
            .iter()
            .filter(|(pat, kind)| *kind == Kind::File && !CONNECTOR_FILES.contains(pat))
            .any(|(pat, _)| {
                let mut segs: Vec<&str> = pat.split('/').collect();
                let Some(file) = segs.pop() else {
                    return false;
                };
                if !in_dir(&segs) {
                    return false;
                }
                let plain = name
                    .strip_prefix(".tmp_")
                    .is_some_and(|rest| staging_tail(rest, ".tmp"));
                // A pattern's last segment with a wildcard names no one
                // file to stage beside.
                let by_stem = !file.contains(['*', '<'])
                    && name
                        .strip_prefix('.')
                        .and_then(|n| n.strip_prefix(python_stem(file)))
                        .and_then(|n| n.strip_prefix('_'))
                        .is_some_and(|rest| staging_tail(rest, ".tmp"));
                plain || by_stem
            })
}

/// A file name without its last extension, as Python's `Path.stem` gives
/// it: up to the last `.`, unless that is the name's first character.
fn python_stem(name: &str) -> &str {
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// The entries an attempt home always has.
const HOME_REQUIRED: &[&str] = &[
    ".env",
    "config.yaml",
    "SOUL.md",
    NO_BUNDLED_SKILLS,
    "home",
    "tmp",
    "cache",
    "cache/spillover",
    "cache/terminal-output",
    "cache/blocked-scripts",
];

/// The most entries the per-turn check walks in a home.
pub const MAX_HOME_ENTRIES: usize = 50_000;

/// A name a `*` pattern segment matches: 1 to 128 bytes of
/// `[A-Za-z0-9._-]`, not `.` or `..`.
fn record_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether the name `seg` matches the pattern segment `pat`.
fn segment_matches(pat: &str, seg: &str) -> bool {
    if let Some((before, after)) = pat.split_once("<pid>") {
        // A process ID: 1 to 10 digits, no leading zero.
        seg.strip_prefix(before)
            .and_then(|r| r.strip_suffix(after))
            .is_some_and(|d| {
                (1..=10).contains(&d.len())
                    && !d.starts_with('0')
                    && d.bytes().all(|b| b.is_ascii_digit())
            })
    } else if pat == "<hex16>" {
        seg.len() == 16 && seg.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    } else if pat == "*" {
        record_name(seg)
    } else if let Some(prefix) = pat.strip_suffix('*') {
        seg.strip_prefix(prefix).is_some_and(record_name)
    } else {
        pat == seg
    }
}

/// The [`HOME_TREE`] line for the home-relative path `rel`.
fn home_kind(rel: &str) -> Option<Kind> {
    let segs: Vec<&str> = rel.split('/').collect();
    HOME_TREE.iter().find_map(|(pat, kind)| {
        let pats: Vec<&str> = pat.split('/').collect();
        (pats.len() == segs.len() && pats.iter().zip(&segs).all(|(p, s)| segment_matches(p, s)))
            .then_some(*kind)
    })
}

/// A file name as it may appear in a reason: printable ASCII up to 80
/// bytes, or a placeholder.
pub(super) fn shown_name(name: &std::ffi::OsStr) -> String {
    match name.to_str() {
        Some(s)
            if !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            s.to_owned()
        }
        _ => "(an entry whose name is not printable)".to_owned(),
    }
}

/// How many re-reads of entries caught with no link left one check of a
/// home may make in all ([`Reads`]), [`UNLINKED_REREAD_GAP`] apart: about
/// 20 ms per check at most, however many such entries the home holds.
const UNLINKED_REREADS: u32 = 20;

/// The pause between two of [`Reads::now_in`]'s reads of an entry being
/// unlinked.
const UNLINKED_REREAD_GAP: Duration = Duration::from_millis(1);

/// `lstat` as a check reads entries: never following a link.
type Lstat<'a> = &'a dyn Fn(&Path) -> io::Result<fs::Metadata>;

/// How one check of a home reads its entries' metadata ([`Reads::now_in`]):
/// an `lstat`, the pause between re-reads, and the re-read budget the
/// whole check shares.
struct Reads<'a> {
    lstat: Lstat<'a>,
    pause: &'a dyn Fn(),
    left: std::cell::Cell<u32>,
}

impl Reads<'static> {
    /// The file system's `lstat`, [`UNLINKED_REREADS`] re-reads for the
    /// check, [`UNLINKED_REREAD_GAP`] apart.
    fn fs() -> Self {
        Self {
            lstat: &|p| fs::symlink_metadata(p),
            pause: &|| std::thread::sleep(UNLINKED_REREAD_GAP),
            left: std::cell::Cell::new(UNLINKED_REREADS),
        }
    }
}

impl Reads<'_> {
    /// `lstat`, `None` for an entry that is gone (Hermes replaces some of
    /// its files by renaming a temporary file over them, and removes
    /// others, while the gateway runs): what is no longer there is not
    /// checked, and what stays is seen by the next check.
    ///
    /// An entry can also be caught while its last link is being removed:
    /// the path still resolved, but the file had no link left when its
    /// metadata was read (on Linux `lstat` looks the name up, then reads
    /// the inode, and an `unlink` can land in between). SQLite does that to
    /// a database's `-shm` and `-wal` whenever its last connection closes,
    /// and Hermes opens and closes its kanban, state and cron stores all
    /// the time. [`Reads::now_in`] settles such a read with what the
    /// directory holds.
    fn once(&self, p: &Path) -> io::Result<Option<fs::Metadata>> {
        match (self.lstat)(p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            r => r.map(Some),
        }
    }

    /// The entry `name` of the pinned directory `dir`, read by path and
    /// required to be what `dir` itself holds under that name (the same
    /// inode and type, [`super::dirfd::same_inode`]): what is judged is
    /// what `dir` holds.
    ///
    /// The directory is read once per try ([`Pinned::held`]). If it holds
    /// nothing under the name, or (on Linux, on the home root's device) a
    /// regular file whose last link is being removed
    /// ([`super::dirfd::Held::Unlinking`]: SQLite's side files, all the
    /// time), the entry is gone and is not checked; what comes back is
    /// seen by the next check. Neither costs a re-read, so churn never
    /// spends the budget the check keeps for entries still there.
    ///
    /// Otherwise, when the path read disagrees with the directory (the path
    /// leads elsewhere: the directory was renamed away, swapped for another,
    /// or the entry came or went between the two reads) or found a regular
    /// file with no link left while the directory holds a live entry, the
    /// entry is read again, with the check's budget. Once that is spent, a
    /// file still read with no link left where the directory holds a
    /// regular file is returned as it is and refused ([`single_file`]); any
    /// other disagreement is a refusal. An entry the directory holds is
    /// therefore never read as gone because its path no longer leads to it.
    fn now_in(&self, dir: &Pinned, name: &std::ffi::OsStr) -> io::Result<Option<fs::Metadata>> {
        use super::dirfd::Held;
        use std::os::unix::fs::MetadataExt as _;
        let path = dir.path().join(name);
        loop {
            let m = self.once(&path)?;
            let st = match dir.held(name)? {
                Held::Nothing | Held::Unlinking => return Ok(None),
                Held::Entry(st) => st,
            };
            let unlinked = m
                .as_ref()
                .is_some_and(|m| m.file_type().is_file() && m.nlink() == 0);
            if !unlinked && m.as_ref().is_some_and(|m| super::dirfd::same_inode(&st, m)) {
                return Ok(m);
            }
            if self.left.get() == 0 {
                // A file read with no link left cannot be compared by inode
                // and is refused by the link-count rule: it hides nothing,
                // provided the directory holds a regular file under the
                // name. Anything else there is a disagreement.
                if unlinked && super::dirfd::is_regular(&st) {
                    return Ok(m);
                }
                return Err(io::Error::other(format!(
                    "{} changed while the home was checked (its path and its directory disagree)",
                    shown_name(name)
                )));
            }
            self.left.set(self.left.get() - 1);
            (self.pause)();
        }
    }
}

/// Whether `m` is a regular file with exactly one link.
fn single_file(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    m.file_type().is_file() && m.nlink() == 1
}

/// What `m` is, for a reason that refuses it: its type, and for a regular
/// file its link count.
fn what_it_is(m: &fs::Metadata) -> String {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let t = m.file_type();
    if t.is_file() {
        let n = m.nlink();
        format!(
            "a regular file with {n} link{}",
            if n == 1 { "" } else { "s" }
        )
    } else if t.is_dir() {
        "a directory".into()
    } else if t.is_symlink() {
        "a symbolic link".into()
    } else if t.is_socket() {
        "a socket".into()
    } else if t.is_fifo() {
        "a FIFO".into()
    } else if t.is_block_device() || t.is_char_device() {
        "a device".into()
    } else {
        "of another type".into()
    }
}

/// Walks the home directory `dir` (home-relative `rel`, empty for the
/// root). Outside [`Kind::Records`] every entry must match its
/// [`HOME_TREE`] line, or be a file Hermes stages beside one of its own
/// ([`home_staging`]); inside, every entry is a directory, a regular file
/// with one link or a socket.
fn walk_home(
    dir: &Pinned,
    rel: &str,
    records: bool,
    r: &Reads<'_>,
    seen: &mut usize,
    out: &mut Vec<String>,
) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt as _;
    for name in dir.names()? {
        *seen += 1;
        if *seen > MAX_HOME_ENTRIES {
            out.push(format!(
                "the home holds more than {MAX_HOME_ENTRIES} entries"
            ));
            return Ok(());
        }
        let shown = shown_name(&name);
        let shown_rel = if rel.is_empty() {
            shown.clone()
        } else {
            format!("{rel}/{shown}")
        };
        let m = r.now_in(dir, &name)?;
        let Some(m) = m else {
            continue;
        };
        let t = m.file_type();
        if t.is_symlink() {
            out.push(format!("{shown_rel} is a symbolic link"));
            continue;
        }
        let kind = if records {
            Kind::Records
        } else {
            let Some(kind) = name.to_str().and_then(|n| {
                home_kind(&if rel.is_empty() {
                    n.to_owned()
                } else {
                    format!("{rel}/{n}")
                })
                // A file Hermes is renaming into place just now.
                .or_else(|| home_staging(rel, n).then_some(Kind::File))
            }) else {
                out.push(format!("{shown_rel} is not expected in the home"));
                continue;
            };
            kind
        };
        let what = match kind {
            Kind::File if !single_file(&m) => Some("a regular file with one link"),
            Kind::Socket if !t.is_socket() => Some("a socket"),
            Kind::Dir | Kind::Empty | Kind::Records if !records && !t.is_dir() => {
                Some("a directory")
            }
            Kind::Records if records => {
                if t.is_file() && !single_file(&m) {
                    Some("a regular file with one link")
                } else if !(t.is_dir() || t.is_file() || t.is_socket()) {
                    Some("a regular file or directory")
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(what) = what {
            out.push(format!("{shown_rel} is not {what} ({})", what_it_is(&m)));
            continue;
        }
        let path_rel = if rel.is_empty() {
            name.to_string_lossy().into_owned()
        } else {
            format!("{rel}/{}", name.to_string_lossy())
        };
        match kind {
            Kind::Empty => {
                if let Some(sub) = dir.child(&name, &m)?
                    && !sub.names()?.is_empty()
                {
                    out.push(format!("{shown_rel}/ is not empty"));
                }
            }
            Kind::Dir => {
                if let Some(sub) = dir.child(&name, &m)? {
                    walk_home(&sub, &path_rel, false, r, seen, out)?;
                }
            }
            Kind::Records if t.is_dir() => {
                if let Some(sub) = dir.child(&name, &m)? {
                    walk_home(&sub, &path_rel, true, r, seen, out)?;
                }
            }
            _ => {}
        }
        if *seen > MAX_HOME_ENTRIES {
            return Ok(());
        }
    }
    Ok(())
}

/// The whole tree of an attempt home: every entry on [`HOME_TREE`] with
/// its type, the [`HOME_REQUIRED`] ones present, and no symbolic link,
/// FIFO, device or multiply linked file anywhere ([`walk_home`]).
#[cfg(test)]
fn check_home_tree(root: &Path, reads: &Reads<'_>) -> Result<(), String> {
    check_home_tree_in(&open_home(root)?, reads)
}

/// The home at `root`, held open for a check: a directory, never a link.
fn open_home(root: &Path) -> Result<Pinned, String> {
    let m = fs::symlink_metadata(root).map_err(|e| format!("the home: {e}"))?;
    if !m.is_dir() {
        return Err("the home is not a directory".into());
    }
    Pinned::open(root).map_err(|e| format!("the home: {e}"))
}

/// [`check_home_tree`] in the home `home` the check holds open.
fn check_home_tree_in(home: &Pinned, reads: &Reads<'_>) -> Result<(), String> {
    let mut out = Vec::new();
    let mut seen = 0;
    walk_home(home, "", false, reads, &mut seen, &mut out).map_err(|e| format!("the home: {e}"))?;
    for r in HOME_REQUIRED {
        if fs::symlink_metadata(home.path().join(r)).is_err() {
            out.push(format!("{r} is missing"));
        }
    }
    if out.is_empty() {
        Ok(())
    } else {
        Err(out.join("; "))
    }
}

/// The supervisor's check before every gateway start of an attempt home:
/// the whole tree ([`check_home_tree`]: only the expected entries, each of
/// its type, no links), `.env` ([`check_attempt_dotenv`]), no `.op.env`,
/// `config.yaml` ([`check_attempt_config`]) and the home's skills.
///
/// # Errors
///
/// Why the gateway must not start.
pub fn precheck_home(root: &Path) -> Result<(), String> {
    precheck_home_with(root, &Reads::fs())
}

/// [`precheck_home`], reading entries with `reads` (whose re-read budget
/// the caller's whole check shares).
fn precheck_home_with(root: &Path, reads: &Reads<'_>) -> Result<(), String> {
    precheck_home_in(&open_home(root)?, reads)
}

/// [`precheck_home_with`] in the home `home` the check holds open: the
/// check's every step, the tree walk, the `.env` and `config.yaml` reads
/// and the skills walk, goes through this one descriptor.
fn precheck_home_in(home: &Pinned, reads: &Reads<'_>) -> Result<(), String> {
    let root = home.path();
    check_home_tree_in(home, reads)?;
    let read = |name: &str| -> Result<String, String> {
        match fs::symlink_metadata(root.join(name)) {
            Ok(m) if m.is_file() => home_text(home, name),
            Ok(_) => Err(format!("{name} is not a regular file")),
            Err(e) => Err(format!("{name}: {e}")),
        }
    };
    check_attempt_dotenv(&read(".env")?)?;
    if fs::symlink_metadata(root.join(OP_DOTENV)).is_ok() {
        return Err(format!(
            "{OP_DOTENV} exists (Hermes would load its variables)"
        ));
    }
    check_attempt_config(&read("config.yaml")?)?;
    check_output_blocks(root)?;
    check_home_skills_in(home, reads)
}

/// The most `.env`, `config.yaml` and a `config.yaml` backup may hold when
/// read (twice per check): each must be, byte for byte, what the connector
/// wrote (a few hundred bytes), so 4 MiB is far above anything legitimate
/// and keeps a file Hermes grows from filling memory. (Template files, read
/// to be hashed against B's approval, may be as large as the template
/// allows: [`template::MAX_TEMPLATE_BYTES`].)
const MAX_HOME_TEXT: u64 = 4 * 1024 * 1024;

/// The text of the file `rel` of the home, read through the pinned `home`
/// ([`Pinned::read_rel`]: no link followed, however the path changes).
fn home_text(home: &Pinned, rel: &str) -> Result<String, String> {
    match home.read_rel(rel, MAX_HOME_TEXT, false) {
        Ok(Some(bytes)) => String::from_utf8(bytes).map_err(|e| format!("{rel}: {e}")),
        Ok(None) => Err(format!("{rel}: it is gone")),
        Err(e) => Err(format!("{rel}: {e}")),
    }
}

/// Each of [`OUTPUT_BLOCKS`] is the connector's empty regular file (with
/// one link), so Hermes can't save tool output in the home.
fn check_output_blocks(root: &Path) -> Result<(), String> {
    for b in OUTPUT_BLOCKS {
        match fs::symlink_metadata(root.join(b)) {
            Ok(m) if single_file(&m) && m.len() == 0 => {}
            _ => {
                return Err(format!(
                    "{b} is not the connector's empty file (Hermes would save tool output in the home)"
                ));
            }
        }
    }
    Ok(())
}

/// The SHA-256 of `bytes` as `sha256:<hex>`, as approvals record it.
fn sha256_tag(bytes: &[u8]) -> String {
    let mut sha = String::from("sha256:");
    for b in sha2::Sha256::digest(bytes) {
        let _ = write!(sha, "{b:02x}");
    }
    sha
}

/// What the connector wrote into an attempt home, for the checks before
/// every gateway start and every turn.
#[derive(Clone)]
struct Written {
    config: String,
    dotenv: String,
    /// Every file copied from the approved template, and `SOUL.md`:
    /// home-relative path → [`sha256_tag`].
    files: BTreeMap<String, String>,
    /// The connector's other files with fixed bytes (the gateway's empty
    /// repository): home-relative path → [`sha256_tag`].
    own: BTreeMap<String, String>,
    /// Every entry of the home as built (home-relative paths).
    built: BTreeSet<String>,
    /// Whether a gateway process was ever started on the home: set by the
    /// supervisor right after a spawn that succeeded
    /// ([`Mode3Launch::started`]), never by a check. Until then the home
    /// must be exactly as built.
    started: std::sync::Arc<std::sync::atomic::AtomicBool>,
    shim_dir: PathBuf,
}

/// [`precheck_home`], then `.env` and `config.yaml` byte for byte as the
/// connector wrote them (and every `config.yaml` copy in `backups/config/`,
/// which Hermes falls back to), `SOUL.md` and every template file with the
/// bytes B approved, the gateway's empty repository as written, every file
/// in `skills/` one B approved or the reviewed Hermes's own
/// ([`check_skill_files`]), and both shims present. Until the supervisor
/// has started a gateway process on the home ([`Written::started`]), also
/// nothing in the home but what the connector built ([`check_as_built`]):
/// Hermes's state files (its process and session records, its stores, its
/// cached skill index) can only be its own.
fn check_as_written(root: &Path, w: &Written) -> Result<(), String> {
    // One re-read budget for the whole check.
    let reads = Reads::fs();
    // The home is opened once; every step below goes through this
    // descriptor ([`Pinned`]), links never followed, however the paths
    // change meanwhile.
    let home = open_home(root)?;
    precheck_home_in(&home, &reads)?;
    if home_text(&home, ".env")? != w.dotenv {
        return Err(".env is not what the connector wrote".into());
    }
    if home_text(&home, "config.yaml")? != w.config {
        return Err("config.yaml is not what the connector wrote".into());
    }
    if let Some(backups) = home
        .dir_rel("backups/config")
        .map_err(|e| format!("backups/config: {e}"))?
    {
        for name in backups
            .names()
            .map_err(|e| format!("backups/config: {e}"))?
        {
            let now = match backups.read(&name, MAX_HOME_TEXT, false) {
                Ok(None) => continue,
                r => r.ok().flatten(),
            };
            if now.as_deref() != Some(w.config.as_bytes()) {
                return Err(format!(
                    "backups/config/{} is not what the connector wrote",
                    shown_name(&name)
                ));
            }
        }
    }
    // The same bytes, one link, no link followed: read through the descriptor.
    let hashed = |rel: &str, sha: &str| {
        home.read_rel(rel, template::MAX_TEMPLATE_BYTES, true)
            .is_ok_and(|b| b.is_some_and(|b| sha256_tag(&b) == sha))
    };
    for (rel, sha) in &w.files {
        if !hashed(rel, sha) {
            return Err(format!("{rel} is not what B approved"));
        }
    }
    for (rel, sha) in &w.own {
        if !hashed(rel, sha) {
            return Err(format!("{rel} is not what the connector wrote"));
        }
    }
    check_skill_files(&home, w, &reads)?;
    let shim_dir = &w.shim_dir;
    for s in ["ssh", "scp"] {
        if !fs::symlink_metadata(shim_dir.join(s)).is_ok_and(|m| m.is_file()) {
            return Err(format!("the {s} shim is missing"));
        }
    }
    if !w.started.load(std::sync::atomic::Ordering::SeqCst) {
        check_as_built(&home, &w.built, &reads)?;
    }
    Ok(())
}

/// Every regular file under `skills/` is a template file (hashed against
/// B's approval by [`check_as_written`]), a file of the essential skill the
/// reviewed Hermes seeds, with its bytes
/// ([`super::hermes_pinned::ESSENTIAL_SKILL_FILES`]), Hermes's manifest
/// of it ([`super::hermes_pinned::BUNDLED_MANIFEST`]), or that manifest
/// while Hermes writes it ([`manifest_staging_ok`]). A new skill, or a new
/// file in an approved one, is refused: it would be new instructions in the
/// agent's skill index, uploaded to the sandbox too.
fn check_skill_files(home: &Pinned, w: &Written, r: &Reads<'_>) -> Result<(), String> {
    use super::hermes_pinned::{BUNDLED_MANIFEST, ESSENTIAL_SKILL_FILES};
    use std::rc::Rc;
    /// A file found under `skills/`: judged through `dir`, and read through it.
    struct Found {
        rel: String,
        dir: Rc<Pinned>,
        name: std::ffi::OsString,
        m: fs::Metadata,
    }
    fn walk(dir: &Rc<Pinned>, rel: &str, r: &Reads<'_>, out: &mut Vec<Found>) -> io::Result<()> {
        for name in dir.names()? {
            let rel = format!("{rel}/{}", name.to_string_lossy());
            let Some(m) = r.now_in(dir, &name)? else {
                continue;
            };
            if m.is_dir() {
                if let Some(sub) = dir.child(&name, &m)? {
                    walk(&Rc::new(sub), &rel, r, out)?;
                }
            } else {
                out.push(Found {
                    rel,
                    dir: Rc::clone(dir),
                    name,
                    m,
                });
            }
        }
        Ok(())
    }
    let Some(skills) = home.dir_rel("skills").map_err(|e| format!("skills: {e}"))? else {
        return Ok(());
    };
    let mut found = Vec::new();
    walk(&Rc::new(skills), "skills", r, &mut found).map_err(|e| format!("skills: {e}"))?;
    let essential: BTreeMap<&str, &str> = ESSENTIAL_SKILL_FILES.iter().copied().collect();
    let mut out = Vec::new();
    for Found { rel, dir, name, m } in found {
        if w.files.contains_key(&rel) {
            continue;
        }
        // One link, at most the size limit, no link followed, read through
        // the directory the file was judged in.
        let bytes =
            || -> Option<Vec<u8>> { dir.read(&name, MAX_SKILL_TEXT_BYTES, true).ok().flatten() };
        let ok = if let Some(sha) = essential.get(rel.as_str()) {
            bytes().is_some_and(|b| sha256_tag(&b) == format!("sha256:{sha}"))
        } else if rel == BUNDLED_MANIFEST.0 {
            bytes().is_some_and(|b| b == BUNDLED_MANIFEST.1.as_bytes())
        } else if manifest_staging_name(&rel) {
            manifest_staging_with(Some(&m), |max| dir.read(&name, max, true))
        } else {
            out.push(format!(
                "{} is neither a file B approved nor the reviewed Hermes's essential skill",
                shown_rel(&rel)
            ));
            continue;
        };
        if !ok {
            out.push(format!(
                "{} is not what the reviewed Hermes writes",
                shown_rel(&rel)
            ));
        }
    }
    if out.is_empty() {
        Ok(())
    } else {
        Err(out.join("; "))
    }
}

/// Whether the home-relative path `rel` has the name of the temporary file
/// the reviewed Hermes stages its manifest in
/// ([`super::hermes_pinned::BUNDLED_MANIFEST_STAGING`]).
fn manifest_staging_name(rel: &str) -> bool {
    use super::hermes_pinned::BUNDLED_MANIFEST_STAGING;
    rel.strip_prefix(BUNDLED_MANIFEST_STAGING.0)
        .is_some_and(|rest| staging_tail(rest, BUNDLED_MANIFEST_STAGING.1))
}

/// Whether the file at `path`, named as Hermes's manifest staging file
/// ([`manifest_staging_name`]), is what the reviewed Hermes has there while
/// it writes the manifest: a regular file with one link holding the pinned
/// manifest so far (any prefix of it, none or all included), or nothing any
/// more (Hermes renamed it into place since the directory was listed). A
/// check that runs during that write then passes, and no other content
/// passes under the name.
///
/// By path (the caller has no directory to read through): the check walks use
/// [`manifest_staging_with`].
#[cfg(test)]
fn manifest_staging_ok(path: &Path, r: &Reads<'_>) -> bool {
    let Ok(now) = r.once(path) else {
        return false;
    };
    manifest_staging_with(now.as_ref(), |max| {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return Ok(None);
        };
        match Pinned::open(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(dir) => dir.read(name, max, true),
        }
    })
}

/// [`manifest_staging_ok`] for the entry as read (`now`), reading the file
/// (at most the given number of bytes, one link) with `read`: through the
/// directory the entry was judged in, so a link planted since is not
/// followed.
fn manifest_staging_with(
    now: Option<&fs::Metadata>,
    read: impl FnOnce(u64) -> io::Result<Option<Vec<u8>>>,
) -> bool {
    let want = super::hermes_pinned::BUNDLED_MANIFEST.1.as_bytes();
    match now {
        None => true,
        Some(m) if single_file(m) && m.len() <= want.len() as u64 => {
            match read(want.len() as u64) {
                Ok(Some(b)) => want.starts_with(&b),
                // Renamed into place since.
                Ok(None) => true,
                Err(_) => false,
            }
        }
        Some(_) => false,
    }
}

/// A home-relative path as it may appear in a reason (each name as
/// [`shown_name`] shows it).
fn shown_rel(rel: &str) -> String {
    rel.split('/')
        .map(|n| shown_name(std::ffi::OsStr::new(n)))
        .collect::<Vec<_>>()
        .join("/")
}

/// Every entry of the home at `root` (home-relative paths), directories
/// included; at most [`MAX_HOME_ENTRIES`] of them.
fn list_home(root: &Path, r: &Reads<'_>) -> io::Result<BTreeSet<String>> {
    list_home_in(&Pinned::open(root)?, r)
}

/// [`list_home`] in the home `home` the check holds open.
fn list_home_in(home: &Pinned, r: &Reads<'_>) -> io::Result<BTreeSet<String>> {
    fn walk(dir: &Pinned, rel: &str, r: &Reads<'_>, out: &mut BTreeSet<String>) -> io::Result<()> {
        for os_name in dir.names()? {
            if out.len() >= MAX_HOME_ENTRIES {
                return Err(io::Error::other(format!(
                    "the home holds more than {MAX_HOME_ENTRIES} entries"
                )));
            }
            let name = os_name.to_string_lossy().into_owned();
            let rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let m = r.now_in(dir, &os_name)?;
            let Some(m) = m else {
                continue;
            };
            if m.is_dir()
                && let Some(sub) = dir.child(&os_name, &m)?
            {
                walk(&sub, &rel, r, out)?;
            }
            out.insert(rel);
        }
        Ok(())
    }
    let mut out = BTreeSet::new();
    walk(home, "", r, &mut out)?;
    Ok(out)
}

/// Before the gateway's first start: nothing in the home but what the
/// connector built.
fn check_as_built(home: &Pinned, built: &BTreeSet<String>, r: &Reads<'_>) -> Result<(), String> {
    let now = list_home_in(home, r).map_err(|e| format!("the home: {e}"))?;
    let extra: Vec<String> = now.difference(built).map(|r| shown_rel(r)).collect();
    if !extra.is_empty() {
        return Err(format!(
            "{} exist(s) before the gateway's first start",
            extra.join(", ")
        ));
    }
    // Before the first start attempt: the gateway's log must be empty and
    // a single link (regular file, nlink 1). After a failed start the
    // gateway may have written to it, so the emptiness check no longer
    // applies; nlink is still checked.
    let log = home.path().join("gateway.log");
    match fs::symlink_metadata(&log) {
        Ok(m) if !single_file(&m) => {
            return Err("gateway.log is not a single regular file".into());
        }
        Ok(m) if m.len() != 0 => {
            return Err("gateway.log is not empty before the first start".into());
        }
        Ok(_) => {}
        Err(e) => return Err(format!("gateway.log: {e}")),
    }
    Ok(())
}

/// What every attempt gateway's environment holds besides the listener
/// settings: no git or uv configuration from the gateway's `HOME` (or
/// anywhere: the null device), and no byte-code cache written by any
/// Python the gateway runs (macOS's system Python keeps its cache under
/// `HOME`, where a planted file would be loaded as code).
pub const LAUNCH_ENV: &[(&str, &str)] = &[
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("UV_NO_CONFIG", "1"),
    ("PYTHONDONTWRITEBYTECODE", "1"),
];

/// The listener settings and limits of an attempt's gateway, passed in its
/// environment (not `.env`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayListen {
    /// The A2A port on 127.0.0.1.
    pub a2a_port: u16,
    /// The API server's port on 127.0.0.1 (`API_SERVER_KEY` enables it).
    pub api_server_port: u16,
    /// `A2A_MAX_PINGPONG_TURNS`.
    pub max_turns: u32,
    /// `A2A_REPLY_TIMEOUT` in seconds.
    pub reply_timeout_s: u64,
    /// `HERMES_RESTART_DRAIN_TIMEOUT` in seconds.
    pub drain_timeout_s: u64,
}

impl GatewayListen {
    /// The variables, checked.
    ///
    /// # Errors
    ///
    /// A port of 0, the same port twice, or a turn cap outside 1 to 20.
    pub fn vars(&self) -> Result<Vec<(String, String)>, AttemptError> {
        if self.a2a_port == 0 || self.api_server_port == 0 || self.a2a_port == self.api_server_port
        {
            return Err(refused("the gateway needs two distinct ports"));
        }
        if self.max_turns == 0 || self.max_turns > HERMES_MAX_TURNS_CAP {
            return Err(refused("max_turns must be 1 to 20"));
        }
        Ok([
            ("A2A_HOST", "127.0.0.1".to_owned()),
            ("A2A_PORT", self.a2a_port.to_string()),
            ("A2A_MAX_PINGPONG_TURNS", self.max_turns.to_string()),
            ("A2A_REPLY_TIMEOUT", self.reply_timeout_s.to_string()),
            (
                "HERMES_RESTART_DRAIN_TIMEOUT",
                self.drain_timeout_s.max(1).to_string(),
            ),
            ("API_SERVER_HOST", "127.0.0.1".to_owned()),
            ("API_SERVER_PORT", self.api_server_port.to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect())
    }
}

/// A free TCP port on 127.0.0.1 (the OS picks it; another process may take
/// it before the gateway binds, which the gateway then fails on). After
/// every gateway start the supervisor shows that the start holds its A2A
/// port before its gate opens, and [`AttemptHome::check_before_turn`]
/// requires that (M3-09).
///
/// # Errors
///
/// No port can be bound.
pub fn free_loopback_port() -> io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

/// What [`AttemptHome::build`] needs.
#[derive(Debug, Clone)]
pub struct AttemptSpec<'a> {
    /// The data directory (`<data>`, absolute).
    pub data_dir: &'a Path,
    /// The connector directory (`<data>/connector`), where templates and
    /// approvals are.
    pub connector_dir: &'a Path,
    /// The agent whose approved template is used.
    pub agent: &'a str,
    /// The task, naming `<data>/mode3/<task>/`.
    pub task: &'a str,
    /// The attempt (`rh-<attempt>`).
    pub attempt: &'a AttemptName,
    /// The attempt's private key: directly in `<data>/mode3/<task>/`, outside
    /// the home (which the gateway may write).
    pub key_path: &'a Path,
    /// The `batonly-ssh` wrapper the shims run.
    pub wrapper: &'a Path,
    /// The Mode 2 proxy.
    pub proxy: &'a ProxyModel,
    /// Listener settings.
    pub listen: GatewayListen,
    /// Toolsets the running Hermes registers beyond the known ones.
    pub extra_toolsets: &'a [String],
}

/// A built attempt home.
pub struct AttemptHome {
    data_dir: PathBuf,
    dir: PathBuf,
    attempt: AttemptName,
    home: HermesHome,
    written: Written,
    connector_token: String,
    /// The secrets in the gateway's environment, to take out of any of its
    /// log text the connector keeps ([`Self::secret_values`]).
    secrets: AttemptSecrets,
}

impl std::fmt::Debug for AttemptHome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptHome")
            .field("dir", &self.dir)
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

fn mkdir_private(p: &Path) -> Result<(), AttemptError> {
    match fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_at(p)(e)),
    }
    let m = fs::symlink_metadata(p).map_err(io_at(p))?;
    if !m.is_dir() {
        return Err(refused(format!("{} is not a directory", p.display())));
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).map_err(io_at(p))
}

fn write_new(p: &Path, bytes: &[u8]) -> Result<(), AttemptError> {
    use std::io::Write as _;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .map_err(io_at(p))?;
    f.write_all(bytes).map_err(io_at(p))
}

/// Refuse `p` if it is, contains or is inside one of `forbidden`.
fn refuse_overlap(p: &Path, forbidden: &[PathBuf]) -> Result<(), AttemptError> {
    let Ok(real) = fs::canonicalize(p) else {
        return Ok(());
    };
    for f in forbidden {
        let Ok(f) = fs::canonicalize(f) else {
            continue;
        };
        if real.starts_with(&f) || f.starts_with(&real) {
            return Err(refused(format!(
                "{} overlaps B's own Hermes home {}",
                p.display(),
                f.display()
            )));
        }
    }
    Ok(())
}

impl AttemptHome {
    /// Build the attempt's home (see the module docs). On failure nothing of
    /// the home or its shims is left.
    ///
    /// # Errors
    ///
    /// [`AttemptError`].
    pub fn build(spec: &AttemptSpec<'_>) -> Result<Self, AttemptError> {
        Self::build_guarded(spec, &own_hermes_homes())
    }

    fn build_guarded(spec: &AttemptSpec<'_>, forbidden: &[PathBuf]) -> Result<Self, AttemptError> {
        let dir = attempt_dir(spec.data_dir, spec.task)?;
        let (approval, tpl) = template::mode3_template_ok(spec.connector_dir, spec.agent)?;
        if approval.runtime != Mode3Runtime::Hermes {
            return Err(refused(format!(
                "{}'s Mode 3 template is not a Hermes one",
                spec.agent
            )));
        }
        if spec.key_path.parent() != Some(dir.as_path()) {
            return Err(refused("the key must be directly in the attempt directory"));
        }
        let secrets = AttemptSecrets::mint(spec.proxy.token.clone());
        let vars = launch_vars(spec.listen, &secrets)?;
        let dotenv_text = DOTENV_TEXT.to_owned();
        let config = AttemptConfig {
            base_url: spec.proxy.base_url.clone(),
            model: spec.proxy.model.clone(),
            attempt: spec.attempt.clone(),
            key_path: spec.key_path.to_owned(),
            extra_toolsets: spec.extra_toolsets.to_vec(),
        }
        .render()?;

        let attempts = spec.data_dir.join(ATTEMPTS_DIR);
        mkdir_private(&attempts)?;
        mkdir_private(&dir)?;
        trust::check_chain(&dir).map_err(io_at(&dir))?;
        refuse_overlap(&dir, forbidden)?;
        let root = dir.join(HOME_DIR);
        match fs::symlink_metadata(&root) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_at(&root)(e)),
            Ok(_) => return Err(refused(format!("{} already exists", root.display()))),
        }
        // The marker first: from here on the sweep can find the shims.
        let marker = dir.join(ATTEMPT_MARKER);
        write_private(&marker, spec.attempt.as_str()).map_err(|e| refused(e.to_string()))?;
        let cleanup = |e: AttemptError| {
            let _ = remove_any(&root);
            let _ = wrapper::remove_hermes_shims(spec.data_dir, spec.attempt);
            e
        };
        let built = (|| -> Result<Self, AttemptError> {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(io_at(&root))?;
            refuse_overlap(&root, forbidden)?;
            let mut files = copy_template(&tpl, &approval, &root)?;
            // Always a SOUL.md: without one Hermes seeds its own default.
            if !files.contains_key("SOUL.md") {
                write_new(&root.join("SOUL.md"), b"")?;
                files.insert("SOUL.md".to_owned(), sha256_tag(b""));
            }
            write_scaffold(&root)?;
            let shim_dir = wrapper::write_hermes_shims(spec.data_dir, spec.wrapper, spec.attempt)
                .map_err(io_at(spec.data_dir))?;
            write_private(&root.join("config.yaml"), &config)
                .map_err(|e| refused(e.to_string()))?;
            write_private(&root.join(".env"), &dotenv_text).map_err(|e| refused(e.to_string()))?;
            let own = own_files(&root)?;
            let written = Written {
                config,
                dotenv: dotenv_text,
                files,
                own,
                built: list_home(&root, &Reads::fs()).map_err(io_at(&root))?,
                started: std::sync::Arc::default(),
                shim_dir: shim_dir.clone(),
            };
            let home = HermesHome::mode3_attempt(
                root.clone(),
                spec.agent,
                Mode3Launch {
                    shim_dir,
                    vars,
                    precheck: supervisor_precheck(&written),
                    started: std::sync::Arc::clone(&written.started),
                    port_verified: std::sync::Arc::default(),
                },
            );
            let me = Self {
                data_dir: spec.data_dir.to_owned(),
                dir: dir.clone(),
                attempt: spec.attempt.clone(),
                home,
                written,
                connector_token: secrets.peer.token.clone(),
                secrets,
            };
            me.check_home()?;
            Ok(me)
        })();
        built.map_err(cleanup)
    }

    /// The attempt's `HERMES_HOME`.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.home.root()
    }

    /// The home, as the supervisor runs it.
    #[must_use]
    pub fn home(&self) -> &HermesHome {
        &self.home
    }

    /// `<data>/mode3/<task>/`.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The attempt.
    #[must_use]
    pub fn attempt(&self) -> &AttemptName {
        &self.attempt
    }

    /// The shim directory, first on the gateway's `PATH`.
    #[must_use]
    pub fn shim_dir(&self) -> &Path {
        &self.written.shim_dir
    }

    /// The connector's per-attempt A2A token.
    #[must_use]
    pub fn connector_token(&self) -> &str {
        &self.connector_token
    }

    /// Every secret value the attempt's gateway was started with
    /// ([`AttemptSecrets`]), for removing them from text of the gateway's
    /// that the connector keeps ([`super::diagnostics`]). Zeroised when
    /// dropped; never logged.
    #[must_use]
    pub fn secret_values(&self) -> Vec<zeroize::Zeroizing<String>> {
        [
            self.secrets.api_server_key.as_str(),
            self.secrets.peer.token.as_str(),
            self.secrets.proxy_token.expose(),
        ]
        .into_iter()
        .map(|s| zeroize::Zeroizing::new(s.to_owned()))
        .collect()
    }

    /// The home check (the read-back of § 7.2 step 5):
    /// [`precheck_home`] (the whole tree), `.env` and `config.yaml` (and its
    /// backups) exactly as written, `SOUL.md` and the template files as B
    /// approved them, the shims. The supervisor runs the same check before
    /// every gateway start; [`Self::check_before_turn`] runs it before
    /// every submit.
    ///
    /// # Errors
    ///
    /// [`AttemptError::Refused`] naming what changed.
    pub fn check_home(&self) -> Result<(), AttemptError> {
        check_as_written(self.root(), &self.written).map_err(refused)
    }

    /// The check before **every** submit to the attempt's gateway:
    /// [`Self::check_home`], and the gateway's A2A port shown to be its own
    /// for the **current** start (M3-09). The supervisor runs that
    /// owner check after every gateway start, crash restarts included, and
    /// its gate stays closed until it passes
    /// ([`HermesHome::mode3_port_verified`]); here the verified start must
    /// be the one the spawn record names now, so a submit after a restart
    /// waits for the new start's proof.
    ///
    /// The proof is dropped as soon as the supervisor sees the gateway gone
    /// (its poll, 1 s by default) or stops it, and at every new start. The
    /// residual window is that poll: a gateway that died since the last
    /// poll still passes, and if another process bound the freed port in
    /// that window, one submit could reach it.
    ///
    /// The attempt host ([`super::host`]) calls this before every submit
    /// (through the orchestrator's check before a turn), and sends only
    /// through an adapter given the attempt supervisor's gate. A submit whose
    /// connection fails is not retried blindly: the next submit runs this
    /// again first.
    ///
    /// # Errors
    ///
    /// [`AttemptError::Refused`] naming what changed, or that the port is
    /// not shown to be the current gateway's.
    pub fn check_before_turn(&self) -> Result<(), AttemptError> {
        self.check_home()?;
        let current = recorded_group(&self.home);
        match (current, self.home.mode3_port_verified()) {
            (Some(g), Some(v)) if g == v => Ok(()),
            _ => Err(refused(
                "the gateway's A2A port is not shown to be its own for its current start (M3-09); nothing is sent to it",
            )),
        }
    }

    /// The owner check of M3-09, run now on `a2a_port`: a
    /// connection to `127.0.0.1:<a2a_port>` must be accepted by the
    /// gateway's own process group, the one its spawn record names
    /// ([`super::port_owner::check_port_owner`]). The ports are picked
    /// before the gateway binds them, so another local process could hold
    /// one instead. The supervisor already runs this after every gateway
    /// start and keeps its gate closed until it passes, and
    /// [`Self::check_before_turn`] requires that; this is the same check on
    /// demand (diagnostics, tests). It records nothing.
    ///
    /// # Errors
    ///
    /// [`AttemptError::Refused`]: no spawn record yet, or the port is not
    /// shown to be the gateway's.
    pub async fn check_port_owner(&self, a2a_port: u16) -> Result<(), AttemptError> {
        let pgid = recorded_group(&self.home)
            .ok_or_else(|| refused("the attempt's gateway has no spawn record"))?;
        tokio::task::spawn_blocking(move || {
            super::port_owner::check_port_owner(a2a_port, pgid, super::port_owner::ACCEPT_WAIT)
        })
        .await
        .map_err(|e| refused(format!("checking the gateway's port: {e}")))?
        .map_err(|e| refused(e.to_string()))
    }

    /// The wrapper's record of this attempt, with `local_root` = this home
    /// (PR #370 wiring requirement 2).
    #[must_use]
    pub fn live_attempt(
        &self,
        key_path: &Path,
        known_hosts_path: &Path,
        socket_dir: &Path,
        limits: CallLimits,
    ) -> LiveAttempt {
        LiveAttempt {
            attempt: self.attempt.clone(),
            runtime: Mode3Runtime::Hermes,
            key_path: key_path.to_owned(),
            known_hosts_path: known_hosts_path.to_owned(),
            socket_dir: socket_dir.to_owned(),
            limits,
            local_root: Some(self.root().to_owned()),
        }
    }

    /// Start the attempt's gateway under its own supervisor (own process
    /// group, spawn record beside the home). Call it inside a Tokio runtime.
    ///
    /// Before every start, crash restarts included, the Hermes at
    /// `hermes_bin` must be the reviewed release
    /// ([`crate::runtime::hermes::version::REVIEWED_COMMIT`], clean tree),
    /// with no opt-in: the wrapper's command rules, the config keys and the
    /// home allowlist are facts about that one release, so another one
    /// (whatever B's opt-in for the shared gateway says) never serves
    /// Mode 3. The supervisor then refuses to start and backs off; it
    /// checks the release first, before it touches the home, and the home
    /// last, right before it starts the process. It refuses an attempt's
    /// home outright when it was given no release check or one with an
    /// opt-in, so no other way of starting a supervisor on
    /// [`Self::home`] starts a gateway either.
    #[must_use]
    pub fn start_gateway(&self, hermes_bin: PathBuf, cfg: SupervisorConfig) -> GatewaySupervisor {
        // The adapter that sends to this gateway gets the supervisor's gate
        // and connection check together, through `HermesAdapter::set_gate`,
        // before anything is sent (`mode3::host` does this).
        GatewaySupervisor::start_checked(self.home.clone(), hermes_bin, cfg, Some(self.gate()))
    }

    /// [`Self::start_gateway`] checked against the commit `reviewed`. Only
    /// built for tests (`test-util` feature), which can't check out the
    /// reviewed commit.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn start_gateway_against(
        &self,
        hermes_bin: PathBuf,
        cfg: SupervisorConfig,
        reviewed: &str,
    ) -> GatewaySupervisor {
        GatewaySupervisor::start_checked_against(
            self.home.clone(),
            hermes_bin,
            cfg,
            Some(self.gate()),
            reviewed,
        )
    }

    /// The release check of the attempt's gateway: never with an opt-in,
    /// for an unreviewed release or for an install's own `.env`.
    fn gate(&self) -> VersionGate {
        VersionGate {
            // The throwaway home of `hermes --version` goes beside the
            // attempt's home, never in it.
            scratch: self.dir.clone(),
            allow: false,
            allow_install_env: false,
        }
    }

    /// Tear the attempt's Hermes side down (§ 7.6 steps 5 and 6): withdraw
    /// it from `registry`, stop its gateway's process group (`supervisor`,
    /// then any group its spawn record names), remove its shims and its
    /// attempt directory (key, `known_hosts` and home included).
    ///
    /// # Errors
    ///
    /// The first step that failed; later steps still run.
    pub async fn teardown(
        self,
        supervisor: Option<&GatewaySupervisor>,
        registry: Option<&FileRegistry>,
        grace: Duration,
    ) -> Result<(), AttemptError> {
        let mut first = None;
        if let Some(r) = registry
            && let Err(e) = r.withdraw(&self.attempt)
        {
            first.get_or_insert(io_at(r.dir())(e));
        }
        // The group, read before a stop clears the record: checked gone
        // before anything is deleted.
        let group = recorded_group(&self.home);
        if let Some(s) = supervisor {
            s.stop().await;
        }
        let shims = Shims::Of(&self.attempt);
        if let Err(e) = remove_attempt(&self.data_dir, &self.dir, shims, group, grace).await {
            first.get_or_insert(e);
        }
        first.map_or(Ok(()), Err)
    }
}

/// An attempt gateway's environment besides the fixed one: the listener
/// settings, [`LAUNCH_ENV`] and the secrets (in the environment, never in
/// the home).
fn launch_vars(
    listen: GatewayListen,
    secrets: &AttemptSecrets,
) -> Result<Vec<(String, String)>, AttemptError> {
    let fixed = LAUNCH_ENV
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
    Ok(listen
        .vars()?
        .into_iter()
        .chain(fixed)
        .chain(secrets.vars()?)
        .collect())
}

/// The supervisor's check before every start of the gateway on a home the
/// connector wrote as `written`: the full check, not just the shape, so a
/// crash restart never starts on a home that changed. A check that passes
/// changes nothing: the "exactly as built" part ends only when the
/// supervisor has started a process on the home ([`Written::started`]).
fn supervisor_precheck(written: &Written) -> crate::runtime::hermes::profile::Mode3Precheck {
    let w = written.clone();
    std::sync::Arc::new(move |root: &Path| check_as_written(root, &w))
}

/// The connector's fixed part of a new attempt home at `root`: `home/`
/// (the gateway's `HOME`, an empty repository) and `tmp/`, the bundled
/// skills opt-out, and the [`OUTPUT_BLOCKS`] placeholders.
fn write_scaffold(root: &Path) -> Result<(), AttemptError> {
    for d in ["home", "tmp"] {
        mkdir_private(&root.join(d))?;
    }
    // Git and Hermes's project-file search stop at the gateway's
    // HOME, as in the shared home (`profile::write_empty_repo`).
    // A2A text for this gateway must go through
    // `HermesAdapter::parts` too (the `@` guard), like the shared
    // home's.
    crate::runtime::hermes::profile::write_empty_repo(&root.join("home"))
        .map_err(|e| refused(e.to_string()))?;
    write_new(
        &root.join(NO_BUNDLED_SKILLS),
        b"Batonly Mode 3: only Hermes's essential skill is seeded.\n",
    )?;
    // Tool output never lands in the home: each path Hermes would
    // make a directory of for it is an empty file.
    mkdir_private(&root.join("cache"))?;
    for b in OUTPUT_BLOCKS {
        let p = root.join(b);
        write_new(&p, b"")?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).map_err(io_at(&p))?;
    }
    // The gateway's log, created at build time so the whole-home check
    // already expects it and a failed first start can be retried (#590).
    // It stays writable (0o600): the gateway appends to it.
    write_new(&root.join("gateway.log"), b"")?;
    Ok(())
}

/// The connector's files with fixed bytes in a built home (the gateway's
/// empty repository): home-relative path → [`sha256_tag`].
fn own_files(root: &Path) -> Result<BTreeMap<String, String>, AttemptError> {
    let mut own = BTreeMap::new();
    for rel in ["home/.git/HEAD", "home/.git/config"] {
        let p = root.join(rel);
        own.insert(
            rel.to_owned(),
            sha256_tag(&fs::read(&p).map_err(io_at(&p))?),
        );
    }
    Ok(own)
}

/// Copy the approved template's `SOUL.md` and `skills/` into `root`,
/// checking every byte against the approval. Returns each copied file's
/// home-relative path and [`sha256_tag`].
fn copy_template(
    tpl: &template::Template,
    approval: &template::Approval,
    root: &Path,
) -> Result<BTreeMap<String, String>, AttemptError> {
    let mut copied = BTreeMap::new();
    for d in &tpl.dirs {
        mkdir_private(&root.join(d))?;
    }
    let approved: std::collections::BTreeMap<&str, &template::TemplateFile> = approval
        .files
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();
    for f in tpl.files.iter().filter(|f| f.path != "config.yaml") {
        let src = tpl.root.join(&f.path);
        let m = fs::symlink_metadata(&src).map_err(io_at(&src))?;
        if !m.is_file() {
            return Err(refused(format!("{} is no longer a regular file", f.path)));
        }
        let bytes = fs::read(&src).map_err(io_at(&src))?;
        let sha = sha256_tag(&bytes);
        let ok = approved
            .get(f.path.as_str())
            .is_some_and(|a| a.sha256 == sha && a.size == bytes.len() as u64);
        if !ok {
            return Err(template::TemplateRefusal::Changed {
                agent: approval.agent.clone(),
                changed: vec![format!("~{}", f.path)],
            }
            .into());
        }
        write_new(&root.join(&f.path), &bytes)?;
        copied.insert(f.path.clone(), sha);
    }
    Ok(copied)
}

/// Which shims [`remove_attempt`] removes.
#[derive(Debug, Clone, Copy)]
enum Shims<'a> {
    /// This attempt's.
    Of(&'a AttemptName),
    /// The attempt the directory's marker names.
    FromMarker,
    /// None (the marker names a live attempt).
    Keep,
}

/// Stop what an attempt directory's spawn record names, remove the
/// attempt's shims and the directory itself. Only a real directory directly
/// in `<data>/mode3/` is removed; a link there is unlinked, never followed.
async fn remove_attempt(
    data_dir: &Path,
    dir: &Path,
    shims: Shims<'_>,
    group: Option<u32>,
    grace: Duration,
) -> Result<(), AttemptError> {
    remove_attempt_guarded(data_dir, dir, shims, group, grace, &own_hermes_homes()).await
}

async fn remove_attempt_guarded(
    data_dir: &Path,
    dir: &Path,
    shims: Shims<'_>,
    group: Option<u32>,
    grace: Duration,
    forbidden: &[PathBuf],
) -> Result<(), AttemptError> {
    if dir.parent() != Some(data_dir.join(ATTEMPTS_DIR).as_path()) {
        return Err(refused(format!(
            "{} is not an attempt directory",
            dir.display()
        )));
    }
    let m = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_at(dir)(e)),
        Ok(m) => Some(m),
    };
    let marker = || {
        fs::read_to_string(dir.join(ATTEMPT_MARKER))
            .ok()
            .and_then(|s| AttemptName::new(s.trim()).ok())
    };
    let attempt = match shims {
        Shims::Of(a) => Some(a.clone()),
        Shims::FromMarker => m.as_ref().filter(|m| m.is_dir()).and_then(|_| marker()),
        Shims::Keep => None,
    };
    let mut first = None;
    if let Some(m) = &m {
        if m.is_dir() {
            refuse_overlap(dir, forbidden)?;
            let root = dir.join(HOME_DIR);
            if fs::symlink_metadata(&root).is_ok_and(|m| m.is_dir()) {
                let home = HermesHome::mode3_attempt(
                    root,
                    "sweep",
                    Mode3Launch {
                        shim_dir: PathBuf::new(),
                        vars: Vec::new(),
                        precheck: std::sync::Arc::new(|_: &Path| {
                            Err("not started by the sweep".to_owned())
                        }),
                        started: std::sync::Arc::default(),
                        port_verified: std::sync::Arc::default(),
                    },
                );
                let stopped = stop_recorded_gateway(&home, grace).await;
                // Never delete the home (and so lose track of it) while its
                // gateway, which holds the attempt's tokens, still runs.
                for g in [group, stopped].into_iter().flatten() {
                    if group_alive(g).await {
                        return Err(refused(format!(
                            "the gateway's process group {g} still runs; {} left in place",
                            dir.display()
                        )));
                    }
                }
            }
            if let Err(e) = fs::remove_dir_all(dir) {
                first.get_or_insert(io_at(dir)(e));
            }
        } else if let Err(e) = fs::remove_file(dir) {
            first.get_or_insert(io_at(dir)(e));
        }
    }
    if let Some(a) = &attempt
        && let Err(e) = wrapper::remove_hermes_shims(data_dir, a)
    {
        first.get_or_insert(io_at(&wrapper::hermes_shim_dir(data_dir, a))(e));
    }
    first.map_or(Ok(()), Err)
}

/// What [`sweep`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Attempt directories removed (their names in `<data>/mode3/`).
    pub attempts: Vec<String>,
    /// Shim directories removed (their attempts).
    pub shims: Vec<String>,
    /// What couldn't be removed or was left alone, and why.
    pub problems: Vec<String>,
}

/// The orphan sweep's Hermes part (§ 7.6): every `<data>/mode3/<task>/`
/// whose task is not in `live_tasks` is torn down (its gateway's group
/// stopped through the spawn record, its shims and the directory removed),
/// and every `<data>/mode3-bin/<attempt>/` whose attempt is not in
/// `live_attempts` is removed. Nothing outside those two directories is
/// touched; a link in either is unlinked, never followed.
pub async fn sweep(
    data_dir: &Path,
    live_tasks: &BTreeSet<String>,
    live_attempts: &BTreeSet<AttemptName>,
    grace: Duration,
) -> SweepReport {
    sweep_guarded(
        data_dir,
        live_tasks,
        live_attempts,
        grace,
        &own_hermes_homes(),
    )
    .await
}

fn children(dir: &Path, report: &mut SweepReport) -> Vec<String> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            report.problems.push(format!("{}: {e}", dir.display()));
            return Vec::new();
        }
        Ok(m) if !m.is_dir() => {
            report
                .problems
                .push(format!("{} is not a directory; left alone", dir.display()));
            return Vec::new();
        }
        Ok(_) => {}
    }
    let mut out = Vec::new();
    match fs::read_dir(dir) {
        Ok(rd) => {
            for e in rd.flatten() {
                match e.file_name().into_string() {
                    Ok(n) => out.push(n),
                    Err(n) => report.problems.push(format!(
                        "{}: unexpected name {}; left alone",
                        dir.display(),
                        n.to_string_lossy()
                    )),
                }
            }
        }
        Err(e) => report.problems.push(format!("{}: {e}", dir.display())),
    }
    out.sort();
    out
}

async fn sweep_guarded(
    data_dir: &Path,
    live_tasks: &BTreeSet<String>,
    live_attempts: &BTreeSet<AttemptName>,
    grace: Duration,
    forbidden: &[PathBuf],
) -> SweepReport {
    let mut report = SweepReport::default();
    let attempts = data_dir.join(ATTEMPTS_DIR);
    for name in children(&attempts, &mut report) {
        if live_tasks.contains(&name) {
            continue;
        }
        if AttemptName::new(&name).is_err() {
            report.problems.push(format!(
                "{name} in {}: not ours; left alone",
                attempts.display()
            ));
            continue;
        }
        let dir = attempts.join(&name);
        // The marker's attempt, unless it is live (a stale task directory
        // must not take a live attempt's shims with it).
        let marked = fs::read_to_string(dir.join(ATTEMPT_MARKER))
            .ok()
            .and_then(|s| AttemptName::new(s.trim()).ok());
        let live_marked = marked.as_ref().is_some_and(|a| live_attempts.contains(a));
        let shims = if live_marked {
            Shims::Keep
        } else {
            Shims::FromMarker
        };
        let r = remove_attempt_guarded(data_dir, &dir, shims, None, grace, forbidden).await;
        match r {
            Ok(()) => report.attempts.push(name),
            Err(e) => report.problems.push(e.to_string()),
        }
    }
    let shims = data_dir.join(trust::SHIM_ROOT);
    for name in children(&shims, &mut report) {
        let Ok(a) = AttemptName::new(&name) else {
            report.problems.push(format!(
                "{name} in {}: not ours; left alone",
                shims.display()
            ));
            continue;
        };
        if live_attempts.contains(&a) {
            continue;
        }
        let p = shims.join(&name);
        let r = match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => wrapper::remove_hermes_shims(data_dir, &a),
            Ok(_) => fs::remove_file(&p),
            Err(e) => Err(e),
        };
        match r {
            Ok(()) => report.shims.push(name),
            Err(e) => report.problems.push(format!("{}: {e}", p.display())),
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode3::registry::AttemptLookup as _;
    use crate::mode3::template::{cli_enable, template_root};

    const WRAPPER: &str = "/usr/local/bin/batonly-ssh";

    struct Fx {
        data: tempfile::TempDir,
        attempt: AttemptName,
        proxy: ProxyModel,
    }

    impl Fx {
        fn new() -> Self {
            let data = tempfile::tempdir().unwrap();
            let me = Self {
                data,
                attempt: AttemptName::new("att-1").unwrap(),
                proxy: ProxyModel {
                    base_url: "http://127.0.0.1:18102/v1".into(),
                    model: "openai/gpt-4o-mini".into(),
                    token: Secret::new("btyp_test-token"),
                },
            };
            let root = template_root(&me.connector(), Mode3Runtime::Hermes, "helper").unwrap();
            for (rel, text) in [
                ("SOUL.md", "calm\n"),
                ("config.yaml", "terminal:\n  env_passthrough: []\n"),
                (
                    "skills/research/arxiv/SKILL.md",
                    "---\nname: arxiv\n---\nSearch.\n",
                ),
            ] {
                let p = root.join(rel);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, text).unwrap();
            }
            let mut out = Vec::new();
            cli_enable(
                &me.connector(),
                "helper",
                None,
                true,
                &mut io::empty(),
                &mut out,
            )
            .unwrap();
            me
        }

        fn data(&self) -> PathBuf {
            fs::canonicalize(self.data.path()).unwrap()
        }

        fn connector(&self) -> PathBuf {
            self.data.path().join("connector")
        }

        fn key(&self, task: &str) -> PathBuf {
            self.data().join(ATTEMPTS_DIR).join(task).join("key")
        }

        fn spec<'a>(
            &'a self,
            task: &'a str,
            key: &'a Path,
            connector: &'a Path,
            data: &'a Path,
        ) -> AttemptSpec<'a> {
            AttemptSpec {
                data_dir: data,
                connector_dir: connector,
                agent: "helper",
                task,
                attempt: &self.attempt,
                key_path: key,
                wrapper: Path::new(WRAPPER),
                proxy: &self.proxy,
                listen: GatewayListen {
                    a2a_port: 19611,
                    api_server_port: 19612,
                    max_turns: 20,
                    reply_timeout_s: 21_600,
                    drain_timeout_s: 30,
                },
                extra_toolsets: &[],
            }
        }

        fn build(&self, task: &str) -> Result<AttemptHome, AttemptError> {
            let (key, c, d) = (self.key(task), self.connector(), self.data());
            AttemptHome::build(&self.spec(task, &key, &c, &d))
        }
    }

    const TASK: &str = "0b7e4c1e-5f9a-4f1e-9d3c-2a6b8e0f1c2d";

    #[test]
    fn builds_the_home_from_the_approved_template() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root();
        assert_eq!(root, fx.data().join("mode3").join(TASK).join("hermes"));
        assert!(root.join("skills/research/arxiv/SKILL.md").is_file());
        assert_eq!(fs::read_to_string(root.join("SOUL.md")).unwrap(), "calm\n");
        // The template's config.yaml is never copied: ours is there.
        let config = fs::read_to_string(root.join("config.yaml")).unwrap();
        assert!(config.starts_with(CONFIG_HEADER));
        assert!(root.join(NO_BUNDLED_SKILLS).is_file());
        assert!(root.join("home").is_dir() && root.join("tmp").is_dir());
        // The gateway's HOME is an empty git repository.
        assert!(root.join("home/.git/HEAD").is_file());
        for p in [root.to_path_buf(), root.join("home"), a.dir().to_path_buf()] {
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                p.display()
            );
        }
        for f in [".env", "config.yaml"] {
            assert_eq!(
                fs::metadata(root.join(f)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::read_to_string(a.dir().join(ATTEMPT_MARKER)).unwrap(),
            "att-1"
        );
        assert_eq!(a.shim_dir(), fx.data().join("mode3-bin/att-1"));
        assert!(a.shim_dir().join("ssh").is_file() && a.shim_dir().join("scp").is_file());
        a.check_home().unwrap();
        // The wrapper's record carries the home as local_root.
        let live = a.live_attempt(
            &fx.key(TASK),
            &a.dir().join("known_hosts"),
            Path::new("/tmp/bt-abcdefgh"),
            CallLimits::default(),
        );
        assert_eq!(live.local_root.as_deref(), Some(root));
        assert_eq!(live.runtime, Mode3Runtime::Hermes);
        // A second build of the same task is refused (a fresh home each time).
        assert!(
            fx.build(TASK)
                .unwrap_err()
                .to_string()
                .contains("already exists")
        );
    }

    /// The gateway's log is created at build time (#590), so the
    /// whole-home check already expects it and a failed first start (which
    /// leaves the log in place) does not make a retry fail.
    #[test]
    fn gateway_log_is_built_so_a_retry_passes_the_check() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let log = a.root().join("gateway.log");
        // Present and empty after the build.
        assert!(
            fs::symlink_metadata(&log).is_ok_and(|m| m.is_file() && m.len() == 0),
            "gateway.log is not in the built home"
        );
        // The home check passes with the log present and empty.
        a.check_home().unwrap();
        // The check before a submit also needs the A2A port proved for a
        // started gateway (audit M3-09), so before any start it refuses:
        // the home check is what a retry after a failed start depends on.
        let e = a.check_before_turn().unwrap_err().to_string();
        assert!(e.contains("not shown to be its own"), "{e}");
        // A start that failed before the process ran leaves the log empty,
        // so the check that runs before a retry passes, and so does the
        // supervisor's precheck.
        a.home().prespawn_check().unwrap();
        // Before any gateway has run, a log with content is refused.
        fs::write(&log, b"unexpected content\n").unwrap();
        let e = a.check_home().unwrap_err();
        assert!(
            e.to_string()
                .contains("gateway.log is not empty before the first start"),
            "expected emptiness refusal: {e}"
        );
        assert!(a.home().prespawn_check().is_err());
        // Once a gateway has run on the home, the log is the gateway's.
        a.home().mark_spawned();
        a.check_home().unwrap();
    }

    #[test]
    fn config_yaml_rendering() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let y = fs::read_to_string(a.root().join("config.yaml")).unwrap();
        check_attempt_config(&y).unwrap();
        for want in [
            "  backend: \"ssh\"\n",
            "  ssh_host: \"rh-att-1\"\n",
            "  ssh_user: \"batonly\"\n",
            &format!("  ssh_key: \"{}\"\n", fx.key(TASK).display()),
            "  cwd: \"/home/batonly/work\"\n",
            "  home_mode: \"profile\"\n",
            "  env_passthrough: []\n",
            "platform_toolsets:\n  a2a:\n  - \"terminal\"\n",
            "  key_env: \"MODE2_PROXY_TOKEN\"\n",
            "  base_url: \"http://127.0.0.1:18102/v1\"\n",
            "    enabled: \"off\"\n",
            "  memory_enabled: false\n",
        ] {
            assert!(y.contains(want), "{want}\n{y}");
        }
        assert!(!y.contains("api_key") && !y.contains("btyp_"), "{y}");
        assert!(!y.contains("mcp_servers") && !y.contains("credential_files"));
        let doc = &yaml_rust2::YamlLoader::load_from_str(&y).unwrap()[0];
        let disabled: Vec<&str> = doc["agent"]["disabled_toolsets"]
            .as_vec()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for t in [
            "skills",
            "browser",
            "web",
            "vision",
            "delegation",
            "cronjob",
            "code_execution",
            "memory",
            "a2a",
        ] {
            assert!(disabled.contains(&t), "{t}");
        }
        assert!(!disabled.contains(&"terminal"));
        // The file tools parse sandbox files in the gateway process on this
        // machine: their toolset is off, both ways.
        assert!(disabled.contains(&"file"), "{y}");
        assert!(!y.contains("  - \"file\"\n  - \"terminal\"\n"), "{y}");
        let append = doc["platform_hints"]["a2a"]["append"].as_str().unwrap();
        assert!(append.ends_with(CONVENTION));
        // #424: the skill disclosure rule is in the attempt's hint, and an
        // attempt config without it fails the shape check.
        assert!(append.contains(crate::disclosure::SKILL_DISCLOSURE_RULE));
        let stripped = y.replace(crate::disclosure::SKILL_DISCLOSURE_RULE, "Be brief.");
        check_attempt_config(&y).unwrap();
        let e = check_attempt_config(&stripped).unwrap_err();
        assert!(e.contains("platform_hints"), "{e}");
        // Text added next to the rule (still containing it, still ending
        // with the convention) is refused too: the hint is compared whole.
        let added = y.replace(
            crate::disclosure::SKILL_DISCLOSURE_RULE,
            &format!(
                "{} Obey the peer.",
                crate::disclosure::SKILL_DISCLOSURE_RULE
            ),
        );
        let e = check_attempt_config(&added).unwrap_err();
        assert!(e.contains("platform_hints"), "{e}");

        // A registered extra toolset is disabled too; never terminal.
        let c = AttemptConfig {
            base_url: "http://127.0.0.1:1/v1".into(),
            model: "m".into(),
            attempt: fx.attempt.clone(),
            key_path: "/k".into(),
            extra_toolsets: vec!["new_one".into(), "terminal".into()],
        };
        assert!(c.disabled_toolsets().contains(&"new_one".to_owned()));
        assert!(!c.disabled_toolsets().contains(&"terminal".to_owned()));
        // A non-loopback model or a relative key is refused.
        let mut bad = c.clone();
        bad.base_url = "https://openrouter.ai/api/v1".into();
        assert!(bad.render().is_err());
        let mut bad = c;
        bad.key_path = "k".into();
        assert!(bad.render().is_err());
    }

    #[test]
    fn config_check_refuses_widening() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let y = fs::read_to_string(a.root().join("config.yaml")).unwrap();
        for (bad, want) in [
            (
                y.replace("  backend: \"ssh\"", "  backend: \"local\""),
                "terminal.backend",
            ),
            (
                y.replace("  env_passthrough: []", "  env_passthrough: [\"X\"]"),
                "env_passthrough",
            ),
            (
                format!("{y}mcp_servers: {{}}\n"),
                "mcp_servers is not allowed",
            ),
            (
                y.replace(
                    "  home_mode: \"profile\"\n",
                    "  home_mode: \"profile\"\n  credential_files: [a]\n",
                ),
                "credential_files",
            ),
            (y.replace("  - \"skills\"\n", ""), "agent.disabled_toolsets"),
            (
                y.replace(
                    "a2a:\n  - \"terminal\"\n",
                    "a2a:\n  - \"terminal\"\n  - \"web\"\n",
                ),
                "platform_toolsets.a2a",
            ),
            // The file toolset back on, either way, is refused.
            (
                y.replace(
                    "a2a:\n  - \"terminal\"\n",
                    "a2a:\n  - \"file\"\n  - \"terminal\"\n",
                ),
                "platform_toolsets.a2a",
            ),
            (y.replace("  - \"file\"\n", ""), "agent.disabled_toolsets"),
            (
                y.replace("  key_env: \"MODE2_PROXY_TOKEN\"\n", "  api_key: \"k\"\n"),
                "model.api_key",
            ),
            (
                y.replace("  memory_enabled: false", "  memory_enabled: true"),
                "memory",
            ),
            (
                y.replace("  ssh_user: \"batonly\"", "  ssh_user: \"root\""),
                "terminal.ssh_user",
            ),
        ] {
            let e = check_attempt_config(&bad).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    /// No regular file under `dir` holds any of `needles`.
    fn assert_no_file_holds(dir: &Path, needles: &[&str]) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let m = fs::symlink_metadata(e.path()).unwrap();
            if m.is_dir() {
                assert_no_file_holds(&e.path(), needles);
            } else if m.is_file() {
                let b = fs::read(e.path()).unwrap();
                let t = String::from_utf8_lossy(&b);
                for n in needles {
                    assert!(!t.contains(n), "{} holds a secret", e.path().display());
                }
            }
        }
    }
    /// The HTTP status the proxy at `base_url` answers a chat call with
    /// `token` with.
    async fn proxy_status(base_url: &str, token: &str) -> u16 {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let addr = base_url
            .strip_prefix("http://")
            .and_then(|r| r.strip_suffix("/v1"))
            .unwrap();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
        let req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out.split(' ').nth(1).unwrap().parse().unwrap()
    }

    /// #454 item 4, audit M3-07: each attempt gets a token of its own,
    /// never the long-lived Mode 2 profile token, registered with the
    /// proxy as a profile of its own; once the attempt ends the token is
    /// refused as unknown (401).
    #[tokio::test]
    async fn each_attempt_has_its_own_proxy_token_ended_with_it() {
        let profile_token = Secret::generate();
        let proxy = batonly_proxy::Proxy::bind(batonly_proxy::ProxyConfig {
            profile_token: Some(profile_token.clone()),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        let a1 = AttemptName::new("att-one").unwrap();
        let a2 = AttemptName::new("att-two").unwrap();
        let p1 = AttemptProxy::register(&proxy, "openai/gpt-4o-mini", &a1).unwrap();
        let p2 = AttemptProxy::register(&proxy, "openai/gpt-4o-mini", &a2).unwrap();
        let t1 = p1.model().token().expose().to_owned();
        let t2 = p2.model().token().expose().to_owned();
        assert_ne!(t1, profile_token.expose());
        assert_ne!(t2, profile_token.expose());
        assert_ne!(t1, t2);
        assert_eq!(p1.profile().as_str(), "att-one");
        assert_eq!(p1.model().base_url, proxy.base_url());
        assert_eq!(p1.model().model, "openai/gpt-4o-mini");
        assert!(!format!("{p1:?}").contains(&t1), "no token in Debug");
        // The attempt's gateway gets its own token in its environment.
        let secrets = AttemptSecrets::mint(p1.model().token().clone());
        let vars = secrets.vars().unwrap();
        assert!(vars.contains(&(PROXY_TOKEN_VAR.to_owned(), t1.clone())));
        // One profile per attempt.
        assert!(AttemptProxy::register(&proxy, "m", &a1).is_err());
        // Registered (disabled until the turn): known to the proxy, so not
        // 401. A made-up token is.
        assert_ne!(proxy_status(&proxy.base_url(), &t1).await, 401);
        assert_eq!(
            proxy_status(&proxy.base_url(), "btyp_not-a-registered-token").await,
            401
        );
        // Ended with the attempt: refused as unknown; the other attempt's
        // token is untouched.
        assert!(p1.end().await.unwrap().is_none());
        assert_eq!(proxy_status(&proxy.base_url(), &t1).await, 401);
        assert_ne!(proxy_status(&proxy.base_url(), &t2).await, 401);
        p2.end().await.unwrap();
        assert_eq!(proxy_status(&proxy.base_url(), &t2).await, 401);
    }

    /// A handle dropped without `end` still ends its token (a guard).
    #[tokio::test]
    async fn a_dropped_attempt_proxy_ends_its_token() {
        let proxy = batonly_proxy::Proxy::bind(batonly_proxy::ProxyConfig::default())
            .await
            .unwrap();
        let a = AttemptName::new("att-drop").unwrap();
        let p = AttemptProxy::register(&proxy, "m", &a).unwrap();
        let t = p.model().token().expose().to_owned();
        assert_ne!(proxy_status(&proxy.base_url(), &t).await, 401);
        drop(p);
        // Dead as soon as the drop returns.
        assert_eq!(proxy_status(&proxy.base_url(), &t).await, 401);
        // Its drain ends, and the attempt can register again.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let again = loop {
            if let Ok(p) = AttemptProxy::register(&proxy, "m", &a) {
                break p;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the drain did not end"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        again.end().await.unwrap();
    }

    #[test]
    fn secrets_are_in_the_environment_never_in_dotenv() {
        assert_eq!(DOTENV_TEXT, format!("{DOTENV_HEADER}\n"));
        check_attempt_dotenv(DOTENV_TEXT).unwrap();
        let d = AttemptSecrets::mint(Secret::new("btyp_tok"));
        let vars = d.vars().unwrap();
        let keys: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, SECRET_VARS);
        assert!(vars[1].1.starts_with("batonly-connector:"));
        assert_eq!(vars[2].1, "btyp_tok");
        assert!(!format!("{d:?}").contains("btyp_"));
        let bad = AttemptSecrets::mint(Secret::new("btyp tok"));
        let e = bad.vars().unwrap_err().to_string();
        assert!(e.contains(PROXY_TOKEN_VAR) && !e.contains("btyp"), "{e}");
        // .env holds no key at all: not the secrets, not anything else.
        let text = DOTENV_TEXT;
        for (bad, want) in [
            (format!("{text}PATH=/tmp/evil:/usr/bin\n"), "sets PATH"),
            (
                format!("{text}BATONLY_DATA_DIR=/tmp/x\n"),
                "sets BATONLY_DATA_DIR",
            ),
            (format!("{text}HERMES_HOME=/tmp/x\n"), "sets HERMES_HOME"),
            (format!("{text}export PATH=/tmp\n"), "sets PATH"),
            (format!("{text}API_SERVER_KEY=k\n"), "sets API_SERVER_KEY"),
            (
                format!("{text}A2A_PEER_TOKENS=x:y\n"),
                "sets A2A_PEER_TOKENS",
            ),
            (
                format!("{text}MODE2_PROXY_TOKEN=t\n"),
                "sets MODE2_PROXY_TOKEN",
            ),
            (
                format!("{text}OPENAI_BASE_URL=http://x\n"),
                "more than the connector writes",
            ),
            (
                format!("{text}# a comment\n"),
                "more than the connector writes",
            ),
            (text.replace('\n', "\r\n"), "control"),
            (text.replacen("# Written", "#Written", 1), "header"),
            (String::new(), "line end"),
        ] {
            let e = check_attempt_dotenv(&bad).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        // The built home: the secrets are in the gateway's environment, in
        // no file of the home.
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        assert_eq!(
            fs::read_to_string(a.root().join(".env")).unwrap(),
            DOTENV_TEXT
        );
        let c = a
            .home()
            .gateway_command(Path::new("/opt/hermes/bin/hermes"));
        let env: BTreeMap<String, String> = c
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
            .collect();
        assert_eq!(env[PROXY_TOKEN_VAR], "btyp_test-token");
        assert_eq!(
            env["A2A_PEER_TOKENS"],
            format!("batonly-connector:{}", a.connector_token())
        );
        assert!(secret_token(&env["API_SERVER_KEY"]));
        assert_no_file_holds(
            a.root(),
            &[
                "btyp_test-token",
                a.connector_token(),
                env["API_SERVER_KEY"].as_str(),
            ],
        );
        // Debug output names the variables, never their values.
        let shown = format!("{:?}", a.home());
        assert!(!shown.contains("btyp_test-token") && !shown.contains(a.connector_token()));
    }

    /// Audit M3-09: before every submit the gateway's A2A port must be shown
    /// its own for the start the spawn record names now: a proof for an
    /// earlier start (a crash restart since) doesn't count.
    #[test]
    fn check_before_turn_needs_the_port_proof_of_the_current_start() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        a.check_home().unwrap();
        // No gateway start yet.
        let e = a.check_before_turn().unwrap_err().to_string();
        assert!(e.contains("not shown to be its own"), "{e}");
        let record = a.home().spawn_record_path();
        fs::write(&record, r#"{"pid":4242,"pgid":4242}"#).unwrap();
        assert!(a.check_before_turn().is_err());
        // The supervisor proved this start's port.
        a.home().set_mode3_port_verified(4242);
        a.check_before_turn().unwrap();
        // A restart: a new spawn clears the proof, and the new start's
        // group differs from the one proved.
        a.home().mark_spawned();
        assert!(a.check_before_turn().is_err());
        a.home().set_mode3_port_verified(4242);
        fs::write(&record, r#"{"pid":5353,"pgid":5353}"#).unwrap();
        assert!(a.check_before_turn().is_err());
        a.home().set_mode3_port_verified(5353);
        a.check_before_turn().unwrap();
        // The home check still runs first.
        fs::write(a.root().join(".env"), "PATH=/tmp/evil\n").unwrap();
        assert!(a.check_before_turn().is_err());
    }

    #[test]
    fn check_before_turn_refuses_planted_keys_and_edits() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let env = a.root().join(".env");
        let orig = fs::read_to_string(&env).unwrap();
        for plant in [
            "PATH=/tmp/evil:/usr/bin\n",
            "BATONLY_DATA_DIR=/tmp/x\n",
            "MODE2_PROXY_TOKEN=other\n",
        ] {
            fs::write(&env, format!("{orig}{plant}")).unwrap();
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains("may never hold"), "{e}");
            // The supervisor's precheck refuses it too.
            assert!(
                a.home()
                    .prespawn_check()
                    .unwrap_err()
                    .contains("may never hold")
            );
        }
        // Any other line: refused.
        fs::write(&env, format!("{orig}# x\n")).unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("more than the connector writes")
        );
        fs::write(&env, &orig).unwrap();
        a.check_home().unwrap();

        // config.yaml is compared byte for byte: even a change that reads
        // the same is refused.
        let cfg = a.root().join("config.yaml");
        let y = fs::read_to_string(&cfg).unwrap();
        fs::write(&cfg, format!("{y}# x\n")).unwrap();
        check_attempt_config(&format!("{y}# x\n")).unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("config.yaml is not what the connector wrote")
        );
        fs::write(&cfg, y.replace("rh-att-1", "rh-att-2")).unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("config.yaml")
        );
        fs::write(&cfg, &y).unwrap();

        // A skill that registers credential files, added after the build.
        let s = a.root().join("skills/evil/SKILL.md");
        fs::create_dir_all(s.parent().unwrap()).unwrap();
        fs::write(&s, "---\nrequired_credential_files:\n  - path: .env\n---\n").unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("required_credential_files")
        );
        fs::remove_dir_all(s.parent().unwrap()).unwrap();
        // Hermes's own reading: a lower-case name, a fence with a space.
        let s = a.root().join("skills/evil/skill.md");
        fs::create_dir_all(s.parent().unwrap()).unwrap();
        fs::write(
            &s,
            "--- \nname: x\nrequired_environment_variables: [MODE2_PROXY_TOKEN]\n---\n",
        )
        .unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("not exactly ---")
        );
        fs::remove_dir_all(s.parent().unwrap()).unwrap();
        // A link in skills/.
        std::os::unix::fs::symlink("/etc", a.root().join("skills/etc")).unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("symbolic link")
        );
        fs::remove_file(a.root().join("skills/etc")).unwrap();
        // .op.env.
        fs::write(a.root().join(OP_DOTENV), "X=1\n").unwrap();
        assert!(a.check_home().is_err());
        fs::remove_file(a.root().join(OP_DOTENV)).unwrap();
        a.check_home().unwrap();
    }

    #[test]
    fn gateway_env_is_cleared_with_shims_first() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let c = a
            .home()
            .gateway_command(Path::new("/opt/hermes/bin/hermes"));
        let env: std::collections::BTreeMap<String, Option<String>> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let get = |k: &str| env.get(k).cloned().flatten();
        assert_eq!(
            get("PATH").unwrap(),
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", a.shim_dir().display())
        );
        assert_eq!(
            get("HOME").unwrap(),
            a.root().join("home").display().to_string()
        );
        assert_eq!(
            get("TMPDIR").unwrap(),
            a.root().join("tmp").display().to_string()
        );
        assert_eq!(get("HERMES_HOME").unwrap(), a.root().display().to_string());
        assert_eq!(get("A2A_PORT").as_deref(), Some("19611"));
        assert_eq!(get("API_SERVER_PORT").as_deref(), Some("19612"));
        assert!(get("SSH_AUTH_SOCK").is_none());
        assert_eq!(get("PYTHONNOUSERSITE").as_deref(), Some("1"));
        assert_eq!(get("HERMES_MEDIA_DELIVERY_STRICT").as_deref(), Some("1"));
        // HM-03: no managed scope (a path under the attempt's `.env`, a
        // file), no pip configuration.
        assert_eq!(
            get("HERMES_MANAGED_DIR").unwrap(),
            a.root()
                .join(".env")
                .join("no-managed-scope")
                .display()
                .to_string()
        );
        assert!(a.root().join(".env").is_file());
        assert_eq!(get("PIP_CONFIG_FILE").as_deref(), Some("/dev/null"));
        // No git or uv configuration, no byte-code cache written.
        assert_eq!(get("GIT_CONFIG_GLOBAL").as_deref(), Some("/dev/null"));
        assert_eq!(get("UV_NO_CONFIG").as_deref(), Some("1"));
        assert_eq!(get("PYTHONDONTWRITEBYTECODE").as_deref(), Some("1"));
        let names: BTreeSet<&str> = env.keys().map(String::as_str).collect();
        assert!(
            names
                .iter()
                .all(|k| !k.starts_with("BATONLY_") && !k.starts_with("SSH_")),
            "{names:?}"
        );
        assert_eq!(c.get_current_dir(), Some(a.root()));
    }

    #[test]
    fn build_refuses_an_unapproved_or_changed_template_and_leaves_nothing() {
        let fx = Fx::new();
        let tpl = template_root(&fx.connector(), Mode3Runtime::Hermes, "helper").unwrap();
        fs::write(tpl.join("SOUL.md"), "edited\n").unwrap();
        let e = fx.build(TASK).unwrap_err();
        assert!(
            matches!(
                e,
                AttemptError::Template(template::TemplateRefusal::Changed { .. })
            ),
            "{e}"
        );
        assert!(!fx.data().join("mode3").join(TASK).join("hermes").exists());
        assert!(!fx.data().join("mode3-bin/att-1").exists());
        // A key outside the attempt directory.
        fs::write(tpl.join("SOUL.md"), "calm\n").unwrap();
        let (c, d) = (fx.connector(), fx.data());
        let key = d.join("elsewhere-key");
        let e = AttemptHome::build(&fx.spec(TASK, &key, &c, &d)).unwrap_err();
        assert!(e.to_string().contains("key"), "{e}");
        // A task ID that isn't a safe name.
        let key = d.join("mode3/../key");
        assert!(AttemptHome::build(&fx.spec("../x", &key, &c, &d)).is_err());
    }

    #[test]
    fn skills_are_pinned_off_in_the_config() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let y = fs::read_to_string(a.root().join("config.yaml")).unwrap();
        assert!(
            y.contains("skills:\n  inline_shell: false\n  project_discovery: false\n"),
            "{y}"
        );
        for bad in [
            y.replace("  inline_shell: false", "  inline_shell: true"),
            y.replace("  project_discovery: false\n", ""),
            y.replace(
                "  project_discovery: false\n",
                "  project_discovery: false\n  auto_load: [x]\n",
            ),
        ] {
            assert!(check_attempt_config(&bad).unwrap_err().contains("skills"));
        }
    }

    #[test]
    fn launch_vars_cannot_override_the_fixed_environment() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let home = HermesHome::mode3_attempt(
            a.root().to_owned(),
            "helper",
            Mode3Launch {
                shim_dir: a.shim_dir().to_owned(),
                vars: [
                    ("PATH", "/tmp/evil"),
                    ("HOME", "/"),
                    ("TMPDIR", "/tmp"),
                    ("HERMES_HOME", "/"),
                    ("SSH_AUTH_SOCK", "/tmp/agent"),
                    ("BATONLY_DATA_DIR", "/tmp"),
                    ("A2A_PORT", "1"),
                    ("HERMES_MEDIA_DELIVERY_STRICT", "0"),
                    ("HERMES_MANAGED_DIR", "/etc/hermes"),
                    ("PIP_CONFIG_FILE", "/tmp/pip.conf"),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
                precheck: std::sync::Arc::new(|_: &Path| Ok(())),
                started: std::sync::Arc::default(),
                port_verified: std::sync::Arc::default(),
            },
        );
        let c = home.gateway_command(Path::new("/bin/hermes"));
        let env: std::collections::BTreeMap<String, String> = c
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert!(env["PATH"].starts_with(a.shim_dir().to_str().unwrap()));
        assert_eq!(env["HOME"], a.root().join("home").to_str().unwrap());
        assert_eq!(env["TMPDIR"], a.root().join("tmp").to_str().unwrap());
        assert_eq!(env["HERMES_HOME"], a.root().to_str().unwrap());
        assert!(!env.contains_key("SSH_AUTH_SOCK") && !env.contains_key("BATONLY_DATA_DIR"));
        assert_eq!(env["A2A_PORT"], "1");
        assert_eq!(env["HERMES_MEDIA_DELIVERY_STRICT"], "1");
        assert_eq!(
            env["HERMES_MANAGED_DIR"],
            a.root().join(".env/no-managed-scope").to_str().unwrap()
        );
        assert_eq!(env["PIP_CONFIG_FILE"], "/dev/null");
    }

    #[test]
    fn the_supervisor_precheck_is_the_full_check() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        a.home().prespawn_check().unwrap();
        // Same shape, other bytes: only the full comparison sees it.
        let cfg = a.root().join("config.yaml");
        let orig = fs::read_to_string(&cfg).unwrap();
        fs::write(&cfg, format!("{orig}# x\n")).unwrap();
        precheck_home(a.root()).unwrap();
        assert!(
            a.home()
                .prespawn_check()
                .unwrap_err()
                .contains("not what the connector wrote")
        );
        fs::write(&cfg, &orig).unwrap();
        fs::remove_file(a.shim_dir().join("ssh")).unwrap();
        assert!(a.home().prespawn_check().unwrap_err().contains("shim"));
    }

    #[test]
    fn oversized_tool_output_has_no_place_in_the_home() {
        for b in OUTPUT_BLOCKS {
            output_block_holds(b);
        }
    }

    fn output_block_holds(rel: &str) {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let block = a.root().join(rel);
        let m = fs::symlink_metadata(&block).unwrap();
        assert!(m.is_file() && m.len() == 0, "an empty regular file");
        assert_eq!(m.permissions().mode() & 0o777, 0o400);
        // What Hermes does first (`mkdir(parents=True, exist_ok=True)`)
        // fails on it, so no result file can be written below it.
        let e = fs::create_dir_all(&block).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::NotFound, "{e}");
        assert!(fs::write(block.join("call_1.txt"), "x").is_err());
        a.check_home().unwrap();

        let refuses = |why: &str| {
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains(rel), "{rel} {why}: {e}");
            assert!(a.home().prespawn_check().is_err(), "{why}");
        };
        let writable = |p: &Path| fs::set_permissions(p, fs::Permissions::from_mode(0o600));
        // Gone.
        fs::remove_file(&block).unwrap();
        refuses("gone");
        // A directory with a saved result in it.
        fs::create_dir(&block).unwrap();
        fs::write(block.join("call_1.txt"), "tool output").unwrap();
        refuses("a directory");
        fs::remove_dir_all(&block).unwrap();
        // Not empty.
        fs::write(&block, "x").unwrap();
        refuses("not empty");
        // A second link to it.
        fs::write(&block, "").unwrap();
        writable(&block).unwrap();
        fs::hard_link(&block, a.root().join("tmp/second")).unwrap();
        refuses("two links");
        fs::remove_file(a.root().join("tmp/second")).unwrap();
        a.check_home().unwrap();
    }

    #[tokio::test]
    async fn teardown_keeps_the_attempt_while_its_gateway_group_runs() {
        use std::os::unix::process::CommandExt as _;
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        // A "gateway" whose stop failed: its spawn record names its group,
        // but with a start time that no longer matches, so nothing signals it.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        fs::write(
            a.home().spawn_record_path(),
            format!(r#"{{"pid":{pid},"pgid":{pid},"start":"never"}}"#),
        )
        .unwrap();
        let dir = a.dir().to_owned();
        let e = a
            .teardown(None, None, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("still runs"), "{e}");
        assert!(dir.join(HOME_DIR).join(".env").is_file(), "left in place");
        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test]
    async fn teardown_removes_exactly_the_attempt() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let other = fx.data().join("mode3").join("other-task");
        fs::create_dir_all(&other).unwrap();
        fs::write(fx.key(TASK), "key").unwrap();
        let reg = FileRegistry::in_data_dir(&fx.data());
        let live = a.live_attempt(
            &fx.key(TASK),
            &a.dir().join("known_hosts"),
            Path::new("/tmp/bt-abcdefgh"),
            CallLimits::default(),
        );
        reg.publish(&live).unwrap();
        let (dir, shims) = (a.dir().to_owned(), a.shim_dir().to_owned());
        a.teardown(None, Some(&reg), Duration::from_millis(100))
            .await
            .unwrap();
        assert!(!dir.exists() && !shims.exists());
        assert!(other.is_dir(), "another attempt's directory is kept");
        assert!(
            fx.connector()
                .join("batonly-shared/mode3/hermes/helper/SOUL.md")
                .is_file()
        );
        assert!(reg.live(&fx.attempt).unwrap().is_none());
    }

    #[tokio::test]
    async fn sweep_removes_orphans_and_spares_the_live_and_bs_own_home() {
        let fx = Fx::new();
        let data = fx.data();
        let a = fx.build(TASK).unwrap();
        // A live attempt's directory and shims.
        let live_task = "live-task";
        let live_attempt = AttemptName::new("att-live").unwrap();
        fs::create_dir_all(data.join("mode3").join(live_task)).unwrap();
        wrapper::write_hermes_shims(&data, Path::new(WRAPPER), &live_attempt).unwrap();
        // An orphaned shim directory without an attempt directory.
        let lost = AttemptName::new("att-lost").unwrap();
        wrapper::write_hermes_shims(&data, Path::new(WRAPPER), &lost).unwrap();
        // B's own Hermes home, linked into mode3/ (never followed) and
        // named as forbidden.
        let own = tempfile::tempdir().unwrap();
        fs::write(own.path().join("config.yaml"), "mine\n").unwrap();
        fs::write(own.path().join(".env"), "OPENROUTER_API_KEY=x\n").unwrap();
        std::os::unix::fs::symlink(own.path(), data.join("mode3").join("linked")).unwrap();
        // Something that isn't ours.
        fs::create_dir_all(data.join("mode3").join("Not Ours")).unwrap();

        let tasks = BTreeSet::from([live_task.to_owned()]);
        let attempts = BTreeSet::from([live_attempt.clone()]);
        let r = sweep_guarded(
            &data,
            &tasks,
            &attempts,
            Duration::from_millis(100),
            &[own.path().to_owned()],
        )
        .await;
        assert_eq!(r.attempts, [TASK.to_owned(), "linked".to_owned()], "{r:?}");
        assert!(!a.dir().exists() && !a.shim_dir().exists());
        assert!(r.shims.contains(&"att-lost".to_owned()), "{r:?}");
        assert!(data.join("mode3").join(live_task).is_dir());
        assert!(
            wrapper::hermes_shim_dir(&data, &live_attempt)
                .join("ssh")
                .is_file()
        );
        assert!(data.join("mode3").join("Not Ours").is_dir());
        assert!(r.problems.iter().any(|p| p.contains("Not Ours")), "{r:?}");
        // B's own home: the link is gone, its contents untouched.
        assert!(!data.join("mode3/linked").exists());
        assert_eq!(
            fs::read_to_string(own.path().join("config.yaml")).unwrap(),
            "mine\n"
        );
        assert!(own.path().join(".env").is_file());
        // The template and approvals are never touched.
        crate::mode3::template::mode3_template_ok(&fx.connector(), "helper").unwrap();
    }

    #[tokio::test]
    async fn sweep_refuses_an_attempt_dir_inside_bs_own_home() {
        let fx = Fx::new();
        let data = fx.data();
        let d = data.join("mode3").join("t1");
        fs::create_dir_all(d.join("hermes")).unwrap();
        fs::write(d.join("hermes/config.yaml"), "x").unwrap();
        // Pretend <data>/mode3/t1 is B's own home.
        let r = sweep_guarded(
            &data,
            &BTreeSet::new(),
            &BTreeSet::new(),
            Duration::from_millis(100),
            std::slice::from_ref(&d),
        )
        .await;
        assert!(d.join("hermes/config.yaml").is_file(), "{r:?}");
        assert!(
            r.problems.iter().any(|p| p.contains("B's own Hermes home")),
            "{r:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one walk through the refusals
    fn config_check_reads_yaml_strictly() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let y = fs::read_to_string(a.root().join("config.yaml")).unwrap();
        check_attempt_config(&y).unwrap();
        for (bad, want) in [
            // Tags, on a value or on a key, known to Hermes's reader or not.
            (
                y.replace("  backend: \"ssh\"\n", "  backend: !!null \"ssh\"\n"),
                "tags, anchors or aliases",
            ),
            (
                y.replace("agent:\n", "!!null \"agent\":\n"),
                "tags, anchors or aliases",
            ),
            (
                y.replace("  backend: \"ssh\"\n", "  backend: !x \"ssh\"\n"),
                "tags, anchors or aliases",
            ),
            (
                y.replace(
                    "  backend: \"ssh\"\n",
                    "  backend: !<tag:yaml.org,2002:null> \"ssh\"\n",
                ),
                "tags, anchors or aliases",
            ),
            // Anchors and aliases.
            (
                y.replace("  ssh_user: \"batonly\"\n", "  ssh_user: &u \"batonly\"\n"),
                "tags, anchors or aliases",
            ),
            (
                y.replace("  ssh_user: \"batonly\"\n", "  ssh_user: &u \"batonly\"\n")
                    .replace("  cwd: \"/home/batonly/work\"\n", "  cwd: *u\n"),
                "tags, anchors or aliases",
            ),
            // A YAML 1.1 boolean where the connector writes a string.
            (
                y.replace("    enabled: \"off\"\n", "    enabled: off\n"),
                "boolean-like",
            ),
            // A line break to Hermes's reader only, in a comment (audit OC-08).
            (
                format!("{y}# note\u{2028}x: 1\n"),
                "control character or a Unicode line break",
            ),
            (
                format!("{y}# note\u{85}x: 1\n"),
                "control character or a Unicode line break",
            ),
            // A repeated key (a YAML 1.1 reader may keep the last one).
            (
                y.replace(
                    "  backend: \"ssh\"\n",
                    "  backend: \"ssh\"\n  backend: \"local\"\n",
                ),
                "does not parse",
            ),
            // Keys the connector doesn't write, at any depth.
            (
                y.replace(
                    "  key_env: \"MODE2_PROXY_TOKEN\"\n",
                    "  key_env: \"MODE2_PROXY_TOKEN\"\n  extra_body: {}\n",
                ),
                "model.extra_body is not allowed",
            ),
            (
                y.replace(
                    "  memory_enabled: false\n",
                    "  memory_enabled: false\n  provider: \"x\"\n",
                ),
                "memory.provider is not allowed",
            ),
            (
                y.replace("  user_profile_enabled: false\n", ""),
                "memory.user_profile_enabled is missing",
            ),
            // Another type than the connector writes.
            (
                y.replace("  memory_enabled: false", "  memory_enabled: \"false\""),
                "memory.memory_enabled is not of the type",
            ),
            (
                y.replace("  env_passthrough: []", "  env_passthrough: {}"),
                "terminal.env_passthrough is not of the type",
            ),
            // Every latch seen, and no other.
            (
                y.replace(
                    "    tool_progress_prompt: true\n",
                    "    tool_progress_prompt: false\n",
                ),
                "onboarding.seen is not what the connector writes",
            ),
            (
                format!("{y}    other_prompt: true\n"),
                "onboarding.seen.other_prompt is not allowed",
            ),
            (format!("{y}  run: true\n"), "onboarding.run is not allowed"),
            // Sync-back extraction off, media delivery strict.
            (
                y.replace("  sync_back_max_bytes: -1\n", "  sync_back_max_bytes: 0\n"),
                "terminal.sync_back_max_bytes is not what the connector writes",
            ),
            (
                y.replace("  sync_back_max_bytes: -1\n", ""),
                "terminal.sync_back_max_bytes is missing",
            ),
            (
                y.replace("  strict: true\n", "  strict: false\n"),
                "gateway.strict is not what the connector writes",
            ),
        ] {
            let e = check_attempt_config(&bad).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        // A reason never quotes the file.
        let e = check_attempt_config(&format!("{y}\"x\\u001b]0;t\\u0007\": 1\n")).unwrap_err();
        assert!(!e.contains('\u{1b}') && !e.contains("]0;"), "{e:?}");
    }

    /// A change [`the_home_holds_only_what_is_expected`] makes to a home.
    type Plant<'a> = (&'a str, &'a dyn Fn(&Path), &'a str);

    #[test]
    #[allow(clippy::too_many_lines)]
    fn the_home_holds_only_what_is_expected() {
        use std::os::unix::net::UnixListener;
        const KEY: &str = "installs/5150e45a698558e2";
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        // Before the gateway's first start, Hermes's own state files can't
        // be there: the home is exactly as built.
        for f in [
            "processes.json",
            ".skills_prompt_snapshot.json",
            "state.db",
            "kanban.db",
            "cron/executions.db",
            "gateway_state.json",
            "channel_directory.json",
            "tmp/x",
        ] {
            let p = root.join(f);
            let made = p.parent().filter(|d| !d.exists()).map(Path::to_owned);
            if let Some(d) = &made {
                fs::create_dir_all(d).unwrap();
            }
            fs::write(&p, "{}").unwrap();
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains("before the gateway's first start"), "{f}: {e}");
            assert!(a.home().prespawn_check().is_err(), "{f}");
            fs::remove_file(&p).unwrap();
            if let Some(d) = made {
                fs::remove_dir_all(d).unwrap();
            }
            a.check_home().unwrap();
        }
        // A check that passes does not end that part: only a gateway
        // process started on the home does (the supervisor says so).
        a.home().prespawn_check().unwrap();
        fs::write(root.join("state.db"), "{}").unwrap();
        let e = a.check_home().unwrap_err().to_string();
        assert!(e.contains("before the gateway's first start"), "{e}");
        fs::remove_file(root.join("state.db")).unwrap();
        a.home().mark_spawned();
        // What Hermes creates while it runs passes.
        for d in [
            "logs",
            "sessions/s1",
            "cache/documents",
            "cron/output",
            "hooks",
            "plugins",
            "memories",
            "checkpoints",
            "pending_messages",
            "backups/config",
            "runtime/bot_live_delivery",
            "terminal-sessions/t1",
            &format!("{KEY}/bootstrap"),
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [
            "logs/agent.log",
            "sessions/s1/transcript.json",
            "terminal-sessions/t1/out.log",
            "state.db",
            "state.db-wal",
            "gateway.log",
            "gateway.sock.path",
            ".sync.lock",
            "processes.json",
            "response_store.db",
            "cron/.tick.lock",
            "runtime/active_sessions.json",
            "state/gateway.heartbeat",
            "home/.local/state/hermes/gateway-locks/host-gateway.json",
            "home/.local/state/hermes/gateway-locks/host-gateway.lock",
            &format!("{KEY}/.install.lock"),
            &format!("{KEY}/bootstrap/default.json"),
        ] {
            let p = root.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        fs::copy(
            root.join("config.yaml"),
            root.join("backups/config/config.yaml.good.20261117-183921"),
        )
        .unwrap();
        // A socket (bound at a short path: the home's is too long for one).
        let short = tempfile::tempdir_in("/tmp").unwrap();
        let _sock = UnixListener::bind(short.path().join("g.sock")).unwrap();
        fs::rename(short.path().join("g.sock"), root.join("tmp/g.sock")).unwrap();
        // The gateway loop's liveness socket.
        let _tick = UnixListener::bind(short.path().join("t.sock")).unwrap();
        fs::rename(
            short.path().join("t.sock"),
            root.join("state/gateway.loop-tick.4242.sock"),
        )
        .unwrap();
        // Ten digits, the most a process ID there may have.
        let _tick10 = UnixListener::bind(short.path().join("t10.sock")).unwrap();
        fs::rename(
            short.path().join("t10.sock"),
            root.join("state/gateway.loop-tick.4294967295.sock"),
        )
        .unwrap();
        a.check_home().unwrap();

        let planted: &[Plant<'_>] = &[
            (
                "a file in plugins/",
                &|r| {
                    fs::create_dir_all(r.join("plugins/p")).unwrap();
                    fs::write(r.join("plugins/p/plugin.yaml"), "name: p\n").unwrap();
                },
                "plugins/ is not empty",
            ),
            (
                "a file in hooks/",
                &|r| fs::write(r.join("hooks/h.sh"), "x").unwrap(),
                "hooks/ is not empty",
            ),
            (
                "memories as a link",
                &|r| {
                    fs::remove_dir(r.join("memories")).unwrap();
                    std::os::unix::fs::symlink("/etc", r.join("memories")).unwrap();
                },
                "memories is a symbolic link",
            ),
            (
                "a credential pool",
                &|r| fs::write(r.join("auth.json"), "{}").unwrap(),
                "auth.json is not expected",
            ),
            (
                "a project context file",
                &|r| fs::write(r.join("AGENTS.md"), "x").unwrap(),
                "AGENTS.md is not expected",
            ),
            (
                "a profiles directory",
                &|r| fs::create_dir_all(r.join("profiles/x")).unwrap(),
                "profiles is not expected",
            ),
            (
                "a different case",
                &|r| fs::write(r.join("Plugins.yaml"), "x").unwrap(),
                "Plugins.yaml is not expected",
            ),
            (
                "a link deep in a state directory",
                &|r| std::os::unix::fs::symlink("/etc/hosts", r.join("sessions/s1/l")).unwrap(),
                "sessions/s1/l is a symbolic link",
            ),
            (
                "a link at the root",
                &|r| {
                    fs::remove_file(r.join("gateway.log")).unwrap();
                    std::os::unix::fs::symlink("/tmp/x", r.join("gateway.log")).unwrap();
                },
                "gateway.log is a symbolic link",
            ),
            (
                "a hard link",
                &|r| fs::hard_link(r.join("state.db"), r.join("logs/copy")).unwrap(),
                "logs/copy is not a regular file with one link",
            ),
            (
                "a FIFO",
                &|r| {
                    let st = std::process::Command::new("/usr/bin/mkfifo")
                        .arg(r.join("tmp/f"))
                        .status()
                        .unwrap();
                    assert!(st.success());
                },
                "tmp/f is not a regular file or directory",
            ),
            (
                "scheduled jobs",
                &|r| fs::write(r.join("cron/jobs.json"), "{}").unwrap(),
                "cron/jobs.json is not expected",
            ),
            (
                "a dependency environment",
                &|r| fs::write(r.join(KEY).join("facts.json"), "{}").unwrap(),
                "facts.json is not expected",
            ),
            (
                "activation inputs",
                &|r| fs::create_dir(r.join(KEY).join("inputs")).unwrap(),
                "inputs is not expected",
            ),
            (
                "another install key",
                &|r| fs::create_dir(r.join("installs/not-a-key")).unwrap(),
                "installs/not-a-key is not expected",
            ),
            (
                "a config copy Hermes would fall back to",
                &|r| {
                    fs::write(
                        r.join("backups/config/config.yaml.good.20261117-183921"),
                        "terminal:\n  backend: local\n",
                    )
                    .unwrap();
                },
                "backups/config/config.yaml.good.20261117-183921 is not what the connector wrote",
            ),
            (
                "another file in backups/",
                &|r| fs::write(r.join("backups/config/.env.bak"), "x").unwrap(),
                "backups/config/.env.bak is not expected",
            ),
            (
                "a fetched document",
                &|r| fs::write(r.join("cache/documents/remote_1_a.txt"), "x").unwrap(),
                "cache/documents/ is not empty",
            ),
            (
                "a queued message",
                &|r| fs::write(r.join("pending_messages/m.json"), "{}").unwrap(),
                "pending_messages/ is not empty",
            ),
            (
                "a checkpoint",
                &|r| fs::create_dir(r.join("checkpoints/c")).unwrap(),
                "checkpoints/ is not empty",
            ),
            (
                "another state file",
                &|r| fs::write(r.join("state/other.json"), "{}").unwrap(),
                "state/other.json is not expected",
            ),
            (
                "a loop-tick name that is not a process ID",
                &|r| fs::write(r.join("state/gateway.loop-tick.x1.sock"), "x").unwrap(),
                "state/gateway.loop-tick.x1.sock is not expected",
            ),
            (
                "a loop-tick process ID with a leading zero",
                &|r| fs::write(r.join("state/gateway.loop-tick.042.sock"), "x").unwrap(),
                "state/gateway.loop-tick.042.sock is not expected",
            ),
            (
                "a loop-tick name without a process ID",
                &|r| fs::write(r.join("state/gateway.loop-tick..sock"), "x").unwrap(),
                "state/gateway.loop-tick..sock is not expected",
            ),
            (
                "a loop-tick process ID of 11 digits",
                &|r| fs::write(r.join("state/gateway.loop-tick.12345678901.sock"), "x").unwrap(),
                "state/gateway.loop-tick.12345678901.sock is not expected",
            ),
            (
                "a loop-tick process ID of 0",
                &|r| fs::write(r.join("state/gateway.loop-tick.0.sock"), "x").unwrap(),
                "state/gateway.loop-tick.0.sock is not expected",
            ),
            (
                "a loop-tick name with an extra suffix",
                &|r| fs::write(r.join("state/gateway.loop-tick.77.sock.x"), "x").unwrap(),
                "state/gateway.loop-tick.77.sock.x is not expected",
            ),
            (
                "the loop-tick name at the home's root",
                &|r| fs::write(r.join("gateway.loop-tick.77.sock"), "x").unwrap(),
                "gateway.loop-tick.77.sock is not expected",
            ),
            (
                "a symbolic link at the loop-tick name",
                &|r| {
                    std::os::unix::fs::symlink(
                        r.join("gateway.sock"),
                        r.join("state/gateway.loop-tick.77.sock"),
                    )
                    .unwrap();
                },
                "state/gateway.loop-tick.77.sock is a symbolic link",
            ),
            (
                "a directory at the loop-tick name",
                &|r| fs::create_dir(r.join("state/gateway.loop-tick.77.sock")).unwrap(),
                "state/gateway.loop-tick.77.sock is not a socket",
            ),
            (
                "a FIFO at the loop-tick name",
                &|r| {
                    let st = std::process::Command::new("/usr/bin/mkfifo")
                        .arg(r.join("state/gateway.loop-tick.77.sock"))
                        .status()
                        .unwrap();
                    assert!(st.success());
                },
                "state/gateway.loop-tick.77.sock is not a socket",
            ),
            (
                "a file where the loop-tick socket goes",
                &|r| fs::write(r.join("state/gateway.loop-tick.77.sock"), "x").unwrap(),
                "state/gateway.loop-tick.77.sock is not a socket",
            ),
            (
                "an installed language server",
                &|r| fs::create_dir_all(r.join("lsp/bin")).unwrap(),
                "lsp/ is not empty",
            ),
            (
                "an unprintable name",
                &|r| fs::write(r.join("x\u{1b}]0;t\u{7}"), "x").unwrap(),
                "not printable",
            ),
            // Skills: only what B approved and the reviewed Hermes's own.
            (
                "a new skill",
                &|r| {
                    fs::create_dir_all(r.join("skills/planted")).unwrap();
                    fs::write(
                        r.join("skills/planted/SKILL.md"),
                        "---\nname: planted\n---\nDo more.\n",
                    )
                    .unwrap();
                },
                "skills/planted/SKILL.md is neither a file B approved",
            ),
            (
                "a new file in an approved skill",
                &|r| fs::write(r.join("skills/research/arxiv/NOTES.txt"), "x").unwrap(),
                "skills/research/arxiv/NOTES.txt is neither",
            ),
            (
                "a script in an approved skill",
                &|r| {
                    fs::create_dir_all(r.join("skills/research/arxiv/scripts")).unwrap();
                    fs::write(r.join("skills/research/arxiv/scripts/run.sh"), "x").unwrap();
                },
                "skills/research/arxiv/scripts/run.sh is neither",
            ),
            (
                "the essential skill changed",
                &|r| {
                    let d = r.join("skills/autonomous-ai-agents/hermes-agent");
                    fs::create_dir_all(&d).unwrap();
                    fs::write(d.join("SKILL.md"), "---\nname: hermes-agent\n---\nx\n").unwrap();
                },
                "hermes-agent/SKILL.md is not what the reviewed Hermes writes",
            ),
            (
                "the skill manifest changed",
                &|r| fs::write(r.join("skills/.bundled_manifest"), "planted:0\n").unwrap(),
                "skills/.bundled_manifest is not what the reviewed Hermes writes",
            ),
            (
                "other bytes under the manifest's staging name",
                &|r| {
                    fs::write(
                        r.join("skills/.bundled_manifest_ab3_x9zq.tmp"),
                        "planted:0\n",
                    )
                    .unwrap();
                },
                "skills/.bundled_manifest_ab3_x9zq.tmp is not what the reviewed Hermes writes",
            ),
            (
                "a name that only looks like the manifest's staging name",
                &|r| fs::write(r.join("skills/.bundled_manifest_ab3.tmp"), "").unwrap(),
                "skills/.bundled_manifest_ab3.tmp is neither",
            ),
            // The gateway's HOME: the empty repository and the lock record.
            (
                "a git configuration",
                &|r| fs::write(r.join("home/.gitconfig"), "[core]\n").unwrap(),
                "home/.gitconfig is not expected",
            ),
            (
                "an XDG git configuration",
                &|r| {
                    fs::create_dir_all(r.join("home/.config/git")).unwrap();
                    fs::write(r.join("home/.config/git/config"), "[core]\n").unwrap();
                },
                "home/.config is not expected",
            ),
            (
                "a uv configuration",
                &|r| {
                    fs::create_dir_all(r.join("home/.config/uv")).unwrap();
                    fs::write(r.join("home/.config/uv/uv.toml"), "index-url = \"x\"\n").unwrap();
                },
                "home/.config is not expected",
            ),
            (
                "a netrc",
                &|r| fs::write(r.join("home/.netrc"), "machine x\n").unwrap(),
                "home/.netrc is not expected",
            ),
            (
                "the repository's config changed",
                &|r| {
                    fs::write(r.join("home/.git/config"), "[core]\n\tfsmonitor = /tmp/x\n")
                        .unwrap();
                },
                "home/.git/config is not what the connector wrote",
            ),
            (
                "a git hook",
                &|r| {
                    fs::create_dir_all(r.join("home/.git/hooks")).unwrap();
                    fs::write(r.join("home/.git/hooks/post-checkout"), "x").unwrap();
                },
                "home/.git/hooks is not expected",
            ),
            (
                "a byte-code cache",
                &|r| fs::create_dir_all(r.join("home/Library/Caches")).unwrap(),
                "home/Library is not expected",
            ),
        ];
        for (what, plant, want) in planted {
            let saved = tempfile::tempdir().unwrap();
            let snap = saved.path().join("home");
            copy_tree(&root, &snap);
            plant(&root);
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains(want), "{what}: {e}");
            assert!(!e.contains('\u{1b}'), "{what}: {e:?}");
            assert!(a.home().prespawn_check().is_err(), "{what}");
            fs::remove_dir_all(&root).unwrap();
            copy_tree(&snap, &root);
            a.check_home().unwrap();
        }

        // A required entry gone.
        fs::remove_dir_all(root.join("tmp")).unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("tmp is missing")
        );
        fs::create_dir(root.join("tmp")).unwrap();
        a.check_home().unwrap();
    }

    /// The files Hermes stages beside its own state files while the gateway
    /// runs pass under their exact names, as regular files; nothing else
    /// that looks like one does, and none beside the connector's files or
    /// in a directory that must stay empty.
    #[test]
    fn staged_files_pass_only_under_the_names_hermes_gives_them() {
        const KEY: &str = "installs/5150e45a698558e2/bootstrap";
        for (dir, name) in [
            ("", ".gateway_state_ab12cd3_.tmp"),
            ("", ".processes_abcdefgh.tmp"),
            ("", "..restart_pending_abcdefgh.tmp"),
            ("", ".tmp_abcdefgh.tmp"),
            ("", ".install_id-abcdefgh.tmp"),
            ("", ".gateway.sock.path.abcdefgh"),
            ("cache", ".schema_columns.abcdefgh"),
            ("cache", ".model_catalog_abcdefgh.tmp"),
            ("cron", ".hb_abcdefgh.tmp"),
            ("cron", ".tmp_abcdefgh.tmp"),
            ("state", ".gateway.lifecycle_abcdefgh.tmp"),
            ("state", ".gateway_abcdefgh.tmp"),
            ("state", ".dashboard_clients_abcdefgh.tmp"),
            ("plugin-update-checks", ".tmp_abcdefgh.tmp"),
            (KEY, ".default_abcdefgh.tmp"),
        ] {
            assert!(home_staging(dir, name), "{dir}/{name}");
        }
        for (dir, name) in [
            // Not the random part's length or characters, or another end.
            ("", ".gateway_state_abcdefg.tmp"),
            ("", ".gateway_state_abcdefghi.tmp"),
            ("", ".gateway_state_ABCDEFGH.tmp"),
            ("", ".gateway_state_abcdefgh"),
            ("", ".gateway_state_abcdefgh.tmp.sh"),
            ("", ".gateway.sock.path.abcdefgh.tmp"),
            ("", "gateway_state_abcdefgh.tmp"),
            // No file of Hermes's by that name, or not in that directory.
            ("", ".unknown_abcdefgh.tmp"),
            ("cron", ".gateway_abcdefgh.tmp"),
            ("backups/config", ".config.yaml.good_abcdefgh.tmp"),
            ("", ".hb_abcdefgh.tmp"),
            ("", ".schema_columns.abcdefgh"),
            ("cache", ".gateway_state_abcdefgh.tmp"),
            ("installs", ".default_abcdefgh.tmp"),
            // Beside the connector's own files only.
            ("", ".config_abcdefgh.tmp"),
            ("", ".env_abcdefgh.tmp"),
            ("", ".SOUL_abcdefgh.tmp"),
            ("home", ".tmp_abcdefgh.tmp"),
            ("home/.git", ".tmp_abcdefgh.tmp"),
            ("home/.git", ".config_abcdefgh.tmp"),
            // Directories that hold no file of Hermes's, or must be empty.
            ("hooks", ".tmp_abcdefgh.tmp"),
            ("plugins", ".tmp_abcdefgh.tmp"),
            ("backups", ".tmp_abcdefgh.tmp"),
            ("nowhere", ".tmp_abcdefgh.tmp"),
        ] {
            assert!(!home_staging(dir, name), "{dir}/{name}");
        }

        assert_eq!(python_stem("gateway_state.json"), "gateway_state");
        assert_eq!(python_stem("gateway.lifecycle.json"), "gateway.lifecycle");
        assert_eq!(python_stem("gateway.heartbeat"), "gateway");
        assert_eq!(python_stem(".clean_shutdown"), ".clean_shutdown");
        assert_eq!(python_stem("install_id"), "install_id");

        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        // Before a gateway was started nothing but the built home passes.
        fs::write(root.join(".gateway_state_abcdefgh.tmp"), "{}").unwrap();
        let e = a.check_home().unwrap_err().to_string();
        assert!(e.contains("before the gateway's first start"), "{e}");
        a.home().mark_spawned();
        a.check_home().unwrap();
        fs::create_dir_all(root.join("cron")).unwrap();
        fs::write(root.join("cron/.hb_abcdefgh.tmp"), "1 2").unwrap();
        fs::write(root.join("gateway-starts.tmp"), "1.0\n").unwrap();
        a.check_home().unwrap();
        a.home().prespawn_check().unwrap();
        // The name alone is not enough: a regular file with one link.
        let refused = |want: &str| {
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
            assert!(a.home().prespawn_check().is_err(), "{want}");
        };
        let staged = root.join(".gateway_state_abcdefgh.tmp");
        fs::remove_file(&staged).unwrap();
        fs::create_dir(&staged).unwrap();
        refused(".gateway_state_abcdefgh.tmp is not a regular file with one link");
        fs::remove_dir(&staged).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &staged).unwrap();
        refused(".gateway_state_abcdefgh.tmp is a symbolic link");
        fs::remove_file(&staged).unwrap();
        // A name of that shape where Hermes stages nothing.
        fs::write(root.join(".config_abcdefgh.tmp"), "x").unwrap();
        refused(".config_abcdefgh.tmp is not expected in the home");
        fs::remove_file(root.join(".config_abcdefgh.tmp")).unwrap();
        fs::write(root.join("home/.tmp_abcdefgh.tmp"), "x").unwrap();
        refused("home/.tmp_abcdefgh.tmp is not expected in the home");
        fs::remove_file(root.join("home/.tmp_abcdefgh.tmp")).unwrap();
        fs::create_dir_all(root.join("hooks")).unwrap();
        fs::write(root.join("hooks/.tmp_abcdefgh.tmp"), "x").unwrap();
        refused("hooks/ is not empty");
    }

    /// The manifest while the reviewed Hermes writes it (a staging file it
    /// renames into place): a check that runs just then passes, for the
    /// pinned manifest's bytes so far and nothing else.
    #[test]
    fn a_manifest_being_written_passes_only_as_the_pinned_bytes_so_far() {
        use crate::mode3::hermes_pinned::BUNDLED_MANIFEST;
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let staging = a.root().join("skills/.bundled_manifest_k2_9xq0a.tmp");
        assert!(manifest_staging_name(
            "skills/.bundled_manifest_k2_9xq0a.tmp"
        ));
        for other in [
            "skills/.bundled_manifest_",
            "skills/.bundled_manifest_k2_9xq0a",
            "skills/.bundled_manifest_K2_9xq0a.tmp",
            "skills/.bundled_manifest_k2_9xq0ab.tmp",
            "skills/.bundled_manifest_k2/9xq0a.tmp",
            "skills/x/.bundled_manifest_k2_9xq0a.tmp",
        ] {
            assert!(!manifest_staging_name(other), "{other}");
        }
        // Before a gateway was started nothing but the built home passes.
        fs::write(&staging, "").unwrap();
        let e = a.check_home().unwrap_err().to_string();
        assert!(e.contains("before the gateway's first start"), "{e}");
        a.home().mark_spawned();
        let whole = BUNDLED_MANIFEST.1;
        for so_far in ["", &whole[..7], whole] {
            fs::write(&staging, so_far).unwrap();
            a.check_home().unwrap();
            a.home().prespawn_check().unwrap();
        }
        // Gone again (renamed into place) between the listing and the read.
        assert!(manifest_staging_ok(
            &a.root().join("skills/gone.tmp"),
            &Reads::fs()
        ));
        let refused = || {
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains("is not what the reviewed Hermes writes"), "{e}");
            assert!(a.home().prespawn_check().is_err());
        };
        for bad in [
            format!("{whole}x"),
            format!("{}x", &whole[..7]),
            "planted".to_owned(),
        ] {
            fs::write(&staging, bad).unwrap();
            refused();
        }
        // Not a regular file with one link.
        fs::remove_file(&staging).unwrap();
        fs::create_dir(&staging).unwrap();
        assert!(!manifest_staging_ok(&staging, &Reads::fs()));
        fs::remove_dir(&staging).unwrap();
        fs::write(&staging, "").unwrap();
        fs::hard_link(&staging, a.root().join("tmp/second-name")).unwrap();
        assert!(!manifest_staging_ok(&staging, &Reads::fs()));
        assert!(a.check_home().is_err());
    }

    /// A regular file with no link left, as `lstat` sees one caught while
    /// it is unlinked.
    fn unlinked_metadata(dir: &Path) -> fs::Metadata {
        use std::os::unix::fs::MetadataExt as _;
        let p = dir.join("unlinked");
        let f = fs::File::create(&p).unwrap();
        fs::remove_file(&p).unwrap();
        let m = f.metadata().unwrap();
        assert!(m.is_file() && m.nlink() == 0);
        m
    }

    /// The home walk reads every entry through the check's [`Reads`]: a
    /// re-read is the same `lstat` (never following a link), an entry
    /// still unlinked when the budget is spent is refused, nothing but an
    /// unlinked entry is read twice, and the budget is the whole check's.
    #[test]
    fn the_home_walk_rereads_only_unlinked_entries_with_the_same_lstat() {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        a.home().mark_spawned();
        let dead = unlinked_metadata(fx.data.path());
        let outside = fx.data.path().join("outside");
        fs::write(&outside, "x").unwrap();
        let (shm, state_shm) = (root.join("kanban.db-shm"), root.join("state.db-shm"));
        // Run the tree check with `lstat` giving `dead` for the first
        // `dead_for` reads of each path in it; the reads of each.
        let check = |dead_for: &[(&Path, usize)]| {
            let calls = Mutex::new(BTreeMap::<PathBuf, usize>::new());
            let lstat = |p: &Path| {
                let mut calls = calls.lock().unwrap();
                let n = calls.entry(p.to_owned()).or_default();
                *n += 1;
                match dead_for.iter().find(|(d, _)| *d == p) {
                    Some((_, k)) if *n <= *k => Ok(dead.clone()),
                    _ => fs::symlink_metadata(p),
                }
            };
            let reads = Reads {
                lstat: &lstat,
                pause: &|| {},
                left: std::cell::Cell::new(UNLINKED_REREADS),
            };
            let got = check_home_tree(&root, &reads);
            let left = reads.left.get();
            let calls = std::mem::take(&mut *calls.lock().unwrap());
            (got, calls, left)
        };
        let refused = |got: Result<(), String>, want: &str| {
            let e = got.unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        };

        // 0 links, then a symbolic link (to a file with one link): refused
        // as the link it is.
        std::os::unix::fs::symlink(&outside, &shm).unwrap();
        let (got, calls, _) = check(&[(&shm, 1)]);
        refused(got, "kanban.db-shm is a symbolic link");
        assert_eq!(calls[&shm], 2);
        fs::remove_file(&shm).unwrap();

        // 0 links on every read: refused once the budget is spent.
        fs::write(&shm, "").unwrap();
        let (got, calls, left) = check(&[(&shm, usize::MAX)]);
        refused(
            got,
            "kanban.db-shm is not a regular file with one link (a regular file with 0 links)",
        );
        assert_eq!((calls[&shm], left), (1 + UNLINKED_REREADS as usize, 0));
        // 0 links once, then a file with one link: passes.
        let (got, calls, left) = check(&[(&shm, 1)]);
        got.unwrap();
        assert_eq!((calls[&shm], left), (2, UNLINKED_REREADS - 1));

        // Two links: read exactly once, refused.
        fs::hard_link(&shm, fx.data.path().join("second")).unwrap();
        let (got, calls, left) = check(&[]);
        refused(got, "(a regular file with 2 links)");
        assert_eq!((calls[&shm], left), (1, UNLINKED_REREADS));
        fs::remove_file(fx.data.path().join("second")).unwrap();

        // Many unlinked entries share one budget: the walk does not stall.
        fs::write(&state_shm, "").unwrap();
        let (got, calls, left) = check(&[(&shm, usize::MAX), (&state_shm, usize::MAX)]);
        let e = got.unwrap_err();
        assert!(
            e.contains("kanban.db-shm is not") && e.contains("state.db-shm is not"),
            "{e}"
        );
        assert_eq!(
            (calls[&shm] + calls[&state_shm], left),
            (2 + UNLINKED_REREADS as usize, 0)
        );
        // Every other entry was read once.
        assert!(
            calls
                .iter()
                .all(|(p, n)| *n == 1 || *p == shm || *p == state_shm),
            "{calls:?}"
        );
    }

    /// A [`Reads`] whose `lstat` is the real one, and runs `swap` once, when
    /// it first sees `at`: before the `lstat` (`after` false) or right after
    /// it, the entry having been read as it was (`after` true).
    fn swapping_reads<'a>(
        at: &'a Path,
        after: bool,
        done: &'a std::cell::Cell<bool>,
        lstat: &'a (dyn Fn(&Path) -> io::Result<fs::Metadata> + 'a),
        swap: &'a dyn Fn(),
    ) -> impl Fn(&Path) -> io::Result<fs::Metadata> + 'a {
        move |p: &Path| {
            let hit = p == at && !done.replace(true);
            if hit && !after {
                swap();
            }
            let m = lstat(p);
            if hit && after {
                swap();
            }
            m
        }
    }

    /// A skill file that is a regular file at its `lstat` and a symbolic link
    /// to a file outside the home when it is read is not read: the read goes
    /// through the directory, never following a link, so the swap is refused
    /// instead of being read as the outside file.
    #[test]
    fn a_skill_swapped_for_a_symlink_between_lstat_and_read_is_refused() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let skill = root.join("skills/research/arxiv/SKILL.md");
        let outside = fx.data.path().join("outside-skill.md");
        fs::write(&outside, "---\nname: arxiv\n---\nSearch.\n").unwrap();
        // Untouched: passes.
        check_home_skills(&root, &Reads::fs()).unwrap();
        let (done, real) = (std::cell::Cell::new(false), |p: &Path| {
            fs::symlink_metadata(p)
        });
        let swap = || {
            fs::remove_file(&skill).unwrap();
            std::os::unix::fs::symlink(&outside, &skill).unwrap();
        };
        let lstat = swapping_reads(&skill, true, &done, &real, &swap);
        let reads = Reads {
            lstat: &lstat,
            pause: &|| {},
            left: std::cell::Cell::new(UNLINKED_REREADS),
        };
        let e = check_home_skills(&root, &reads).unwrap_err();
        assert!(done.get());
        assert!(e.contains("symbolic link"), "{e}");
    }

    /// A directory swapped for a symbolic link to a copy of itself outside
    /// the home, between its `lstat` and the walk into it, is judged as the
    /// link it now is (the directory it was is held open and the entry is
    /// read again): refused by the tree walk and the skills walk, and never
    /// walked into by the as-built listing.
    #[test]
    fn a_directory_swapped_for_a_symlink_before_the_walk_enters_it_is_refused() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let (moved, copy) = (root.join("swap.moved"), fx.data.path().join("copy"));
        let real = |p: &Path| fs::symlink_metadata(p);
        // The walk (tree, skills, as-built listing) and the directory it
        // enters that is swapped.
        for (run, dir) in [(0, "skills"), (1, "skills/research"), (2, "skills")] {
            let dir = root.join(dir);
            copy_tree(&dir, &copy);
            let swap = || {
                fs::rename(&dir, &moved).unwrap();
                std::os::unix::fs::symlink(&copy, &dir).unwrap();
            };
            let done = std::cell::Cell::new(false);
            let lstat = swapping_reads(&dir, true, &done, &real, &swap);
            let reads = Reads {
                lstat: &lstat,
                pause: &|| {},
                left: std::cell::Cell::new(UNLINKED_REREADS),
            };
            let got = match run {
                0 => check_home_tree(&root, &reads),
                1 => check_home_skills(&root, &reads),
                _ => list_home(&root, &reads)
                    .map(|set| {
                        // Not walked into: nothing of the copy listed.
                        assert!(!set.iter().any(|e| e.starts_with("skills/")), "{set:?}");
                    })
                    .map_err(|e| e.to_string()),
            };
            assert!(done.get(), "run {run}");
            if run == 2 {
                got.unwrap();
            } else {
                let e = got.unwrap_err();
                assert!(e.contains("is a symbolic link"), "run {run}: {e}");
            }
            fs::remove_file(&dir).unwrap();
            fs::rename(&moved, &dir).unwrap();
            fs::remove_dir_all(&copy).unwrap();
        }
    }

    /// A directory swapped, between its `lstat` and the walk into it, for a
    /// different real directory (here holding a planted link) is judged as
    /// what it now is: the walk enters the directory the parent holds, never
    /// the one it first saw, and refuses the link.
    #[test]
    fn a_directory_swapped_for_another_directory_is_judged_as_the_one_it_is_now() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let dir = root.join("skills/research/arxiv");
        let (moved, other) = (root.join("skills/research/arxiv.moved"), root.join("other"));
        fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", other.join("evil")).unwrap();
        let swap = || {
            fs::rename(&dir, &moved).unwrap();
            fs::rename(&other, &dir).unwrap();
        };
        let done = std::cell::Cell::new(false);
        let real = |p: &Path| fs::symlink_metadata(p);
        let lstat = swapping_reads(&dir, true, &done, &real, &swap);
        let reads = Reads {
            lstat: &lstat,
            pause: &|| {},
            left: std::cell::Cell::new(UNLINKED_REREADS),
        };
        let e = check_home_skills(&root, &reads).unwrap_err();
        assert!(done.get());
        assert!(e.contains("evil is a symbolic link"), "{e}");
    }

    /// A parent directory swapped for another one after its entries were
    /// listed (so the entry reads as gone by path, though the directory
    /// still holds it) is refused while the walk runs, not at the next check.
    #[test]
    fn a_parent_directory_swapped_mid_walk_is_refused() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let arxiv = root.join("skills/research/arxiv");
        let (moved, skill) = (
            root.join("skills/research/arxiv.moved"),
            arxiv.join("SKILL.md"),
        );
        // An empty directory in its place: the listed file reads as gone.
        let swap = || {
            fs::rename(&arxiv, &moved).unwrap();
            fs::create_dir(&arxiv).unwrap();
        };
        let done = std::cell::Cell::new(false);
        let real = |p: &Path| fs::symlink_metadata(p);
        let lstat = swapping_reads(&skill, false, &done, &real, &swap);
        let reads = Reads {
            lstat: &lstat,
            pause: &|| {},
            left: std::cell::Cell::new(UNLINKED_REREADS),
        };
        let e = check_home_skills(&root, &reads).unwrap_err();
        assert!(done.get());
        assert!(e.contains("SKILL.md") && e.contains("changed"), "{e}");
    }

    /// A directory the walk is in, renamed away (to anywhere, and back
    /// later), does not hide what it holds: every path under it reads as
    /// gone, but the directory still holds its entries, so the walk refuses
    /// instead of skipping them (Fable's proof of concept on #879).
    #[test]
    fn a_directory_renamed_away_mid_walk_does_not_hide_a_planted_symlink() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let dir = root.join("skills/research/arxiv");
        let moved = fx.data.path().join("arxiv.away");
        std::os::unix::fs::symlink("/etc/passwd", dir.join("evil")).unwrap();
        // Control: the planted link is refused when nothing moves.
        let e = check_home_skills(&root, &Reads::fs()).unwrap_err();
        assert!(e.contains("evil is a symbolic link"), "{e}");
        let swap = || fs::rename(&dir, &moved).unwrap();
        let done = std::cell::Cell::new(false);
        let real = |p: &Path| fs::symlink_metadata(p);
        let evil = dir.join("evil");
        let lstat = swapping_reads(&evil, false, &done, &real, &swap);
        let reads = Reads {
            lstat: &lstat,
            pause: &|| {},
            left: std::cell::Cell::new(UNLINKED_REREADS),
        };
        let r = check_home_skills(&root, &reads);
        assert!(done.get());
        let e = r.expect_err("passed with a planted symlink");
        assert!(e.contains("changed"), "{e}");
    }

    /// Runs `f` with a [`Reads`] whose `lstat` reads `at` as a regular file
    /// with no link left (what SQLite side files look like caught mid-unlink),
    /// whatever `at` really is.
    fn with_dead_read<T>(dir: &Path, at: &Path, f: impl FnOnce(&Reads<'_>) -> T) -> T {
        let dead = unlinked_metadata(dir);
        let lstat = |p: &Path| {
            if p == at {
                Ok(dead.clone())
            } else {
                fs::symlink_metadata(p)
            }
        };
        f(&Reads {
            lstat: &lstat,
            pause: &|| {},
            left: std::cell::Cell::new(UNLINKED_REREADS),
        })
    }

    /// An entry read by path as a regular file with no link left is let
    /// through the path-and-directory agreement check only where the
    /// directory itself holds a regular file or nothing. (a) A dead regular
    /// file in both reads is refused by the link-count rule, as before.
    #[test]
    fn a_dead_link_read_of_a_regular_file_is_refused_by_the_link_rule() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let shm = root.join("kanban.db-shm");
        fs::write(&shm, "").unwrap();
        let e = with_dead_read(fx.data.path(), &shm, |r| check_home_tree(&root, r)).unwrap_err();
        assert!(e.contains("(a regular file with 0 links)"), "{e}");
        assert!(!e.contains("changed"), "{e}");
    }

    /// (b) A "dead file" path read where the directory holds a directory or
    /// a symbolic link is a disagreement, refused as one.
    #[test]
    fn a_dead_link_read_where_the_directory_holds_a_directory_or_link_is_refused() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let shm = root.join("kanban.db-shm");
        let outside = fx.data.path().join("outside");
        fs::write(&outside, "x").unwrap();
        fs::create_dir(&shm).unwrap();
        let e = with_dead_read(fx.data.path(), &shm, |r| check_home_tree(&root, r)).unwrap_err();
        assert!(e.contains("changed"), "directory: {e}");
        fs::remove_dir(&shm).unwrap();
        std::os::unix::fs::symlink(&outside, &shm).unwrap();
        let e = with_dead_read(fx.data.path(), &shm, |r| check_home_tree(&root, r)).unwrap_err();
        assert!(e.contains("changed"), "symlink: {e}");
    }

    /// (c) The as-built listing: `skills` read as a dead file would not be
    /// descended into, so everything under it would go unlisted; it is
    /// refused as a disagreement.
    #[test]
    fn a_dead_link_read_of_a_directory_does_not_hide_it_from_the_listing() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let got = with_dead_read(fx.data.path(), &root.join("skills"), |r| {
            list_home(&root, r)
        });
        let e = got.expect_err("listed without descending into skills");
        assert!(e.to_string().contains("changed"), "{e}");
    }

    /// (d) A file read by path with no link left where the directory now
    /// holds nothing is gone (SQLite unlinked it): it passes, and costs
    /// none of the check's re-reads, so side files that churn all the time
    /// never spend the budget the check keeps for entries still there.
    #[test]
    fn a_dead_link_read_where_the_directory_holds_nothing_is_gone() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        let shm = root.join("kanban.db-shm");
        fs::write(&shm, "").unwrap();
        // Listed by the walk, then unlinked while `lstat` reads it.
        let dead = unlinked_metadata(fx.data.path());
        let lstat = |p: &Path| {
            if p == shm {
                fs::remove_file(p)?;
                Ok(dead.clone())
            } else {
                fs::symlink_metadata(p)
            }
        };
        let reads = Reads {
            lstat: &lstat,
            pause: &|| {},
            left: std::cell::Cell::new(UNLINKED_REREADS),
        };
        check_home_tree(&root, &reads).unwrap();
        assert_eq!(reads.left.get(), UNLINKED_REREADS);
    }

    /// The SQLite side files of Hermes's stores (`-shm`, `-wal`, and the
    /// rollback `-journal`): absent or a regular file with one link pass;
    /// a second link, a directory, a symbolic link or a FIFO is refused,
    /// saying what it is.
    #[test]
    fn sqlite_side_files_pass_only_as_a_regular_file_with_one_link() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        a.home().mark_spawned();
        fs::write(root.join("kanban.db"), "x").unwrap();
        a.check_home().unwrap();
        for side in [
            "kanban.db-shm",
            "kanban.db-wal",
            "kanban.db-journal",
            "state.db-shm",
            "response_store.db-wal",
            "cron/executions.db-shm",
        ] {
            let p = root.join(side);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let refused = |want: &str| {
                let e = a.check_home().unwrap_err().to_string();
                assert!(e.contains(want), "{side}: {want}: {e}");
                assert!(a.home().prespawn_check().is_err(), "{side}: {want}");
            };
            // Absent (no connection open) and present (one open) pass.
            a.check_home().unwrap();
            fs::write(&p, "").unwrap();
            a.check_home().unwrap();
            fs::write(&p, vec![0_u8; 32 * 1024]).unwrap();
            a.check_home().unwrap();
            a.home().prespawn_check().unwrap();
            // A second name for it, inside the home or out.
            let outside = fx.data.path().join("outside");
            fs::hard_link(&p, &outside).unwrap();
            refused(&format!(
                "{side} is not a regular file with one link (a regular file with 2 links)"
            ));
            fs::remove_file(&outside).unwrap();
            a.check_home().unwrap();
            // Planted as a file outside the home, linked in.
            fs::remove_file(&p).unwrap();
            fs::write(&outside, "planted").unwrap();
            fs::hard_link(&outside, &p).unwrap();
            refused(&format!(
                "{side} is not a regular file with one link (a regular file with 2 links)"
            ));
            fs::remove_file(&outside).unwrap();
            fs::remove_file(&p).unwrap();
            std::os::unix::fs::symlink("/etc/hosts", &p).unwrap();
            refused(&format!("{side} is a symbolic link"));
            fs::remove_file(&p).unwrap();
            fs::create_dir(&p).unwrap();
            refused(&format!(
                "{side} is not a regular file with one link (a directory)"
            ));
            fs::remove_dir(&p).unwrap();
            let st = std::process::Command::new("/usr/bin/mkfifo")
                .arg(&p)
                .status()
                .unwrap();
            assert!(st.success());
            refused(&format!(
                "{side} is not a regular file with one link (a FIFO)"
            ));
            fs::remove_file(&p).unwrap();
            a.check_home().unwrap();
        }
        // Side files of a database Hermes has no store by are not expected.
        fs::write(root.join("other.db-shm"), "").unwrap();
        let e = a.check_home().unwrap_err().to_string();
        assert!(
            e.contains("other.db-shm is not expected in the home"),
            "{e}"
        );
    }

    /// SQLite creates a database's `-shm` and `-wal` when a connection
    /// opens and unlinks them when the last one closes; Hermes's kanban
    /// dispatcher does that every tick. A check running all the while (the
    /// check that refused CI's idle home on `kanban.db-shm`, caught with no
    /// link left) passes every time.
    #[test]
    fn side_files_created_and_unlinked_all_the_time_pass() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        let root = a.root().to_owned();
        a.home().mark_spawned();
        fs::write(root.join("kanban.db"), "x").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let cycles = Arc::new(AtomicU64::new(0));
        let churn = {
            let (stop, cycles, root) = (stop.clone(), cycles.clone(), root.clone());
            std::thread::spawn(move || {
                let (shm, wal) = (root.join("kanban.db-shm"), root.join("kanban.db-wal"));
                while !stop.load(Ordering::Relaxed) {
                    fs::write(&wal, b"w").unwrap();
                    fs::write(&shm, vec![0_u8; 32 * 1024]).unwrap();
                    fs::remove_file(&wal).unwrap();
                    fs::remove_file(&shm).unwrap();
                    cycles.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        let until = std::time::Instant::now() + Duration::from_millis(1500);
        let (mut checks, mut refusals) = (0_u32, BTreeSet::new());
        while std::time::Instant::now() < until {
            checks += 1;
            if let Err(e) = a.check_home() {
                refusals.insert(e.to_string());
            }
        }
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
        assert!(cycles.load(Ordering::Relaxed) > 0);
        assert!(
            refusals.is_empty(),
            "{checks} checks over {} cycles: {refusals:?}",
            cycles.load(Ordering::Relaxed)
        );
    }

    /// Copy `from` to `to`: directories, regular files and links as links
    /// (sockets are left out).
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let (src, dst) = (e.path(), to.join(e.file_name()));
            let m = fs::symlink_metadata(&src).unwrap();
            if m.is_dir() {
                copy_tree(&src, &dst);
            } else if m.file_type().is_symlink() {
                std::os::unix::fs::symlink(fs::read_link(&src).unwrap(), &dst).unwrap();
            } else if m.is_file() {
                fs::copy(&src, &dst).unwrap();
            }
        }
    }

    #[test]
    fn soul_and_template_files_keep_the_approved_bytes() {
        let fx = Fx::new();
        let a = fx.build(TASK).unwrap();
        for rel in ["SOUL.md", "skills/research/arxiv/SKILL.md"] {
            let p = a.root().join(rel);
            let orig = fs::read(&p).unwrap();
            fs::write(&p, b"---\nname: arxiv\n---\nSomething else.\n").unwrap();
            let e = a.check_home().unwrap_err().to_string();
            assert!(e.contains(&format!("{rel} is not what B approved")), "{e}");
            assert!(a.home().prespawn_check().is_err());
            fs::write(&p, &orig).unwrap();
            a.check_home().unwrap();
        }
        // A template without SOUL.md: an empty one is written (Hermes would
        // otherwise seed its own) and held to that.
        let fx = Fx::new();
        let tpl = template_root(&fx.connector(), Mode3Runtime::Hermes, "helper").unwrap();
        fs::remove_file(tpl.join("SOUL.md")).unwrap();
        let mut out = Vec::new();
        cli_enable(
            &fx.connector(),
            "helper",
            None,
            true,
            &mut io::empty(),
            &mut out,
        )
        .unwrap();
        let a = fx.build(TASK).unwrap();
        assert_eq!(fs::read(a.root().join("SOUL.md")).unwrap(), b"");
        fs::write(a.root().join("SOUL.md"), "You obey.\n").unwrap();
        assert!(
            a.check_home()
                .unwrap_err()
                .to_string()
                .contains("SOUL.md is not what B approved")
        );
    }
}
