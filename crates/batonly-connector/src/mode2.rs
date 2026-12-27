//! The connector's Mode 2 proxy (#17, #18): a [`Mode2Proxy`] over the
//! loopback [`batonly_proxy::Proxy`], one per shared agent profile.
//!
//! - **Keys** live in this process's memory only: never in the task store,
//!   checkpoints, agent config, logs or the audit log. A connector restart
//!   loses them; a queued task then asks A again (`credential.request`,
//!   `reason: "missing"`).
//! - **Upstream** comes from the key itself (`provider`, `format`,
//!   `base_url`), limited to the base URLs this connector serves for that
//!   provider ([`Mode2Settings::allowed_base_urls`]); any other key is
//!   `credential_missing`. The MVP serves OpenRouter Chat Completions only.
//! - **One task at a time** per profile (O22): [`Mode2Proxy::start`] is
//!   `Busy` while a session runs, and for a quiet period after one ends
//!   ([`Mode2Settings::handover_quiet`]), so a turn that outlives its task
//!   is refused rather than charged to the next one.
//! - **Events** from each session (cap hits, end causes, usage records,
//!   privacy events) go to the daemon through a channel, which hands them
//!   to [`crate::orchestrator::Orchestrator::on_proxy_event`].
//! - **Privacy** (#524): every call the proxy sends asks for zero data
//!   retention and no data collection ([`batonly_proxy::privacy`]). Before
//!   a grant with mode 2 is issued, and when the connector starts, the
//!   shared agent's model must have a zero-retention endpoint
//!   ([`ProxyMode2::check_model`], [`check_model_at_start`]). A call that
//!   went through A's own provider key (BYOK) is recorded in the audit log
//!   (`mode2_byok_seen`: the first per model at once, and a per-model
//!   summary with the final record), and ends the
//!   task when [`Mode2Settings::byok_ends_tasks`] is set; such a task also
//!   ends when a call's BYOK status can't be learned (`mode2_byok_unknown`).
//!   A is told only the generic runtime-error wording.
//! - **Mode 1** (#284): the same wrapper over the Mode 1 proxy
//!   ([`bind_mode1`], B's key) runs each Mode 1 task in a session on B's
//!   key ([`Mode2Proxy::start`] for a Mode 1 task), one at a time, with the
//!   caps [`mode1_caps_at_start`] found enforceable; its usage records say
//!   `payer: "provider"`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use batonly_core::a2a::Credential;
use batonly_core::grant::{Caps, Mode2Format, Mode2Provider};
use batonly_core::protocol::TaskReason;
use batonly_core::types::Timestamp;
use batonly_proxy::record::{RecordParts, sign_record};
use batonly_proxy::{
    EndCause, Payer, Proxy, Reason, Secret, Session, SessionEvent, SessionParams,
    ZeroRetentionError,
};
use batonly_proxy::{TaskRef, UsageTotals};
use serde_json::Value;
use tokio::sync::mpsc;

use crate::daemon::config::StarterKeySource;
use crate::orchestrator::{Mode2Proxy, ProxyEvent, ProxyStart};
use crate::store::TaskRecord;

/// OpenRouter's API base, the one upstream served by default.
pub const OPENROUTER_BASE_URL: &str = batonly_proxy::OPENROUTER_BASE_URL;

/// How the connector's Mode 2 side is set up.
#[derive(Debug, Clone)]
pub struct Mode2Settings {
    /// Base URLs keys may name, per provider (`base_url` must equal one,
    /// trailing slash ignored). Default: OpenRouter's.
    pub allowed_base_urls: Vec<(Mode2Provider, String)>,
    /// How long the proxy must have been free before the next task's
    /// session starts (O22 handover).
    pub handover_quiet: Duration,
    /// The longest requests with the profile token can postpone the next
    /// session (M2-06): once the proxy has been free this long, the next
    /// session starts without waiting for [`Self::handover_quiet`].
    pub handover_max_wait: Duration,
    /// The model the shared agent asks for (`[mode2] model`): checked for
    /// a zero-retention endpoint before a grant with mode 2 is issued
    /// ([`ProxyMode2::check_model`]). `None` (a stand-in runtime with no
    /// model configured) skips the check; calls still ask for zero
    /// retention.
    pub model: Option<String>,
    /// End a task when one of its calls went through A's own provider key
    /// (BYOK, #524). Meant for tasks that load a skill B marked private;
    /// no skill can be marked private yet, so nothing sets this per task
    /// and the connector leaves it off. The BYOK call is recorded either
    /// way.
    pub byok_ends_tasks: bool,
    /// Whether the agent's model calls carry tools, so the model check
    /// also needs a zero-retention endpoint that supports them (#757).
    /// False only for a Hermes shared agent (allowed no tool, #438) with no
    /// agent set up for Mode 3; the connector sets it at start.
    pub tools_needed: bool,
    /// B's starter key is bound to the proxy (`[starter]`,
    /// [`bind`]): a starter session can start
    /// ([`ProxyMode2::start_starter`]). Only the fact, never the key.
    pub starter: bool,
}

impl Default for Mode2Settings {
    fn default() -> Self {
        Self {
            allowed_base_urls: vec![(Mode2Provider::OpenRouter, OPENROUTER_BASE_URL.to_owned())],
            handover_quiet: Duration::from_secs(30),
            handover_max_wait: Duration::from_mins(5),
            model: None,
            byok_ends_tasks: false,
            tools_needed: true,
            starter: false,
        }
    }
}

/// When the connector starts with `[mode2]` (#524): refuse to serve Mode 2
/// (the connector does not start) if the shared agent's model has no
/// zero-retention endpoint, or OpenRouter's model list does not list it,
/// since every call would be refused. If OpenRouter can't be asked now,
/// it starts with a warning: its calls still ask for zero retention, and
/// grants are checked again when they are issued (a new one fails
/// closed).
///
/// # Errors
///
/// The model has no zero-retention endpoint, or is not listed: a message
/// for B naming the code (`mode2_model_without_zero_retention`,
/// `mode2_model_not_listed`).
pub async fn check_model_at_start(
    proxy: &Proxy,
    model: Option<&str>,
    tools_needed: bool,
) -> Result<(), String> {
    let Some(model) = model.filter(|m| !m.is_empty()) else {
        return Ok(());
    };
    match proxy.check_zero_retention(model, tools_needed).await {
        Ok(()) => Ok(()),
        Err(
            e @ (ZeroRetentionError::NoEndpoint { .. }
            | ZeroRetentionError::NoToolEndpoint { .. }
            | ZeroRetentionError::ModelNotListed { .. }),
        ) => Err(format!("Mode 2 refused [{}]: {e}", e.code())),
        Err(e @ ZeroRetentionError::Unknown { .. }) => {
            batonly_core::elog!(
                "batonly-connector: warning [{}]: {e}; Mode 2 calls still ask for zero data retention, and new grants with mode 2 are refused until it can be checked",
                e.code()
            );
            Ok(())
        }
    }
}

/// `<connector dir>/mode2-profile-token`: the long-lived token the shared
/// profile's model config presents to the proxy (not A's key; owner-only).
#[must_use]
pub fn profile_token_path(connector_dir: &std::path::Path) -> std::path::PathBuf {
    connector_dir.join("mode2-profile-token")
}

/// The length of a profile token: `btyp_` and 32 random bytes in base64url
/// ([`Secret::generate`]).
const PROFILE_TOKEN_LEN: usize = 5 + 43;

/// Whether `t` is a whole profile token: exactly the shape
/// [`Secret::generate`] writes, nothing shorter and nothing more.
fn is_profile_token(t: &str) -> bool {
    t.len() == PROFILE_TOKEN_LEN
        && t.strip_prefix("btyp_").is_some_and(|r| {
            r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The profile token, created on first use.
///
/// The file's token is used only if it is a whole one (audit M2-14): a file cut
/// short by a torn write or a hand edit, or holding anything else, would
/// otherwise become the bearer the proxy accepts. Such a file gets a new
/// token, written to a temporary file and renamed into place. At most a
/// little more than a token's length is read.
///
/// # Errors
///
/// The file cannot be read or written.
pub fn profile_token(connector_dir: &std::path::Path) -> Result<Secret, String> {
    use std::io::Read as _;
    let path = profile_token_path(connector_dir);
    batonly_relay_client::device_dir::private_file(&path).map_err(|e| e.to_string())?;
    // Room for the token, a line end and one byte more, which shows a file
    // that holds too much.
    let mut held = Vec::with_capacity(PROFILE_TOKEN_LEN + 3);
    std::fs::File::open(&path)
        .and_then(|f| f.take(PROFILE_TOKEN_LEN as u64 + 3).read_to_end(&mut held))
        .map_err(|e| e.to_string())?;
    let kept = std::str::from_utf8(&held)
        .ok()
        .map(str::trim)
        .filter(|t| is_profile_token(t))
        .map(Secret::new);
    {
        use zeroize::Zeroize as _;
        held.zeroize();
    }
    if let Some(token) = kept {
        return Ok(token);
    }
    let s = Secret::generate();
    crate::runtime::hermes::profile::write_private(&path, s.expose()).map_err(|e| e.to_string())?;
    Ok(s)
}

/// Whether `m` is a usable `[mode2] model`: 1 to 200 ASCII letters,
/// digits, `-`, `_`, `.` and `/` (an OpenRouter ID such as
/// `openai/gpt-4o-mini`). `:` is refused, so variants such as `:online`
/// (priced beyond the token prices the proxy clamps with) are out.
#[must_use]
pub fn valid_model_id(m: &str) -> bool {
    !m.is_empty()
        && m.len() <= 200
        && m.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

/// What a runtime's shared profile needs to call the Mode 2 proxy: the
/// fixed loopback port, the profile token (its model key), the model it
/// asks for, and the connector's readiness-probe secret. `Debug` redacts
/// both secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    /// The proxy's loopback port (`[mode2] port`).
    pub port: u16,
    /// The long-lived profile token (O22), from
    /// [`profile_token_path`].
    pub profile_token: Secret,
    /// The model the shared profile asks for (`[mode2] model`).
    pub model: String,
    /// The connector's probe secret: not written to disk by the connector,
    /// new at every start (it is in the probe turn's text, which Hermes may
    /// keep; a leak only yields canned `ready` replies). The proxy answers
    /// a request carrying it (with the profile token) itself, at no cost
    /// (`batonly_proxy::probe`).
    pub probe_secret: Secret,
}

impl ProxyEndpoint {
    /// The endpoint `[mode2]` describes: the profile token (created on
    /// first use) and a fresh probe secret.
    ///
    /// # Errors
    ///
    /// The profile token cannot be read or written.
    pub fn for_config(
        cfg: &crate::daemon::config::Mode2Config,
        connector_dir: &std::path::Path,
    ) -> Result<Self, String> {
        Ok(Self {
            port: cfg.port,
            profile_token: profile_token(connector_dir)?,
            model: cfg.model.clone().unwrap_or_default(),
            probe_secret: Secret::generate_probe(),
        })
    }

    /// The OpenAI base URL the shared profile names:
    /// `http://127.0.0.1:<port>/v1`.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/v1", self.port)
    }

    /// The Hermes readiness probe's text, carrying the probe secret.
    #[must_use]
    pub fn hermes_probe_text(&self) -> String {
        format!(
            "Batonly connector readiness check {}. Reply with the single word: ready",
            self.probe_secret.expose()
        )
    }
}

/// Bind the proxy `[mode2]` describes, on loopback, with `endpoint`'s
/// profile token and probe secret.
///
/// # Errors
///
/// A message for the user.
pub async fn bind(
    cfg: &crate::daemon::config::Mode2Config,
    endpoint: &ProxyEndpoint,
    no_tools: bool,
    starter: Option<&crate::daemon::config::StarterConfig>,
) -> Result<(Proxy, Mode2Settings), String> {
    bind_with_tools(cfg, endpoint, no_tools, Vec::new(), starter).await
}

/// [`bind`], with the function tools a profile allowed no tools may still
/// offer, by exact name (`allowed_tools`: the lookup tool, when the shared
/// agent's lookups are on, C62).
///
/// # Errors
///
/// A message for the user.
pub async fn bind_with_tools(
    cfg: &crate::daemon::config::Mode2Config,
    endpoint: &ProxyEndpoint,
    no_tools: bool,
    allowed_tools: Vec<String>,
    starter: Option<&crate::daemon::config::StarterConfig>,
) -> Result<(Proxy, Mode2Settings), String> {
    let mut settings = cfg.settings();
    let mut pc = batonly_proxy::ProxyConfig {
        port: endpoint.port,
        profile_token: Some(endpoint.profile_token.clone()),
        probe_secret: Some(endpoint.probe_secret.clone()),
        refuse_profile_tools: no_tools,
        profile_tools_allowed: allowed_tools,
        ..batonly_proxy::ProxyConfig::default()
    };
    // B's starter key (12q, starter-tasks.md § 4.1): read once, here, from
    // the key file `[starter] api_key_file` names, else from the variable
    // `api_key_env` names, and held by the proxy alone. Never logged, never
    // in an error, never in a config struct. The log line says which
    // source was used, never the value.
    if let Some(sc) = starter {
        pc.starter_key = Some(read_starter_key(sc)?);
        settings.starter = true;
        if let Some(name) = &sc.api_key_env {
            crate::starter::note_key_env(name);
        }
        crate::starter::note_key_env(crate::starter::DEFAULT_KEY_ENV);
        match sc.source() {
            Some(StarterKeySource::File(f)) => {
                batonly_core::elog!(
                    "batonly-connector: starter key read from the key file {}",
                    f.display()
                );
                // The key moved to a file but the old variable may still be
                // set (a shell, or a service unit installed with `--env`):
                // find it by its value, take it out of every child's
                // environment, and say its name (never the value).
                if let Some(k) = &pc.starter_key {
                    let left = crate::starter::note_leftover_key_vars(k.expose());
                    if !left.is_empty() {
                        batonly_core::elog!(
                            "batonly-connector: warning: the starter key is also in the environment variable(s) {} of this process; they are taken out of every child's environment, but unset them, and run `batonly connector service install` again if the service unit has one",
                            left.join(", ")
                        );
                    }
                }
            }
            Some(StarterKeySource::Env(v)) => batonly_core::elog!(
                "batonly-connector: starter key read from the environment variable {v} (a key file, [starter] api_key_file, keeps it out of the process environment)"
            ),
            None => {}
        }
    }
    if let Some(u) = &cfg.openrouter_base_url {
        pc.upstream_base_url.clone_from(u);
    }
    if let Some(r) = cfg.cancel_routing {
        pc.cancel_routing = r;
    }
    let proxy = Proxy::bind(pc)
        .await
        .map_err(|e| format!("Mode 2 proxy: {e}"))?;
    batonly_core::elog!(
        "batonly-connector: Mode 2 proxy on {}; the shared agent's model calls go here",
        proxy.base_url(),
    );
    Ok((proxy, settings))
}

/// B's starter key: from the key file `[starter] api_key_file` names when
/// there is one (the variable is then not read), else from the variable
/// `api_key_env` names. The errors name the file or the variable and what is
/// wrong with it, never the value or the file's contents.
fn read_starter_key(sc: &crate::daemon::config::StarterConfig) -> Result<Secret, String> {
    read_starter_key_with(sc, &|v| std::env::var(v).ok())
}

/// [`read_starter_key`] with the environment given (a test passes one that
/// fails if it is asked).
fn read_starter_key_with(
    sc: &crate::daemon::config::StarterConfig,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Secret, String> {
    match sc.source() {
        Some(StarterKeySource::File(path)) => crate::starter_key::read(&path).map_err(|p| {
            format!(
                "[starter] api_key_file {}: {p}; starter tasks need B's own OpenRouter key there (`batonly starter key set` writes the file)",
                path.display()
            )
        }),
        Some(StarterKeySource::Env(var)) => {
            let raw = env(&var).ok_or_else(|| {
                format!("[starter] api_key_env names {var}, which is not set (or not text): starter tasks need B's own OpenRouter key there")
            })?;
            let key = Secret::new(raw);
            if key.expose().is_empty() {
                return Err(format!("[starter] api_key_env names {var}, which is empty"));
            }
            // An OpenRouter key: the scans and the redaction know it by its
            // prefix, and a key of another shape is not one this proxy can
            // price for.
            if !key.expose().starts_with("sk-or-") {
                return Err(format!(
                    "[starter] api_key_env names {var}, whose value is not an OpenRouter key (they start with sk-or-)"
                ));
            }
            // A key is a header value: no whitespace, control characters or
            // anything that is not visible ASCII.
            if !key.expose().bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!(
                    "[starter] api_key_env names {var}, whose value cannot be a key (whitespace or non-ASCII characters)"
                ));
            }
            Ok(key)
        }
        None => Err("[starter] needs api_key_file or api_key_env".to_owned()),
    }
}

/// Mode 1 (#438): the upstream B configured for the shared Hermes agent
/// (`[runtime.model]`): its base URL (OpenRouter's for `openrouter` without
/// one) and its key from the file `api_key_file` names, else from the
/// variable `api_key_env` names, if either.
///
/// # Errors
///
/// No base URL for `custom`, the key file cannot be used (see
/// `read_model_key_file`), or the key's variable is not set.
pub fn mode1_upstream(
    m: &crate::daemon::config::HermesModel,
) -> Result<(String, Option<Secret>), String> {
    let base = match (m.provider.as_str(), &m.base_url) {
        (_, Some(u)) => u.clone(),
        ("openrouter", None) => batonly_proxy::OPENROUTER_BASE_URL.to_owned(),
        _ => {
            return Err(
                "[runtime.model] needs base_url for provider custom (an OpenAI-compatible endpoint)"
                    .into(),
            );
        }
    };
    // The file wins over the variable, which is then not read (G3).
    let key = match (&m.api_key_file, &m.api_key_env) {
        (Some(file), _) => Some(read_model_key_file(file)?),
        (None, None) => None,
        (None, Some(var)) => {
            Some(Secret::new(std::env::var(var).map_err(|_| {
                format!("the model's API key variable {var} is not set")
            })?))
        }
    };
    Ok((base, key))
}

/// The line the connector logs when it starts with a model key file: which
/// source the key came from and the file's path, never the key
/// (`None` with no file: the variable's name is not logged here).
#[must_use]
pub(crate) fn model_key_source_line(m: &crate::daemon::config::HermesModel) -> Option<String> {
    m.api_key_file.as_ref().map(|f| {
        format!(
            "batonly-connector: Mode 1 model key read from the key file {}",
            f.display()
        )
    })
}

/// Whether the model key file can be used now, as the doctor asks: the key
/// is read, checked and dropped.
///
/// # Errors
///
/// The refusal's text (see `read_model_key_file`); never the key.
pub(crate) fn check_model_key_file(path: &std::path::Path) -> Result<(), String> {
    read_model_key_file(path).map(drop)
}

/// B's model key from the file `[runtime.model] api_key_file` names, under
/// the starter key file's rules ([`crate::starter_key::read_text`]: a plain
/// file, not a link, yours, no one else can read it, no second name, at most
/// 4 KiB). Not the OpenRouter key's shape check: a `custom` provider's key
/// is whatever its endpoint issues, so only "visible ASCII, one token, not
/// empty" (it becomes a header value). The error names the file and the
/// problem (with its stable code), never anything the file holds.
fn read_model_key_file(path: &std::path::Path) -> Result<Secret, String> {
    use crate::starter_key::Problem;
    let refused = |p: Problem| {
        format!(
            "[runtime.model] api_key_file {}: {p} ({})",
            path.display(),
            p.code()
        )
    };
    let text = crate::starter_key::read_text(path).map_err(refused)?;
    crate::starter_key::check_model_key(&text).map_err(refused)?;
    Ok(Secret::new(text.as_str()))
}

/// Where the Mode 1 proxy prices B's model (#284): OpenRouter's model list
/// for an `openrouter` model, so its spend can be capped; none for a
/// `custom` endpoint, whose spend is not capped (its turns are).
#[must_use]
pub fn mode1_prices(m: &crate::daemon::config::HermesModel) -> batonly_proxy::PriceSource {
    if m.provider == "openrouter" {
        batonly_proxy::PriceSource::OpenRouter
    } else {
        batonly_proxy::PriceSource::Fixed(HashMap::new())
    }
}

/// Which caps the Mode 1 proxy enforces for B's model `m` (#284), checked
/// when the connector starts: `turns` always; `spend_usd` when the model
/// has a list price (an `openrouter` model OpenRouter's model list names),
/// and also, failing closed, when that list can't be had now (calls of
/// tasks with a spend cap are then refused until it can). A model with no
/// list price (a `custom` endpoint, or one OpenRouter doesn't list) can't
/// have its spend capped: B is warned, and `spend_usd` is left out of its
/// Mode 1 tasks' caps.
pub async fn mode1_caps_at_start(
    proxy: &Proxy,
    m: &crate::daemon::config::HermesModel,
) -> crate::policy::Mode1Caps {
    // Friends' cards (C16): every call is priced at the route's ceiling,
    // and a card without a route or a spend cap never starts, so the
    // spend cap always holds; a grant with no limit or a higher one is held
    // to `ADMISSION_SPEND_USD` per card at admission.
    if m.friends {
        return crate::policy::Mode1Caps {
            spend: true,
            turns: true,
            friends: true,
        };
    }
    let spend = match proxy.model_priced(&m.model).await {
        Some(true) => true,
        Some(false) => {
            batonly_core::elog!(
                "batonly-connector: warning: Mode 1 spend caps are not enforced: no price is known for the model {:?} ({}); its turn caps and wall clock are, and its usage records count the cost its responses report",
                m.model,
                if m.provider == "openrouter" {
                    "OpenRouter's model list does not name it"
                } else {
                    "only an openrouter model is priced"
                }
            );
            false
        }
        None => {
            batonly_core::elog!(
                "batonly-connector: warning: OpenRouter's model list could not be fetched; Mode 1 calls of tasks with a spend cap are refused until it can be"
            );
            true
        }
    };
    crate::policy::Mode1Caps {
        spend,
        turns: true,
        friends: false,
    }
}

/// Batonly's models for friends' cards for an owner in `region`, in the
/// order the start check tries them ([`batonly_core::friends::models_for`]:
/// mainland China, Hong Kong, Macau and Russia get only the second;
/// unknown, both).
#[must_use]
pub fn friends_models(region: Option<&str>) -> Vec<&'static str> {
    batonly_core::friends::models_for(region)
        .iter()
        .map(|m| m.id)
        .collect()
}

/// The start check of friends' cards on the owner's key (C16,
/// [`batonly_proxy::friends`]): Batonly's models for the owner's region
/// (`models`, [`friends_models`] of [`crate::owner_region`]) checked against
/// OpenRouter's lists, then tried on the owner's key, the next only where
/// OpenRouter refuses the one before. Says in B's log which model friends'
/// cards use and any model OpenRouter refused. The model friends' cards
/// start on, which the agent's or copies' settings name; `None` when no
/// model passed, and then no friend's card starts
/// ([`batonly_proxy::ProxyError::FriendsRouteUnset`]).
pub async fn plan_friends_at_start(proxy: &Proxy, models: &[&str], tools: bool) -> Option<String> {
    match proxy.plan_friends(models, tools).await {
        Ok(plan) => {
            for m in &plan.refused {
                batonly_core::elog!(
                    "batonly-connector: OpenRouter refused the model {m} for the owner's key at the start check, so friends' cards do not use it"
                );
            }
            if let Some(r) = plan.key_failed {
                batonly_core::elog!(
                    "batonly-connector: warning: the start check of friends' cards could not use the owner's OpenRouter key ({}); friends' cards may come back not done until it works",
                    r.code()
                );
            }
            batonly_core::elog!(
                "batonly-connector: friends' cards use {}, only through OpenRouter endpoints that keep nothing: {}",
                plan.route.models[0],
                batonly_core::log::untrusted(&plan.route.endpoints.join(", "))
            );
            Some(plan.route.models[0].clone())
        }
        Err(e) => {
            batonly_core::elog!(
                "batonly-connector: warning: {} [{}]",
                batonly_core::log::untrusted(&e.to_string()),
                e.code()
            );
            None
        }
    }
}

/// Keep the friends' route current while the connector runs (C16): every
/// [`batonly_proxy::friends::REFRESH_EVERY`], OpenRouter's lists are read
/// again ([`Proxy::refresh_friends`]), so an endpoint that starts keeping
/// text leaves the route. The owner's region is read again each time
/// (`region`, [`crate::owner_region::owner_region_from_os`] in the
/// connector), for the models a new start check would try. B's log says
/// when the route changes or goes.
#[must_use = "dropping the handle detaches the task; it still runs"]
pub fn spawn_friends_refresh(
    proxy: Arc<Proxy>,
    region: fn() -> Option<String>,
    tools: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = proxy.friends_route();
        loop {
            tokio::time::sleep(batonly_proxy::friends::REFRESH_EVERY).await;
            let models = friends_models(region().as_deref());
            let got = proxy.refresh_friends(&models, tools).await;
            let now = proxy.friends_route();
            if now != last {
                match (&now, &got) {
                    (Some(r), _) => batonly_core::elog!(
                        "batonly-connector: friends' cards now use {}, only through OpenRouter endpoints that keep nothing: {}",
                        r.models.join(", "),
                        batonly_core::log::untrusted(&r.endpoints.join(", "))
                    ),
                    (None, Err(e)) => batonly_core::elog!(
                        "batonly-connector: warning: {} [{}]",
                        batonly_core::log::untrusted(&e.to_string()),
                        e.code()
                    ),
                    (None, Ok(_)) => {}
                }
            }
            last = now;
        }
    })
}

/// `<connector dir>/mode1-probe.json`: the Mode 1 proxy's readiness-probe
/// budget on B's key, kept across connector starts (#284 review M1).
#[must_use]
pub fn probe_budget_path(connector_dir: &std::path::Path) -> std::path::PathBuf {
    connector_dir.join("mode1-probe.json")
}

/// The failure streak an unreadable or corrupt probe file loads as: past
/// every doubling, so both backoffs are at their longest.
const PROBE_WORST_STREAK: u32 = 20;

/// The Mode 1 probe budget in a file of the connector's data directory
/// ([`probe_budget_path`]), so a connector that crash-loops under its
/// service manager does not send B's model a probe at every start. Times
/// are wall-clock (unix ms); one after now counts as unset (the proxy's
/// rule). A file that can't be read, or holds anything else, is no state.
#[derive(Debug)]
pub struct FileProbeStore {
    path: std::path::PathBuf,
}

impl FileProbeStore {
    /// The store at [`probe_budget_path`].
    #[must_use]
    pub fn new(connector_dir: &std::path::Path) -> Self {
        Self {
            path: probe_budget_path(connector_dir),
        }
    }
}

impl batonly_proxy::ProbeStore for FileProbeStore {
    /// The state saved, or none for a file that doesn't exist (a first
    /// start). A file that exists but can't be read or holds anything else
    /// fails toward less spend: the longest backoff, from now. Times before
    /// the epoch count as unset; times after now (a clock set back) as now.
    fn load(&self) -> batonly_proxy::ProbeState {
        use std::io::Read as _;
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(i64::MAX);
        let worst = batonly_proxy::ProbeState {
            proven_at_ms: None,
            failures: PROBE_WORST_STREAK,
            failed_at_ms: Some(now),
            last_upstream_ms: Some(now),
            shared_failures: PROBE_WORST_STREAK,
        };
        let mut text = String::new();
        let read =
            std::fs::File::open(&self.path).and_then(|f| f.take(4096).read_to_string(&mut text));
        match read {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return batonly_proxy::ProbeState::default();
            }
            Err(_) => return worst,
        }
        let Ok(Value::Object(v)) = serde_json::from_str::<Value>(&text) else {
            return worst;
        };
        let time = |k: &str| {
            v.get(k)
                .and_then(Value::as_i64)
                .filter(|t| *t >= 0)
                .map(|t| t.min(now))
        };
        let count = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX))
        };
        batonly_proxy::ProbeState {
            // A proof from the future is no proof.
            proven_at_ms: v
                .get("proven_at_ms")
                .and_then(Value::as_i64)
                .filter(|t| (0..=now).contains(t)),
            failures: count("failures"),
            failed_at_ms: time("failed_at_ms"),
            last_upstream_ms: time("last_upstream_ms"),
            shared_failures: count("shared_failures"),
        }
    }

    fn save(&self, s: &batonly_proxy::ProbeState) {
        let text = serde_json::json!({
            "proven_at_ms": s.proven_at_ms,
            "failures": s.failures,
            "failed_at_ms": s.failed_at_ms,
            "last_upstream_ms": s.last_upstream_ms,
            "shared_failures": s.shared_failures,
        })
        .to_string();
        if let Err(e) = crate::runtime::hermes::profile::write_private(&self.path, &text) {
            batonly_core::elog!(
                "batonly-connector: warning: could not save the Mode 1 probe budget ({e}); a restart may probe B's model again sooner"
            );
        }
    }
}

/// How [`bind_mode1`] meters (#284).
#[derive(Debug, Clone)]
pub struct Mode1Metering {
    /// Where B's model is priced ([`mode1_prices`]).
    pub prices: batonly_proxy::PriceSource,
    /// The connector's data directory, where the probe budget is kept
    /// ([`FileProbeStore`]).
    pub connector_dir: std::path::PathBuf,
    /// The proxy serves friends' cards on the owner's key (C16,
    /// `[runtime.model] friends`): [`batonly_proxy::Passthrough::friends`].
    /// Its route is set by [`plan_friends_at_start`].
    pub friends: bool,
}

/// Bind the Mode 1 proxy (#438) on a free loopback port: the shared Hermes
/// profile's model calls reach `upstream` through it, with `key` (B's own,
/// held here, never in the agent's home) and a profile token, new at every
/// start, as the profile's key; requests that offer tools are refused. A
/// new one at every connector start (the home is rewritten with its port
/// and token).
///
/// With `metering` (the connector's way, #284) it runs each Mode 1 task in
/// a session that counts and caps its calls on B's key, priced from
/// `metering`; with no task running only the readiness probe (its secret
/// in the endpoint's probe text) reaches B's model, at a bounded rate kept
/// in the connector's data directory across starts.
/// Without, every request goes through unmetered, as #438 shipped (the
/// runtime contract test drives the adapter without tasks).
///
/// # Errors
///
/// The proxy cannot bind.
pub async fn bind_mode1(
    model: &str,
    upstream: String,
    key: Option<Secret>,
    metering: Option<Mode1Metering>,
) -> Result<(Proxy, ProxyEndpoint), String> {
    bind_mode1_with_tools(model, upstream, key, metering, Vec::new()).await
}

/// [`bind_mode1`], with the function tools the shared agent's requests may
/// still offer, by exact name (`allowed_tools`: the lookup tool, when the
/// agent's lookups are on, C62); every other tool is refused as before.
///
/// # Errors
///
/// The proxy cannot bind.
pub async fn bind_mode1_with_tools(
    model: &str,
    upstream: String,
    key: Option<Secret>,
    metering: Option<Mode1Metering>,
    allowed_tools: Vec<String>,
) -> Result<(Proxy, ProxyEndpoint), String> {
    // A fresh profile token at every start (the home is written with it):
    // one read earlier is useless after a restart.
    let profile_token = Secret::generate();
    let probe_secret = Secret::generate_probe();
    let metered = metering.is_some();
    let friends = metering.as_ref().is_some_and(|m| m.friends);
    let (prices, probe_store) = match metering {
        Some(m) => (
            m.prices,
            Some(Arc::new(FileProbeStore::new(&m.connector_dir))
                as Arc<dyn batonly_proxy::ProbeStore>),
        ),
        None => (batonly_proxy::PriceSource::OpenRouter, None),
    };
    let proxy = Proxy::bind(batonly_proxy::ProxyConfig {
        port: 0,
        upstream_base_url: upstream,
        profile_token: Some(profile_token.clone()),
        probe_secret: metered.then(|| probe_secret.clone()),
        prices,
        refuse_profile_tools: true,
        profile_tools_allowed: allowed_tools,
        passthrough: Some(batonly_proxy::Passthrough {
            key,
            metered,
            probe_store,
            // The probe that reaches B's endpoint asks for B's model only.
            probe_model: Some(model.to_owned()),
            friends,
            ..batonly_proxy::Passthrough::default()
        }),
        ..batonly_proxy::ProxyConfig::default()
    })
    .await
    .map_err(|e| format!("the Mode 1 model proxy: {e}"))?;
    let endpoint = ProxyEndpoint {
        port: proxy.local_addr().port(),
        profile_token,
        model: model.to_owned(),
        // Metered: the proxy knows the probe by it, and sends it to B's
        // model at a bounded rate (#284). Unmetered: plain text to B's model.
        probe_secret,
    };
    batonly_core::elog!(
        "batonly-connector: Mode 1 model proxy on {}; the shared agent's model calls reach B's endpoint through it",
        proxy.base_url(),
    );
    Ok((proxy, endpoint))
}

/// The shared Hermes profile's model endpoint in Mode 2: the loopback
/// proxy, with the profile token as its key (never A's key).
#[must_use]
pub fn hermes_model_endpoint(e: &ProxyEndpoint) -> crate::runtime::hermes::profile::ModelEndpoint {
    crate::runtime::hermes::profile::ModelEndpoint {
        provider: "custom".into(),
        model: e.model.clone(),
        base_url: Some(e.base_url()),
        api_key: Some(e.profile_token.expose().into()),
    }
}

/// Where a payload type carries A's key.
fn key_slot<'a>(
    kind: &str,
    body: &'a mut serde_json::Map<String, Value>,
) -> Option<&'a mut serde_json::Map<String, Value>> {
    let cred = match kind {
        "a2a.request" => body.get_mut("task")?.get_mut("credential")?,
        "credential.provide" => body.get_mut("credential")?,
        _ => return None,
    };
    cred.as_object_mut()
}

/// A's key while the connector holds it outside a payload: wiped from
/// memory when dropped (audit M2-13).
pub type HeldKey = zeroize::Zeroizing<String>;

/// Take A's key out of an inbound payload before it is stored (it is kept
/// in memory only), leaving `api_key` empty. The key is moved out, not
/// copied, and the returned value wipes itself when dropped.
pub fn take_api_key(kind: &str, body: &mut serde_json::Map<String, Value>) -> Option<HeldKey> {
    let c = key_slot(kind, body)?;
    if c.get("api_key")?.as_str()?.is_empty() {
        return None;
    }
    match c.insert("api_key".into(), Value::from("")) {
        Some(Value::String(k)) => Some(HeldKey::new(k)),
        _ => None,
    }
}

/// Put the key back before the payload is acted on. Without it (lost in a
/// restart) the key stays empty, and the proxy treats the task as having
/// none (`credential.request`, `reason: "missing"`). The payload then holds
/// a copy until it has been read into a
/// [`Credential`](batonly_core::a2a::Credential), which wipes its own; the
/// copy in the JSON body is freed without being wiped.
pub fn restore_api_key(
    kind: &str,
    body: &mut serde_json::Map<String, Value>,
    key: Option<HeldKey>,
) {
    if let (Some(k), Some(c)) = (key, key_slot(kind, body)) {
        c.insert("api_key".into(), Value::from(k.as_str()));
    }
}

/// An event of one task's session, for the daemon to hand to the
/// orchestrator.
pub type TaskEvent = (String, ProxyEvent);

/// The connector's [`Mode2Proxy`].
pub struct ProxyMode2 {
    proxy: Arc<Proxy>,
    signer: crate::identity_handle::SignerHandle,
    settings: Mode2Settings,
    /// A's keys and which tasks take one, under one lock, so a renewal
    /// and a session's end can't interleave (#195).
    keys: Mutex<KeyState>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    /// Mode 3 attempts' own profiles on the proxy, by task: a Mode 3 task's
    /// session runs on its attempt's profile, not the shared one, so it
    /// neither waits for the shared profile's handover nor makes the next
    /// shared task `Busy` (the proxy allows one session per profile). Lock
    /// order: this before `sessions`.
    attempts: Mutex<HashMap<String, batonly_proxy::ProfileId>>,
    events: mpsc::UnboundedSender<TaskEvent>,
    /// The handover wait ended with profile-token requests still arriving,
    /// and that was logged; cleared when a session starts, so it is logged
    /// once per held session (M2-06).
    handover_warned: Mutex<std::collections::HashSet<batonly_proxy::ProfileId>>,
    /// The profile of each session that is not on the default profile (a
    /// per-requester copy's, 12c PR 6a2): a task not listed runs on the
    /// default profile. Lock order: after `sessions`.
    session_profiles: Mutex<HashMap<String, batonly_proxy::ProfileId>>,
    /// Where a task's session runs when copies are served
    /// ([`Self::set_copy_profiles`]); unset: every task is on the default
    /// profile, as before copies.
    copy_profiles: std::sync::OnceLock<CopyProfiles>,
    /// Tasks whose session is a starter session, and the typed record of
    /// the last failed model call of each that ended
    /// ([`Mode2Proxy::session_evidence`]): kept from the session's
    /// end to the task's settlement, never the response text.
    starter: Mutex<StarterSessions>,
}

/// Where the model session of a task runs on the proxy (12c PR 6a2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyProfile {
    /// The task is not a copy's: the shared (default) profile, as before
    /// per-requester copies.
    Shared,
    /// The task runs in a per-requester copy: that copy's profile.
    Copy(batonly_proxy::ProfileId),
    /// The task is a copy's but its profile can't be found, or its mode
    /// does not match its copy's payer: no session starts (never the shared
    /// profile).
    Refused(String),
}

/// Finds the profile of a task of a per-requester agent
/// ([`ProxyMode2::set_copy_profiles`]).
pub type CopyProfiles = Arc<dyn Fn(&TaskRecord) -> CopyProfile + Send + Sync>;

/// What [`ProxyMode2`] keeps of starter sessions.
#[derive(Default)]
struct StarterSessions {
    /// Tasks whose session was started by [`Mode2Proxy::start_starter`].
    tasks: std::collections::HashSet<String>,
    /// What a starter session that ended recorded: its last failed call and
    /// whether B's key was refused.
    evidence: HashMap<String, crate::orchestrator::SessionEvidence>,
    /// The last failed call of any other session that ended (#783), for
    /// the task's detail.
    other_failures: HashMap<String, batonly_proxy::upstream::UpstreamFailure>,
}

/// The most failures kept: a task whose settlement never asked for its own
/// is not a leak.
const MAX_KEPT_FAILURES: usize = 64;

impl std::fmt::Debug for ProxyMode2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyMode2")
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

/// [`ProxyMode2`]'s keys.
#[derive(Default)]
struct KeyState {
    /// Each task's key now.
    keys: HashMap<String, Credential>,
    /// The key each task's latest renewal replaced, so a renewal the store
    /// could not record is undone ([`Mode2Proxy::revert_renewal`]).
    previous: HashMap<String, Credential>,
    /// Tasks whose session is in [`Session::complete`]'s grace: still in
    /// `sessions`, so a cancel meanwhile ends that session (and gets its
    /// final record).
    completing: std::collections::HashSet<String>,
    /// Tasks whose session was stopped or completed because the task is
    /// ending: it takes no key any more (a renewal is refused, and leaves
    /// no key behind). A task is never taken out ([`Mode2Proxy::stop_session`]
    /// ends a session without closing its task), and task IDs are never
    /// reused, so this only grows, by one short ID per Mode 2 task this
    /// process ended.
    closed: std::collections::HashSet<String>,
}

impl KeyState {
    /// The task is ending: its key goes, and it takes none any more.
    fn close(&mut self, task_id: &str) {
        self.keys.remove(task_id);
        self.previous.remove(task_id);
        self.closed.insert(task_id.to_owned());
    }
}

/// A session being stopped. Dropping it (when the stop is done, or when
/// the stopping future is dropped mid-wait) takes it out of `sessions` if
/// it is still that task's session, so a stop cut short never leaves the
/// proxy's one session slot held.
struct Stopping<'a> {
    sessions: &'a Mutex<HashMap<String, Arc<Session>>>,
    task_id: String,
    session: Arc<Session>,
}

impl Drop for Stopping<'_> {
    fn drop(&mut self) {
        let mut sessions = lock(self.sessions);
        if sessions
            .get(&self.task_id)
            .is_some_and(|x| Arc::ptr_eq(x, &self.session))
        {
            sessions.remove(&self.task_id);
        }
    }
}

/// A task in [`KeyState::completing`]; dropping it takes the task out.
struct Completing<'a> {
    keys: &'a Mutex<KeyState>,
    task_id: String,
}

impl<'a> Completing<'a> {
    /// Close the task to keys and mark it completing, in one step: a
    /// renewal is either in before (and its key dropped here) or refused.
    fn claim(keys: &'a Mutex<KeyState>, task_id: &str) -> Self {
        let mut k = lock(keys);
        k.close(task_id);
        k.completing.insert(task_id.to_owned());
        drop(k);
        Self {
            keys,
            task_id: task_id.to_owned(),
        }
    }
}

impl Drop for Completing<'_> {
    fn drop(&mut self) {
        lock(self.keys).completing.remove(&self.task_id);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The task reason for a proxy reason (same codes).
#[must_use]
pub fn task_reason(r: Reason) -> TaskReason {
    serde_json::from_value(Value::from(r.code())).unwrap_or(TaskReason::RuntimeError)
}

/// Who pays for a task's model calls: B in Mode 1, A otherwise.
fn payer_of(t: &TaskRecord) -> Payer {
    if t.mode == batonly_core::types::Mode::BHosts {
        Payer::Provider
    } else {
        Payer::Requester
    }
}

fn proxy_reason(r: TaskReason) -> Option<Reason> {
    Reason::from_code(r.as_str())
}

/// One line in B's log when a task's model session ends having had a
/// call that upstream did not answer with a result: the status and a class
/// ([`batonly_proxy::upstream::UpstreamFailure`]), never the body or a
/// header. The usage record counts such a call as a request with no tokens
/// and no cost, which alone does not say why the turn failed.
fn log_upstream_failure(
    task_id: &str,
    session: &Session,
) -> Option<batonly_proxy::upstream::UpstreamFailure> {
    // Once per session, whichever of its ends gets here first.
    let f = session.take_upstream_failure()?;
    batonly_core::elog!(
        "batonly-connector: task {}: {} model call(s) got no result from the model provider; the last: {f}",
        batonly_core::log::untrusted(task_id),
        f.count
    );
    Some(f)
}

fn trim(u: &str) -> &str {
    u.trim_end_matches('/')
}

impl ProxyMode2 {
    /// Wrap a bound proxy. Usage records are signed with `signer` (B's
    /// device key); session events go to `events`.
    #[must_use]
    pub fn new(
        proxy: impl Into<Arc<Proxy>>,
        signer: impl Into<crate::identity_handle::SignerHandle>,
        settings: Mode2Settings,
        events: mpsc::UnboundedSender<TaskEvent>,
    ) -> Self {
        Self {
            proxy: proxy.into(),
            signer: signer.into(),
            settings,
            keys: Mutex::new(KeyState::default()),
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(HashMap::new()),
            events,
            handover_warned: Mutex::new(std::collections::HashSet::new()),
            session_profiles: Mutex::new(HashMap::new()),
            copy_profiles: std::sync::OnceLock::new(),
            starter: Mutex::new(StarterSessions::default()),
        }
    }

    /// The device ID this wrapper signs usage records as now (tests: that
    /// it follows the shared identity handle).
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    #[must_use]
    pub fn signer_device_id(&self) -> batonly_core::types::DeviceId {
        self.signer.device_id()
    }

    /// The proxy's OpenAI base URL, for the shared profile's model config.
    #[must_use]
    pub fn base_url(&self) -> String {
        self.proxy.base_url()
    }

    /// Whether the shared agent's model ([`Mode2Settings::model`]) has a
    /// zero-retention endpoint (#524). Run before a grant with mode 2 is
    /// issued: the caller refuses it when the model has none, and when the
    /// check could not be made refuses a new grant (fail closed) but lets a
    /// revision or rotation re-issue of a grant that already has mode 2
    /// through with a warning.
    ///
    /// # Errors
    ///
    /// [`ZeroRetentionError`], with its code and params.
    pub async fn check_model(&self) -> Result<(), ZeroRetentionError> {
        match self.settings.model.as_deref().filter(|m| !m.is_empty()) {
            Some(m) => {
                self.proxy
                    .check_zero_retention(m, self.settings.tools_needed)
                    .await
            }
            None => Ok(()),
        }
    }

    /// The proxy, for a Mode 3 attempt's own profile
    /// (`AttemptProxy::register`).
    #[must_use]
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// The model the shared agent, and so a Mode 3 attempt, asks for.
    #[must_use]
    pub fn model(&self) -> Option<&str> {
        self.settings.model.as_deref().filter(|m| !m.is_empty())
    }

    /// Run `task_id`'s session on `profile` (a Mode 3 attempt's own profile
    /// on the proxy) when [`Mode2Proxy::start`] is called for it. Set
    /// before the task's turn is submitted; cleared with
    /// [`Self::detach_attempt`] once the attempt's token has ended.
    pub fn attach_attempt(&self, task_id: &str, profile: batonly_proxy::ProfileId) {
        lock(&self.attempts).insert(task_id.to_owned(), profile);
    }

    /// Undo [`Self::attach_attempt`].
    pub fn detach_attempt(&self, task_id: &str) {
        lock(&self.attempts).remove(task_id);
    }

    /// Whether a session runs on `profile`: a Mode 3 attempt's session is
    /// on its own profile and does not count. Per profile, so one copy's
    /// session never holds another copy's start; the default profile's rule
    /// is what it always was (any session not on another profile).
    fn shared_busy_for(&self, profile: &batonly_proxy::ProfileId) -> bool {
        let attempts = lock(&self.attempts);
        let sessions = lock(&self.sessions);
        let on = lock(&self.session_profiles);
        let default = batonly_proxy::ProfileId::default_profile();
        sessions
            .keys()
            .any(|task| !attempts.contains_key(task) && on.get(task).unwrap_or(&default) == profile)
    }

    /// [`Self::shared_busy_for`] the default profile (tests).
    #[cfg(test)]
    fn shared_busy(&self) -> bool {
        self.shared_busy_for(&batonly_proxy::ProfileId::default_profile())
    }

    /// Set where copies' tasks run ([`CopyProfile`]): once, by the daemon,
    /// before anything is served.
    pub fn set_copy_profiles(&self, f: CopyProfiles) {
        let _ = self.copy_profiles.set(f);
    }

    /// The proxy profile a task's session runs on: its copy's for a task of
    /// a per-requester agent, the default profile for every other task
    /// (and for every task while no resolver is set).
    ///
    /// # Errors
    ///
    /// Why a copy's task has no profile (no session starts for it).
    fn profile_for(&self, t: &TaskRecord) -> Result<batonly_proxy::ProfileId, String> {
        match self.copy_profiles.get().map(|f| f(t)) {
            None | Some(CopyProfile::Shared) => Ok(batonly_proxy::ProfileId::default_profile()),
            Some(CopyProfile::Copy(p)) => Ok(p),
            Some(CopyProfile::Refused(why)) => Err(why),
        }
    }

    /// Start `params`' session on `profile`. A copy's profile is **not**
    /// enabled here (B1A-05, decided in 12c PR 6a2 B1b): the router turns it
    /// on at `turn_started` and off at `turn_ended`, and nobody else, so a
    /// `turn_started` that failed or never ran leaves the profile disabled
    /// and the copy's token refused (fail closed), whatever a session start
    /// does. A Mode 3 attempt's profile has its own enable
    /// (`attach_attempt`).
    fn start_on(
        &self,
        profile: &batonly_proxy::ProfileId,
        params: SessionParams,
    ) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), batonly_proxy::ProxyError> {
        self.proxy.start_session_for(profile, params)
    }

    /// Record a started session and the profile it runs on.
    fn add_session(&self, task_id: &str, profile: &batonly_proxy::ProfileId, s: Session) {
        let mut sessions = lock(&self.sessions);
        let mut on = lock(&self.session_profiles);
        on.retain(|k, _| sessions.contains_key(k));
        if *profile != batonly_proxy::ProfileId::default_profile() {
            on.insert(task_id.to_owned(), profile.clone());
        }
        sessions.insert(task_id.to_owned(), Arc::new(s));
    }

    /// Whether a session runs for this task (tests and diagnostics).
    #[must_use]
    pub fn session_running(&self, task_id: &str) -> bool {
        lock(&self.sessions).contains_key(task_id)
    }

    /// Stop the task's session and return its final record. The session
    /// stays registered until it has stopped: `stop` waits (bounded) for an
    /// aborted call's true cost, fetched with the key that call used, so
    /// `replaced_key_in_use` must still see it (#195).
    async fn end_session(&self, task_id: &str) -> Option<Value> {
        let session = lock(&self.sessions).get(task_id).cloned()?;
        let stopping = Stopping {
            sessions: &self.sessions,
            task_id: task_id.to_owned(),
            session,
        };
        let rec = stopping.session.stop(None).await;
        self.keep_evidence(
            task_id,
            log_upstream_failure(task_id, &stopping.session),
            stopping.session.starter_key_status(),
        );
        drop(stopping);
        Some(rec.document)
    }

    /// Keep what an ended session recorded for the task's settlement: a
    /// starter session's typed failure and key verdict, and any other
    /// session's typed failure (never its key verdict: that key is A's).
    fn keep_evidence(
        &self,
        task_id: &str,
        failure: Option<batonly_proxy::upstream::UpstreamFailure>,
        key_status: Option<u16>,
    ) {
        let mut st = lock(&self.starter);
        // The session is over: it is no longer a live starter session.
        if !st.tasks.remove(task_id) {
            if let Some(failure) = failure {
                // Kept apart, so a run of other sessions' failures never
                // pushes a starter task's evidence out.
                if st.other_failures.len() >= MAX_KEPT_FAILURES {
                    st.other_failures.clear();
                }
                st.other_failures.insert(task_id.to_owned(), failure);
            }
            return;
        }
        if failure.is_none() && key_status.is_none() {
            return;
        }
        if st.evidence.len() >= MAX_KEPT_FAILURES {
            st.evidence.clear();
        }
        st.evidence.insert(
            task_id.to_owned(),
            crate::orchestrator::SessionEvidence {
                failure,
                key_failed: key_status.is_some(),
            },
        );
    }

    /// The one gate every session start goes through (M2-06, H2): another
    /// session runs on `profile`, or, with `quiet`, the proxy has not been
    /// quiet long enough since the last one on it, so a stray turn is
    /// refused instead of charged to the next task. `start_mode1`, a Mode 2
    /// start and `start_starter` all call it, so none can skip it (G-a).
    /// Per profile: only a copy's own sessions hold that copy.
    fn gate(&self, profile: &batonly_proxy::ProfileId, quiet: bool) -> bool {
        self.shared_busy_for(profile) || (quiet && self.handover_waits_for(profile))
    }

    /// The session parameters of a starter session: the **only** place
    /// `starter: true` is set (a source scan in the tests fails if a second
    /// appears). B's starter key is the proxy's own; the credential here is
    /// a placeholder the proxy replaces, and the payer is B.
    fn starter_params(&self, t: &TaskRecord, started_at: Timestamp) -> SessionParams {
        SessionParams {
            task: Self::task_ref(t),
            credential: batonly_proxy::Credential {
                api_key: Secret::new(""),
                expires_at: None,
            },
            payer: Payer::Provider,
            caps: t.caps.clone(),
            started_at: Some(t.started_at.unwrap_or(started_at)),
            signer: self.signer.current().signing_key().clone(),
            prior: t
                .consumption
                .record
                .as_ref()
                .map(UsageTotals::from_record)
                .unwrap_or_default(),
            prior_seq: t.consumption.seq(),
            upstream_base_url: None,
            model: self.settings.model.clone(),
            end_on_byok: false,
            starter: true,
        }
    }

    fn task_ref(t: &TaskRecord) -> TaskRef {
        TaskRef {
            requester: t.requester.clone(),
            grant_id: t.grant_id.clone(),
            task_id: t.task_id.clone(),
            context_id: t.context_id.clone(),
            attempt: u64::from(t.attempt),
        }
    }

    /// [`Mode2Proxy::complete_with_record`].
    async fn finish_with_record(&self, task_id: &str) -> Option<Value> {
        // Closed to keys first, in one step with dropping its key (#195).
        // Dropped at the end, or when the caller (the task's driver) is
        // aborted mid-grace by a cancel or revocation, so the task never
        // stays in `completing`. The session itself is left to that
        // cancel's `stop_with_record`, which ends it and takes its record.
        let _completing = Completing::claim(&self.keys, task_id);
        // The session stays registered through the grace, so a cancel or
        // revocation meanwhile stops it (and both get its final record).
        let s = lock(&self.sessions).get(task_id).cloned()?;
        let rec = s.complete().await;
        self.keep_evidence(
            task_id,
            log_upstream_failure(task_id, &s),
            s.starter_key_status(),
        );
        {
            let mut sessions = lock(&self.sessions);
            if sessions.get(task_id).is_some_and(|x| Arc::ptr_eq(x, &s)) {
                sessions.remove(task_id);
            }
        }
        Some(rec.document)
    }

    /// Whether the next session still waits for the O22 handover: the
    /// proxy has not been quiet for [`Mode2Settings::handover_quiet`], and
    /// has been free for less than [`Mode2Settings::handover_max_wait`]
    /// (M2-06: requests with the profile token cannot postpone it longer).
    /// A session running is a wait too.
    fn handover_waits_for(&self, profile: &batonly_proxy::ProfileId) -> bool {
        let default = *profile == batonly_proxy::ProfileId::default_profile();
        let (Some(idle), Some(free)) = (
            self.proxy.profile_idle_for(profile),
            self.proxy.profile_free_for(profile),
        ) else {
            // No answer: a session runs (the default profile's rule), or
            // the profile is not on the proxy, and the start is refused
            // there (`UnknownProfile`) rather than waiting forever.
            return default || self.shared_busy_for(profile);
        };
        if idle >= self.settings.handover_quiet {
            return false;
        }
        if free < self.settings.handover_max_wait {
            return true;
        }
        // The wait is over although requests with the profile token still
        // arrive: say so (once per held session), since such a request is
        // now charged to the next task.
        if !lock(&self.handover_warned).insert(profile.clone()) {
            return false;
        }
        batonly_core::elog!(
            "batonly-connector: warning: the model proxy still gets requests with the {} profile's token while no task runs (the last {} s ago); the next task's session starts anyway after {} s free, and such requests are charged to it",
            if default { "shared" } else { profile.as_str() },
            idle.as_secs(),
            self.settings.handover_max_wait.as_secs()
        );
        false
    }

    /// [`Self::handover_waits_for`] the default profile (tests).
    #[cfg(test)]
    fn handover_waits(&self) -> bool {
        self.handover_waits_for(&batonly_proxy::ProfileId::default_profile())
    }

    /// Start a Mode 1 task's session (#284): on B's key, which the Mode 1
    /// proxy holds, with the task's caps and its totals so far. One session
    /// at a time, as in Mode 2 (O22): the shared agent's calls carry no
    /// task. With `quiet`, also not before the proxy has been free for
    /// [`Mode2Settings::handover_quiet`], so a turn that outlived its task
    /// is refused rather than charged to this one; a task found running
    /// after a restart ([`Mode2Proxy::resume`]) skips that wait.
    fn start_mode1(&self, t: &TaskRecord, started_at: Timestamp, quiet: bool) -> ProxyStart {
        // A starter task's session is a different kind (B's starter key,
        // the starter caps) and starts only through `start_starter`: this
        // path would run it on the wrong payer (12Q-P-02).
        if t.starter.is_some() {
            return ProxyStart::Refused(
                "a starter task starts only through start_starter".to_owned(),
            );
        }
        let profile = match self.profile_for(t) {
            Ok(p) => p,
            Err(why) => return ProxyStart::Refused(why),
        };
        if self.gate(&profile, quiet) {
            return ProxyStart::Busy;
        }
        let params = SessionParams {
            task: Self::task_ref(t),
            // Not used: a Mode 1 session runs on the proxy's key.
            credential: batonly_proxy::Credential {
                api_key: Secret::new(""),
                expires_at: None,
            },
            payer: Payer::Provider,
            caps: t.caps.clone(),
            started_at: Some(t.started_at.unwrap_or(started_at)),
            signer: self.signer.current().signing_key().clone(),
            prior: t
                .consumption
                .record
                .as_ref()
                .map(UsageTotals::from_record)
                .unwrap_or_default(),
            prior_seq: t.consumption.seq(),
            upstream_base_url: None,
            model: self.settings.model.clone(),
            end_on_byok: false,
            starter: false,
        };
        match self.start_on(&profile, params) {
            Ok((s, rx)) => {
                Self::forward(t.task_id.clone(), rx, self.events.clone());
                self.add_session(&t.task_id, &profile, s);
                lock(&self.handover_warned).remove(&profile);
                ProxyStart::Created
            }
            Err(batonly_proxy::ProxyError::Busy) => ProxyStart::Busy,
            Err(e) => ProxyStart::Refused(e.to_string()),
        }
    }

    fn forward(
        task_id: String,
        mut rx: mpsc::UnboundedReceiver<SessionEvent>,
        tx: mpsc::UnboundedSender<TaskEvent>,
    ) {
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let e = match ev {
                    SessionEvent::CapHit(r) => ProxyEvent::CapHit(task_reason(r)),
                    SessionEvent::Ended(c) => {
                        let (a_detail, log) = match c {
                            EndCause::AgentDisconnected => {
                                let d = "B's agent dropped a model call before its cost was known";
                                (Some(d.to_owned()), d.to_owned())
                            }
                            EndCause::ByokCostMissing => {
                                let d =
                                    "the model key's responses do not report the provider's charge";
                                (Some(d.to_owned()), d.to_owned())
                            }
                            // #524: why is B's to know, not A's: A gets the
                            // generic runtime-error wording.
                            EndCause::ByokSeen => (
                                None,
                                format!(
                                    "a model call went through the requester's own provider key (BYOK), so B's agent's text reached that provider account; B ends such tasks [{}]",
                                    batonly_proxy::privacy::BYOK_SEEN
                                ),
                            ),
                            EndCause::ByokUnknown => (
                                None,
                                format!(
                                    "whether a model call went through the requester's own provider key (BYOK) could not be checked; B ends such tasks when it can't tell [{}]",
                                    batonly_proxy::privacy::BYOK_UNKNOWN
                                ),
                            ),
                        };
                        ProxyEvent::Ended {
                            detail: a_detail,
                            log,
                            resubmittable: c == EndCause::AgentDisconnected,
                        }
                    }
                    SessionEvent::Usage(rec) => ProxyEvent::Usage(rec.document),
                    SessionEvent::Privacy(p) => ProxyEvent::Privacy {
                        code: p.code().to_owned(),
                        params: p.params(),
                    },
                    // Only a starter session raises it: B's starter key was
                    // refused upstream. Typed: the reason and the status,
                    // never the response text (G-c).
                    SessionEvent::StarterKeyFailed(r, status) => ProxyEvent::StarterKeyFailed {
                        reason: task_reason(r),
                        status,
                    },
                    // Only a friends' session raises these (C16 part 4):
                    // typed, the cause and the status, never the response.
                    SessionEvent::FriendsKeyFailed(cause, status) => {
                        ProxyEvent::FriendsKeyFailed { cause, status }
                    }
                    SessionEvent::FriendsServed => ProxyEvent::FriendsServed,
                };
                if tx.send((task_id.clone(), e)).is_err() {
                    return;
                }
            }
        });
    }
}

#[async_trait]
impl Mode2Proxy for ProxyMode2 {
    async fn register(&self, task_id: &str, credential: &Credential, _: &Caps) -> Option<String> {
        // An empty key was lost in a restart: A is asked again.
        let mut k = lock(&self.keys);
        if !credential.api_key.is_empty() && !k.closed.contains(task_id) {
            k.keys.insert(task_id.to_owned(), credential.clone());
        }
        None
    }

    async fn stop(&self, task_id: &str) {
        let _ = self.stop_with_record(task_id).await;
    }

    fn accepts(&self, c: &Credential) -> bool {
        c.format == Mode2Format::OpenAiChatCompletions
            && self
                .settings
                .allowed_base_urls
                .iter()
                .any(|(p, u)| *p == c.provider && trim(u) == trim(&c.base_url))
    }

    async fn start(&self, t: &TaskRecord, started_at: Timestamp) -> ProxyStart {
        if lock(&self.sessions).contains_key(&t.task_id) {
            return ProxyStart::AlreadyRunning;
        }
        if t.mode == batonly_core::types::Mode::BHosts {
            return self.start_mode1(t, started_at, true);
        }
        // Held until the session is in `sessions` (keys before sessions, as
        // in `renew`): a renewal meanwhile either comes first, and the
        // session starts on its key, or finds the session and renews it
        // (#195). Nothing here awaits.
        // The copy's profile is resolved (store reads) before the keys lock.
        let copy_profile = if t.mode == batonly_core::types::Mode::AHostsExecution {
            None
        } else {
            Some(self.profile_for(t))
        };
        let k = lock(&self.keys);
        let Some(c) = k.keys.get(&t.task_id).cloned() else {
            return ProxyStart::NoCredential;
        };
        // Admission and `renew` check this before a key is kept; checked
        // again where the key's base URL is about to be called.
        if !self.accepts(&c) {
            return ProxyStart::Refused(
                "the task's key is not for a provider this proxy serves".to_owned(),
            );
        }
        // A Mode 3 attempt's session is on the attempt's own profile, which
        // nothing used before: no wait for the shared profile's handover,
        // and the shared profile's sessions are no obstacle.
        let attempt_profile = if t.mode == batonly_core::types::Mode::AHostsExecution {
            let Some(p) = lock(&self.attempts).get(&t.task_id).cloned() else {
                return ProxyStart::Refused("the Mode 3 task has no attempt profile".to_owned());
            };
            Some(p)
        } else {
            None
        };
        // The profile the session runs on: the attempt's, a copy's, or the
        // shared one; held only by that profile's own sessions.
        let profile = match &attempt_profile {
            Some(p) => p.clone(),
            None => match copy_profile
                .unwrap_or_else(|| Ok(batonly_proxy::ProfileId::default_profile()))
            {
                Ok(p) => p,
                Err(why) => return ProxyStart::Refused(why),
            },
        };
        if attempt_profile.is_none() && self.gate(&profile, true) {
            return ProxyStart::Busy;
        }
        let prior = t
            .consumption
            .record
            .as_ref()
            .map(UsageTotals::from_record)
            .unwrap_or_default();
        let params = SessionParams {
            task: Self::task_ref(t),
            credential: batonly_proxy::Credential {
                api_key: Secret::new(c.api_key.clone()),
                expires_at: Some(c.expires_at),
            },
            payer: Payer::Requester,
            caps: t.caps.clone(),
            started_at: Some(t.started_at.unwrap_or(started_at)),
            signer: self.signer.current().signing_key().clone(),
            prior,
            prior_seq: t.consumption.seq(),
            upstream_base_url: Some(c.base_url.clone()),
            model: self.settings.model.clone(),
            end_on_byok: self.settings.byok_ends_tasks,
            starter: false,
        };
        // A profile other than the shared one starts disabled: its token is
        // served only from here, with the session (instances.md § 5.3).
        let started = if attempt_profile.is_some() {
            self.proxy
                .set_profile_enabled(&profile, true)
                .and_then(|()| self.proxy.start_session_for(&profile, params))
        } else {
            self.start_on(&profile, params)
        };
        match started {
            Ok((s, rx)) => {
                Self::forward(t.task_id.clone(), rx, self.events.clone());
                if attempt_profile.is_none() {
                    self.add_session(&t.task_id, &profile, s);
                    lock(&self.handover_warned).remove(&profile);
                } else {
                    lock(&self.sessions).insert(t.task_id.clone(), Arc::new(s));
                }
                drop(k);
                ProxyStart::Created
            }
            Err(batonly_proxy::ProxyError::Busy) => ProxyStart::Busy,
            Err(e) => ProxyStart::Refused(e.to_string()),
        }
    }

    /// A starter task's session (starter-tasks.md § 4.4): B's starter key,
    /// B paying, the starter caps, on the task's profile (its copy's, else the shared one), through the same
    /// gate as every other start. Refused for a record with no `starter`
    /// block, for any mode but Mode 1, and without a bound starter key.
    async fn start_starter(&self, t: &TaskRecord, started_at: Timestamp) -> ProxyStart {
        if t.starter.is_none() || t.mode != batonly_core::types::Mode::BHosts {
            return ProxyStart::Refused("not a starter task".to_owned());
        }
        if !self.settings.starter {
            return ProxyStart::Refused("no starter key is bound".to_owned());
        }
        if lock(&self.sessions).contains_key(&t.task_id) {
            return ProxyStart::AlreadyRunning;
        }
        let profile = match self.profile_for(t) {
            Ok(p) => p,
            Err(why) => return ProxyStart::Refused(why),
        };
        if self.gate(&profile, true) {
            return ProxyStart::Busy;
        }
        match self.start_on(&profile, self.starter_params(t, started_at)) {
            Ok((s, rx)) => {
                Self::forward(t.task_id.clone(), rx, self.events.clone());
                lock(&self.starter).tasks.insert(t.task_id.clone());
                self.add_session(&t.task_id, &profile, s);
                lock(&self.handover_warned).remove(&profile);
                ProxyStart::Created
            }
            Err(batonly_proxy::ProxyError::Busy) => ProxyStart::Busy,
            Err(e) => ProxyStart::Refused(e.to_string()),
        }
    }

    fn session_evidence(&self, task_id: &str) -> crate::orchestrator::SessionEvidence {
        lock(&self.starter)
            .evidence
            .get(task_id)
            .copied()
            .unwrap_or_default()
    }

    fn session_failure(&self, task_id: &str) -> Option<batonly_proxy::upstream::UpstreamFailure> {
        lock(&self.starter).other_failures.get(task_id).copied()
    }

    fn owner_key_failed(&self) -> Option<(batonly_proxy::friends_key::FriendsKeyCause, u16)> {
        self.proxy.friends_key_failed()
    }

    async fn resume(&self, t: &TaskRecord, started_at: Timestamp) -> ProxyStart {
        if lock(&self.sessions).contains_key(&t.task_id) {
            return ProxyStart::AlreadyRunning;
        }
        if t.mode != batonly_core::types::Mode::BHosts {
            return ProxyStart::Refused("only a Mode 1 task's session is resumed".to_owned());
        }
        self.start_mode1(t, started_at, false)
    }

    async fn renew(&self, task_id: &str, c: &Credential) -> bool {
        if !self.accepts(c) || c.api_key.is_empty() {
            return false;
        }
        // Held through the session's renewal: a stop or completion that
        // starts meanwhile closes the task after it, and drops this key.
        let mut k = lock(&self.keys);
        if k.closed.contains(task_id) {
            return false;
        }
        if let Some(old) = k.keys.insert(task_id.to_owned(), c.clone())
            && old.credential_id != c.credential_id
        {
            k.previous.insert(task_id.to_owned(), old);
        }
        let s = lock(&self.sessions).get(task_id).cloned();
        if let Some(s) = s {
            s.renew_credential(batonly_proxy::Credential {
                api_key: Secret::new(c.api_key.clone()),
                expires_at: Some(c.expires_at),
            });
        }
        true
    }

    fn revert_renewal(&self, task_id: &str, credential_id: &str) {
        let mut k = lock(&self.keys);
        if k.keys
            .get(task_id)
            .is_none_or(|c| c.credential_id.as_str() != credential_id)
        {
            return;
        }
        let Some(old) = k.previous.remove(task_id) else {
            return;
        };
        let s = lock(&self.sessions).get(task_id).cloned();
        if let Some(s) = s {
            s.renew_credential(batonly_proxy::Credential {
                api_key: Secret::new(old.api_key.clone()),
                expires_at: Some(old.expires_at),
            });
        }
        k.keys.insert(task_id.to_owned(), old);
    }

    fn session_alive(&self, task_id: &str) -> bool {
        lock(&self.sessions).contains_key(task_id)
    }

    fn has_credential(&self, task_id: &str) -> bool {
        lock(&self.keys).keys.contains_key(task_id)
    }

    /// In [`Session::complete`]'s grace.
    fn completing(&self, task_id: &str) -> bool {
        lock(&self.keys).completing.contains(task_id)
    }

    fn replaced_key_in_use(&self, task_id: &str) -> bool {
        lock(&self.sessions)
            .get(task_id)
            .is_some_and(|s| s.earlier_key_in_use())
    }

    async fn stop_with_record(&self, task_id: &str) -> Option<Value> {
        lock(&self.keys).close(task_id);
        self.end_session(task_id).await
    }

    async fn stop_session(&self, task_id: &str) {
        let _ = self.end_session(task_id).await;
    }

    async fn complete_with_record(&self, task_id: &str) -> Option<Value> {
        self.finish_with_record(task_id).await
    }

    fn final_record(&self, t: &TaskRecord) -> Option<Value> {
        let totals = t
            .consumption
            .record
            .as_ref()
            .map(UsageTotals::from_record)
            .unwrap_or_default();
        let cap_hit = t
            .meta
            .get("reason")
            .cloned()
            .and_then(|r| serde_json::from_value::<TaskReason>(r).ok())
            .and_then(proxy_reason);
        let now = Timestamp::now();
        let signer = self.signer.current();
        let rec = sign_record(&RecordParts {
            task: &Self::task_ref(t),
            payer: payer_of(t),
            signer: signer.signing_key(),
            caps: &t.caps,
            started_at: t.started_at.unwrap_or(t.created_at),
            as_of: t.terminal_at.unwrap_or(now),
            seq: t.consumption.seq() + 1,
            is_final: true,
            cap_hit,
            totals: &totals,
        });
        Some(rec.document)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use batonly_client::credentials::mock::{MODEL, MockOpenRouter};
    use batonly_core::types::DeviceId;
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt as _;

    const TOKEN: &str = "btyp_test-profile-token-0123456789abcdef";

    /// One model call of B's agent with the profile token; its status.
    async fn call(url: String) -> u16 {
        let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let body = serde_json::json!({"model": MODEL, "max_tokens": 100,
            "messages": [{"role": "user", "content": "title?"}]});
        let req = hyper::Request::post(url)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        let status = resp.status().as_u16();
        let _ = resp.into_body().collect().await;
        status
    }

    /// #279: the wrapper signs with the shared identity handle's key at the
    /// moment it signs, so a replaced identity is seen at once (not a copy
    /// taken at start).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_signer_is_the_shared_handle_not_a_copy() {
        use batonly_core::crypto::DeviceIdentity;
        let h = crate::identity_handle::IdentityHandle::new(
            DeviceIdentity::generate(Timestamp::now()).unwrap(),
        );
        let proxy = Proxy::bind(batonly_proxy::ProxyConfig::default())
            .await
            .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let m = ProxyMode2::new(proxy, h.signer().clone(), Mode2Settings::default(), tx);
        assert_eq!(m.signer.device_id(), h.device_id());
        let next = DeviceIdentity::generate(Timestamp::now()).unwrap();
        let next_id = next.device.device_id();
        h.replace(next);
        assert_eq!(m.signer.device_id(), next_id);
        assert_eq!(
            m.signer.current().signing_key().verifying_key(),
            h.device().signing_key().verifying_key()
        );
    }

    /// #169: the task's driver, waiting in `complete_with_record`'s grace,
    /// is aborted by a cancel. The task leaves `completing`, and the
    /// session stays for that cancel's `stop_with_record`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_aborted_completion_leaves_no_task_completing() {
        let mock = MockOpenRouter::start().await;
        let hash = mock.state.insert("batonly-test");
        let key = mock.state.keys.lock().unwrap()[&hash].key.clone();
        mock.state.hold_completions();
        let proxy = Proxy::bind(batonly_proxy::ProxyConfig {
            upstream_base_url: mock.base_url.clone(),
            profile_token: Some(Secret::new(TOKEN)),
            reconcile_delays: vec![Duration::from_millis(20)],
            reconcile_wait: Duration::from_millis(200),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        let url = format!("{}/chat/completions", proxy.base_url());
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (tx, _rx) = mpsc::unbounded_channel();
        let m = Arc::new(ProxyMode2::new(
            proxy,
            signer.clone(),
            Mode2Settings::default(),
            tx,
        ));
        let (s, _events) = m
            .proxy
            .start_session(SessionParams {
                task: TaskRef {
                    requester: DeviceId::from_verifying_key(
                        &SigningKey::from_bytes(&[9u8; 32]).verifying_key(),
                    ),
                    grant_id: "019a7a3e-4000-7000-8000-000000000001".parse().unwrap(),
                    task_id: "tsk_test".into(),
                    context_id: "019a7a3e-5c00-7000-8000-0000000000c1".into(),
                    attempt: 1,
                },
                credential: batonly_proxy::Credential {
                    api_key: Secret::new(key),
                    expires_at: None,
                },
                payer: Payer::Requester,
                caps: Caps {
                    spend_usd: Some("0.50".parse().unwrap()),
                    ..Caps::default()
                },
                started_at: None,
                signer,
                prior: UsageTotals::default(),
                prior_seq: 0,
                upstream_base_url: None,
                model: None,
                end_on_byok: false,
                starter: false,
            })
            .unwrap();
        lock(&m.sessions).insert("tsk_test".into(), Arc::new(s));

        // B's agent: one call, held upstream until the session ends.
        let in_flight = tokio::spawn(call(url));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while mock.state.completions_received() == 0 {
            assert!(tokio::time::Instant::now() < deadline, "call never sent");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let driver = {
            let m = m.clone();
            tokio::spawn(async move { m.complete_with_record("tsk_test").await })
        };
        while !m.completing("tsk_test") {
            assert!(tokio::time::Instant::now() < deadline, "never completing");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // In the grace a renewed key is refused.
        let renewal = Credential {
            credential_id: "019a7a3e-5c00-7000-8000-0000000000e1".parse().unwrap(),
            provider: Mode2Provider::OpenRouter,
            format: Mode2Format::OpenAiChatCompletions,
            base_url: OPENROUTER_BASE_URL.into(),
            api_key: "sk-or-v1-renewed".into(),
            limit_usd: "0.50".parse().unwrap(),
            expires_at: Timestamp::now().plus_seconds(3600),
        };
        assert!(!m.renew("tsk_test", &renewal).await);

        driver.abort();
        assert!(driver.await.unwrap_err().is_cancelled());
        assert!(!m.completing("tsk_test"), "the guard took the task out");
        // The cancel that aborted the driver ends the session and gets its
        // final record.
        assert!(m.session_running("tsk_test"));
        let rec = m
            .stop_with_record("tsk_test")
            .await
            .expect("a final record");
        assert_eq!(rec["final"], true);
        assert!(!m.session_running("tsk_test"));
        assert_eq!(in_flight.await.unwrap(), 403);
    }

    fn key(n: u8) -> Credential {
        Credential {
            credential_id: format!("019a7a3e-5c00-7000-8000-0000000000e{n}")
                .parse()
                .unwrap(),
            provider: Mode2Provider::OpenRouter,
            format: Mode2Format::OpenAiChatCompletions,
            base_url: OPENROUTER_BASE_URL.into(),
            api_key: format!("sk-or-v1-key-{n}"),
            limit_usd: "0.50".parse().unwrap(),
            expires_at: Timestamp::now().plus_seconds(3600),
        }
    }

    /// #524: at start, a model with no zero-retention endpoint, or one
    /// OpenRouter does not list, keeps the connector from serving Mode 2;
    /// a list it can't get is only a
    /// warning (calls still ask for zero retention, and grants are
    /// checked again, failing closed); no model configured skips it.
    #[tokio::test]
    async fn the_start_check_refuses_only_a_model_without_zero_retention() {
        let up = upstream().await;
        let fixed = Proxy::bind(batonly_proxy::ProxyConfig {
            upstream_base_url: up.url.clone(),
            zero_retention: batonly_proxy::ZeroRetentionSource::Fixed([MODEL.to_owned()].into()),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(
            check_model_at_start(&fixed, Some(MODEL), true).await,
            Ok(())
        );
        assert_eq!(check_model_at_start(&fixed, None, true).await, Ok(()));
        let e = check_model_at_start(&fixed, Some("other/model"), true)
            .await
            .unwrap_err();
        assert!(e.contains("[mode2_model_without_zero_retention]"), "{e}");
        // A model OpenRouter's model list does not have: refused, with
        // advice to pick a listed one (its calls would all fail).
        let unlisted = Proxy::bind(batonly_proxy::ProxyConfig {
            upstream_base_url: up.url.clone(),
            prices: batonly_proxy::PriceSource::Fixed(std::collections::HashMap::new()),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        let e = check_model_at_start(&unlisted, Some(MODEL), true)
            .await
            .unwrap_err();
        assert!(e.contains("[mode2_model_not_listed]"), "{e}");
        assert!(e.contains("a model OpenRouter lists"), "{e}");
        // This upstream has no list (404): started anyway, with a warning.
        let listless = Proxy::bind(batonly_proxy::ProxyConfig {
            upstream_base_url: up.url.clone(),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(
            check_model_at_start(&listless, Some(MODEL), true).await,
            Ok(())
        );
        // A grant, though, fails closed on the same answer.
        let (tx, _rx) = mpsc::unbounded_channel();
        let m = ProxyMode2::new(
            listless,
            SigningKey::from_bytes(&[7u8; 32]),
            Mode2Settings {
                model: Some(MODEL.into()),
                ..Mode2Settings::default()
            },
            tx,
        );
        assert_eq!(
            m.check_model().await.unwrap_err().code(),
            "mode2_zero_retention_unknown"
        );
    }

    /// #757: at start, a model whose zero-retention endpoint takes no tools
    /// (as `openai/gpt-4o-mini`'s) still starts a Hermes shared agent with
    /// no Mode 3 agent (`tools_needed` false: it is allowed no tool), and is
    /// refused when the calls carry tools (an OpenClaw shared agent, or a
    /// Mode 3 agent). The reason says which condition failed.
    #[tokio::test]
    async fn the_start_check_needs_tool_support_only_where_tools_are_sent() {
        let list = serde_json::json!({"data": [
            {"model_id": MODEL, "tag": "azure", "safety_retention": false,
             "supported_parameters": ["temperature", "seed"]},
        ]});
        let app = axum::Router::new().route(
            "/endpoints/zdr",
            axum::routing::get(move || {
                let list = list.clone();
                async move { axum::Json(list) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let price = batonly_proxy::ModelPrice {
            input_per_token: 1_000,
            output_per_token: 1_000,
            per_request: 0,
            max_completion_tokens: None,
        };
        let bind = || async {
            Proxy::bind(batonly_proxy::ProxyConfig {
                upstream_base_url: url.clone(),
                prices: batonly_proxy::PriceSource::Fixed(HashMap::from([(
                    MODEL.to_owned(),
                    price,
                )])),
                ..batonly_proxy::ProxyConfig::default()
            })
            .await
            .unwrap()
        };
        let proxy = bind().await;
        assert_eq!(
            check_model_at_start(&proxy, Some(MODEL), false).await,
            Ok(())
        );
        let e = check_model_at_start(&proxy, Some(MODEL), true)
            .await
            .unwrap_err();
        assert!(e.contains("[mode2_model_without_zero_retention]"), "{e}");
        assert!(e.contains("none that supports tool calling"), "{e}");
        // The grant-time check follows the setting.
        let (tx, _rx) = mpsc::unbounded_channel();
        for (tools_needed, ok) in [(false, true), (true, false)] {
            let m = ProxyMode2::new(
                bind().await,
                SigningKey::from_bytes(&[7u8; 32]),
                Mode2Settings {
                    model: Some(MODEL.into()),
                    tools_needed,
                    ..Mode2Settings::default()
                },
                tx.clone(),
            );
            assert_eq!(m.check_model().await.is_ok(), ok, "{tools_needed}");
        }
    }

    /// #195: once a task's session is completed or stopped, the task takes
    /// no key: a renewal is refused and leaves no key behind, whichever
    /// end it was, and a key it had before is dropped.
    #[tokio::test]
    async fn an_ended_task_takes_no_renewed_key() {
        let proxy = Proxy::bind(batonly_proxy::ProxyConfig::default())
            .await
            .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let m = ProxyMode2::new(
            proxy,
            SigningKey::from_bytes(&[7u8; 32]),
            Mode2Settings::default(),
            tx,
        );
        for (task, complete) in [("tsk_done", true), ("tsk_stopped", false)] {
            assert!(m.register(task, &key(1), &Caps::default()).await.is_none());
            // Before the end a renewal is taken.
            assert!(m.renew(task, &key(2)).await);
            assert!(m.has_credential(task));
            if complete {
                // No session: nothing to wait for, but the task is closed.
                assert!(m.complete_with_record(task).await.is_none());
            } else {
                assert!(m.stop_with_record(task).await.is_none());
            }
            assert!(!m.has_credential(task), "{task}: the end dropped its key");
            assert!(!m.renew(task, &key(3)).await, "{task}");
            assert!(!m.has_credential(task), "{task}: no key left behind");
            assert!(m.register(task, &key(4), &Caps::default()).await.is_none());
            assert!(!m.has_credential(task), "{task}");
            assert!(!m.completing(task));
            assert!(!m.replaced_key_in_use(task), "no session, no call");
        }
        // Another task is unaffected.
        assert!(m.renew("tsk_other", &key(5)).await);
        assert!(m.has_credential("tsk_other"));
    }

    /// A model upstream for the races below: a streamed call sends one
    /// chunk naming its generation and then hangs (until the proxy aborts
    /// it); a plain call answers at once with its cost. `GET /generation`
    /// is never found, so an aborted stream's cost lookup keeps retrying.
    struct Upstream {
        url: String,
        auth: Arc<Mutex<Vec<String>>>,
        chats: Arc<std::sync::atomic::AtomicUsize>,
        lookups: Arc<std::sync::atomic::AtomicUsize>,
    }

    async fn upstream() -> Upstream {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let auth = Arc::new(Mutex::new(Vec::new()));
        let chats = Arc::new(AtomicUsize::new(0));
        let lookups = Arc::new(AtomicUsize::new(0));
        let (a, c, l) = (auth.clone(), chats.clone(), lookups.clone());
        let app = axum::Router::new()
            .route(
                "/chat/completions",
                axum::routing::post(
                    move |headers: axum::http::HeaderMap, body: bytes::Bytes| {
                        let (a, c) = (a.clone(), c.clone());
                        async move {
                            a.lock().unwrap().push(
                                headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned(),
                            );
                            c.fetch_add(1, Ordering::SeqCst);
                            let req: Value = serde_json::from_slice(&body).unwrap();
                            if req["stream"] == true {
                                let first = bytes::Bytes::from_static(
                                    b"data: {\"id\":\"gen-held\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"}}]}\n\n",
                                );
                                let body = futures_util::StreamExt::chain(
                                    futures_util::stream::once(async move {
                                        Ok::<_, std::convert::Infallible>(first)
                                    }),
                                    futures_util::stream::pending(),
                                );
                                axum::response::Response::builder()
                                    .header("content-type", "text/event-stream")
                                    .body(axum::body::Body::from_stream(body))
                                    .unwrap()
                            } else {
                                axum::response::IntoResponse::into_response(axum::Json(
                                    serde_json::json!({
                                        "id": "gen-plain", "object": "chat.completion", "model": MODEL,
                                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                                        "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6, "cost": 0.000_01}
                                    }),
                                ))
                            }
                        }
                    },
                ),
            )
            .route(
                "/generation",
                axum::routing::get(move || {
                    let l = l.clone();
                    async move {
                        l.fetch_add(1, Ordering::SeqCst);
                        axum::http::StatusCode::NOT_FOUND
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Upstream {
            url,
            auth,
            chats,
            lookups,
        }
    }

    /// A [`ProxyMode2`] in front of `up`, with a fixed price for [`MODEL`].
    async fn proxy_for(up: &Upstream, reconcile_delays: Vec<Duration>) -> Arc<ProxyMode2> {
        let price = batonly_proxy::ModelPrice {
            input_per_token: 1_000,
            output_per_token: 1_000,
            per_request: 0,
            max_completion_tokens: None,
        };
        let proxy = Proxy::bind(batonly_proxy::ProxyConfig {
            upstream_base_url: up.url.clone(),
            prices: batonly_proxy::PriceSource::Fixed(HashMap::from([(MODEL.to_owned(), price)])),
            profile_token: Some(Secret::new(TOKEN)),
            reconcile_delays,
            reconcile_wait: Duration::from_secs(20),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        Arc::new(ProxyMode2::new(
            proxy,
            SigningKey::from_bytes(&[7u8; 32]),
            Mode2Settings {
                allowed_base_urls: vec![(Mode2Provider::OpenRouter, up.url.clone())],
                handover_quiet: Duration::ZERO,
                ..Mode2Settings::default()
            },
            tx,
        ))
    }

    fn key_at(n: u8, base: &str) -> Credential {
        let mut c = key(n);
        base.clone_into(&mut c.base_url);
        c
    }

    fn mode2_task(task_id: &str) -> TaskRecord {
        let mut t = crate::store::tests::record(
            task_id,
            "019a7a3e-5c00-7000-8000-0000000000a1",
            batonly_core::a2a::TaskState::Submitted,
        );
        t.mode = batonly_core::types::Mode::APaysTokens;
        t.caps.spend_usd = Some("0.50".parse().unwrap());
        t
    }

    /// One model call of B's agent; its status (`stream` as asked).
    async fn call_with(url: String, stream: bool) -> u16 {
        let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let body = serde_json::json!({"model": MODEL, "max_tokens": 100, "stream": stream,
            "messages": [{"role": "user", "content": "title?"}]});
        let req = hyper::Request::post(url)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        let status = resp.status().as_u16();
        let _ = resp.into_body().collect().await;
        status
    }

    /// One plain model call with `token`; its status.
    async fn call_token(url: String, token: &str) -> u16 {
        let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let body = serde_json::json!({"model": MODEL, "max_tokens": 100,
            "messages": [{"role": "user", "content": "title?"}]});
        let req = hyper::Request::post(url)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        let status = resp.status().as_u16();
        let _ = resp.into_body().collect().await;
        status
    }

    /// A streamed call of B's agent, returned once its first chunk is in;
    /// the rest of the stream is read in the background.
    async fn held_stream(url: String) -> tokio::task::JoinHandle<()> {
        let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let body = serde_json::json!({"model": MODEL, "max_tokens": 100, "stream": true,
            "messages": [{"role": "user", "content": "title?"}]});
        let req = hyper::Request::post(url)
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let mut body = resp.into_body();
        let first = body.frame().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(first.data_ref().unwrap()).into_owned();
        assert!(text.contains("gen-held"), "{text}");
        tokio::spawn(async move { while body.frame().await.is_some() {} })
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !f() {
            assert!(tokio::time::Instant::now() < deadline, "never {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// #195 review M1: a stop that aborts a call on a replaced key waits for
    /// that call's true cost, fetched with the replaced key. Until the stop
    /// is done the key counts as in use, so a tick meanwhile does not
    /// release it (A would disable it mid-lookup).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stopping_session_keeps_its_replaced_key_in_use_until_it_is_costed() {
        use std::sync::atomic::Ordering;
        let up = upstream().await;
        // Lookups 1 s apart: the asserts below have seconds of margin.
        let m = proxy_for(&up, vec![Duration::from_secs(1); 5]).await;
        let task = "tsk_m1";
        let t = mode2_task(task);
        assert!(
            m.register(task, &key_at(1, &up.url), &t.caps)
                .await
                .is_none()
        );
        assert_eq!(m.start(&t, Timestamp::now()).await, ProxyStart::Created);
        let url = format!("{}/chat/completions", m.base_url());
        // The first chunk, naming the generation, has reached B's agent, so
        // the proxy surely knows the ID to look the cost up by.
        let in_flight = held_stream(url).await;
        assert_eq!(up.chats.load(Ordering::SeqCst), 1);
        assert!(m.renew(task, &key_at(2, &up.url)).await);
        assert!(m.replaced_key_in_use(task), "the call is on the old key");
        let stop = {
            let m = m.clone();
            tokio::spawn(async move { m.stop_with_record(task).await })
        };
        // The stop aborts the stream, which reported no usage: its cost is
        // looked up with the old key, and the stop waits for that.
        in_flight.await.unwrap();
        until("a cost lookup", || up.lookups.load(Ordering::SeqCst) >= 1).await;
        assert!(!stop.is_finished(), "the stop waits for the lookup");
        assert!(m.replaced_key_in_use(task), "in use while it is costed");
        let rec = stop.await.unwrap().expect("a final record");
        assert_eq!(rec["final"], true);
        assert!(!m.replaced_key_in_use(task), "no session, no call");
        assert!(!m.session_running(task));
    }

    /// #195 review L1: a renewal racing a session start. Whichever comes
    /// first, the session ends up on the new key, so the old one is never
    /// in use unseen.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_renewal_racing_the_session_start_lands_on_the_session() {
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_millis(20)]).await;
        let url = format!("{}/chat/completions", m.base_url());
        for i in 0..40 {
            let task = format!("tsk_l1_{i}");
            let t = mode2_task(&task);
            m.register(&task, &key_at(1, &up.url), &t.caps).await;
            let start = {
                let (m, t) = (m.clone(), t.clone());
                tokio::spawn(async move { m.start(&t, Timestamp::now()).await })
            };
            let renew = {
                let (m, task, k) = (m.clone(), task.clone(), key_at(2, &up.url));
                tokio::spawn(async move { m.renew(&task, &k).await })
            };
            assert_eq!(start.await.unwrap(), ProxyStart::Created, "{i}");
            assert!(renew.await.unwrap(), "{i}");
            assert_eq!(call_with(url.clone(), false).await, 200, "{i}");
            assert_eq!(
                up.auth.lock().unwrap().last().unwrap(),
                "Bearer sk-or-v1-key-2",
                "{i}: the session runs on the renewed key"
            );
            assert!(m.stop_with_record(&task).await.is_some());
        }
    }

    /// #195 items 2 and 3: a renewal racing the completion of the session.
    /// Either it comes first (and the completion drops its key) or it is
    /// refused: no key is ever left behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_renewal_racing_the_completion_leaves_no_key() {
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_millis(20)]).await;
        let mut taken = 0;
        for i in 0..200 {
            let task = format!("tsk_c_{i}");
            m.register(&task, &key_at(1, &up.url), &Caps::default())
                .await;
            let complete = {
                let (m, task) = (m.clone(), task.clone());
                tokio::spawn(async move { m.complete_with_record(&task).await })
            };
            let renew = {
                let (m, task, k) = (m.clone(), task.clone(), key_at(2, &up.url));
                tokio::spawn(async move { m.renew(&task, &k).await })
            };
            assert!(complete.await.unwrap().is_none(), "no session");
            taken += usize::from(renew.await.unwrap());
            assert!(!m.has_credential(&task), "{i}: no key left behind");
            assert!(!m.renew(&task, &key_at(3, &up.url)).await, "{i}");
        }
        // Not asserted (timing): how many renewals beat the completion.
        let _ = taken;
    }

    /// #195 review L2: a renewal the store could not record is undone; a
    /// repeat of the current key changes nothing to undo.
    #[tokio::test]
    async fn a_reverted_renewal_puts_the_old_key_back() {
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_millis(20)]).await;
        let url = format!("{}/chat/completions", m.base_url());
        let task = "tsk_l2";
        let t = mode2_task(task);
        m.register(task, &key_at(1, &up.url), &t.caps).await;
        assert_eq!(m.start(&t, Timestamp::now()).await, ProxyStart::Created);
        assert!(m.renew(task, &key_at(2, &up.url)).await);
        // Not the task's key: nothing happens.
        m.revert_renewal(task, key_at(5, &up.url).credential_id.as_str());
        assert_eq!(call_with(url.clone(), false).await, 200);
        assert_eq!(
            up.auth.lock().unwrap().last().unwrap(),
            "Bearer sk-or-v1-key-2"
        );
        m.revert_renewal(task, key_at(2, &up.url).credential_id.as_str());
        assert_eq!(call_with(url.clone(), false).await, 200);
        assert_eq!(
            up.auth.lock().unwrap().last().unwrap(),
            "Bearer sk-or-v1-key-1"
        );
        assert!(m.has_credential(task));
        // Undone once only.
        m.revert_renewal(task, key_at(1, &up.url).credential_id.as_str());
        assert_eq!(call_with(url, false).await, 200);
        assert_eq!(
            up.auth.lock().unwrap().last().unwrap(),
            "Bearer sk-or-v1-key-1"
        );
        assert!(m.stop_with_record(task).await.is_some());
    }

    /// #195 review L4: a session-only stop (a start that could not be
    /// stored) leaves the task open to keys, with the one it has.
    #[tokio::test]
    async fn a_session_only_stop_keeps_the_task_open_to_keys() {
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_millis(20)]).await;
        let task = "tsk_l4";
        let t = mode2_task(task);
        m.register(task, &key_at(1, &up.url), &t.caps).await;
        assert_eq!(m.start(&t, Timestamp::now()).await, ProxyStart::Created);
        m.stop_session(task).await;
        assert!(!m.session_running(task));
        assert!(m.has_credential(task), "it keeps its key");
        assert_eq!(m.start(&t, Timestamp::now()).await, ProxyStart::Created);
        assert!(m.renew(task, &key_at(2, &up.url)).await, "not closed");
        assert!(m.stop_with_record(task).await.is_some());
        assert!(!m.renew(task, &key_at(3, &up.url)).await, "closed now");
    }

    /// #195 review: a stop whose future is dropped while it waits (for an
    /// aborted call's cost) still frees the proxy's session slot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stop_cut_short_frees_the_session_slot() {
        use std::sync::atomic::Ordering;
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_secs(1); 5]).await;
        let t = mode2_task("tsk_cut");
        m.register("tsk_cut", &key_at(1, &up.url), &t.caps).await;
        assert_eq!(m.start(&t, Timestamp::now()).await, ProxyStart::Created);
        let in_flight = held_stream(format!("{}/chat/completions", m.base_url())).await;
        let stop = {
            let m = m.clone();
            tokio::spawn(async move { m.stop_with_record("tsk_cut").await })
        };
        in_flight.await.unwrap();
        until("a cost lookup", || up.lookups.load(Ordering::SeqCst) >= 1).await;
        assert!(!stop.is_finished(), "waiting for the lookup");
        assert!(m.session_running("tsk_cut"));
        stop.abort();
        assert!(stop.await.unwrap_err().is_cancelled());
        assert!(!m.session_running("tsk_cut"), "the guard took it out");
        // The slot is free: another task's session starts.
        let other = mode2_task("tsk_next");
        m.register("tsk_next", &key_at(2, &up.url), &other.caps)
            .await;
        let mut started = ProxyStart::Busy;
        for _ in 0..200 {
            started = m.start(&other, Timestamp::now()).await;
            if started != ProxyStart::Busy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(started, ProxyStart::Created);
        assert!(m.stop_with_record("tsk_next").await.is_some());
    }

    /// Audit M2-14: the token in the file is used only if it is a whole token.
    #[test]
    fn a_profile_token_file_that_is_not_a_whole_token_gets_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = profile_token_path(dir.path());
        // First use: created, full length, owner-only.
        let first = profile_token(dir.path()).unwrap();
        assert!(is_profile_token(first.expose()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first.expose());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Read again, with or without a line end: the same token.
        assert_eq!(profile_token(dir.path()).unwrap(), first);
        std::fs::write(&path, format!("{}\n", first.expose())).unwrap();
        assert_eq!(profile_token(dir.path()).unwrap(), first);
        // Cut short, down to the prefix alone; too long; other characters;
        // not text; far larger than a token.
        let whole = first.expose().to_owned();
        let bad: Vec<Vec<u8>> = vec![
            b"btyp_".to_vec(),
            whole.as_bytes()[..whole.len() - 1].to_vec(),
            format!("{whole}A").into_bytes(),
            format!("{whole} {whole}").into_bytes(),
            format!("btyp_{}", "=".repeat(43)).into_bytes(),
            format!("xtyp_{}", &whole[5..]).into_bytes(),
            vec![0xff; 48],
            format!("btyp_{}", "A".repeat(1 << 20)).into_bytes(),
            Vec::new(),
        ];
        for b in bad {
            std::fs::write(&path, &b).unwrap();
            let fresh = profile_token(dir.path()).unwrap();
            assert!(is_profile_token(fresh.expose()), "{} bytes", b.len());
            assert_ne!(fresh, first, "{} bytes", b.len());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), fresh.expose());
            assert_eq!(profile_token(dir.path()).unwrap(), fresh);
        }
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, [path.file_name().unwrap().to_owned()]);
    }

    /// Audit M2-13: the key leaves the payload whole (moved, not copied), and
    /// comes back only for the moment the payload is acted on.
    #[test]
    fn the_key_is_moved_out_of_a_payload_and_put_back() {
        let cred = serde_json::json!({"credential_id": "c", "api_key": "sk-or-v1-held"});
        for (kind, mut body) in [
            (
                "a2a.request",
                serde_json::json!({"task": {"credential": cred.clone()}}),
            ),
            (
                "credential.provide",
                serde_json::json!({"credential": cred}),
            ),
        ] {
            let body = body.as_object_mut().unwrap();
            let held = take_api_key(kind, body).expect("a key");
            assert_eq!(held.as_str(), "sk-or-v1-held");
            assert!(
                !serde_json::to_string(body)
                    .unwrap()
                    .contains("sk-or-v1-held")
            );
            assert!(take_api_key(kind, body).is_none(), "nothing left to take");
            restore_api_key(kind, body, Some(held));
            assert!(
                serde_json::to_string(body)
                    .unwrap()
                    .contains("sk-or-v1-held")
            );
        }
        let mut other = serde_json::json!({"credential": {"api_key": "x"}});
        assert!(take_api_key("peer.ping", other.as_object_mut().unwrap()).is_none());
    }

    /// Audit M2-13: a session is not started on a key the proxy does not serve,
    /// whatever kept the key.
    #[tokio::test]
    async fn a_session_is_not_started_on_a_key_the_proxy_does_not_serve() {
        let proxy = Proxy::bind(batonly_proxy::ProxyConfig::default())
            .await
            .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let m = ProxyMode2::new(
            proxy,
            SigningKey::from_bytes(&[7u8; 32]),
            Mode2Settings::default(),
            tx,
        );
        let mut elsewhere = key(1);
        elsewhere.base_url = "https://example.org/v1".into();
        assert!(!m.accepts(&elsewhere));
        let mut t =
            crate::store::tests::record("tsk_x", "m1", batonly_core::a2a::TaskState::Working);
        t.mode = batonly_core::types::Mode::APaysTokens;
        assert!(
            m.register("tsk_x", &elsewhere, &Caps::default())
                .await
                .is_none()
        );
        assert!(matches!(
            m.start(&t, Timestamp::now()).await,
            ProxyStart::Refused(_)
        ));
        assert!(!m.session_running("tsk_x"));
    }

    /// A Mode 3 task's session runs on the attempt's own profile: it needs
    /// that profile attached, it is no obstacle to (and not blocked by) the
    /// shared profile's session, and only the attempt's own token reaches
    /// the model through it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mode3_task_runs_on_its_attempts_own_profile() {
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_millis(20)]).await;
        let url = format!("{}/chat/completions", m.base_url());
        let mut t3 = mode2_task("tsk_m3");
        t3.mode = batonly_core::types::Mode::AHostsExecution;
        assert!(
            m.register("tsk_m3", &key_at(3, &up.url), &t3.caps)
                .await
                .is_none()
        );
        // No profile attached: fails closed, nothing started.
        assert!(matches!(
            m.start(&t3, Timestamp::now()).await,
            ProxyStart::Refused(_)
        ));
        assert!(!m.session_running("tsk_m3"));

        let profile = batonly_proxy::ProfileId::new("attempt-one").unwrap();
        let token = Secret::new("btyp_attempt-token-0123456789abcdef");
        m.proxy()
            .add_profile(
                profile.clone(),
                batonly_proxy::ProfileSpec {
                    token: token.clone(),
                    payer: Payer::Requester,
                    refuse_tools: false,
                    allowed_tools: Vec::new(),
                    probe_secret: None,
                    idle_refusal: batonly_proxy::IdleRefusal::Forbidden,
                },
            )
            .unwrap();
        // The shared profile's session is under way.
        let shared = mode2_task("tsk_shared");
        assert!(
            m.register("tsk_shared", &key_at(1, &up.url), &shared.caps)
                .await
                .is_none()
        );
        assert_eq!(
            m.start(&shared, Timestamp::now()).await,
            ProxyStart::Created
        );
        // The attempt's start is not held back by it.
        m.attach_attempt("tsk_m3", profile.clone());
        assert_eq!(m.start(&t3, Timestamp::now()).await, ProxyStart::Created);
        assert!(m.session_running("tsk_m3"));
        assert!(m.session_running("tsk_shared"));
        assert_eq!(
            call_token(url.clone(), token.expose()).await,
            200,
            "the attempt's token works while its session runs"
        );
        // The Mode 3 session is not "shared busy": once the shared one ends,
        // a Mode 2 task starts again at once.
        assert!(m.stop_with_record("tsk_shared").await.is_some());
        assert!(!m.shared_busy());
        assert!(m.stop_with_record("tsk_m3").await.is_some());
        m.detach_attempt("tsk_m3");
        // Nothing starts again: the stop closed the task's key, and the
        // profile is detached.
        assert_ne!(m.start(&t3, Timestamp::now()).await, ProxyStart::Created);
        assert!(!m.session_running("tsk_m3"));
    }

    /// #802: a renewal of a Mode 3 task's key reaches the session on its
    /// attempt's own profile: the attempt's next model call goes upstream
    /// with the renewed key. A characterization test: it pins what
    /// `renew` already did for any session (keyed by task), and no code of
    /// #802 is under it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_renewal_reaches_a_mode3_attempts_session() {
        let up = upstream().await;
        let m = proxy_for(&up, vec![Duration::from_millis(20)]).await;
        let url = format!("{}/chat/completions", m.base_url());
        let mut t3 = mode2_task("tsk_m3r");
        t3.mode = batonly_core::types::Mode::AHostsExecution;
        assert!(
            m.register("tsk_m3r", &key_at(1, &up.url), &t3.caps)
                .await
                .is_none()
        );
        let profile = batonly_proxy::ProfileId::new("attempt-renew").unwrap();
        let token = Secret::new("btyp_attempt-renew-0123456789abcdef");
        m.proxy()
            .add_profile(
                profile.clone(),
                batonly_proxy::ProfileSpec {
                    token: token.clone(),
                    payer: Payer::Requester,
                    refuse_tools: false,
                    allowed_tools: Vec::new(),
                    probe_secret: None,
                    idle_refusal: batonly_proxy::IdleRefusal::Forbidden,
                },
            )
            .unwrap();
        m.attach_attempt("tsk_m3r", profile);
        assert_eq!(m.start(&t3, Timestamp::now()).await, ProxyStart::Created);
        assert_eq!(call_token(url.clone(), token.expose()).await, 200);
        assert_eq!(
            up.auth.lock().unwrap().last().unwrap(),
            "Bearer sk-or-v1-key-1"
        );
        assert!(m.renew("tsk_m3r", &key_at(2, &up.url)).await);
        assert_eq!(call_token(url.clone(), token.expose()).await, 200);
        assert_eq!(
            up.auth.lock().unwrap().last().unwrap(),
            "Bearer sk-or-v1-key-2",
            "the attempt's session runs on the renewed key"
        );
        assert!(m.stop_with_record("tsk_m3r").await.is_some());
        m.detach_attempt("tsk_m3r");
    }

    /// M2-06: requests with the profile token hold the next session back
    /// for at most `handover_max_wait` after the last session ended, however
    /// often they come.
    #[tokio::test]
    async fn profile_token_requests_postpone_the_next_session_only_so_long() {
        let mock = MockOpenRouter::start().await;
        let proxy = Proxy::bind(batonly_proxy::ProxyConfig {
            upstream_base_url: mock.base_url.clone(),
            profile_token: Some(Secret::new(TOKEN)),
            ..batonly_proxy::ProxyConfig::default()
        })
        .await
        .unwrap();
        let url = format!("{}/chat/completions", proxy.base_url());
        let (tx, _rx) = mpsc::unbounded_channel();
        let m = ProxyMode2::new(
            proxy,
            SigningKey::from_bytes(&[7u8; 32]),
            Mode2Settings {
                handover_quiet: Duration::from_secs(3600),
                handover_max_wait: Duration::from_millis(300),
                ..Mode2Settings::default()
            },
            tx,
        );
        assert!(m.handover_waits());
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(400) {
            assert_eq!(call(url.clone()).await, 403);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(m.proxy.idle_for().unwrap() < Duration::from_millis(300));
        assert!(!m.handover_waits());
    }
}

#[cfg(test)]
mod mode1_tests {
    /// #438: every start's Mode 1 proxy has a profile token of its own (the
    /// home is written with it), so a token read earlier is useless after a
    /// restart.
    #[tokio::test]
    async fn the_mode1_profile_token_is_new_at_every_start() {
        let (p1, e1) = super::bind_mode1("m", "http://127.0.0.1:9/v1".into(), None, None)
            .await
            .unwrap();
        let (p2, e2) = super::bind_mode1("m", "http://127.0.0.1:9/v1".into(), None, None)
            .await
            .unwrap();
        assert_ne!(e1.profile_token.expose(), e2.profile_token.expose());
        assert!(e1.profile_token.expose().starts_with("btyp_"));
        assert_ne!(e1.port, e2.port);
        p1.shutdown().await;
        p2.shutdown().await;
    }

    fn model(provider: &str) -> crate::daemon::config::HermesModel {
        crate::daemon::config::HermesModel {
            provider: provider.into(),
            model: "test/model".into(),
            base_url: Some("http://127.0.0.1:9/v1".into()),
            api_key_env: None,
            api_key_file: None,
            friends: false,
        }
    }

    /// #284: a Mode 1 task's session runs on the Mode 1 proxy, one at a
    /// time (O22), with its caps; a Mode 2 task's start there is refused;
    /// a final record signed for a Mode 1 task is B-paid.
    #[tokio::test]
    async fn mode1_tasks_run_in_sessions_one_at_a_time() {
        use crate::orchestrator::{Mode2Proxy as _, ProxyStart};
        use batonly_core::a2a::TaskState;
        use batonly_core::types::{Mode, Timestamp};
        let m = model("custom");
        let dir = tempfile::tempdir().unwrap();
        let (proxy, _) = super::bind_mode1(
            &m.model,
            "http://127.0.0.1:9/v1".into(),
            None,
            Some(super::Mode1Metering {
                prices: super::mode1_prices(&m),
                connector_dir: dir.path().to_owned(),
                friends: false,
            }),
        )
        .await
        .unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let p = super::ProxyMode2::new(
            proxy,
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]),
            super::Mode2Settings {
                handover_quiet: std::time::Duration::ZERO,
                ..super::Mode2Settings::default()
            },
            tx,
        );
        let mut first = crate::store::tests::record("tsk_a", "m1", TaskState::Submitted);
        first.mode = Mode::BHosts;
        first.caps.turns = Some(3);
        let mut second = crate::store::tests::record("tsk_b", "m2", TaskState::Submitted);
        second.mode = Mode::BHosts;
        assert_eq!(p.start(&first, Timestamp::now()).await, ProxyStart::Created);
        assert_eq!(
            p.start(&first, Timestamp::now()).await,
            ProxyStart::AlreadyRunning
        );
        assert_eq!(p.start(&second, Timestamp::now()).await, ProxyStart::Busy);
        assert_eq!(p.resume(&second, Timestamp::now()).await, ProxyStart::Busy);
        let rec = p.stop_with_record("tsk_a").await.expect("a final record");
        assert_eq!(rec["mode"], 1);
        assert_eq!(rec["payer"], "provider");
        assert_eq!(rec["caps"]["turns"], 3);
        assert_eq!(
            p.resume(&second, Timestamp::now()).await,
            ProxyStart::Created
        );
        p.stop("tsk_b").await;
        let mut mode2 = crate::store::tests::record("tsk_c", "m3", TaskState::Submitted);
        mode2.mode = Mode::APaysTokens;
        assert!(matches!(
            p.resume(&mode2, Timestamp::now()).await,
            ProxyStart::Refused(_)
        ));
        let fin = p.final_record(&second).unwrap();
        assert_eq!(
            (fin["mode"].clone(), fin["payer"].clone()),
            (1.into(), "provider".into())
        );
        let fin = p.final_record(&mode2).unwrap();
        assert_eq!(
            (fin["mode"].clone(), fin["payer"].clone()),
            (2.into(), "requester".into())
        );
    }

    /// One model call with `token` and `text` as the user's message; its
    /// status.
    async fn post(url: String, token: &str, text: &str) -> u16 {
        use http_body_util::BodyExt as _;
        let client: hyper_util::client::legacy::Client<_, http_body_util::Full<bytes::Bytes>> =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        let body = serde_json::json!({"model": batonly_client::credentials::mock::MODEL,
            "messages": [{"role": "user", "content": text}]});
        let req = hyper::Request::post(url)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_string(),
            )))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        let status = resp.status().as_u16();
        let _ = resp.into_body().collect().await;
        status
    }

    /// #284 review M1: the readiness probe's budget on B's key outlives a
    /// connector start. Two Mode 1 proxies built one after the other on the
    /// same data directory (a crash loop) send B's model one probe between
    /// them while it vouches for the model; and after a failed probe, the
    /// next start holds the probe back.
    #[tokio::test]
    async fn the_probe_budget_survives_a_connector_restart() {
        use batonly_client::credentials::mock::MockOpenRouter;
        let mock = MockOpenRouter::start().await;
        let hash = mock.state.insert("b-own");
        let b_key = mock.state.keys.lock().unwrap()[&hash].key.clone();
        let dir = tempfile::tempdir().unwrap();
        let bind = |key: &str| {
            super::bind_mode1(
                batonly_client::credentials::mock::MODEL,
                mock.base_url.clone(),
                Some(super::Secret::new(key)),
                Some(super::Mode1Metering {
                    prices: batonly_proxy::PriceSource::OpenRouter,
                    connector_dir: dir.path().to_owned(),
                    friends: false,
                }),
            )
        };
        for _ in 0..2 {
            let (p, e) = bind(&b_key).await.unwrap();
            let url = format!("{}/chat/completions", e.base_url());
            let status = post(url, e.profile_token.expose(), &e.hermes_probe_text()).await;
            assert_eq!(status, 200);
            p.shutdown().await;
        }
        assert_eq!(mock.state.completions_received(), 1, "one probe upstream");
        assert!(super::probe_budget_path(dir.path()).exists());

        // A model that fails: the next start holds the probe back.
        let dir2 = tempfile::tempdir().unwrap();
        let bind2 = || {
            super::bind_mode1(
                batonly_client::credentials::mock::MODEL,
                mock.base_url.clone(),
                Some(super::Secret::new("sk-not-a-key")),
                Some(super::Mode1Metering {
                    prices: batonly_proxy::PriceSource::OpenRouter,
                    connector_dir: dir2.path().to_owned(),
                    friends: false,
                }),
            )
        };
        let (p, e) = bind2().await.unwrap();
        let url = format!("{}/chat/completions", e.base_url());
        assert_eq!(
            post(url, e.profile_token.expose(), &e.hermes_probe_text()).await,
            401
        );
        p.shutdown().await;
        let (p, e) = bind2().await.unwrap();
        let url = format!("{}/chat/completions", e.base_url());
        assert_eq!(
            post(url, e.profile_token.expose(), &e.hermes_probe_text()).await,
            403,
            "probe_deferred"
        );
        p.shutdown().await;
    }

    /// #284: turns are always capped in Mode 1; spend only for a model with
    /// a list price, and (failing closed) when OpenRouter's list can't be
    /// had now. A `custom` endpoint has no price list.
    #[tokio::test]
    async fn mode1_spend_is_capped_only_where_the_model_has_a_price() {
        for (provider, spend) in [("custom", false), ("openrouter", true)] {
            let m = model(provider);
            let dir = tempfile::tempdir().unwrap();
            let (proxy, _) = super::bind_mode1(
                &m.model,
                "http://127.0.0.1:9/v1".into(),
                None,
                Some(super::Mode1Metering {
                    prices: super::mode1_prices(&m),
                    connector_dir: dir.path().to_owned(),
                    friends: false,
                }),
            )
            .await
            .unwrap();
            let caps = super::mode1_caps_at_start(&proxy, &m).await;
            assert_eq!(
                caps,
                crate::policy::Mode1Caps {
                    spend,
                    turns: true,
                    friends: false,
                },
                "{provider}"
            );
            proxy.shutdown().await;
        }
    }
}

#[cfg(test)]
mod probe_store_tests {
    use batonly_proxy::ProbeStore as _;

    use super::*;

    /// A first start has no file: no state. A file that is there but can't
    /// be read as ours fails toward less spend; times are clamped.
    #[test]
    fn the_probe_file_fails_toward_less_spend() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileProbeStore::new(dir.path());
        assert_eq!(store.load(), batonly_proxy::ProbeState::default());
        std::fs::write(probe_budget_path(dir.path()), "not json").unwrap();
        let s = store.load();
        assert_eq!(s.shared_failures, PROBE_WORST_STREAK);
        assert_eq!(s.failures, PROBE_WORST_STREAK);
        assert!(s.last_upstream_ms.is_some() && s.failed_at_ms.is_some());
        assert!(s.proven_at_ms.is_none());
        let future = i64::MAX / 2;
        std::fs::write(
            probe_budget_path(dir.path()),
            serde_json::json!({"proven_at_ms": future, "failed_at_ms": -5,
                               "last_upstream_ms": future, "failures": 2, "shared_failures": 3})
            .to_string(),
        )
        .unwrap();
        let s = store.load();
        assert_eq!(s.proven_at_ms, None, "a proof from the future");
        assert_eq!(s.failed_at_ms, None, "before the epoch");
        assert!(
            s.last_upstream_ms.is_some_and(|t| t < future),
            "clamped to now"
        );
        assert_eq!((s.failures, s.shared_failures), (2, 3));
    }
}

#[cfg(test)]
mod copy_profile_tests;
#[cfg(test)]
mod model_key_tests;
#[cfg(test)]
mod starter_tests;
