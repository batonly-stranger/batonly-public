//! OpenClaw's operator side: config writes, the live config and tool
//! catalog, and session transcripts.
//!
//! The connector changes OpenClaw's config only through `openclaw config
//! patch`, which a running gateway applies itself as one `config.patch`
//! guarded by the config hash, and hot-reloads (spike #5; for `channels.a2a`
//! the A2A channel restarts). The live config (`config.get`), the tool
//! catalog (`tools.catalog`) and transcripts (`chat.history`) come from the
//! gateway through `openclaw gateway call … --json`, and so does the stop of
//! a session's run (`sessions.abort`). Everything goes through
//! [`OpenClawControl`], so tests use a fake.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::runtime::AdapterError;

/// How [`unreachable`] errors start.
const UNREACHABLE_PREFIX: &str = "no answer: ";

/// An OpenClaw call that takes this long is named in the log
/// ([`CliControl::run`]).
const SLOW_CALL: Duration = Duration::from_secs(5);

/// What the log says a call was: its leading words (`config patch`,
/// `gateway call sessions.delete`; only letters, digits, `.`, `_`, `-`, at
/// most three) and, when the call names one, the copy it was about (`rh-req-…`,
/// from `--agent` or the params' `agentId`; nothing else of the params, which
/// may hold a session key or text). Never any other argument.
pub(crate) fn call_label(args: &[String]) -> String {
    let plain = |a: &str| {
        !a.is_empty()
            && a.len() <= 40
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let words: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .take_while(|a| !a.starts_with('-') && plain(a))
        .take(3)
        .collect();
    let copy = |v: &str| (v.starts_with("rh-req-") && plain(v)).then(|| v.to_owned());
    let named = args
        .windows(2)
        .find_map(|w| (w[0] == "--agent").then(|| copy(&w[1])).flatten())
        .or_else(|| {
            args.windows(2).find_map(|w| {
                if w[0] != "--params" {
                    return None;
                }
                let v: Value = serde_json::from_str(&w[1]).ok()?;
                ["agentId", "agent", "id"]
                    .iter()
                    .find_map(|k| v.get(k).and_then(Value::as_str).and_then(copy))
            })
        });
    let name = if words.is_empty() {
        "openclaw".to_owned()
    } else {
        words.join(" ")
    };
    match named {
        Some(c) => format!("{name} for {c}"),
        None => name,
    }
}

/// How the error for a CLI that could not be started begins (after
/// [`UNREACHABLE_PREFIX`]): unreachable, but not worth an immediate retry.
const CANNOT_RUN: &str = "cannot run openclaw";

/// The error an [`OpenClawControl`] gateway call returns when it got no
/// answer from the gateway: the CLI could not start, timed out or could not
/// be read, or OpenClaw's failure envelope names a transport code (see
/// [`is_transport_code`]). Retrying can fix it. Every other error from a
/// gateway call means the gateway (or the CLI) answered, and retrying will
/// not help.
#[must_use]
pub fn unreachable(why: impl std::fmt::Display) -> AdapterError {
    AdapterError::Unavailable(format!("{UNREACHABLE_PREFIX}{why}"))
}

/// Whether `e` is an [`unreachable`] error.
#[must_use]
pub fn is_unreachable(e: &AdapterError) -> bool {
    matches!(e, AdapterError::Unavailable(m) if m.starts_with(UNREACHABLE_PREFIX))
}

/// Whether a failed CLI run (not its output) got no answer, worth a short
/// retry of a read ([`super::retry`], #528): a timeout or a broken pipe,
/// not a CLI that could not be started at all.
pub(crate) fn run_got_no_answer(e: &AdapterError) -> bool {
    is_unreachable(e)
        && !matches!(e, AdapterError::Unavailable(m)
            if m[UNREACHABLE_PREFIX.len()..].starts_with(CANNOT_RUN))
}

/// Whether OpenClaw's failure envelope says the CLI got no answer from the
/// gateway (`UNKNOWN`, which 2026.11.3 gives for a down or hung gateway,
/// or `TIMEOUT`), so a read may be retried (#528). Other codes are the
/// gateway's answer, retryable ones included (`UNAVAILABLE`, a rate
/// limit): final for the read, though [`is_transport_code`] still counts
/// them unreachable for the live check.
fn is_no_answer_code(f: &CliFailure) -> bool {
    matches!(f.code.as_str(), "UNKNOWN" | "TIMEOUT")
}

/// Whether a code in OpenClaw's `--json` failure envelope means the call did
/// not reach a working gateway. OpenClaw 2026.11.3 answers `UNKNOWN` when
/// the gateway is down or hung (seen live, #39); `UNAVAILABLE` and
/// `TIMEOUT`, and any failure it marks retryable, are taken the same way.
/// Anything else (`UNAUTHORIZED`, `INVALID_REQUEST`, ...) is an answer.
pub(crate) fn is_transport_code(f: &CliFailure) -> bool {
    f.retryable || matches!(f.code.as_str(), "UNKNOWN" | "UNAVAILABLE" | "TIMEOUT")
}

/// What one `status` answer says about the running gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayStatus {
    /// Its version (`runtimeVersion`), `None` when the answer names none.
    pub version: Option<String>,
    /// Its process ID (`pid`), `None` when the answer names none.
    pub pid: Option<u64>,
}

impl GatewayStatus {
    fn of(status: &Value) -> Self {
        Self {
            version: status
                .get("runtimeVersion")
                .and_then(Value::as_str)
                .map(str::to_owned),
            pid: status.get("pid").and_then(Value::as_u64),
        }
    }
}

/// The page size asked of `cron.list` (OpenClaw 2026.11.3 caps `limit` at
/// 200).
const CRON_PAGE_LIMIT: u64 = 200;

/// The most `cron.list` pages read; a gateway with more jobs is refused
/// rather than checked in part.
const CRON_MAX_PAGES: usize = 50;

/// How often the read starts over because the list changed between two
/// pages, before it is refused.
const CRON_MAX_RESTARTS: usize = 3;

/// The `cron.list` parameters for the page at `offset`: every job,
/// disabled ones included. With `full`, also a sort that does not move
/// while jobs run (by name, then ID) and no delivery previews (which the
/// check does not read); without, only what releases before those
/// parameters know.
fn cron_list_params(offset: u64, full: bool) -> Value {
    let mut p = serde_json::json!({
        "includeDisabled": true,
        "limit": CRON_PAGE_LIMIT,
        "offset": offset,
    });
    if full {
        p["sortBy"] = "name".into();
        p["sortDir"] = "asc".into();
        p["includeDeliveryPreviews"] = false.into();
    }
    p
}

/// One `cron.list` page as OpenClaw 2026.11.3 answers it: `{jobs,
/// snapshotRevision, total, offset, limit, hasMore, nextOffset}`.
struct CronPage<'a> {
    jobs: &'a [Value],
    /// The paging fields; `None` for an answer with none of them (a
    /// release before paged lists).
    paging: Option<CronPaging<'a>>,
}

struct CronPaging<'a> {
    /// The inventory this page is a part of.
    revision: &'a str,
    /// How many jobs that inventory holds.
    total: u64,
    /// Where in it this page starts.
    offset: u64,
    /// Whether more pages follow.
    more: bool,
    /// The next page's offset, `None` when the answer gives `null`.
    next: Option<u64>,
}

impl<'a> CronPage<'a> {
    /// Read one answer, checking its shape as OpenClaw's own CLI does
    /// (2026.11.3 `listCronJobsFromGateway`): every paging field present
    /// and of its type, and no more jobs than the limit. Whether the page
    /// is the one asked for, and where the next one starts, is checked by
    /// [`cron_pages`] once the page is known to be of the same inventory.
    fn read(v: &'a Value) -> Result<Self, &'static str> {
        const INVALID: &str = "returned an invalid page";
        let jobs = v
            .get("jobs")
            .and_then(Value::as_array)
            .ok_or("has no jobs list")?;
        let count = jobs.len() as u64;
        if count > CRON_PAGE_LIMIT {
            return Err(INVALID);
        }
        let field = |k: &str| v.get(k).filter(|x| !x.is_null());
        let more = match v.get("hasMore") {
            None => None,
            Some(Value::Bool(more)) => Some(*more),
            Some(_) => return Err(INVALID),
        };
        if ["snapshotRevision", "total", "offset", "limit"]
            .iter()
            .all(|k| v.get(*k).is_none())
        {
            // No inventory to check pages against: only a list that fits
            // one page can be told to be whole.
            if more == Some(true) || count >= CRON_PAGE_LIMIT {
                return Err(
                    "names no revision or total, so a list longer than one page can't be read whole",
                );
            }
            return Ok(Self { jobs, paging: None });
        }
        let revision = field("snapshotRevision")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty())
            .ok_or(INVALID)?;
        let total = field("total").and_then(Value::as_u64).ok_or(INVALID)?;
        let limit = field("limit").and_then(Value::as_u64).ok_or(INVALID)?;
        let more = more.ok_or(INVALID)?;
        let offset = field("offset").and_then(Value::as_u64).ok_or(INVALID)?;
        if !(1..=CRON_PAGE_LIMIT).contains(&limit) || count > limit {
            return Err(INVALID);
        }
        let next = match v.get("nextOffset") {
            Some(Value::Null) => None,
            Some(n) => Some(n.as_u64().ok_or(INVALID)?),
            None => return Err(INVALID),
        };
        Ok(Self {
            jobs,
            paging: Some(CronPaging {
                revision,
                total,
                offset,
                more,
                next,
            }),
        })
    }
}

/// Every job of a paged `cron.list`, as `{jobs: [...]}`, read from one
/// inventory: each page must name the same `snapshotRevision` and `total`
/// as the first, and the jobs collected must number `total`. When the
/// inventory changes between two pages the read starts over, up to
/// [`CRON_MAX_RESTARTS`] times. `page(offset)` fetches one page.
///
/// Fails closed: an invalid page ([`CronPage::read`]), paging that does
/// not advance, a list that keeps changing, one longer than
/// [`CRON_MAX_PAGES`] pages and one that ends without all its jobs are
/// errors (answers, not transport failures), so
/// the caller never takes part of the list for all of it.
pub(crate) async fn cron_pages<F, Fut>(mut page: F) -> Result<Value, AdapterError>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<Value, AdapterError>>,
{
    let bad = |why: &str| AdapterError::Protocol(format!("cron.list {why}"));
    'inventory: for _ in 0..=CRON_MAX_RESTARTS {
        let mut jobs: Vec<Value> = Vec::new();
        let mut offset = 0u64;
        let mut first: Option<(String, u64)> = None;
        for _ in 0..CRON_MAX_PAGES {
            let v = page(offset).await?;
            let p = CronPage::read(&v).map_err(bad)?;
            let Some(paging) = p.paging else {
                // Unpaged answers are whole or refused; one in the middle
                // of a paged read is another gateway answering.
                if first.is_some() {
                    continue 'inventory;
                }
                return Ok(serde_json::json!({ "jobs": p.jobs }));
            };
            match &first {
                Some((revision, total))
                    if revision != paging.revision || *total != paging.total =>
                {
                    continue 'inventory;
                }
                Some(_) => {}
                None => first = Some((paging.revision.to_owned(), paging.total)),
            }
            // Of the same inventory: now it must be the page asked for.
            if paging.offset != offset {
                return Err(bad("returned an invalid page"));
            }
            let count = p.jobs.len() as u64;
            jobs.extend(p.jobs.iter().cloned());
            match (paging.more, paging.next) {
                (false, None) if jobs.len() as u64 == paging.total => {
                    return Ok(serde_json::json!({ "jobs": jobs }));
                }
                (false, None) => return Err(bad("ended without all the jobs it counts")),
                (true, Some(next)) if count > 0 && next == offset + count => offset = next,
                _ => return Err(bad("paging does not advance as its pages say")),
            }
        }
        return Err(bad(
            "lists more jobs than the connector reads; it can't check them all",
        ));
    }
    Err(bad(
        "kept changing while it was read; it can't be checked as a whole",
    ))
}

/// OpenClaw's operator interface. A gateway call that got no answer
/// returns [`unreachable`]; any other error is taken as the gateway's
/// answer.
#[async_trait]
pub trait OpenClawControl: Send + Sync + 'static {
    /// Apply a config merge patch. Objects merge, arrays and scalars
    /// replace, and each of `replace_paths` (dotted) becomes exactly the
    /// patch's value.
    async fn patch_config(
        &self,
        patch: &Value,
        replace_paths: &[String],
    ) -> Result<(), AdapterError>;

    /// The `chat.history` result for a session, or `None` if OpenClaw has
    /// no such session.
    async fn chat_history(
        &self,
        session_key: &str,
        limit: u32,
    ) -> Result<Option<Value>, AdapterError>;

    /// Abort the run active in a session: `sessions.abort` with `key` and
    /// `agentId` (OpenClaw 2026.11.3), the gateway's own Stop, which aborts
    /// the session's embedded agent run with its model call and tools.
    /// With `run_id`, only that run (`runId`), and queued input is left
    /// alone; without, the whole session, and its queued follow-ups are
    /// dropped too (`clearQueued`, #449). Returns OpenClaw's
    /// answer, `{"ok": true, "abortedRunId", "status": "aborted" |
    /// "no-active-run"}`. The default cannot abort.
    async fn abort_session(
        &self,
        agent_id: &str,
        session_key: &str,
        run_id: Option<&str>,
    ) -> Result<Value, AdapterError> {
        let _ = (agent_id, session_key, run_id);
        Err(AdapterError::Unsupported("sessions.abort"))
    }

    /// Delete a session: `sessions.delete` with `key` and `agentId`
    /// (OpenClaw 2026.11.3 `sessions-delete`). OpenClaw drains the
    /// session's active work first, then removes its store entry and
    /// archives its transcript, so restart recovery (which walks the store,
    /// `recoverStore`) has nothing to resume. Returns OpenClaw's answer,
    /// `{"ok": true, "key", "deleted", ...}`. The default cannot delete.
    async fn delete_session(
        &self,
        agent_id: &str,
        session_key: &str,
    ) -> Result<Value, AdapterError> {
        let _ = (agent_id, session_key);
        Err(AdapterError::Unsupported("sessions.delete"))
    }

    /// Delete agent `agent_id` through the gateway: `agents.delete` with
    /// `deleteFiles: false` (OpenClaw 2026.11.3, an `operator.admin`
    /// method). OpenClaw drains the agent's runs, closes its databases,
    /// removes its entry and bindings and purges its session store; its
    /// files stay, for the caller to delete once the gateway no longer
    /// holds them (#1770: a database deleted under a live gateway makes
    /// OpenClaw on Linux kill the whole gateway). `deleteFiles: true` would
    /// move them to the OS trash, which keeps a requester's text. An agent
    /// OpenClaw neither names nor is still deleting (its deletion journal)
    /// is [`AdapterError::NotFound`]: OpenClaw answers `INVALID_REQUEST`
    /// ("not found"), which for an agent the config no longer names is that
    /// answer alone. A deletion cut short (a call that timed out while
    /// OpenClaw went on) is finished by asking again. The default cannot
    /// delete.
    async fn delete_agent(&self, agent_id: &str) -> Result<Value, AdapterError> {
        let _ = agent_id;
        Err(AdapterError::Unsupported("agents.delete"))
    }

    /// The keys of every session agent `agent_id` has, archived ones
    /// included: `sessions.list` with `agentId`, `archived: "all"` (OpenClaw
    /// 2026.11.3; rows under `sessions`, each with `key`). A page that says
    /// it has more, or a row without a key, is an error: callers fail
    /// closed. The default cannot list.
    async fn list_sessions(&self, agent_id: &str) -> Result<Vec<String>, AdapterError> {
        let _ = agent_id;
        Err(AdapterError::Unsupported("sessions.list"))
    }

    /// The running gateway's process ID (`status`'s `pid`), which changes
    /// when the gateway restarts: OpenClaw 2026.11.3 reports no start time
    /// or uptime through its RPCs. `Ok(None)` when the answer names none;
    /// the default knows none.
    async fn gateway_pid(&self) -> Result<Option<u64>, AdapterError> {
        Ok(None)
    }

    /// The `tools.catalog` result for an agent: every tool the agent could
    /// be offered, before its tool policy.
    async fn tools_catalog(&self, agent_id: &str) -> Result<Value, AdapterError>;

    /// The `tools.effective` result for a session: the tools the gateway's
    /// policy leaves for it (`toolAccess.tools[].status`).
    async fn tools_effective(&self, session_key: &str) -> Result<Value, AdapterError>;

    /// `openclaw sandbox explain --agent <agent_id> --json`: the agent's
    /// effective sandbox (mode, backend, workspace access), its sandbox tool
    /// policy as OpenClaw resolved and expanded it, and the elevated gate
    /// (OpenClaw 2026.11.3 `sandbox-explain`, read from the config file).
    /// The default cannot explain.
    async fn sandbox_explain(&self, agent_id: &str) -> Result<Value, AdapterError> {
        let _ = agent_id;
        Err(AdapterError::Unsupported("sandbox explain"))
    }

    /// The config the gateway runs (`config.get`'s `runtimeConfig`), with
    /// secrets redacted by OpenClaw.
    async fn live_config(&self) -> Result<Value, AdapterError>;

    /// The installed OpenClaw version (`openclaw --version`).
    async fn version(&self) -> Result<String, AdapterError>;

    /// The version the running gateway reports (`status`'s
    /// `runtimeVersion`), which can differ from the CLI's until the gateway
    /// restarts after an upgrade. `Ok(None)` when the answer names none;
    /// the default knows none.
    async fn gateway_version(&self) -> Result<Option<String>, AdapterError> {
        Ok(None)
    }

    /// One `status` answer: the gateway's version and pid together, so a
    /// caller that needs both asks once. The default asks
    /// [`Self::gateway_version`] and [`Self::gateway_pid`].
    async fn gateway_status(&self) -> Result<GatewayStatus, AdapterError> {
        Ok(GatewayStatus {
            version: self.gateway_version().await?,
            pid: self.gateway_pid().await?,
        })
    }

    /// The gateway's automations, disabled ones included (`cron.list`),
    /// all of them and from one inventory: `{jobs: [...]}`. An
    /// implementation that can't read the whole list, or only a mix of two
    /// states of it, returns an error, never a part. The default has none.
    async fn cron_list(&self) -> Result<Value, AdapterError> {
        Ok(serde_json::json!({ "jobs": [] }))
    }

    /// The internal hooks the gateway finds for `agent_id` (`hooks.status`,
    /// always with an explicit agent: without one, a config with several
    /// agents and no default answers "agent selection required"):
    /// `{hooks: [{name, source, enabledByConfig, ...}]}`. The default has
    /// none.
    async fn hooks_status(&self, agent_id: &str) -> Result<Value, AdapterError> {
        let _ = agent_id;
        Ok(serde_json::json!({ "hooks": [] }))
    }

    /// The plugins the gateway knows (`plugins.list`, an `operator.read`
    /// method): `{plugins: [{id, origin, enabled, runtime: {state}}, ...]}`
    /// (OpenClaw 2026.11.3: `origin` is `bundled` for the ones that come
    /// with it; `runtime.state` is `active`, `service-failed`, `disabled`
    /// or `unloaded`, from the gateway's live plugin registry). No default
    /// answer: an implementation that can't ask the gateway fails the check.
    async fn plugins_list(&self) -> Result<Value, AdapterError> {
        Err(AdapterError::Protocol(
            "plugins.list is not available from this control".into(),
        ))
    }

    /// The skills the gateway resolves for `agent_id` (`skills.status`, an
    /// `operator.read` method): `{skills: [{name, filePath, source,
    /// modelVisible, ...}, ...]}`, one entry per name after OpenClaw's
    /// precedence. No default answer: an implementation that can't ask the
    /// gateway fails the check.
    async fn skills_status(&self, agent_id: &str) -> Result<Value, AdapterError> {
        let _ = agent_id;
        Err(AdapterError::Protocol(
            "skills.status is not available from this control".into(),
        ))
    }
}

/// Ending a Windows child's whole tree (#1380).
#[cfg(windows)]
mod tree_kill {
    use std::os::windows::process::CommandExt as _;
    use std::process::Stdio;

    /// `CREATE_NO_WINDOW`.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// On drop, `taskkill /T /F` on the child's pid, unless disarmed. Made
    /// after the child and dropped before it: while the child's handle is
    /// open Windows does not give its pid to another process, so only this
    /// child's tree (`cmd.exe` and the Node it started) is ended. The tool
    /// is the system's, by a fixed path, with B's keys' variables (the
    /// starter key's and the Mode 1 model key's) scrubbed from its
    /// environment, as the Hermes supervisor does.
    pub(super) struct Guard(Option<u32>);

    impl Guard {
        pub(super) fn new(pid: Option<u32>) -> Self {
            Self(pid)
        }

        pub(super) fn disarm(&mut self) {
            self.0 = None;
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            let Some(pid) = self.0.take() else {
                return;
            };
            let _ = kill_command(pid)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    /// `taskkill /T /F` on `pid`, by the system's path, without B's keys'
    /// variables in its environment.
    pub(super) fn kill_command(pid: u32) -> std::process::Command {
        let root =
            crate::runtime::hermes::profile::windows_system_root(std::env::var_os("SystemRoot"));
        let mut kill = std::process::Command::new(
            std::path::Path::new(&root)
                .join("System32")
                .join("taskkill.exe"),
        );
        crate::starter::scrub_env(&mut kill);
        kill.args(["/T", "/F", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW);
        kill
    }
}

/// [`OpenClawControl`] through the `openclaw` CLI.
#[derive(Clone)]
pub struct CliControl {
    /// The `openclaw` executable, or the Node that runs it
    /// ([`Self::script`]).
    pub program: PathBuf,
    /// The `openclaw` script given to [`Self::program`] before the
    /// arguments, when the connector names the Node (#1351).
    pub script: Option<PathBuf>,
    /// Environment for it, for example `OPENCLAW_CONFIG_PATH` and
    /// `OPENCLAW_STATE_DIR` when B's OpenClaw does not use the defaults.
    pub env: Vec<(String, String)>,
    /// Working directory (the gateway's cwd reaches prompts; this is the
    /// CLI's own).
    pub cwd: Option<PathBuf>,
    /// Longest a config write may take. A routed write waits for the
    /// gateway's reload; spike #72 saw 30–80 s on the Intel Mac.
    pub patch_timeout: Duration,
    /// Longest a gateway call may take.
    pub call_timeout: Duration,
    /// Most bytes read from the CLI's stdout (a transcript can be large).
    pub max_output_bytes: usize,
    /// Start the CLI with only [`Self::env`], not the connector's own
    /// environment (the contract tests use it, so nothing of the caller's
    /// shell reaches the runtime). Off by default: B's CLI may need `PATH`
    /// and the like.
    pub clear_env: bool,
    /// Backups of B's `openclaw.json` around each config write (#393):
    /// `batonly connector config diff|undo` reads them. `None` in `doctor`,
    /// which writes nothing: with `None` a config write is refused (no
    /// backup, no write) unless [`Self::unbacked_writes`] is set.
    pub backups: Option<std::sync::Arc<crate::config_backup::Watched>>,
    /// Config writes go ahead without [`Self::backups`]: only for a scratch
    /// OpenClaw in tests (the contract tests' own install), never for B's.
    pub unbacked_writes: bool,
}

impl std::fmt::Debug for CliControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The environment may hold paths and secrets: names only.
        let names: Vec<&str> = self.env.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("CliControl")
            .field("program", &self.program)
            .field("script", &self.script)
            .field("env", &names)
            .field("cwd", &self.cwd)
            .finish_non_exhaustive()
    }
}

impl CliControl {
    /// The CLI at `program` with B's environment.
    #[must_use]
    pub fn new(program: PathBuf, env: Vec<(String, String)>) -> Self {
        Self {
            program,
            script: None,
            env,
            cwd: None,
            patch_timeout: Duration::from_secs(180),
            call_timeout: Duration::from_secs(60),
            max_output_bytes: 16 * 1024 * 1024,
            clear_env: false,
            backups: None,
            unbacked_writes: false,
        }
    }

    /// The CLI with `args` and its environment: B's starter key and Mode 1
    /// model key are for the proxy alone (12Q-P-11a, #1598), whatever the
    /// environment this child would inherit or [`Self::env`] holds.
    fn command(&self, args: &[String]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.program);
        // First, whatever follows.
        crate::starter::scrub_env_tokio(&mut cmd);
        // `CREATE_NO_WINDOW`: the OpenClaw command line is a console program;
        // started by the app it would flash a console window (first real Windows pass).
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        if self.clear_env {
            cmd.env_clear();
        }
        if let Some(s) = &self.script {
            cmd.arg(s);
        }
        cmd.args(args)
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        // Again, in case `self.env` named it.
        crate::starter::scrub_env_tokio(&mut cmd);
        cmd
    }

    /// [`Self::run_untimed`], and a call that took [`SLOW_CALL`] or more is
    /// logged with its name and the copy it was about ([`call_label`]: never
    /// an argument that can hold a secret), so a log says which call of a
    /// removal or a start takes the minute (C100, #1818).
    async fn run(
        &self,
        args: &[String],
        stdin: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<(bool, Vec<u8>, Vec<u8>), AdapterError> {
        let started = std::time::Instant::now();
        let r = self.run_untimed(args, stdin, timeout).await;
        let took = started.elapsed();
        if took >= SLOW_CALL {
            batonly_core::elog!(
                "batonly-connector: OpenClaw call {} took {} ms{}",
                call_label(args),
                took.as_millis(),
                if r.is_err() { " and failed" } else { "" }
            );
        }
        r
    }

    /// Run the CLI: (exit status ok, stdout, stderr). Stdout over
    /// [`Self::max_output_bytes`] is an error; stderr is cut to 64 KiB.
    async fn run_untimed(
        &self,
        args: &[String],
        stdin: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Result<(bool, Vec<u8>, Vec<u8>), AdapterError> {
        let mut cmd = self.command(args);
        cmd.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
        if let Some(d) = &self.cwd {
            cmd.current_dir(d);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| unreachable(format!("{CANNOT_RUN}: {e}")))?;
        // A `.cmd` shim (#1380) makes the child `cmd.exe` and Node its
        // child: ending only the child on a timeout or a dropped call would
        // leave Node running. The guard ends the whole tree (while the
        // child's handle keeps the pid ours), and is disarmed once the
        // child has exited.
        #[cfg(windows)]
        let mut tree = tree_kill::Guard::new(child.id());
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(&input)
                .await
                .map_err(|e| AdapterError::Protocol(format!("openclaw stdin: {e}")))?;
            drop(pipe);
        }
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(AdapterError::Protocol("openclaw CLI pipes".into()));
        };
        let max = self.max_output_bytes;
        // Borrowed, not moved in: on a timeout the child (and so its pid)
        // outlives the cancelled read, for the guard above.
        let waiting = &mut child;
        let work = async move {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut so = stdout.take(max as u64 + 1);
            let mut se = stderr.take(64 * 1024);
            let read_out = so.read_to_end(&mut out);
            let read_err = se.read_to_end(&mut err);
            let (a, b) = tokio::join!(read_out, read_err);
            a.and(b)
                .map_err(|e| unreachable(format!("openclaw CLI: {e}")))?;
            if out.len() > max {
                return Err(AdapterError::ResponseTooLarge);
            }
            let status = waiting
                .wait()
                .await
                .map_err(|e| unreachable(format!("openclaw CLI: {e}")))?;
            Ok((status.success(), out, err))
        };
        let result = tokio::time::timeout(timeout, work)
            .await
            .map_err(|_| unreachable("openclaw CLI timed out"))?;
        // Only a child that has exited is let go; after a read error it may
        // still run, and the guard ends its tree.
        #[cfg(windows)]
        if result.is_ok() {
            tree.disarm();
        }
        result
    }

    /// `openclaw gateway call <method> --params <json> --json`, parsed:
    /// for a call that changes something, tried once.
    async fn gateway_call(&self, method: &str, params: &Value) -> Result<Value, AdapterError> {
        self.gateway_call_within(method, params, self.call_timeout)
            .await
            .0
    }

    /// [`Self::gateway_call`] for a read-only method: a try that got no
    /// answer ([`run_got_no_answer`], [`is_no_answer_code`]) is retried,
    /// within [`Self::call_timeout`] for all the tries together
    /// ([`super::retry`], #528).
    async fn gateway_read(&self, method: &str, params: &Value) -> Result<Value, AdapterError> {
        super::retry::read_with_retry(
            method,
            self.call_timeout,
            || true,
            |left| async move {
                match self.gateway_call_within(method, params, left).await {
                    (Err(e), true) => super::retry::Try::NoAnswer(e),
                    (r, _) => super::retry::Try::Done(r),
                }
            },
        )
        .await
        .map_err(super::retry::after_tries)
    }

    /// One `gateway call` run, given at most `timeout`, and whether it got
    /// no answer.
    async fn gateway_call_within(
        &self,
        method: &str,
        params: &Value,
        timeout: Duration,
    ) -> (Result<Value, AdapterError>, bool) {
        let cli_ms = cli_timeout(timeout).as_millis().to_string();
        let args: Vec<String> = [
            "gateway",
            "call",
            method,
            "--params",
            &params.to_string(),
            "--json",
            "--timeout",
            &cli_ms,
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        match self.run(&args, None, timeout).await {
            Ok((ok, stdout, stderr)) => parse_call_answer(method, ok, &stdout, &stderr),
            Err(e) => {
                let no_answer = run_got_no_answer(&e);
                (Err(e), no_answer)
            }
        }
    }
}

/// What `openclaw gateway call` is given as its own `--timeout` for a run
/// the connector bounds at `budget`: the budget less a margin (1 s, or half
/// a budget under 2 s), so the connector's bound still fires first. Without
/// it the CLI gives up after its default of 10 s (OpenClaw 2026.11.3
/// `DEFAULT_GATEWAY_RPC_TIMEOUT_MS`), and a slower write that the gateway
/// still finishes (an `agents.delete` of 11 s, Tess on 16 Dec) reads as an
/// unreachable gateway (#1770 follow-up).
pub(crate) fn cli_timeout(budget: Duration) -> Duration {
    let margin = (budget / 2).min(Duration::from_secs(1));
    budget.saturating_sub(margin).max(Duration::from_millis(1))
}

/// OpenClaw's `--json` failure envelope: `{"ok": false, "error": {"code",
/// "message", "retryable"}}`. Only the code and whether it is retryable are
/// kept (messages can echo config values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliFailure {
    pub code: String,
    pub retryable: bool,
}

pub(crate) fn cli_failure(v: &Value) -> Option<CliFailure> {
    if v.get("ok") != Some(&Value::Bool(false)) {
        return None;
    }
    let e = v.get("error")?;
    Some(CliFailure {
        code: e
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(64)
            .collect(),
        retryable: e.get("retryable").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// [`parse_call_answer`]'s result alone.
#[cfg(test)]
fn parse_call(method: &str, ok: bool, stdout: &[u8], stderr: &[u8]) -> Result<Value, AdapterError> {
    parse_call_answer(method, ok, stdout, stderr).0
}

/// Map one gateway call's output: the JSON result, or an error built from
/// OpenClaw's failure code only (never the raw output, which may hold
/// config values); and whether the CLI got no answer from the gateway
/// ([`is_no_answer_code`]). A transport code ([`is_transport_code`])
/// gives [`unreachable`]; other failures, output that is not JSON and a
/// failed exit are answers.
fn parse_call_answer(
    method: &str,
    ok: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> (Result<Value, AdapterError>, bool) {
    let parsed: Option<Value> = serde_json::from_slice(stdout).ok();
    if let Some(f) = parsed.as_ref().and_then(cli_failure) {
        let why = format!(
            "openclaw {method} failed: {}{}",
            f.code,
            if f.retryable { " (retryable)" } else { "" }
        );
        let e = if is_transport_code(&f) {
            unreachable(why)
        } else {
            AdapterError::Unavailable(why)
        };
        return (Err(e), is_no_answer_code(&f));
    }
    let r = match parsed {
        Some(v) if ok => Ok(v),
        Some(_) => Err(AdapterError::Unavailable(format!(
            "openclaw {method} exited with an error"
        ))),
        None => Err(AdapterError::Unavailable(format!(
            "openclaw {method}: no JSON output ({} bytes on stderr)",
            stderr.len()
        ))),
    };
    (r, false)
}

/// The most sessions one `sessions.list` page asks for.
const SESSION_LIST_LIMIT: u32 = 1000;

/// The session keys of a `sessions.list` answer: every row of `sessions`
/// must have a string `key`, and the page must be the whole list.
pub(crate) fn session_keys(v: &Value) -> Result<Vec<String>, AdapterError> {
    let bad = |why: &str| AdapterError::Protocol(format!("sessions.list: {why}"));
    if v.get("hasMore").and_then(Value::as_bool) != Some(false) {
        return Err(bad("not the whole list (hasMore)"));
    }
    v.get("sessions")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("no sessions"))?
        .iter()
        .map(|r| {
            r.get("key")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| bad("a row without a key"))
        })
        .collect()
}

/// `sandbox explain --json` output: the JSON object (past any banner line
/// the CLI prints first), from a run that succeeded. Never echoes output.
pub(crate) fn parse_explain(ok: bool, stdout: &[u8]) -> Result<Value, AdapterError> {
    let text = String::from_utf8_lossy(stdout);
    let parsed: Option<Value> = text
        .find('{')
        .and_then(|i| serde_json::from_str(text[i..].trim()).ok())
        .filter(Value::is_object);
    match parsed {
        Some(v) if ok => Ok(v),
        _ => Err(AdapterError::Unavailable(
            "openclaw sandbox explain gave no JSON explanation".into(),
        )),
    }
}

/// Whether CLI output is a version line `OpenClaw <version> (<commit>)`;
/// returns the version.
pub(crate) fn parse_version_line(out: &str) -> Option<String> {
    let line = out.lines().find(|l| !l.trim().is_empty())?.trim();
    let rest = line.strip_prefix("OpenClaw ")?;
    let v = rest.split_whitespace().next()?;
    v.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        .then(|| v.to_owned())
}

/// What a config patch is for, as a backup's reason: the top-level and
/// second-level keys it sets (`agents.entries`, `tools.agentToAgent`).
fn patch_reason(patch: &Value) -> String {
    let mut keys = Vec::new();
    if let Value::Object(top) = patch {
        for (k, v) in top {
            match v {
                Value::Object(sub) if !sub.is_empty() => {
                    keys.extend(sub.keys().map(|s| format!("{k}.{s}")));
                }
                _ => keys.push(k.clone()),
            }
        }
    }
    format!("config patch: {}", keys.join(", "))
}

#[async_trait]
impl OpenClawControl for CliControl {
    async fn patch_config(
        &self,
        patch: &Value,
        replace_paths: &[String],
    ) -> Result<(), AdapterError> {
        let mut args = vec![
            "config".to_owned(),
            "patch".to_owned(),
            "--stdin".to_owned(),
        ];
        for p in replace_paths {
            args.push("--replace-path".to_owned());
            args.push(p.clone());
        }
        let body = serde_json::to_vec(patch).map_err(|e| AdapterError::Protocol(e.to_string()))?;
        let run = self.run(&args, Some(body), self.patch_timeout);
        let (ok, stdout, _) = match &self.backups {
            Some(b) => b.write(&patch_reason(patch), run).await?,
            None if self.unbacked_writes => run.await?,
            // Every writer must attach the backups first (B-01, #393).
            None => {
                return Err(AdapterError::Protocol(
                    "not writing OpenClaw's config: no backup store is attached".into(),
                ));
            }
        };
        let parsed: Option<Value> = serde_json::from_slice(&stdout).ok();
        if let Some(f) = parsed.as_ref().and_then(cli_failure) {
            return Err(AdapterError::Protocol(format!(
                "openclaw config patch failed: {}",
                f.code
            )));
        }
        if ok {
            Ok(())
        } else {
            Err(AdapterError::Protocol(
                "openclaw config patch exited with an error".into(),
            ))
        }
    }

    async fn chat_history(
        &self,
        session_key: &str,
        limit: u32,
    ) -> Result<Option<Value>, AdapterError> {
        let v = self
            .gateway_read(
                "chat.history",
                &serde_json::json!({ "sessionKey": session_key, "limit": limit }),
            )
            .await?;
        Ok(history_or_none(v))
    }

    async fn abort_session(
        &self,
        agent_id: &str,
        session_key: &str,
        run_id: Option<&str>,
    ) -> Result<Value, AdapterError> {
        // The CLI sends `sessions.abort` as a local operator stop
        // (`callGatewayLeastPrivilege`: `localCliAbort`).
        let mut params = serde_json::json!({ "key": session_key, "agentId": agent_id });
        if let Some(r) = run_id {
            params["runId"] = serde_json::json!(r);
        } else {
            // A session-wide stop also drops follow-ups queued in the
            // session (OpenClaw 2026.11.3 `sessions-abort`: `clearQueued`,
            // refused with a `runId`), so none runs after it (#449).
            params["clearQueued"] = serde_json::json!(true);
        }
        self.gateway_call("sessions.abort", &params).await
    }

    async fn delete_session(
        &self,
        agent_id: &str,
        session_key: &str,
    ) -> Result<Value, AdapterError> {
        self.gateway_call(
            "sessions.delete",
            &serde_json::json!({ "key": session_key, "agentId": agent_id }),
        )
        .await
    }

    async fn delete_agent(&self, agent_id: &str) -> Result<Value, AdapterError> {
        self.gateway_call(
            "agents.delete",
            &serde_json::json!({ "agentId": agent_id, "deleteFiles": false }),
        )
        .await
        .map_err(|e| match e {
            AdapterError::Unavailable(why) if why.ends_with("failed: INVALID_REQUEST") => {
                AdapterError::NotFound
            }
            e => e,
        })
    }

    async fn list_sessions(&self, agent_id: &str) -> Result<Vec<String>, AdapterError> {
        let v = self
            .gateway_read(
                "sessions.list",
                &serde_json::json!({ "agentId": agent_id, "archived": "all", "limit": SESSION_LIST_LIMIT }),
            )
            .await?;
        session_keys(&v)
    }

    async fn gateway_pid(&self) -> Result<Option<u64>, AdapterError> {
        Ok(self.gateway_status().await?.pid)
    }

    async fn tools_catalog(&self, agent_id: &str) -> Result<Value, AdapterError> {
        self.gateway_read("tools.catalog", &serde_json::json!({ "agentId": agent_id }))
            .await
    }

    async fn tools_effective(&self, session_key: &str) -> Result<Value, AdapterError> {
        self.gateway_read(
            "tools.effective",
            &serde_json::json!({ "sessionKey": session_key }),
        )
        .await
    }

    async fn sandbox_explain(&self, agent_id: &str) -> Result<Value, AdapterError> {
        let args: Vec<String> = ["sandbox", "explain", "--agent", agent_id, "--json"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let (ok, stdout, _) = self.run(&args, None, self.call_timeout).await?;
        parse_explain(ok, &stdout)
    }

    async fn live_config(&self) -> Result<Value, AdapterError> {
        let v = self
            .gateway_read("config.get", &serde_json::json!({}))
            .await?;
        // config.get reads the config file: when it is invalid (a heartbeat
        // `every` OpenClaw cannot parse, say), the gateway keeps running its
        // last valid config and `runtimeConfig` is empty (2026.11.3,
        // `redactConfigSnapshot`), so nothing here says what runs (#183).
        if v.get("valid") == Some(&Value::Bool(false)) {
            return Err(AdapterError::Protocol(
                "config.get reports OpenClaw's config file invalid (the gateway keeps running its last valid config); run `openclaw config validate`".into(),
            ));
        }
        v.get("runtimeConfig")
            .filter(|c| c.is_object())
            .cloned()
            .ok_or_else(|| AdapterError::Protocol("config.get has no runtimeConfig".into()))
    }

    async fn version(&self) -> Result<String, AdapterError> {
        let (ok, stdout, _) = self
            .run(&["--version".to_owned()], None, self.call_timeout)
            .await?;
        let text = String::from_utf8_lossy(&stdout);
        match parse_version_line(&text) {
            Some(v) if ok => Ok(v),
            _ => Err(AdapterError::Unavailable(
                "openclaw --version gave no version".into(),
            )),
        }
    }

    async fn cron_list(&self) -> Result<Value, AdapterError> {
        // A release that does not know the sort and preview parameters
        // answers INVALID_REQUEST: asked again without them, from then on.
        let full = std::sync::atomic::AtomicBool::new(true);
        let full = &full;
        cron_pages(|offset| async move {
            use std::sync::atomic::Ordering::Relaxed;
            if full.load(Relaxed) {
                match self
                    .gateway_read("cron.list", &cron_list_params(offset, true))
                    .await
                {
                    Err(AdapterError::Unavailable(m)) if m.contains("INVALID_REQUEST") => {
                        full.store(false, Relaxed);
                    }
                    answer => return answer,
                }
            }
            self.gateway_read("cron.list", &cron_list_params(offset, false))
                .await
        })
        .await
    }

    async fn hooks_status(&self, agent_id: &str) -> Result<Value, AdapterError> {
        self.gateway_read("hooks.status", &serde_json::json!({ "agentId": agent_id }))
            .await
    }

    async fn plugins_list(&self) -> Result<Value, AdapterError> {
        self.gateway_read("plugins.list", &serde_json::json!({}))
            .await
    }

    async fn skills_status(&self, agent_id: &str) -> Result<Value, AdapterError> {
        self.gateway_read("skills.status", &serde_json::json!({ "agentId": agent_id }))
            .await
    }

    async fn gateway_version(&self) -> Result<Option<String>, AdapterError> {
        Ok(self.gateway_status().await?.version)
    }

    async fn gateway_status(&self) -> Result<GatewayStatus, AdapterError> {
        let v = self.gateway_read("status", &serde_json::json!({})).await?;
        Ok(GatewayStatus::of(&v))
    }
}

/// A `chat.history` result, or `None` when it names no session. OpenClaw
/// 2026.11.3 answers a key it has no session for with success, no
/// messages and a null `sessionId` (fixture `openclaw-chat-history-missing`).
pub(crate) fn history_or_none(v: Value) -> Option<Value> {
    let id = |x: Option<&Value>| x.is_some_and(|s| s.as_str().is_some_and(|s| !s.is_empty()));
    let has_session = id(v.get("sessionId"))
        || id(v.pointer("/sessionInfo/sessionId"))
        || v.get("messages")
            .and_then(Value::as_array)
            .is_some_and(|m| !m.is_empty());
    has_session.then_some(v)
}

#[cfg(test)]
#[path = "control_call_label_tests.rs"]
mod call_label_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// #1598: the OpenClaw CLI is started without B's Mode 1 model key's
    /// variables: inherited, or named again in [`CliControl::env`], with or
    /// without a cleared environment.
    #[test]
    fn the_openclaw_cli_gets_no_model_key() {
        use crate::starter::model_key_check::{CUSTOM_ENV, FAKE_KEY, assert_scrubbed};
        let mut c = CliControl::new(
            "openclaw".into(),
            vec![
                (CUSTOM_ENV.to_owned(), FAKE_KEY.to_owned()),
                ("OPENCLAW_STATE_DIR".to_owned(), "/state".to_owned()),
            ],
        );
        // Inherited: every name is taken out.
        assert_scrubbed(|| c.command(&["status".to_owned()]).into_std());
        // Cleared (std records no removal then, there being nothing to
        // inherit): no name is set, even the one `env` gave.
        c.clear_env = true;
        let names = crate::starter::model_key_check::note();
        let cmd = c.command(&["status".to_owned()]);
        let set: Vec<_> = cmd
            .as_std()
            .get_envs()
            .filter(|(k, v)| v.is_some() && names.iter().any(|n| k == n))
            .map(|(k, _)| k.to_owned())
            .collect();
        assert!(set.is_empty(), "the cleared CLI is given {set:?}");
        // The rest of `env` still reaches it.
        assert!(
            cmd.as_std()
                .get_envs()
                .any(|(k, v)| k == "OPENCLAW_STATE_DIR" && v.is_some())
        );
    }

    /// #1598 (Windows): the `taskkill` that ends the CLI's tree is started
    /// without B's Mode 1 model key's variables.
    #[cfg(windows)]
    #[test]
    fn the_cli_tree_kill_gets_no_model_key() {
        crate::starter::model_key_check::assert_scrubbed(|| tree_kill::kill_command(1));
    }

    /// #1380 (Windows): a call that times out through an `openclaw.cmd`
    /// ends the whole tree. The `.cmd` starts a copy of `ping.exe` (named
    /// to this test, so no other process is mistaken for it) for a minute;
    /// after the timeout none of that name is left running.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_timeout_ends_the_node_behind_a_cmd_shim_too() {
        let d = tempfile::tempdir().unwrap();
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let ping = std::path::Path::new(&root)
            .join("System32")
            .join("ping.exe");
        let tool = d.path().join("bob1380tree.exe");
        std::fs::copy(&ping, &tool).unwrap();
        let shim = d.path().join("openclaw.cmd");
        std::fs::write(
            &shim,
            format!(
                "@echo off\r\n\"{}\" -n 60 127.0.0.1 > nul\r\n",
                tool.display()
            ),
        )
        .unwrap();
        let mut c = CliControl::new(shim, Vec::new());
        c.call_timeout = Duration::from_secs(3);
        assert!(c.version().await.is_err());
        // Windows finishes tearing a killed process down a moment after the
        // kill returns (more slowly under load): wait, bounded, for the tool
        // to be gone before counting it.
        let count = || {
            let mut system = sysinfo::System::new();
            system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            system
                .processes_by_exact_name("bob1380tree.exe".as_ref())
                .count()
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut left = count();
        while left > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
            left = count();
        }
        assert_eq!(left, 0, "the tool the shim started is still running");
    }

    /// B-01 (#393): a control with no backup store refuses a config write
    /// before it runs the CLI (the program here does not exist: running it
    /// would be an unreachable error instead), unless it is a scratch
    /// install's (`unbacked_writes`).
    #[tokio::test]
    async fn no_backup_no_config_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = CliControl::new(dir.path().join("no-openclaw"), Vec::new());
        let e = c
            .patch_config(&serde_json::json!({"a": 1}), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(&e, AdapterError::Protocol(m) if m.contains("no backup store")),
            "{e:?}"
        );
        c.unbacked_writes = true;
        let e = c
            .patch_config(&serde_json::json!({"a": 1}), &[])
            .await
            .unwrap_err();
        assert!(
            !matches!(&e, AdapterError::Protocol(m) if m.contains("no backup store")),
            "{e:?}"
        );
    }

    #[test]
    fn json_failures_map_by_code_only() {
        let out = br#"{"ok":false,"error":{"type":"gateway_request_error","code":"INVALID_REQUEST","message":"secret=abc","retryable":false}}"#;
        let e = parse_call("config.get", false, out, b"").unwrap_err();
        let AdapterError::Unavailable(m) = e else {
            panic!("{e:?}")
        };
        assert!(
            m.contains("INVALID_REQUEST") && !m.contains("secret"),
            "{m}"
        );
        // Not JSON at all: no output echoed.
        let e = parse_call("x", false, b"token=hunter2\n", b"boom").unwrap_err();
        assert!(!format!("{e}").contains("hunter2"));
        assert_eq!(
            parse_call("x", true, br#"{"a":1}"#, b"").unwrap(),
            serde_json::json!({"a":1})
        );
    }

    /// #393: a config write through the CLI is backed up before it runs
    /// and the result recorded after, so `config diff` and `undo` see it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_config_patch_is_backed_up_first_and_recorded_after() {
        use crate::config_backup::{Store, Watched};
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("openclaw.json");
        std::fs::write(&file, r#"{"mine":1}"#).unwrap();
        let mut c = script(
            d.path(),
            &format!(
                "cat >/dev/null; printf '{{\"mine\":1,\"rh\":2}}' > '{}'; echo '{{}}'",
                file.display()
            ),
        );
        let data = d.path().join("data");
        c.backups = Some(std::sync::Arc::new(Watched::open(&data, &file).unwrap()));
        c.patch_config(
            &serde_json::json!({"rh": 2, "tools": {"agentToAgent": {}}}),
            &[],
        )
        .await
        .unwrap();
        let store = Store::open(&data).unwrap();
        let all = store.list().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].reason, "config patch: rh, tools.agentToAgent");
        assert_eq!(
            std::fs::read_to_string(
                d.path()
                    .join("data/connector/config-backups/files")
                    .join(format!("{}.json", all[0].id))
            )
            .unwrap(),
            r#"{"mine":1}"#
        );
        assert!(all[0].after.is_some());
        let lines: Vec<String> = store
            .diff(&all[0].id)
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(lines, ["+ rh = 2"]);
    }

    /// #393: no backup, no write.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_config_patch_whose_backup_fails_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        // A folder where the file should be: it cannot be read to back up.
        let file = d.path().join("openclaw.json");
        std::fs::create_dir(&file).unwrap();
        let ran = d.path().join("ran");
        let mut c = script(d.path(), &format!("touch '{}'; echo '{{}}'", ran.display()));
        c.backups = Some(std::sync::Arc::new(
            crate::config_backup::Watched::open(&d.path().join("data"), &file).unwrap(),
        ));
        let e = c
            .patch_config(&serde_json::json!({"rh": 2}), &[])
            .await
            .unwrap_err();
        assert!(e.to_string().contains("backup failed"), "{e}");
        assert!(!ran.exists());
    }

    /// A `CliControl` whose `openclaw` is a shell script running `body`.
    #[cfg(unix)]
    fn script(dir: &std::path::Path, body: &str) -> CliControl {
        script_with_timeout(dir, body, Duration::from_millis(500))
    }

    /// A fake `openclaw` CLI running `body`, in a file of its own (named
    /// after a hash of `body`), so cases never rewrite a script another
    /// case's child may still have open.
    #[cfg(unix)]
    fn script_with_timeout(dir: &std::path::Path, body: &str, timeout: Duration) -> CliControl {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        body.hash(&mut h);
        let sub = dir.join(format!("{:016x}", h.finish()));
        std::fs::create_dir_all(&sub).unwrap();
        let p = sub.join("openclaw");
        // Never run while a writable descriptor to it is open (ETXTBSY
        // reads as an unreachable gateway, and no run is counted).
        crate::runtime::hermes::write_test_executable(&p, &format!("#!/bin/sh\n{body}\n"));
        let mut c = CliControl::new(p, Vec::new());
        c.call_timeout = timeout;
        c.unbacked_writes = true;
        c
    }

    /// The CLI waits as long as the connector does, less a margin, so a slow
    /// gateway write (an 11 s `agents.delete`) is not cut at the CLI's own
    /// 10 s default; the connector's bound still fires first.
    #[test]
    fn the_cli_is_given_the_connectors_budget() {
        assert_eq!(
            cli_timeout(Duration::from_secs(60)),
            Duration::from_secs(59)
        );
        assert_eq!(cli_timeout(Duration::from_secs(3)), Duration::from_secs(2));
        assert_eq!(
            cli_timeout(Duration::from_secs(1)),
            Duration::from_millis(500)
        );
        assert!(cli_timeout(Duration::ZERO) > Duration::ZERO);
        for b in [1_u64, 2, 3, 10, 60] {
            assert!(cli_timeout(Duration::from_secs(b)) < Duration::from_secs(b));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_gateway_call_carries_its_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("args");
        let c = script_with_timeout(
            dir.path(),
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\necho '{{\"ok\": true, \"agentId\": \"x\"}}'",
                log.display()
            ),
            Duration::from_secs(60),
        );
        c.delete_agent("rh-req-0123456789ab").await.unwrap();
        let args = std::fs::read_to_string(&log).unwrap();
        let args: Vec<&str> = args.lines().collect();
        let at = args
            .iter()
            .position(|a| *a == "--timeout")
            .expect("--timeout");
        assert_eq!(args[at + 1], "59000", "{args:?}");
        assert_eq!(&args[..3], ["gateway", "call", "agents.delete"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_transport_failures_are_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        // Scripts that answer get a generous timeout: the first run of a new
        // executable on macOS (seen at 0.6-3.2 s) or a loaded workspace run
        // can exceed a short one, and a timeout reads as unreachable (#180).
        // Only the hang case relies on the short timeout.
        let answering = Duration::from_secs(30);
        let live = |body: &str| {
            let c = script_with_timeout(dir.path(), body, answering);
            async move { c.live_config().await.unwrap_err() }
        };
        // No answer: a down or hung gateway (UNKNOWN, seen live in #39), a
        // retryable failure, a CLI that times out or does not exist.
        for body in [
            r#"echo '{"ok":false,"error":{"code":"UNKNOWN"}}'; exit 1"#,
            r#"echo '{"ok":false,"error":{"code":"UNAVAILABLE"}}'; exit 1"#,
            r#"echo '{"ok":false,"error":{"code":"X","retryable":true}}'; exit 1"#,
        ] {
            let e = live(body).await;
            assert!(is_unreachable(&e), "{body}: {e}");
        }
        let hung = script(dir.path(), "sleep 5");
        let e = hung.live_config().await.unwrap_err();
        assert!(is_unreachable(&e), "sleep 5: {e}");
        assert!(e.to_string().contains("timed out"), "sleep 5: {e}");
        let missing = CliControl::new(dir.path().join("nope"), Vec::new());
        assert!(is_unreachable(&missing.live_config().await.unwrap_err()));
        // Answers: an auth refusal, garbled output, no or a non-object
        // runtimeConfig, a failed exit with JSON.
        for body in [
            r#"echo '{"ok":false,"error":{"code":"UNAUTHORIZED"}}'; exit 1"#,
            "echo 'not json'",
            r#"echo '{"ok":true}'"#,
            r#"echo '{"runtimeConfig":[1]}'"#,
            r#"echo '{"runtimeConfig":{}}'; exit 1"#,
            r#"echo '{"valid":false,"runtimeConfig":{}}'"#,
        ] {
            let e = live(body).await;
            assert!(!is_unreachable(&e), "{body}: {e}");
        }
        let ok = script_with_timeout(dir.path(), r#"echo '{"runtimeConfig":{"a":1}}'"#, answering);
        assert_eq!(ok.live_config().await.unwrap(), serde_json::json!({"a":1}));
    }

    /// A fake CLI that counts its runs in `<dir>/runs` and runs `first` on
    /// its first run, `then` on the others.
    #[cfg(unix)]
    fn counting(dir: &std::path::Path, first: &str, then: &str, timeout: Duration) -> CliControl {
        let runs = dir.join("runs");
        script_with_timeout(
            dir,
            &format!(
                "n=$(cat '{r}' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{r}.tmp'; mv '{r}.tmp' '{r}'\nif [ $n -eq 1 ]; then {first}; fi\n{then}",
                r = runs.display()
            ),
            timeout,
        )
    }

    #[cfg(unix)]
    fn runs(dir: &std::path::Path) -> u32 {
        // The script writes its counter (atomically, by a rename) as its
        // first act; wait, bounded and without sleeping, for the file of a
        // run that was started, rather than reading a missing file as 0.
        let end = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(s) = std::fs::read_to_string(dir.join("runs")) {
                return s.trim().parse().unwrap();
            }
            assert!(
                std::time::Instant::now() < end,
                "the fake CLI never wrote its run counter"
            );
            std::thread::yield_now();
        }
    }

    /// #528: only `UNKNOWN`, `TIMEOUT` and a failed run count as no answer;
    /// an answered retryable code is final for a read; inside
    /// `without_retries` a read is tried once.
    #[cfg(unix)]
    #[tokio::test]
    async fn which_failures_a_read_retries() {
        let unknown = r#"echo '{"ok":false,"error":{"code":"UNKNOWN"}}'; exit 1"#;
        let answering = Duration::from_secs(30);
        // An answered retryable failure (UNAVAILABLE, a rate limit): still
        // unreachable for the live check, but final for the read.
        for body in [
            r#"echo '{"ok":false,"error":{"code":"UNAVAILABLE"}}'; exit 1"#,
            r#"echo '{"ok":false,"error":{"code":"RATE_LIMITED","retryable":true}}'; exit 1"#,
        ] {
            let d = tempfile::tempdir().unwrap();
            let c = counting(d.path(), "true", body, answering);
            assert!(
                is_unreachable(&c.live_config().await.unwrap_err()),
                "{body}"
            );
            assert_eq!(runs(d.path()), 1, "{body}");
        }
        // TIMEOUT is no answer: retried.
        let d = tempfile::tempdir().unwrap();
        let c = counting(
            d.path(),
            r#"echo '{"ok":false,"error":{"code":"TIMEOUT"}}'; exit 1"#,
            r#"echo '{"runtimeConfig":{"a":1}}'"#,
            answering,
        );
        assert!(c.live_config().await.is_ok());
        assert_eq!(runs(d.path()), 2);
        // Inside `without_retries` (the stop path): one run.
        let d = tempfile::tempdir().unwrap();
        let c = counting(
            d.path(),
            unknown,
            r#"echo '{"sessionId":"s","messages":[]}'"#,
            answering,
        );
        let once = super::super::retry::without_retries(c.chat_history("k", 1)).await;
        assert!(is_unreachable(&once.unwrap_err()));
        assert_eq!(runs(d.path()), 1);
    }

    /// #528: a read-only call that got no answer is tried again; an answer
    /// (a result or an answered error) is final, and writes are made once.
    #[cfg(unix)]
    #[tokio::test]
    async fn read_only_calls_retry_a_transient_failure() {
        let unknown = r#"echo '{"ok":false,"error":{"code":"UNKNOWN"}}'; exit 1"#;
        let answering = Duration::from_secs(30);
        // UNKNOWN once, then an answer: the call succeeds, on the second run.
        let d = tempfile::tempdir().unwrap();
        let c = counting(
            d.path(),
            unknown,
            r#"echo '{"runtimeConfig":{"a":1}}'"#,
            answering,
        );
        assert_eq!(c.live_config().await.unwrap(), serde_json::json!({"a":1}));
        assert_eq!(runs(d.path()), 2);
        // The same for chat.history and status.
        let d = tempfile::tempdir().unwrap();
        let c = counting(
            d.path(),
            unknown,
            r#"echo '{"sessionId":"s","messages":[]}'"#,
            answering,
        );
        assert!(c.chat_history("k", 1).await.unwrap().is_some());
        assert_eq!(runs(d.path()), 2);
        let d = tempfile::tempdir().unwrap();
        let c = counting(
            d.path(),
            "sleep 30",
            r#"echo '{"runtimeVersion":"2026.11.3","pid":7}'"#,
            Duration::from_secs(10),
        );
        // A try that timed out used the whole budget: no time to retry.
        let t0 = std::time::Instant::now();
        let e = c.gateway_status().await.unwrap_err();
        assert!(
            is_unreachable(&e) && e.to_string().contains("timed out"),
            "{e}"
        );
        assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
        assert_eq!(runs(d.path()), 1);
        assert_eq!(c.gateway_status().await.unwrap().pid, Some(7));

        // No answer every time: unavailable with the last error, after three
        // tries.
        let d = tempfile::tempdir().unwrap();
        let c = counting(d.path(), "true", unknown, answering);
        let e = c.live_config().await.unwrap_err();
        assert!(is_unreachable(&e), "{e}");
        let m = e.to_string();
        assert!(
            m.contains("config.get failed: UNKNOWN") && m.contains("no answer to 3 tries"),
            "{m}"
        );
        assert_eq!(runs(d.path()), 3);

        // An answered error: no retry.
        let d = tempfile::tempdir().unwrap();
        let c = counting(
            d.path(),
            "true",
            r#"echo '{"ok":false,"error":{"code":"UNAUTHORIZED"}}'; exit 1"#,
            answering,
        );
        let e = c.live_config().await.unwrap_err();
        assert!(
            !is_unreachable(&e) && e.to_string().contains("UNAUTHORIZED"),
            "{e}"
        );
        assert_eq!(runs(d.path()), 1);

        // Writes keep their behaviour: one run.
        let d = tempfile::tempdir().unwrap();
        let c = counting(d.path(), "true", unknown, answering);
        assert!(is_unreachable(
            &c.abort_session("a", "k", None).await.unwrap_err()
        ));
        assert!(c.delete_session("a", "k").await.is_err());
        assert!(c.patch_config(&serde_json::json!({}), &[]).await.is_err());
        assert_eq!(runs(d.path()), 3);

        // A CLI that cannot be started is not retried (nothing to wait for).
        let missing = CliControl::new(d.path().join("nope"), Vec::new());
        let e = missing.live_config().await.unwrap_err();
        assert!(is_unreachable(&e) && !run_got_no_answer(&e), "{e}");
    }

    /// A `cron.list` inventory of `total` jobs named `j<start>..`, as
    /// 2026.11.3 pages it.
    fn cron_page(revision: &str, total: u64, offset: u64) -> Value {
        let end = (offset + CRON_PAGE_LIMIT).min(total);
        let more = end < total;
        serde_json::json!({
            "jobs": (offset.min(total)..end)
                .map(|i| serde_json::json!({"id": format!("j{i}")}))
                .collect::<Vec<_>>(),
            "snapshotRevision": revision, "total": total,
            "offset": offset.min(total), "limit": CRON_PAGE_LIMIT,
            "hasMore": more,
            "nextOffset": if more { Value::from(end) } else { Value::Null },
        })
    }

    fn cron_ids(v: &Value) -> Vec<String> {
        v["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| j["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// `cron.list` is read to its last page from one inventory; a list
    /// that changes between pages is read again.
    #[tokio::test]
    async fn cron_list_pages_are_read_from_one_inventory() {
        use std::sync::Mutex;
        // 450 jobs in pages of 200.
        let asked = Mutex::new(Vec::new());
        let all = cron_pages(|offset| {
            asked.lock().unwrap().push(offset);
            async move { Ok(cron_page("sha256:a", 450, offset)) }
        })
        .await
        .unwrap();
        assert_eq!(*asked.lock().unwrap(), [0, 200, 400]);
        let got = cron_ids(&all);
        assert_eq!(got.len(), 450);
        assert_eq!((got[0].as_str(), got[449].as_str()), ("j0", "j449"));
        // One page, and none.
        for total in [1, 0] {
            let v = cron_pages(|o| async move { Ok(cron_page("sha256:a", total, o)) })
                .await
                .unwrap();
            assert_eq!(cron_ids(&v).len() as u64, total);
        }
        // A job is added after the first page: the revision and the total
        // change, so the read starts over and returns the new inventory
        // whole, not a mix of the two.
        let asked = Mutex::new(Vec::new());
        let v = cron_pages(|offset| {
            let n = {
                let mut a = asked.lock().unwrap();
                a.push(offset);
                a.len()
            };
            async move {
                Ok(if n == 1 {
                    cron_page("sha256:a", 250, offset)
                } else {
                    cron_page("sha256:b", 251, offset)
                })
            }
        })
        .await
        .unwrap();
        assert_eq!(*asked.lock().unwrap(), [0, 200, 0, 200]);
        assert_eq!(cron_ids(&v).len(), 251);
        // The same total under another revision (one job replaced by
        // another) restarts too.
        let asked = Mutex::new(0usize);
        let v = cron_pages(|offset| {
            let n = {
                let mut a = asked.lock().unwrap();
                *a += 1;
                *a
            };
            async move {
                Ok(cron_page(
                    if n == 1 { "sha256:a" } else { "sha256:b" },
                    250,
                    offset,
                ))
            }
        })
        .await
        .unwrap();
        assert_eq!((*asked.lock().unwrap(), cron_ids(&v).len()), (4, 250));
        // The list shrank below the offset asked for: a restart, not an
        // invalid page.
        let asked = Mutex::new(0usize);
        let v = cron_pages(|offset| {
            let n = {
                let mut a = asked.lock().unwrap();
                *a += 1;
                *a
            };
            async move {
                Ok(if n == 1 {
                    cron_page("sha256:a", 250, offset)
                } else {
                    cron_page("sha256:b", 150, offset)
                })
            }
        })
        .await
        .unwrap();
        assert_eq!((*asked.lock().unwrap(), cron_ids(&v).len()), (3, 150));
        // A release without paged lists: one short page is the list.
        let v = cron_pages(|_| async move { Ok(serde_json::json!({"jobs": [{"id": "a"}]})) })
            .await
            .unwrap();
        assert_eq!(cron_ids(&v), ["a"]);
    }

    /// A `cron.list` that can't be read whole and consistent is an
    /// answered error, never a part of the list.
    #[tokio::test]
    async fn cron_list_that_cannot_be_read_whole_is_refused() {
        use std::sync::Mutex;
        let refused = |e: &AdapterError| !is_unreachable(e) && e.to_string().contains("cron.list");
        // It keeps changing: a bounded number of restarts, then refused.
        let asked = Mutex::new(0u64);
        let e = cron_pages(|offset| {
            let n = {
                let mut a = asked.lock().unwrap();
                *a += 1;
                *a
            };
            async move { Ok(cron_page(&format!("sha256:{n}"), 250, offset)) }
        })
        .await
        .unwrap_err();
        assert!(
            refused(&e) && e.to_string().contains("kept changing"),
            "{e}"
        );
        assert_eq!(*asked.lock().unwrap(), 2 * (CRON_MAX_RESTARTS as u64 + 1));
        // Longer than the connector reads.
        let total = CRON_PAGE_LIMIT * CRON_MAX_PAGES as u64 + 1;
        let e = cron_pages(|o| async move { Ok(cron_page("sha256:a", total, o)) })
            .await
            .unwrap_err();
        assert!(refused(&e) && e.to_string().contains("more jobs"), "{e}");
        // Without paging fields, a list that may be longer than one page.
        let full: Vec<Value> = (0..CRON_PAGE_LIMIT)
            .map(|i| serde_json::json!({"id": i}))
            .collect();
        for page in [
            serde_json::json!({"jobs": full}),
            serde_json::json!({"jobs": [{"id": "a"}], "hasMore": true}),
        ] {
            let p = &page;
            let e = cron_pages(|_| async move { Ok(p.clone()) })
                .await
                .unwrap_err();
            assert!(refused(&e), "{e}");
        }
        // A page that got no answer stays unreachable (not a refusal).
        let e = cron_pages(|offset| async move {
            if offset == 0 {
                Ok(cron_page("sha256:a", 250, 0))
            } else {
                Err(unreachable("openclaw cron.list failed: UNKNOWN"))
            }
        })
        .await
        .unwrap_err();
        assert!(is_unreachable(&e), "{e}");
    }

    /// A change to a `cron.list` page.
    type Edit = Box<dyn Fn(&mut Value)>;

    /// A `cron.list` page that is not what OpenClaw 2026.11.3 answers is
    /// refused: each case is a valid single page with one thing wrong.
    #[tokio::test]
    async fn cron_list_invalid_pages_are_refused() {
        // Invalid pages: each a valid single page with one thing wrong.
        let good = cron_page("sha256:a", 2, 0);
        let p = &good;
        cron_pages(|_| async move { Ok(p.clone()) }).await.unwrap();
        let edits: Vec<(&str, Edit)> = vec![
            ("no jobs", Box::new(|p| p["jobs"] = Value::Null)),
            ("jobs not a list", Box::new(|p| p["jobs"] = "none".into())),
            ("total above the jobs", Box::new(|p| p["total"] = 3.into())),
            ("total below the jobs", Box::new(|p| p["total"] = 1.into())),
            (
                "no total",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("total");
                }),
            ),
            (
                "no revision",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("snapshotRevision");
                }),
            ),
            (
                "empty revision",
                Box::new(|p| p["snapshotRevision"] = "".into()),
            ),
            ("another offset", Box::new(|p| p["offset"] = 1.into())),
            (
                "no limit",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("limit");
                }),
            ),
            ("limit below the jobs", Box::new(|p| p["limit"] = 1.into())),
            ("limit above the cap", Box::new(|p| p["limit"] = 500.into())),
            (
                "no hasMore",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("hasMore");
                }),
            ),
            (
                "hasMore not a flag",
                Box::new(|p| p["hasMore"] = "no".into()),
            ),
            (
                "no nextOffset",
                Box::new(|p| {
                    p.as_object_mut().unwrap().remove("nextOffset");
                }),
            ),
            (
                "a next page after the last",
                Box::new(|p| p["nextOffset"] = 2.into()),
            ),
            (
                "more without a next page",
                Box::new(|p| p["hasMore"] = true.into()),
            ),
            (
                "more, the next page not after this one",
                Box::new(|p| {
                    p["hasMore"] = true.into();
                    p["nextOffset"] = 1.into();
                    p["total"] = 4.into();
                }),
            ),
        ];
        for (what, edit) in &edits {
            let mut page = good.clone();
            edit(&mut page);
            let p = &page;
            let e = cron_pages(|_| async move { Ok(p.clone()) })
                .await
                .unwrap_err();
            assert!(
                !is_unreachable(&e) && e.to_string().contains("cron.list"),
                "{what}: {e}"
            );
        }
    }

    /// The CLI control pages `cron.list` (sorted by name, without delivery
    /// previews; without those parameters for a release that refuses
    /// them) and reads `status` once for the version and the pid.
    #[cfg(unix)]
    #[tokio::test]
    async fn cli_pages_cron_list_and_reads_status_once() {
        let dir = tempfile::tempdir().unwrap();
        let answering = Duration::from_secs(30);
        let log = dir.path().join("calls.log");
        let page = |jobs: &str, offset: u64, more: bool| {
            format!(
                r#"{{"jobs":[{jobs}],"snapshotRevision":"sha256:a","total":2,"offset":{offset},"limit":200,"hasMore":{more},"nextOffset":{next}}}"#,
                next = if more { "1" } else { "null" }
            )
        };
        let body = format!(
            r#"echo "$3 $5" >> '{log}'
case "$3 $5" in
  'cron.list '*'"offset":0'*) echo '{first}';;
  'cron.list '*'"offset":1'*) echo '{second}';;
  'status '*) echo '{{"runtimeVersion":"2026.11.3","pid":4242}}';;
  *) echo '{{"ok":false,"error":{{"code":"INVALID_REQUEST"}}}}'; exit 1;;
esac"#,
            log = log.display(),
            first = page(r#"{"id":"a"}"#, 0, true),
            second = page(r#"{"id":"b","agentId":"shared"}"#, 1, false),
        );
        let c = script_with_timeout(dir.path(), &body, answering);
        let jobs = c.cron_list().await.unwrap();
        assert_eq!(
            jobs,
            serde_json::json!({"jobs": [{"id": "a"}, {"id": "b", "agentId": "shared"}]})
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines.len(), 2, "{calls}");
        for want in [
            r#""includeDisabled":true"#,
            r#""limit":200"#,
            r#""offset":0"#,
            r#""sortBy":"name""#,
            r#""sortDir":"asc""#,
            r#""includeDeliveryPreviews":false"#,
        ] {
            assert!(lines[0].contains(want), "{want}: {calls}");
        }
        assert!(lines[1].contains(r#""offset":1"#), "{calls}");
        std::fs::remove_file(&log).unwrap();
        let status = c.gateway_status().await.unwrap();
        assert_eq!(
            status,
            GatewayStatus {
                version: Some("2026.11.3".into()),
                pid: Some(4242)
            }
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
        assert_eq!(c.gateway_pid().await.unwrap(), Some(4242));
        assert_eq!(
            c.gateway_version().await.unwrap().as_deref(),
            Some("2026.11.3")
        );
        // A status naming neither.
        let none = script_with_timeout(dir.path(), "echo '{}'", answering);
        assert_eq!(
            none.gateway_status().await.unwrap(),
            GatewayStatus::default()
        );
        // A release that refuses the sort and preview parameters is asked
        // again without them, once.
        let log = dir.path().join("older.log");
        let body = format!(
            r#"echo "$5" >> '{log}'
case "$5" in
  *sortBy*) echo '{{"ok":false,"error":{{"code":"INVALID_REQUEST"}}}}'; exit 1;;
  *) echo '{{"jobs":[{{"id":"old"}}]}}';;
esac"#,
            log = log.display()
        );
        let older = script_with_timeout(dir.path(), &body, answering);
        assert_eq!(
            older.cron_list().await.unwrap(),
            serde_json::json!({"jobs": [{"id": "old"}]})
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines.len(), 2, "{calls}");
        assert!(!lines[1].contains("sortBy") && !lines[1].contains("includeDeliveryPreviews"));
        // Any other refusal is the answer.
        let refusing = script_with_timeout(
            dir.path(),
            r#"echo '{"ok":false,"error":{"code":"UNAUTHORIZED"}}'; exit 1"#,
            answering,
        );
        let e = refusing.cron_list().await.unwrap_err();
        assert!(
            !is_unreachable(&e) && e.to_string().contains("UNAUTHORIZED"),
            "{e}"
        );
    }

    #[test]
    fn missing_session_fixture_is_none() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/openclaw-chat-history-missing.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(history_or_none(v).is_none());
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/openclaw-chat-history.json"
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(history_or_none(v).is_some());
    }

    #[test]
    fn session_list_rows() {
        let v = serde_json::json!({"hasMore": false, "sessions": [{"key": "a"}, {"key": "b"}]});
        assert_eq!(session_keys(&v).unwrap(), ["a", "b"]);
        assert!(session_keys(&serde_json::json!({"hasMore": true, "sessions": []})).is_err());
        assert!(session_keys(&serde_json::json!({"hasMore": false, "sessions": [{}]})).is_err());
        assert!(session_keys(&serde_json::json!({"hasMore": false})).is_err());
    }

    #[test]
    fn explain_output() {
        assert_eq!(
            parse_explain(true, b"banner\n{\"agentId\":\"a\"}\n").unwrap(),
            serde_json::json!({"agentId": "a"})
        );
        assert!(parse_explain(false, b"{\"agentId\":\"a\"}").is_err());
        let e = parse_explain(true, b"secret=1").unwrap_err();
        assert!(!e.to_string().contains("secret"));
    }

    /// #1351: with a script, the program gets it first, then the arguments
    /// (`<node> <openclaw> --version`).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_script_goes_before_the_arguments() {
        let d = tempfile::tempdir().unwrap();
        let script = d.path().join("openclaw.sh");
        std::fs::write(
            &script,
            "[ \"$1\" = --version ] && echo 'OpenClaw 2026.11.3 (abc1234)'\n",
        )
        .unwrap();
        let mut c = CliControl::new("/bin/sh".into(), Vec::new());
        c.script = Some(script);
        assert_eq!(c.version().await.unwrap(), "2026.11.3");
    }

    /// 12q (12Q-P-11a): B's starter key reaches the proxy and nothing else.
    /// A child the connector starts without clearing its environment (here
    /// the OpenClaw CLI) is started without the variable the key was read
    /// from. The test runs itself in a child that has the variable set,
    /// since the process's own environment cannot be changed from here.
    #[cfg(unix)]
    #[test]
    fn the_starter_keys_variable_is_not_in_a_childs_environment() {
        const VAR: &str = "BATONLY_SCRUB_TEST_STARTER_KEY";
        const VAL: &str = "sk-or-v1-FAKE-SCRUB-0123456789-DISTINCTIVE";
        const INNER: &str = "BATONLY_SCRUB_TEST_INNER";
        if std::env::var_os(INNER).is_some() {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let env_of_child = || {
                let c = CliControl::new("/usr/bin/env".into(), Vec::new());
                let (ok, out, _) = rt
                    .block_on(c.run(&[], None, Duration::from_secs(10)))
                    .unwrap();
                assert!(ok);
                String::from_utf8_lossy(&out).into_owned()
            };
            // The control: before the variable is noted, a child inherits it.
            assert!(env_of_child().contains(VAL), "the test sees no inheritance");
            crate::starter::note_key_env(VAR);
            let text = env_of_child();
            assert!(!text.contains(VAR) && !text.contains(VAL), "{text}");
            assert!(text.contains("PATH="), "the rest of the environment stays");
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::openclaw::control::tests::the_starter_keys_variable_is_not_in_a_childs_environment",
                "--nocapture",
            ])
            .env(INNER, "1")
            .env(VAR, VAL)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{text}");
        assert!(
            text.contains("1 passed"),
            "the inner test did not run: {text}"
        );
    }

    #[test]
    fn version_line_and_debug() {
        assert_eq!(
            parse_version_line("OpenClaw 2026.11.3 (847611d)\n").as_deref(),
            Some("2026.11.3")
        );
        assert_eq!(parse_version_line("something else"), None);
        let c = CliControl::new(
            "/x/openclaw".into(),
            vec![("SECRET".into(), "value".into())],
        );
        let d = format!("{c:?}");
        assert!(d.contains("SECRET") && !d.contains("value"), "{d}");
    }
}
