//! `batonly task`: A sends tasks to a paired B over the relay and follows
//! them (#14, #15). State lives in `<data dir>/requester.sqlite`; results
//! of finished tasks are also saved to the results folder.
//!
//! ```text
//! batonly task send <peer> "<text>"   send under B's grant and follow it
//! batonly task watch <task>           follow a task until it ends
//! batonly task status <task>          what A knows, without connecting
//! batonly task list                   every task, newest first
//! batonly task answer <task> "<text>" answer a question from the agent
//! batonly task follow-up <task> "<text>" continue an ended task's conversation
//! batonly task cancel <task>          cancel
//! batonly task sync                   fetch grants, cards and events; reconcile
//! batonly task send --they-pay ...    use one of B's free tasks (no key of yours)
//! batonly task send-again <task> --spend <USD>  pay for a free task B refused, with your key
//! batonly task auto-pay               show or set "use my key automatically" (off by default)
//! batonly task key-limits             your own ceiling on every Mode 2 key
//! batonly task billing                ask OpenRouter about your key and what limits your spending
//! batonly task dismiss-notice <peer>  dismiss a grant-change warning
//! batonly task host                   (hidden) host A's side for scripts: JSON lines in and out
//! ```

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use batonly_client::clock::now_ms;
use batonly_client::model::{Caps, TaskState, TaskView, peer_words, peer_words_of};
use batonly_client::requester::{Requester, RequesterError, SendTask};
use batonly_client::settle;
use batonly_core::grant::{GrantStatus, SkillPolicy};
use batonly_core::types::DeviceId;
use batonly_relay_client::client::{Client, ClientError, DisconnectCause, jittered};
use batonly_relay_client::frames::{ErrorCode, close};
use clap::{Args, Subcommand};

use crate::commands::{clean, clean_line, clean_name, error_text, print_json};
use crate::exit;
use crate::pair::default_data_dir;

#[derive(Debug, Args)]
pub struct TaskArgs {
    /// This device's keys, peers and task store
    /// [default: `$BATONLY_DATA_DIR`, else ~/.config/batonly]
    #[arg(long, value_name = "DIR", global = true)]
    pub data_dir: Option<PathBuf>,

    /// OpenRouter management key file, for Mode 2 keys. Its contents are
    /// never printed
    /// [default: `$BATONLY_OPENROUTER_MGMT_KEY_FILE`, else `openrouter-mgmt` in the data directory]
    #[arg(
        long,
        value_name = "FILE",
        global = true,
        env = "BATONLY_OPENROUTER_MGMT_KEY_FILE"
    )]
    pub openrouter_mgmt_key_file: Option<PathBuf>,

    /// OpenRouter API base URL (for a self-hosted or test stand-in).
    #[arg(
        long,
        value_name = "URL",
        global = true,
        hide = true,
        env = "BATONLY_OPENROUTER_URL",
        default_value = "https://openrouter.ai/api/v1"
    )]
    pub openrouter_url: String,

    #[command(subcommand)]
    pub command: TaskCommand,
}

/// Where Mode 2 keys come from, for this run.
static KEYS: std::sync::OnceLock<(PathBuf, Result<String, String>)> = std::sync::OnceLock::new();

#[derive(Debug, Subcommand)]
pub enum TaskCommand {
    /// Send a task to a paired device's agent and follow it until it ends.
    Send {
        /// The paired device: its name, device ID, or the start of its ID.
        // Device IDs are base64url and can start with '-'.
        #[arg(allow_hyphen_values = true)]
        peer: String,
        /// What the agent should do.
        text: String,
        /// The agent. Default: the grant's only agent.
        #[arg(long)]
        agent: Option<String>,
        /// The skill. Default: the agent's only `auto` skill; with none, and
        /// a grant that refuses a task naming no skill, its only `ask` skill.
        #[arg(long)]
        skill: Option<String>,
        /// Compute mode: 1 = B hosts and pays, 2 = you pay for tokens with a
        /// per-task capped OpenRouter key. Default: the agent's, except that
        /// a mode you pay for (2, or 3 once A can send it) is used only when
        /// you name it (with such a default, mode 1 if the grant allows it).
        #[arg(long)]
        mode: Option<u8>,
        /// Use one of the free tasks B gives you on this agent: B pays, you
        /// need no model key, and nothing of yours is spent. Says which free
        /// task it is ("free task 2 of 3"). --spend, if given, is at most the
        /// free limit the grant gives. When none is left the task is refused and nothing is sent; sending
        /// it again at your cost is your own explicit step
        /// (`batonly task send-again`). This command never pays by itself,
        /// whatever `auto-pay` says.
        #[arg(long, conflicts_with = "mode")]
        they_pay: bool,
        /// Spend cap in USD, like 0.50. Required for the modes you pay for
        /// (2 and 3), where it is the limit of the key you pay with: never
        /// taken from the grant, and at most your own ceiling
        /// (`batonly task key-limits`).
        #[arg(long, value_name = "USD")]
        spend: Option<String>,
        /// Turn cap (model requests, mode 2).
        #[arg(long, value_name = "N")]
        turns: Option<u64>,
        /// Wall-clock cap in seconds (at most the grant's).
        #[arg(long, value_name = "SECS")]
        wall_clock: Option<u64>,
        /// Attach a file (repeat for more). It is encrypted and uploaded to
        /// the relay's blob store, readable only by that device. The Agent
        /// Card says what the agent accepts.
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<String>,
        /// Mode 3: start although this computer runs on battery (the task
        /// keeps it awake).
        #[arg(long)]
        battery_ok: bool,
        /// Mode 3: how long a stopped sandbox is kept for a resubmission,
        /// seconds. Default: 3600.
        #[arg(long, value_name = "SECS")]
        keep_s: Option<u64>,
        /// Send and return without following the task.
        #[arg(long)]
        no_wait: bool,
        /// Stop following after this many seconds (the task goes on).
        #[arg(long, value_name = "SECS", default_value_t = 600)]
        timeout: u64,
    },
    /// Continue the conversation of a task that ended: a new task to the
    /// same agent in the same context, with its skill and mode, and its
    /// caps unless --spend, --turns or --wall-clock are given. A task in a
    /// mode you pay for (2 or 3) needs your own --spend for the follow-up:
    /// its spend cap and wall clock are not carried over. For a task
    /// waiting for your answer, use `answer`.
    FollowUp {
        /// The task to follow up (local ID, task ID, or the start of either).
        task: String,
        /// What to tell the agent next.
        text: String,
        /// Spend cap in USD for this follow-up. Required when the task was
        /// in a mode you pay for (2 or 3), at most your own ceiling;
        /// otherwise the task's by default.
        #[arg(long, value_name = "USD")]
        spend: Option<String>,
        /// Turn cap. Default: the task's.
        #[arg(long, value_name = "N")]
        turns: Option<u64>,
        /// Wall-clock cap in seconds. Default: the task's; in a mode you pay
        /// for, your own default (what one key of yours covers).
        #[arg(long, value_name = "SECS")]
        wall_clock: Option<u64>,
        /// Attach a file (repeat for more).
        #[arg(long = "file", value_name = "PATH")]
        files: Vec<String>,
        /// Send and return without following it.
        #[arg(long)]
        no_wait: bool,
        /// Send it even though B said its agent may still be running an
        /// earlier turn in this conversation (it would land on that turn).
        #[arg(long)]
        even_if_running: bool,
        /// Stop following after this many seconds (the task goes on).
        #[arg(long, value_name = "SECS", default_value_t = 600)]
        timeout: u64,
    },
    /// Follow a task until it ends.
    Watch {
        /// Task (local ID, task ID, or the start of either).
        task: String,
        /// Stop following after this many seconds.
        #[arg(long, value_name = "SECS", default_value_t = 600)]
        timeout: u64,
    },
    /// Show what this device knows about a task (no network).
    Status {
        /// Task (local ID, task ID, or the start of either).
        task: String,
    },
    /// List tasks, newest first (no network).
    List,
    /// Answer an agent's question (a task in "Needs your answer").
    Answer {
        /// Task.
        task: String,
        /// The answer.
        text: String,
        /// Send and return without following the task.
        #[arg(long)]
        no_wait: bool,
        /// Follow the task until its next question or its end, for at most
        /// this many seconds (the task goes on).
        #[arg(long, value_name = "SECS", default_value_t = 600)]
        timeout: u64,
    },
    /// Cancel a task.
    Cancel {
        /// Task.
        task: String,
        /// Send and return without waiting for B's confirmation. Exits 2 if
        /// the task's model key could not be switched off (OpenRouter out
        /// of reach, no management key, or a refused address)
        #[arg(long)]
        no_wait: bool,
    },
    /// Send an interrupted task again (B marked it resubmittable). Its
    /// files are uploaded again from where they were sent. Side effects
    /// of the interrupted run may repeat.
    Resubmit {
        /// Task.
        task: String,
        /// Send and return without following the new attempt.
        #[arg(long)]
        no_wait: bool,
        /// Resubmit even though B says its agent may still finish the
        /// interrupted turn by itself (it would very likely run twice).
        #[arg(long)]
        even_if_running: bool,
        /// Stop following after this many seconds (the task goes on).
        #[arg(long, value_name = "SECS", default_value_t = 600)]
        timeout: u64,
    },
    /// Send a free task that has ended (refused, failed, canceled or finished)
    /// or never reached B again as a NEW task that you pay for: your own
    /// model key and your own --spend. A task with files is sent again from
    /// the app. Only this command does it; nothing pays for you unless you
    /// turned on `auto-pay`. The old task stays as it was; each free task can
    /// be sent again once.
    SendAgain {
        /// The free task that ended (local ID, task ID, or the start of either).
        task: String,
        /// Your own spend cap for the new task, USD, like 0.50: never taken
        /// from the old task, B's free limit or the grant. At most your own
        /// ceiling (`batonly task key-limits`).
        #[arg(long, value_name = "USD")]
        spend: String,
        /// Turn cap (model requests).
        #[arg(long, value_name = "N")]
        turns: Option<u64>,
        /// Wall-clock cap in seconds.
        #[arg(long, value_name = "SECS")]
        wall_clock: Option<u64>,
        /// Send and return without following the task.
        #[arg(long)]
        no_wait: bool,
        /// Stop following after this many seconds (the task goes on).
        #[arg(long, value_name = "SECS", default_value_t = 600)]
        timeout: u64,
    },
    /// Show or set "use my key automatically when free tasks run out" for
    /// a model provider. Off by default. With no flags it only shows the
    /// setting. No network. When on, the app and `task host` (never a
    /// one-shot `task send`) pay with your key, up to your caps, for a free
    /// task B refused because none are left, and for a new free send when
    /// B's card shows none left even though B refused nothing; B reports
    /// that count.
    AutoPay {
        /// The provider the setting is for.
        #[arg(long, value_name = "NAME", default_value = "openrouter")]
        provider: String,
        /// Turn it on: the most one task it sends may spend, USD, like
        /// 0.50 (above $0, at most your own ceiling).
        #[arg(long, value_name = "USD", conflicts_with = "off")]
        spend: Option<String>,
        /// The most it may spend in any 24 hours, USD (not below --spend;
        /// default: three times --spend). Needs --spend.
        #[arg(long, value_name = "USD", requires = "spend", conflicts_with = "off")]
        daily: Option<String>,
        /// Turn it off.
        #[arg(long)]
        off: bool,
    },
    /// Fetch grants, Agent Cards and task events waiting at the relay, and
    /// ask B for the state of every unfinished task.
    Sync,
    /// Host A's side of this data directory without the desktop app, for
    /// scripted runs: the app's backend (Mode 3 included), driven by one
    /// JSON command per line on standard input, answering one JSON line
    /// per command and per event on standard output. Runs until `quit` or
    /// the end of the input. See docs/dev/connector.md.
    #[command(hide = true)]
    Host,
    /// Show or set your own ceiling on every Mode 2 key you mint: its
    /// highest spend limit and its longest life, whatever a grant allows.
    /// A mode 2 send with a higher --spend is refused; a longer task asks
    /// for a new key before the old one expires. No network: keys a lower
    /// ceiling releases are switched off at OpenRouter by the next
    /// `batonly task` run that connects (`batonly task sync`), or by the
    /// app while it is open.
    KeyLimits {
        /// The highest spend limit of one key, and the most one attempt of
        /// a task spends over all its keys, USD, 0.000001 to 1000
        /// [default: 10.00].
        #[arg(long, value_name = "USD")]
        spend: Option<String>,
        /// The longest life of one key, seconds, 93600 (26 hours) to
        /// 2678400 [default: 172800, 48 hours]. A task runs at most this
        /// long × 6 (its key and 5 renewals).
        #[arg(long, value_name = "SECS")]
        lifetime: Option<u64>,
    },
    /// Ask OpenRouter about your management key: whether it works, and
    /// what firmly limits what you can be charged, which a task key's own
    /// limit does not: your balance, as long as auto top-up is off (a
    /// workspace budget is a further limit). Only reads; nothing is
    /// minted or changed.
    Billing,
    /// Dismiss the warning that a device re-issued its grant with more
    /// (mode 2 added, a cap raised). A send to that device dismisses it
    /// too. No network.
    DismissNotice {
        /// The paired device: its name, device ID, or the start of its ID
        /// (for a device no longer paired, its full device ID).
        #[arg(allow_hyphen_values = true)]
        peer: String,
    },
}

fn fail(msg: &str) -> u8 {
    eprintln!("error: {}", clean_line(msg));
    exit::USAGE
}

/// `results_dir`: the results folder, checked for saving, or why it can't
/// be used. Asked for only by the commands that may save a result:
/// listing and showing tasks, `key-limits`, `sync` and `billing` run
/// whatever state that folder is in. Without one, only starting a task is
/// refused (`send`, `follow-up`, `resubmit`): a task that runs can always
/// be followed, answered and canceled, its result printed but not saved.
#[allow(clippy::too_many_lines)] // one arm per subcommand
pub fn run(
    args: TaskArgs,
    results_dir: impl FnOnce() -> Result<PathBuf, String>,
    json: bool,
) -> u8 {
    // A's side: move this data directory's secrets into the OS key store
    // when it works (#285; `BATONLY_KEY_STORE=file` keeps files).
    batonly_relay_client::device_dir::set_key_store_preference(
        batonly_core::crypto::KeyStorePreference::Auto,
    );
    let dir = args.data_dir.unwrap_or_else(default_data_dir);
    let key_file = args
        .openrouter_mgmt_key_file
        .unwrap_or_else(|| dir.join("openrouter-mgmt"));
    let _ = KEYS.set((key_file, pinned_openrouter_url(&args.openrouter_url)));
    // The local commands need no runtime.
    match &args.command {
        TaskCommand::List => return list(&dir, json),
        TaskCommand::Status { task } => return status(&dir, task, json),
        TaskCommand::KeyLimits { spend, lifetime } => {
            return key_limits(&dir, spend.as_deref(), *lifetime, json);
        }
        TaskCommand::DismissNotice { peer } => return dismiss_notice(&dir, peer),
        TaskCommand::AutoPay {
            provider,
            spend,
            daily,
            off,
        } => {
            return auto_pay(
                &dir,
                provider,
                spend.as_deref(),
                daily.as_deref(),
                *off,
                json,
            );
        }
        TaskCommand::Host => return host(&dir, results_dir),
        _ => {}
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&format!("could not start: {e}")),
    };
    rt.block_on(async move {
        let command = match args.command {
            TaskCommand::Sync => return sync(&dir, json).await,
            TaskCommand::Billing => return billing(&dir, json).await,
            c => c,
        };
        // The rest may end with a result to save.
        let results_dir = match results_dir() {
            Ok(dir) => Some(dir),
            Err(why) => {
                let starts_a_task = matches!(
                    command,
                    TaskCommand::Send { .. }
                        | TaskCommand::SendAgain { .. }
                        | TaskCommand::FollowUp { .. }
                        | TaskCommand::Resubmit { .. }
                );
                if starts_a_task {
                    return fail(&why);
                }
                eprintln!("warning: {}", clean(&why));
                None
            }
        };
        let results_dir = results_dir.as_deref();
        match command {
            TaskCommand::Send {
                peer,
                text,
                agent,
                skill,
                mode,
                they_pay,
                spend,
                turns,
                wall_clock,
                files,
                battery_ok,
                keep_s,
                no_wait,
                timeout,
            } => {
                let spend_usd = match parse_spend(spend.as_deref()) {
                    Ok(s) => s,
                    Err(e) => return fail(&e),
                };
                // One of B's free tasks: B hosts and pays, no key of yours.
                let mode = if they_pay { Some(1) } else { mode };
                // The requester refuses it too (`spend_cap_missing`); here
                // with the flags to give.
                if let Some(m) = mode.filter(|m| batonly_client::requester::a_pays_mode(*m))
                    && spend_usd.is_none()
                {
                    return fail(&format!(
                        "this mode is paid by you: name it with --mode {m} and your own --spend (like --spend 0.50)"
                    ));
                }
                let req = SendTask {
                    text,
                    agent_id: agent,
                    skill_id: skill,
                    mode,
                    caps: Caps {
                        spend_usd,
                        wall_clock_s: wall_clock,
                        turns,
                    },
                    files: Vec::new(),
                    resubmit_of: None,
                    follow_up_of: None,
                    even_if_running: false,
                    notices_shown_ms: None,
                    // Mode 3: A's choices within its approval (the sandbox
                    // itself is approved with `batonly agent mode3 approve`).
                    mode3: (mode == Some(3)).then(|| batonly_client::mode3::view::Mode3Send {
                        keep_s,
                        battery_ok,
                        ..Default::default()
                    }),
                    paid_instead: None,
                    paid_claim: None,
                    card: None,
                };
                let sending = Sending {
                    peer: &peer,
                    files: &files,
                    no_wait,
                    timeout,
                };
                Box::pin(send(&dir, results_dir, sending, req, json)).await
            }
            TaskCommand::FollowUp {
                task,
                text,
                spend,
                turns,
                wall_clock,
                files,
                no_wait,
                even_if_running,
                timeout,
            } => {
                let spend = match parse_spend(spend.as_deref()) {
                    Ok(s) => s,
                    Err(e) => return fail(&e),
                };
                let caps = Caps {
                    spend_usd: spend,
                    wall_clock_s: wall_clock,
                    turns,
                };
                Box::pin(follow_up(
                    &dir,
                    results_dir,
                    &task,
                    text,
                    caps,
                    &files,
                    (no_wait, even_if_running, timeout),
                    json,
                ))
                .await
            }
            TaskCommand::Watch { task, timeout } => {
                watch(&dir, results_dir, &task, timeout, json).await
            }
            TaskCommand::Answer {
                task,
                text,
                no_wait,
                timeout,
            } => {
                let follow_for = Some(Duration::from_secs(timeout));
                Box::pin(act(
                    &dir,
                    results_dir,
                    &task,
                    (no_wait, follow_for),
                    false,
                    json,
                    |r, id| r.answer_task(id, &text).map(|_| ()),
                ))
                .await
            }
            TaskCommand::Cancel { task, no_wait } => {
                Box::pin(act(&dir, results_dir, &task, (no_wait, None), true, json, |r, id| {
                    r.cancel_task(id).map(|_| ())
                }))
                .await
            }
            TaskCommand::Resubmit {
                task,
                no_wait,
                even_if_running,
                timeout,
            } => {
                // Boxed: its future is large (task views held across awaits).
                Box::pin(resubmit(
                    &dir,
                    results_dir,
                    &task,
                    (no_wait, even_if_running),
                    timeout,
                    json,
                ))
                .await
            }
            TaskCommand::SendAgain {
                task,
                spend,
                turns,
                wall_clock,
                no_wait,
                timeout,
            } => {
                let spend_usd = match parse_spend(Some(&spend)) {
                    Ok(Some(s)) => s,
                    Ok(None) => return exit::USAGE,
                    Err(e) => return fail(&e),
                };
                let caps = Caps {
                    spend_usd: Some(spend_usd),
                    wall_clock_s: wall_clock,
                    turns,
                };
                Box::pin(send_again(
                    &dir,
                    results_dir,
                    &task,
                    caps,
                    (no_wait, timeout),
                    json,
                ))
                .await
            }
            TaskCommand::Sync
            | TaskCommand::Billing
            | TaskCommand::AutoPay { .. }
            | TaskCommand::List
            | TaskCommand::Status { .. }
            | TaskCommand::KeyLimits { .. }
            | TaskCommand::Host
            | TaskCommand::DismissNotice { .. } => exit::USAGE,
        }
    })
}

/// `task host`: the app's backend on `dir`, with the keys this run was
/// told ([`KEYS`]) and a results folder that can be saved to (it starts
/// tasks). A model key address that is not allowed stops it here: nothing
/// is hosted with the key aimed elsewhere.
fn host(dir: &Path, results_dir: impl FnOnce() -> Result<PathBuf, String>) -> u8 {
    let Some((file, url)) = KEYS.get() else {
        return fail("could not start: no model key settings");
    };
    let api_base = match url {
        Ok(url) => url.clone(),
        Err(why) => return fail(why),
    };
    let results_dir = match results_dir() {
        Ok(dir) => dir,
        Err(why) => return fail(&why),
    };
    let keys = batonly_client::relay_backend::ModelKeys {
        file: file.clone(),
        api_base,
    };
    crate::host::run(dir, keys, results_dir)
}

/// [`open`] for commands outside `batonly task` (`pair remove`, `pair
/// confirm`): Mode 2 keys come from `$BATONLY_OPENROUTER_MGMT_KEY_FILE`,
/// else `openrouter-mgmt` in the data directory, as for `batonly task`.
pub(crate) fn open_requester(dir: &Path) -> Result<Requester, String> {
    let file = std::env::var_os("BATONLY_OPENROUTER_MGMT_KEY_FILE")
        .map_or_else(|| dir.join("openrouter-mgmt"), PathBuf::from);
    let url = std::env::var("BATONLY_OPENROUTER_URL")
        .unwrap_or_else(|_| "https://openrouter.ai/api/v1".to_owned());
    let _ = KEYS.set((file, pinned_openrouter_url(&url)));
    open(dir)
}

/// OpenRouter's own API base, the one the management key is sent to.
const OPENROUTER_URL: &str = "https://openrouter.ai/api/v1";

/// `url` if the management key may be sent there: OpenRouter's own base, or
/// exactly `127.0.0.1` or `::1` (a stand-in on this computer; `localhost`
/// by name and the rest of 127.0.0.0/8 are not taken). The override of the base (hidden
/// flag, `BATONLY_OPENROUTER_URL`) can't aim the key elsewhere. A loopback
/// stand-in is taken in debug builds only; a release build takes OpenRouter's
/// own base alone (#359).
fn pinned_openrouter_url(url: &str) -> Result<String, String> {
    pinned_openrouter_url_in(url, cfg!(debug_assertions))
}

/// [`pinned_openrouter_url`] with the build kind given, so a test can check
/// the release rule from a debug build.
fn pinned_openrouter_url_in(url: &str, allow_loopback: bool) -> Result<String, String> {
    let bad = || {
        "BATONLY_OPENROUTER_URL must be OpenRouter's own address (127.0.0.1 or ::1 in a debug build)".to_owned()
    };
    if url.trim_end_matches('/') == OPENROUTER_URL {
        return Ok(url.to_owned());
    }
    if !allow_loopback {
        return Err(bad());
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(bad)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Any user information makes the host hard to read: refused.
    if authority.contains('@') {
        return Err(bad());
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    let loopback = host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        ip == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            || ip == std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    });
    if loopback {
        Ok(url.to_owned())
    } else {
        Err(bad())
    }
}

fn open(dir: &Path) -> Result<Requester, String> {
    let mut r = Requester::open(dir).map_err(|e| e.to_string())?;
    // Mode 2 keys: only when a management key is stored (it is read, never
    // printed). The data directory's own key file goes through its store
    // (the OS key store once the device's secrets are there, #285); a file
    // named with the flag or the environment is read in place.
    if let Some((file, url)) = KEYS.get() {
        use batonly_client::credentials::management_key::store_for;
        // The management key goes to OpenRouter, or to this computer for a
        // stand-in; nowhere else (audit M2-12, checked where `KEYS` is set).
        let url = match url {
            Ok(url) => url,
            Err(why) => {
                eprintln!("warning: Mode 2 keys unavailable: {why}");
                return Ok(r);
            }
        };
        let provider = match store_for(dir, file).get() {
            Ok(None) => None,
            Ok(Some(key)) => Some(batonly_client::credentials::OpenRouterProvider::new(
                url,
                key.to_secret(),
            )),
            Err(problem) => Some(Err(problem.for_file(file))),
        };
        match provider {
            None => {}
            Some(Ok(p)) => r.set_credential_provider(std::sync::Arc::new(p)),
            Some(Err(e)) => eprintln!("warning: Mode 2 keys unavailable: {}", error_text(&e)),
        }
    }
    Ok(r)
}

async fn connect(req: &Requester, peer: &DeviceId) -> Result<Client, String> {
    let url = req.relay_for(peer).map_err(|e| e.to_string())?;
    req.connect(&url)
        .await
        .map_err(|e| format!("could not connect to {}: {e}", clean(&url)))
}

/// How often one [`drain`] connects again because a paired device's
/// record read again ([`RequesterError::Redeliver`]). One is enough for
/// each device it happens to; the bound only keeps the command finite.
const DRAIN_RECONNECTS: u32 = 4;

/// Process what the relay has for this device until nothing arrives for
/// `idle`. When the requester ends the connection so that held deliveries
/// come again ([`RequesterError::Redeliver`]), `c` is replaced by a new
/// connection and the draining goes on: that is not a failure.
async fn drain(req: &mut Requester, c: &mut Client, idle: Duration) -> Result<(), String> {
    let mut reconnects = 0;
    loop {
        match req.sync(c, idle, |_| false, |_| {}).await {
            Err(e) if reconnect_for(&e, reconnects) => {
                reconnects += 1;
                let url = req
                    .any_relay()
                    .ok_or("no paired devices; pair first with `batonly pair join`")?;
                *c = req
                    .connect(&url)
                    .await
                    .map_err(|e| format!("could not connect to {}: {e}", clean(&url)))?;
            }
            r => return r.map_err(|e| e.to_string()),
        }
    }
}

/// Whether [`drain`] connects again after `e`, having done so `so_far`
/// times: only for [`RequesterError::Redeliver`], a bounded number of
/// times.
fn reconnect_for(e: &RequesterError, so_far: u32) -> bool {
    matches!(e, RequesterError::Redeliver) && so_far < DRAIN_RECONNECTS
}

fn line(t: &TaskView) -> String {
    let mut s = format!("{}: {}", short(&t.local_id), label(t));
    if let Some(r) = &t.reason {
        let _ = write!(s, " ({})", clean_line(r));
    }
    if let Some(m) = &t.status_message {
        let _ = write!(s, " - {}", clean_line(m));
    }
    if let Some(end) = running_until(t) {
        let _ = write!(s, " [{} stops it at {end}]", peer_words(&t.peer_name));
    }
    if t.resubmitted {
        s.push_str(" [resubmitted]");
    } else if t.resubmittable == Some(true)
        && (t.state == Some(TaskState::Failed) || t.reason.as_deref() == Some("connector_fault"))
    {
        if t.runtime_may_continue == Some(true) && t.reason.as_deref() == Some("interrupted") {
            let _ = write!(
                s,
                " [{} agent may still finish it; to send it again anyway: `batonly task resubmit {} --even-if-running`]",
                peer_words_of(&t.peer_name),
                short(&t.local_id)
            );
        } else {
            let _ = write!(
                s,
                " [resubmit with `batonly task resubmit {}`]",
                short(&t.local_id)
            );
        }
    }
    s
}

/// When B's connector stops `t` for its wall-clock cap, while B runs it
/// (#230).
fn running_until(t: &TaskView) -> Option<String> {
    t.state
        .is_some_and(|s| !s.is_terminal())
        .then(|| t.wall_clock_ends_at())
        .flatten()
}

/// The caps that hold for `t`, naming those B's connector set (#230).
fn caps_line(t: &TaskView) -> String {
    let held = t.effective_caps();
    let mut s = crate::commands::caps_text(&held);
    let by_b: Vec<&str> = [
        ("spend", held.spend_usd != t.caps.spend_usd),
        ("wall clock", held.wall_clock_s != t.caps.wall_clock_s),
        ("turns", held.turns != t.caps.turns),
    ]
    .into_iter()
    .filter_map(|(name, b)| b.then_some(name))
    .collect();
    if !by_b.is_empty() {
        let _ = write!(
            s,
            " ({} set by {} connector)",
            by_b.join(", "),
            peer_words_of(&t.peer_name)
        );
    }
    s
}

/// "3 h 5 min" until the RFC 3339 time `end`, or `None` once it passed.
fn left_until(end: &str) -> Option<String> {
    let end = u64::try_from(
        end.parse::<batonly_core::types::Timestamp>()
            .ok()?
            .unix_millis(),
    )
    .ok()?;
    let s = end.checked_sub(now_ms())? / 1000;
    Some(if s >= 3600 {
        format!("{} h {} min", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{} min", s / 60)
    } else {
        format!("{s} s")
    })
}

/// One device's line of `batonly task sync`: "the other computer", whatever
/// name that device announced (C80, Dee's rule), its ID, its grant, its agents.
fn sync_peer_line(
    name: Option<&str>,
    id: &impl std::fmt::Display,
    status: &str,
    agents: &[String],
) -> String {
    let who = peer_words(name.unwrap_or(""));
    let agents = if agents.is_empty() {
        String::new()
    } else {
        format!(": {}", agents.join(", "))
    };
    format!("{who}  {id}  {status}{agents}")
}

/// "the other computer's" as a label starts: "The other computer's".
fn upper_first(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// The status to show: B's connector failing to take a request leaves the
/// task unfinished on A's side, waiting for A to send it again.
fn label(t: &TaskView) -> &str {
    if t.state.is_none() && t.reason.as_deref() == Some("connector_fault") {
        "Needs resending"
    } else {
        &t.status_label
    }
}

/// A task's local ID as the CLI prints it, for `<task>` in its commands
/// (#246): a prefix, which is what [`batonly_client::requester::find_task`]
/// matches. Local IDs are version 7 UUIDs (`envelope::new_envelope_id`): the first
/// 13 characters are the millisecond, so tasks sent close together share
/// them. The first 23 also hold 26 random bits, enough to tell this
/// device's tasks apart (a clash is refused as ambiguous, never resolved
/// to the wrong task).
fn short(id: &str) -> &str {
    id.get(..SHORT_ID_LEN).unwrap_or(id)
}

/// `xxxxxxxx-xxxx-7xxx-yxxx`: the timestamp and 26 random bits.
const SHORT_ID_LEN: usize = 23;

fn exit_for(t: &TaskView) -> u8 {
    match t.state {
        Some(TaskState::Completed) => exit::DONE,
        Some(TaskState::InputRequired) => exit::NEEDS_ANSWER,
        _ => exit::NOT_DONE,
    }
}

/// Delete A's uploads and stage B's result files ([`settle::settle`]),
/// reporting what couldn't be downloaded.
async fn settle(
    req: &mut Requester,
    c: Client,
    t: &mut TaskView,
    results_dir: Option<&Path>,
) -> (Client, Option<PathBuf>, bool) {
    // Boxed: the transfers make a large future.
    let (c, out) = Box::pin(settle::settle(req, c, t, results_dir, None)).await;
    for w in out.warnings {
        eprintln!("warning: {}", clean_line(&w));
    }
    if out.retry {
        // Not saved without them: the next run that follows the task
        // downloads them again.
        if let Some(s) = &out.staging {
            let _ = std::fs::remove_dir_all(s);
            settle::forget_staged(t, s);
        }
        eprintln!(
            "warning: not every result file was downloaded; the results are saved once they are"
        );
        return (c, None, true);
    }
    (c, out.staging, false)
}

/// Longest a command waits, after a Mode 2 task ended, for its keys' spend
/// to be booked and the keys deleted (#159); past it they stay disabled
/// until the next run. Cut short when OpenRouter can't be reached.
const KEY_SETTLE_WAIT: Duration = Duration::from_secs(70);

/// After a Mode 2 task ended: wait for its keys to be deleted, their spend
/// noted (they are disabled meanwhile, so they can't spend).
async fn settle_keys(req: &Requester, t: &TaskView, json: bool) {
    if !batonly_client::requester::a_pays_mode(t.mode)
        || !t.state.is_some_and(TaskState::is_terminal)
        || !req.can_mint()
    {
        return;
    }
    if !json {
        eprintln!("Reading the model key's final spend from OpenRouter…");
    }
    match req.settle_keys(&t.local_id, KEY_SETTLE_WAIT).await {
        Ok(true) => {}
        // Not disabled yet: OpenRouter couldn't be reached for the whole
        // wait.
        Ok(false) if !req.task_keys_disabled(&t.local_id).unwrap_or(false) => eprintln!(
            "warning: the task's model key could not be disabled yet (OpenRouter did not answer); the next `batonly task` run retries"
        ),
        Ok(false) => eprintln!(
            "warning: the task's model key is disabled but not deleted yet; the next `batonly task` run deletes it"
        ),
        Err(e) => eprintln!("warning: model keys: {}", error_text(&e)),
    }
}

/// After following a task: settle it, close the connection, report.
async fn end(
    req: &mut Requester,
    c: Client,
    r: Result<TaskView, String>,
    results_dir: Option<&Path>,
    json: bool,
) -> u8 {
    match r {
        Ok(mut t) => {
            let (c, staging, later) = settle(req, c, &mut t, results_dir).await;
            c.close().await;
            settle_keys(req, &t, json).await;
            finish(&mut t, results_dir, json, staging.as_deref(), !later);
            exit_for(&t)
        }
        Err(e) => {
            c.close().await;
            fail(&e)
        }
    }
}

/// Print the result and save it to the results folder (with `save`: not
/// while files are missing that may still come; never without a results
/// folder, which the command said when it started). `staging` is where
/// [`settle`] put the result files; it is removed after the save.
fn finish(
    t: &mut TaskView,
    results_dir: Option<&Path>,
    json: bool,
    staging: Option<&Path>,
    save: bool,
) {
    let unsaved = save && t.state == Some(TaskState::Completed) && t.results_dir.is_none();
    if unsaved && let Some(dir) = results_dir {
        if let Err(e) = settle::save_results(t, dir, staging, now_ms()) {
            eprintln!("warning: could not save the results: {}", error_text(&e));
        }
    } else if let Some(s) = staging {
        let _ = std::fs::remove_dir_all(s);
    }
    if unsaved && results_dir.is_none() {
        eprintln!("warning: the results below were not saved (no results folder to use)");
    }
    if json {
        print_json(t);
        return;
    }
    for a in &t.artifacts {
        if let Some(text) = &a.text {
            println!("--- {} ---", clean_name(&a.name));
            println!("{}", clean(text));
        } else {
            let at = match a.local_path.as_deref() {
                Some(p) => clean(p),
                // Recorded on the task (#958): said the same after a restart.
                None if a.unavailable => "no longer available".to_owned(),
                None => "not downloaded".to_owned(),
            };
            println!(
                "--- file {} ({}, {} bytes): {at} ---",
                clean_name(&a.name),
                clean(&a.media_type),
                a.size
            );
        }
    }
    if let Some(line) = usage_line(t) {
        eprintln!("{line}");
    }
    for note in task_notes(t) {
        eprintln!("{note}");
    }
    if let Some(d) = &t.results_dir {
        eprintln!("Saved to {d}");
    }
    if let Some(h) = follow_up_hint(t) {
        eprintln!("{h}");
    }
}

/// For a task that ended `COMPLETED` with a question (#182): the agent
/// ended its turn instead of waiting for the answer, so A answers with a
/// follow-up in the same conversation (#174).
/// "Usage: 3 turns, 12 s, $0.0125" for this device's own spend, or
/// "…, $0.40, paid by the other computer" when B's key paid (Mode 1: B's spend, never
/// this device's), and "so far" until B's final record.
fn usage_line(t: &TaskView) -> Option<String> {
    let u = t.usage.as_ref()?;
    let tail = if u.is_final { "" } else { " so far" };
    Some(format!(
        "Usage: {}{tail}",
        u.summary_for(&peer_words(&t.peer_name))
    ))
}

fn follow_up_hint(t: &TaskView) -> Option<String> {
    t.ended_with_question().then(|| {
        format!(
            "The agent ended with a question. To answer it in the same conversation: batonly task follow-up {} \"<your answer>\"",
            t.local_id
        )
    })
}

/// How often [`follow`] pings the relay. relay.md § Connection: the client
/// pings every 30 s and the relay closes a connection with no traffic for
/// 90 s, which a task waiting quietly at B would otherwise hit (#160).
const PING_EVERY: Duration = Duration::from_secs(25);
/// Nothing heard for this long, pongs included: the connection died
/// without a close reaching A (sleep, a network change), so reconnect.
const SILENT_FOR: Duration = Duration::from_secs(60);
/// Reconnect backoff in [`follow`]: first and longest wait.
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// How long one follow step processes steady events before it looks at the
/// task again.
const SYNC_STEP: Duration = Duration::from_secs(5);
/// Longest one follow step may take as a whole.
const SYNC_STEP_MAX: Duration = Duration::from_secs(180);
/// Longest one reconnect attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether a relay failure may clear by reconnecting: the network, a
/// restart, an overloaded relay. Not one that would repeat: auth refused,
/// no common version, replaced by another connection of this device (two
/// processes would take turns), malformed frames, rate-limit closes.
fn transient(e: &ClientError) -> bool {
    match e {
        ClientError::Ws(_) | ClientError::Closed(None) | ClientError::Timeout(_) => true,
        ClientError::Closed(Some(c)) => {
            matches!(
                *c,
                close::NORMAL | 1001 | 1006 | close::INTERNAL | close::RESTARTING
            )
        }
        // A rate-limited auth is waited out (its retry_after), not fatal.
        ClientError::Relay { code, .. } => matches!(
            code,
            ErrorCode::Internal | ErrorCode::Unavailable | ErrorCode::RateLimited
        ),
        _ => false,
    }
}

/// The relay's `retry_after_ms`, if `e` carries one.
fn retry_after(e: &RequesterError) -> Option<Duration> {
    match e {
        RequesterError::Relay(e) => e.retry_after(),
        _ => None,
    }
}

/// Follow `local_id` until it ends, needs an answer, or `timeout` passes.
/// It pings the relay while waiting, and reconnects with backoff when the
/// connection drops or goes silent, until `timeout`; a timeout while it
/// can't reconnect ends like any other (the task as A last knew it).
async fn follow(
    req: &mut Requester,
    c: &mut Client,
    local_id: &str,
    timeout: Duration,
    json: bool,
) -> Result<TaskView, String> {
    follow_from(req, c, local_id, timeout, json, None).await
}

/// Whether the agent added to `t`'s timeline after its first `n` entries.
fn agent_spoke_since(t: &TaskView, n: usize) -> bool {
    t.timeline
        .iter()
        .skip(n)
        .any(|e| e.speaker == batonly_client::model::Speaker::Agent)
}

/// Where a [`follow_from`] is: the attempt it follows, those it followed
/// before, and what it last printed.
struct Following {
    local_id: String,
    /// As `answered` in [`follow_from`]; only for the attempt it started on.
    answered: Option<usize>,
    last: String,
    /// The earlier attempts it followed (never followed again, so a
    /// corrupt `resubmit_of` cycle ends the follow).
    before: Vec<String>,
    /// It said it waits for B's resubmission of the current attempt.
    waiting: bool,
}

impl Following {
    fn new(local_id: &str, answered: Option<usize>) -> Self {
        Self {
            local_id: local_id.to_owned(),
            answered,
            last: String::new(),
            before: Vec::new(),
            waiting: false,
        }
    }
}

/// Look at the followed task in the store, saying (`say`) its status line
/// when that changed: the task, and whether the follow ends with it. An
/// interrupted attempt that was resubmitted is followed onto its new
/// attempt, along the chain; one B's connector may still resubmit is
/// waited for ([`Requester::b_may_resubmit`], #250).
fn look(
    req: &Requester,
    at: &mut Following,
    say: &mut dyn FnMut(&str),
) -> Result<(TaskView, bool), String> {
    loop {
        let t = req
            .store()
            .task(&at.local_id)
            .map_err(|e| e.to_string())?
            .ok_or("the task is gone from the local store")?;
        let now = line(&t);
        if now != at.last {
            say(&now);
            at.last = now;
        }
        if t.state == Some(TaskState::Failed)
            && matches!(
                t.reason.as_deref(),
                Some("interrupted" | "runtime_not_ready")
            )
        {
            if let Some(next) = req.resubmitted_as(&t.local_id).map_err(|e| e.to_string())?
                && next.local_id != t.local_id
                && !at.before.contains(&next.local_id)
            {
                say(&format!(
                    "Resubmitted as {}; following",
                    short(&next.local_id)
                ));
                at.before
                    .push(std::mem::replace(&mut at.local_id, next.local_id));
                at.answered = None;
                at.waiting = false;
                continue;
            }
            if let Some(left) = req.b_may_resubmit(&t).map_err(|e| e.to_string())? {
                if !at.waiting {
                    say(&format!(
                        "Waiting for {} to resubmit it (up to {} s)",
                        peer_words(&t.peer_name),
                        left.as_secs().max(1)
                    ));
                    at.waiting = true;
                }
                return Ok((t, false));
            }
        }
        let asked_again = at.answered.is_none_or(|n| agent_spoke_since(&t, n));
        let done = t.state.is_some_and(TaskState::is_terminal)
            || (t.state == Some(TaskState::InputRequired) && asked_again)
            || t.reason.as_deref() == Some("undelivered")
            || t.reason.as_deref() == Some("connector_fault");
        return Ok((t, done));
    }
}

/// [`follow`]; `answered`: the task's current question was just answered,
/// and its timeline then had this many entries. "Needs your answer" ends
/// the follow only once the agent has spoken after that (asked again),
/// however fast: a state seen between steps is not enough. When B's
/// connector resubmits the task, the follow goes on with the new attempt,
/// in the same `timeout` ([`look`]), and returns the newest attempt.
async fn follow_from(
    req: &mut Requester,
    c: &mut Client,
    local_id: &str,
    timeout: Duration,
    json: bool,
    answered: Option<usize>,
) -> Result<TaskView, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut at = Following::new(local_id, answered);
    let mut say = |s: &str| {
        if !json {
            eprintln!("{s}");
        }
    };
    let mut pinged = tokio::time::Instant::now();
    let mut backoff = RECONNECT_MIN;
    // The relay's retry_after for the next reconnect, if it gave one.
    let mut hint: Option<Duration> = None;
    loop {
        let (t, done) = look(req, &mut at, &mut say)?;
        if done || tokio::time::Instant::now() >= deadline {
            return Ok(t);
        }
        let step = follow_step(req, c, &mut pinged).await;
        let dropped = match step {
            Ok(()) => {
                backoff = RECONNECT_MIN;
                continue;
            }
            Err(Ok(e)) => e,
            Err(Err(fatal)) => return Err(fatal),
        };
        // Reconnect; what was not acked is redelivered.
        let peer = settle::peer_of(&t).ok_or("the task's peer is unknown")?;
        // Timestamped, with the cause, the connection's age and traffic,
        // to match against the relay's and Cloudflare's logs (#181).
        if !json {
            batonly_core::elog!("warning: relay: {}; reconnecting", error_text(&dropped));
        }
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                if !json {
                    batonly_core::elog!("warning: could not reconnect to the relay in time");
                }
                break;
            }
            let wait = hint.take().unwrap_or_default().max(jittered(backoff));
            tokio::time::sleep(wait.min(left)).await;
            backoff = (backoff * 2).min(RECONNECT_MAX);
            let url = req.relay_for(&peer).map_err(|e| e.to_string())?;
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left.min(CONNECT_TIMEOUT), req.connect(&url)).await {
                Ok(Ok(fresh)) => {
                    *c = fresh;
                    pinged = tokio::time::Instant::now();
                    break;
                }
                Ok(Err(RequesterError::Relay(e))) if !transient(&e) => {
                    return Err(format!("could not connect to {}: {e}", clean(&url)));
                }
                Ok(Err(e)) if retry_after(&e).is_some() => {
                    hint = retry_after(&e);
                    if !json {
                        batonly_core::elog!("warning: could not connect: {}", error_text(&e));
                    }
                }
                Ok(Err(e)) if !json => {
                    batonly_core::elog!("warning: could not connect: {}", error_text(&e));
                }
                Err(_) if !json => batonly_core::elog!("warning: could not connect: timed out"),
                _ => {}
            }
        }
    }
}

/// One step of [`follow`]: a ping when due, then events for a while.
/// `Err(Ok(why))`: the connection dropped, reconnect; `Err(Err(why))`:
/// end the command.
async fn follow_step(
    req: &mut Requester,
    c: &mut Client,
    pinged: &mut tokio::time::Instant,
) -> std::result::Result<(), std::result::Result<String, String>> {
    let silent = c.last_heard().elapsed();
    let step = if silent >= SILENT_FOR {
        Err(Ok(no_answer(c, &DisconnectCause::PingTimeout(silent))))
    } else if pinged.elapsed() >= PING_EVERY {
        *pinged = tokio::time::Instant::now();
        match c.ping().await {
            Ok(()) => Ok(()),
            Err(e) => Err(dropped(c, RequesterError::Relay(e))),
        }
    } else {
        Ok(())
    };
    match step {
        // Bounded: an ack on a half-open connection would otherwise
        // wait for TCP to give up.
        // A step ends after about SYNC_STEP of steady events (so the
        // task's state and the silence check are looked at between
        // them), and is bounded as a whole so an ack on a half-open
        // connection can't wait for TCP to give up. The bound is long
        // enough for the Mode 2 provider calls a step may make: a
        // step cut off inside a mint leaves a row the sweeper clears.
        Ok(()) => {
            let started = tokio::time::Instant::now();
            match tokio::time::timeout(
                SYNC_STEP_MAX,
                req.sync(
                    c,
                    Duration::from_secs(1),
                    move |_| started.elapsed() >= SYNC_STEP,
                    |_| {},
                ),
            )
            .await
            {
                Ok(r) => r.map_err(|e| dropped(c, e)),
                Err(_) => Err(Ok(no_answer(
                    c,
                    &DisconnectCause::StepTimeout(SYNC_STEP_MAX),
                ))),
            }
        }
        Err(e) => Err(e),
    }
}

/// "No answer from the relay", with the connection's report (#181).
fn no_answer(c: &Client, cause: &DisconnectCause) -> String {
    format!("no answer from the relay [{}]", c.disconnect_report(cause))
}

/// [`fatal_or`], with the connection's report on a reconnect (#181).
fn dropped(c: &Client, e: RequesterError) -> std::result::Result<String, String> {
    let report = match &e {
        RequesterError::Relay(r) => Some(c.disconnect_report(&c.disconnect_cause(r))),
        _ => None,
    };
    fatal_or(e).map(|why| match report {
        Some(r) => format!("{why} [{r}]"),
        None => why,
    })
}

/// A [`follow`] step's error: `Ok(text)` for a relay failure worth a
/// reconnect, `Err(text)` for one that ends the command.
fn fatal_or(e: RequesterError) -> std::result::Result<String, String> {
    match e {
        // The requester ended the connection itself, to take again what
        // a paired device sent while its record couldn't be read.
        RequesterError::Redeliver => Ok(e.to_string()),
        RequesterError::Relay(r) if transient(&r) => Ok(r.to_string()),
        RequesterError::Relay(r) => Err(format!("relay: {r}")),
        other => Err(other.to_string()),
    }
}

/// `task key-limits`: show A's ceiling on Mode 2 keys, after setting what
/// is given. Lowering it lowers the spend caps of running tasks above it,
/// and brings live keys above it and the live keys of those tasks within
/// it: a running task's key gets a lower limit and the task goes on; a
/// key that can't be lowered is switched off. This command reaches no
/// network: the keys are only marked here, and stay as they are at
/// OpenRouter until the next `batonly task` run that connects (or the
/// app) lowers them or switches them off.
fn key_limits(dir: &Path, spend: Option<&str>, lifetime: Option<u64>, json: bool) -> u8 {
    let req = match Requester::open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e.to_string()),
    };
    let mut ceiling = match req.key_ceiling() {
        Ok(c) => c,
        Err(e) if spend.is_some() || lifetime.is_some() => {
            eprintln!("warning: {e}");
            batonly_client::requester::KeyCeiling::default()
        }
        Err(e) => return fail(&e.to_string()),
    };
    if spend.is_some() || lifetime.is_some() {
        match parse_spend(spend) {
            Ok(Some(s)) => ceiling.spend_usd = s,
            Ok(None) => {}
            Err(e) => return fail(&e),
        }
        if let Some(l) = lifetime {
            ceiling.lifetime_s = l;
        }
        match req.set_key_ceiling(&ceiling) {
            Ok(r) => {
                if let Some(note) = released_note(r.keys, r.keys_lowered, r.tasks_stopping) {
                    eprintln!("{note}");
                }
            }
            Err(e) => return fail(&e.to_string()),
        }
    }
    if json {
        print_json(&ceiling.view());
    } else {
        println!(
            "Each model key you mint (modes 2 and 3): a limit of about ${} (not a hard stop), and at most {} s ({:.1} h) of life.",
            ceiling.spend_usd,
            ceiling.lifetime_s,
            f64::from(u32::try_from(ceiling.lifetime_s).unwrap_or(u32::MAX)) / 3600.0
        );
    }
    exit::DONE
}

/// What `task key-limits` says after a lower ceiling left `lowered` live
/// keys a lower limit and released `keys`, with `stopping` running tasks
/// left no key to spend from: nothing was changed at OpenRouter yet (the
/// command reaches no network), so it says when that happens.
fn released_note(keys: usize, lowered: usize, stopping: usize) -> Option<String> {
    if keys == 0 && lowered == 0 {
        return None;
    }
    Some(format!(
        "note: {} live model key(s) are no longer within your ceiling: {lowered} get a lower limit (their tasks go on within it), {keys} are switched off. Nothing has changed at OpenRouter yet: that happens on the next connected run (`batonly task sync`, or the app while it is open), and until then they can still be spent from as before. {stopping} running task(s) will then stop (no key left to spend from) unless B asks for a new key and one can be sent. A key that can't be lowered is switched off instead, and its task stops too. New tasks use the new ceiling.",
        keys + lowered
    ))
}

/// Where A sees the account's balance and turns auto top-up off (the
/// desktop's "Open your OpenRouter settings" link).
const OPENROUTER_SETTINGS: &str = "https://openrouter.ai/settings/credits";

/// `amount` as the desktop shows it: "$2.00", "$0.125" (at least two
/// decimals, more only when they count).
fn dollars(amount: &batonly_core::types::Usd) -> String {
    let text = amount.as_str();
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    let frac = frac.trim_end_matches('0');
    format!("${whole}.{frac:0<2}")
}

/// What firmly limits what the account can be charged, from a key check,
/// in the desktop's sentences (`apps/desktop/src/lib/billing.ts`
/// `firmLimitText`), one per line, then where to change it. The hard
/// bound is the prepaid balance with auto top-up off, asked for unless it
/// is known to be off; a workspace budget is a further limit (how
/// promptly OpenRouter enforces it is not confirmed). No budget is the
/// usual case, and is worded as one.
fn firm_limit_lines(check: &batonly_client::credentials::management_key::KeyCheck) -> Vec<String> {
    use batonly_client::credentials::management_key::{AutoTopup, WorkspaceBudget};
    let mut lines = vec![
        "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop."
            .to_owned(),
    ];
    let charge = "The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off.";
    lines.push(match &check.workspace_budget {
        WorkspaceBudget::Set { limit_usd, reset } => {
            let amount = limit_usd
                .as_ref()
                .map_or_else(String::new, |l| format!(" of {}", dollars(l)));
            let every = match reset.as_deref() {
                Some("daily") => " per day",
                Some("weekly") => " per week",
                Some("monthly") => " per month",
                _ => "",
            };
            format!(
                "The firm limit is your OpenRouter balance, as long as auto top-up is off. Your budget there{amount}{every} is a further limit."
            )
        }
        WorkspaceBudget::None => format!("{charge} You can also set a budget in your OpenRouter workspace."),
        WorkspaceBudget::NotAvailable | WorkspaceBudget::Unknown => charge.to_owned(),
    });
    if check.auto_topup == AutoTopup::On {
        lines.push(
            "Auto top-up is on, so your balance isn't a limit until you turn it off.".to_owned(),
        );
    }
    if let Some(b) = &check.balance_usd {
        lines.push(format!("Balance now: {}.", dollars(b)));
    }
    lines.push(format!(
        "Open your OpenRouter settings: {OPENROUTER_SETTINGS}"
    ));
    lines
}

/// `task billing`: ask OpenRouter about the stored management key
/// (`GET /key`, `GET /credits`; nothing is changed) and say what limits
/// what the account can be charged.
async fn billing(dir: &Path, json: bool) -> u8 {
    use batonly_client::credentials::management_key::{check_key, store_for};
    let Some((file, url)) = KEYS.get() else {
        return fail("no management key file is set");
    };
    // Nothing is sent to a refused address (audit M2-12).
    let url = match url {
        Ok(url) => url,
        Err(why) => return fail(why),
    };
    let key = match store_for(dir, file).get() {
        Ok(Some(k)) => k,
        Ok(None) => {
            return fail(
                "no OpenRouter management key is stored; put it in <data dir>/openrouter-mgmt (chmod 600) or pass --openrouter-mgmt-key-file",
            );
        }
        Err(problem) => return fail(&problem.for_file(file).to_string()),
    };
    let check = match check_key(url, &key).await {
        Ok(c) => c,
        Err(e) => return fail(&format!("the management key was not confirmed: {e}")),
    };
    if json {
        print_json(&check);
        return exit::DONE;
    }
    println!(
        "{}",
        if check.kind_unknown {
            "Management key: accepted (OpenRouter didn't say whether it is a management key)."
        } else {
            "Management key: works."
        }
    );
    for line in firm_limit_lines(&check) {
        println!("{line}");
    }
    exit::DONE
}

/// Print the notices of re-issued grants that offer more than before
/// (Mode 2 added, caps raised), as warnings. Returns the time (ms) of
/// `peer`'s notice as printed, if one was: a send with it dismisses what
/// was printed, nothing newer (each change makes the time strictly later).
fn print_grant_notices(req: &Requester, peer: Option<&DeviceId>) -> Option<u64> {
    let mut shown = None;
    for n in req.grant_notices().unwrap_or_default() {
        eprintln!("warning: {}", clean(&n.text()));
        if peer == Some(&n.peer) {
            shown = Some(n.at_ms);
        }
    }
    shown
}

/// `task dismiss-notice`: drop a device's grant notice.
fn dismiss_notice(dir: &Path, peer: &str) -> u8 {
    let req = match Requester::open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e.to_string()),
    };
    let peer = match req.find_peer(peer) {
        Ok(p) => p.device_id,
        // A notice can outlast its pair: a full device ID that has one is
        // taken as it is.
        Err(e) => match peer.trim().parse::<DeviceId>() {
            Ok(id)
                if req
                    .grant_notices()
                    .is_ok_and(|all| all.iter().any(|n| n.peer == id)) =>
            {
                id
            }
            _ => return fail(&e.to_string()),
        },
    };
    // Held until its new key is re-checked (#958): never shown, so it
    // can't be dismissed.
    if req.grant_notice_held(&peer).unwrap_or(false) {
        return fail(
            "that device's grant notice is held until you re-check its new safety code (`batonly pair confirm`); it can't be dismissed before it is shown",
        );
    }
    match req.dismiss_grant_notice(&peer) {
        Ok(()) => exit::DONE,
        Err(e) => fail(&e.to_string()),
    }
}

/// `--spend`, if given.
///
/// # Errors
///
/// It isn't a dollar amount.
fn parse_spend(s: Option<&str>) -> Result<Option<batonly_core::types::Usd>, String> {
    s.map(str::parse)
        .transpose()
        .map_err(|_| "--spend must be a dollar amount like 0.50".to_owned())
}

/// `task follow-up` (#174): a new task in `task`'s context, to the same
/// peer and agent, with its skill, mode and caps where `caps` leaves one
/// out. `wait`: `--no-wait`, `--even-if-running`, `--timeout`.
#[allow(clippy::too_many_arguments)] // one per flag
async fn follow_up(
    dir: &Path,
    results_dir: Option<&Path>,
    task: &str,
    text: String,
    caps: Caps,
    files: &[String],
    wait: (bool, bool, u64),
    json: bool,
) -> u8 {
    // Read and let go: `send` opens the data directory itself.
    let old = match open(dir).and_then(|r| r.find_task(task).map_err(|e| e.to_string())) {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    let Some(peer) = settle::peer_of(&old) else {
        return fail("the task's peer is unknown");
    };
    let req = match follow_up_request(&old, text, caps, wait.1) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let sending = Sending {
        peer: peer.as_str(),
        files,
        no_wait: wait.0,
        timeout: wait.2,
    };
    Box::pin(send(dir, results_dir, sending, req, json)).await
}

/// The task that follows up `old` with `text`, `caps` as given. In a mode
/// A pays for, the spend cap is A's own for this task, never the earlier
/// task's (which an older build may have taken from B's grant), and the
/// wall clock is left to A's own default unless given: without --spend
/// it is refused. Otherwise each cap not given is the earlier task's.
///
/// # Errors
///
/// A follow-up in a mode A pays for without --spend.
fn follow_up_request(
    old: &TaskView,
    text: String,
    caps: Caps,
    even_if_running: bool,
) -> Result<SendTask, String> {
    let paid = batonly_client::requester::a_pays_mode(old.mode);
    if paid && caps.spend_usd.is_none() {
        return Err(format!(
            "the task was in mode {}, paid by you: name your own --spend for the follow-up (at least $0.000001, like --spend 0.50)",
            old.mode
        ));
    }
    Ok(SendTask {
        text,
        agent_id: Some(old.agent_name.clone()),
        skill_id: old.skill_id.clone(),
        mode: Some(old.mode),
        caps: Caps {
            spend_usd: if paid {
                caps.spend_usd
            } else {
                caps.spend_usd.or_else(|| old.caps.spend_usd.clone())
            },
            wall_clock_s: if paid {
                caps.wall_clock_s
            } else {
                caps.wall_clock_s.or(old.caps.wall_clock_s)
            },
            turns: caps.turns.or(old.caps.turns),
        },
        files: Vec::new(),
        resubmit_of: None,
        follow_up_of: Some(old.local_id.clone()),
        even_if_running,
        notices_shown_ms: None,
        mode3: None,
        paid_instead: None,
        paid_claim: None,
        card: None,
    })
}

/// How to send one task.
struct Sending<'a> {
    peer: &'a str,
    files: &'a [String],
    no_wait: bool,
    timeout: u64,
}

/// Said before sending a task whose skill was picked for it and needs B's
/// approval: the desktop send dialog's wording (#391).
fn ask_skill_notice(skill: &str, peer: &str) -> String {
    format!(
        "Using skill {}: {} approves each task with this skill before it starts.",
        clean(skill),
        clean(peer)
    )
}

/// Said before sending a task with no skill when plain chat needs B's
/// approval (#444).
fn ask_plain_chat_notice(peer: &str) -> String {
    format!(
        "No skill chosen: {} approves each plain question before it starts.",
        clean(peer)
    )
}

/// Plain chat (no skill): the line to say before sending when B approves it
/// first (`ask`), if it does.
fn plain_chat_notice(
    req: &Requester,
    peer: &DeviceId,
    peer_name: Option<&str>,
    agent: Option<&str>,
) -> Option<String> {
    let p = req.plain_chat_for(peer, agent).ok().flatten()?;
    (p.policy == SkillPolicy::Ask).then(|| {
        let who = peer_name
            .and_then(batonly_client::cards::clean_device_name)
            .unwrap_or_else(|| peer.to_string());
        ask_plain_chat_notice(&who)
    })
}

/// A skill's display name from the Agent Cards, if a card lists it.
fn skill_name(cards: &[serde_json::Value], id: &str) -> Option<String> {
    cards
        .iter()
        .filter_map(|c| c["skills"].as_array())
        .flatten()
        .find(|k| k["id"] == id)
        .and_then(|k| k["name"].as_str())
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
}

#[allow(clippy::too_many_lines)] // one send: uploads, wait and each exit
async fn send(
    dir: &Path,
    results_dir: Option<&Path>,
    s: Sending<'_>,
    mut task: SendTask,
    json: bool,
) -> u8 {
    let (no_wait, timeout) = (s.no_wait, s.timeout);
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let (peer, peer_name) = match req.find_peer(s.peer) {
        Ok(p) => (p.device_id, p.name),
        Err(e) => return fail(&e.to_string()),
    };
    let mut c = match connect(&req, &peer).await {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    // A grant or card may be waiting at the relay.
    if let Err(e) = drain(&mut req, &mut c, Duration::from_millis(1500)).await {
        return fail(&e);
    }
    // No skill named: the one the grant leaves is picked, and if B must
    // approve it, said before it is sent (#391).
    // The CLI's pick is the one sent (the task names it), so what is said
    // and what is sent are one decision; one that cannot be made is not
    // sent.
    let picked = if task.skill_id.is_none() {
        match req.default_skill_for(&peer, task.agent_id.as_deref()) {
            Ok(p) => p,
            Err(e) => return fail(&e.to_string()),
        }
    } else {
        None
    };
    if task.skill_id.is_none()
        && picked.is_none()
        && let Some(line) =
            plain_chat_notice(&req, &peer, peer_name.as_deref(), task.agent_id.as_deref())
    {
        eprintln!("{line}");
    }
    if let Some((skill, policy)) = picked {
        if policy == SkillPolicy::Ask {
            let who = peer_name
                .as_deref()
                .and_then(batonly_client::cards::clean_device_name)
                .unwrap_or_else(|| peer.to_string());
            let name = req
                .cards(&peer)
                .ok()
                .and_then(|cards| skill_name(&cards, &skill))
                .unwrap_or_else(|| skill.clone());
            eprintln!("{}", ask_skill_notice(&name, &who));
        }
        task.skill_id = Some(skill);
    }
    // One of B's free tasks: say which, before it is sent. A send that
    // names no mode on an agent that offers free tasks gets the way to ask.
    let free_agent = free_agent_of(&req, &peer, task.agent_id.as_deref());
    if task.mode == Some(1)
        && let Some(agent) = &free_agent
    {
        eprintln!(
            "{}",
            free_task_line(&req, &peer, agent, peer_name.as_deref())
        );
    }
    // Startup sweep of stale Mode 2 keys, the connection kept alive.
    if let Err(e) = req.service_credentials_over(&mut c).await {
        eprintln!("warning: {}", error_text(&e));
    }
    // Last, before the send: what a re-issued grant changed. The send
    // dismisses what was printed; a notice that changes after (nothing
    // else is read before the mint: the CLI's upload runs no key rounds)
    // stays.
    let mut task = task;
    task.notices_shown_ms = print_grant_notices(&req, Some(&peer));
    // Upload, mint (Mode 2) and queue; uploads are deleted if that fails.
    let (back, sent) = Box::pin(settle::send_with_uploads(
        &mut req, c, &peer, task, s.files, None,
    ))
    .await;
    c = back;
    let view = match sent {
        Ok(v) => v,
        Err(e) => {
            c.close().await;
            let mut msg = with_key_hints(e);
            if msg.contains("this mode is paid by you") && free_agent.is_some() {
                msg.push_str(
                    "; or use one of this device's free tasks on this agent with --they-pay",
                );
            }
            return fail(&msg);
        }
    };
    if let Err(e) = req.flush(&mut c).await {
        eprintln!(
            "{}",
            not_sent_yet(
                &e,
                &format!(
                    "it stays queued: run `batonly task watch {}`",
                    view.local_id
                )
            )
        );
        return exit::NOT_DONE;
    }
    if !json {
        eprintln!("Sent task {}", view.local_id);
    }
    if no_wait {
        if json {
            print_json(&view);
        }
        c.close().await;
        return exit::DONE;
    }
    let r = follow(
        &mut req,
        &mut c,
        &view.local_id,
        Duration::from_secs(timeout),
        json,
    )
    .await;
    end(&mut req, c, r, results_dir, json).await
}

/// Why `t` should not be resubmitted without `--even-if-running` (#173):
/// B said its agent may still finish the lost turn, so sending it again
/// would very likely run it twice. Only for a task that could be
/// resubmitted at all; anything else gets the usual refusal.
fn still_running(t: &TaskView, even_if_running: bool) -> Option<String> {
    // Interrupted only: B also says it may continue when it stops a Mode 2
    // key's run (key_expired and the like), whose turn can't finish.
    let eligible = t.state == Some(TaskState::Failed)
        && t.reason.as_deref() == Some("interrupted")
        && t.resubmittable == Some(true)
        && !t.resubmitted;
    if even_if_running || !eligible || t.runtime_may_continue != Some(true) {
        return None;
    }
    // B's text, on one line.
    let detail = t
        .status_message
        .as_deref()
        .map(|m| clean(m).split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|m| !m.is_empty())
        .map(|m| format!(" ({})", m.chars().take(200).collect::<String>()))
        .unwrap_or_default();
    Some(format!(
        "{} says its agent may still finish the interrupted turn by itself, so sending it again would very likely run it twice{detail}. Wait for it, or pass --even-if-running",
        upper_first(peer_words(&t.peer_name).as_str())
    ))
}

/// `flags`: `--no-wait`, `--even-if-running`.
async fn resubmit(
    dir: &Path,
    results_dir: Option<&Path>,
    task: &str,
    flags: (bool, bool),
    timeout: u64,
    json: bool,
) -> u8 {
    let (no_wait, even_if_running) = flags;
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let t = match req.find_task(task) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    if let Some(e) = still_running(&t, even_if_running) {
        return fail(&e);
    }
    let Some(peer) = settle::peer_of(&t) else {
        return fail("the task's peer is unknown");
    };
    let mut c = match connect(&req, &peer).await {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    // The grant may have changed, or B may have resubmitted it already
    // (its final usage record and key release may be waiting too).
    if let Err(e) = drain(&mut req, &mut c, Duration::from_millis(1500)).await {
        return fail(&e);
    }
    // Again on what the drain brought: B's FAILED may only arrive now.
    let refused = match req.store().task(&t.local_id) {
        Ok(Some(now)) => still_running(&now, even_if_running),
        Ok(None) => Some("the task is gone from the local store".to_owned()),
        Err(e) => Some(e.to_string()),
    };
    if let Some(e) = refused {
        c.close().await;
        return fail(&e);
    }
    // What the attempt spent must be booked before the new one's cap is
    // worked out (#159): up to 70 s, then a housekeeping pass, longer than
    // the relay lets a silent connection be. Off the relay meanwhile, then
    // connected again.
    c.close().await;
    settle_keys(&req, &t, json).await;
    if let Err(e) = req.service_credentials().await {
        eprintln!("warning: {}", error_text(&e));
    }
    c = match connect(&req, &peer).await {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let (back, sent) = Box::pin(settle::resubmit_with_uploads(
        &mut req,
        c,
        &t.local_id,
        None,
    ))
    .await;
    c = back;
    let view = match sent {
        Ok(r) => r.task,
        Err(e) => {
            c.close().await;
            return fail(&e);
        }
    };
    if let Err(e) = req.flush(&mut c).await {
        eprintln!(
            "{}",
            not_sent_yet(
                &e,
                &format!(
                    "it stays queued: run `batonly task watch {}`",
                    view.local_id
                )
            )
        );
        return exit::NOT_DONE;
    }
    if !json {
        eprintln!(
            "Resubmitted as task {} (side effects of the interrupted run may repeat)",
            view.local_id
        );
    }
    if no_wait {
        if json {
            print_json(&view);
        }
        c.close().await;
        return exit::DONE;
    }
    let r = follow(
        &mut req,
        &mut c,
        &view.local_id,
        Duration::from_secs(timeout),
        json,
    )
    .await;
    end(&mut req, c, r, results_dir, json).await
}

async fn watch(dir: &Path, results_dir: Option<&Path>, task: &str, timeout: u64, json: bool) -> u8 {
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let t = match req.find_task(task) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    let Some(peer) = t
        .agent_key
        .split('/')
        .next()
        .and_then(|p| p.parse::<DeviceId>().ok())
    else {
        return fail("the task's peer is unknown");
    };
    let mut c = match connect(&req, &peer).await {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    if !t.state.is_some_and(TaskState::is_terminal)
        && let Err(e) = req.reconcile()
    {
        return fail(&e.to_string());
    }
    let r = follow(
        &mut req,
        &mut c,
        &t.local_id,
        Duration::from_secs(timeout),
        json,
    )
    .await;
    end(&mut req, c, r, results_dir, json).await
}

/// Switch off the finished model keys of task `local_id` and of the other
/// attempts of its task (a cancel's, once queued). `None` when every key
/// that may spend is off now; else why not. With `--no-wait` that fails the
/// command (exit 2); on the wait path it is a warning, and the exit code
/// stays the task's own (a canceled task that B has not confirmed already
/// exits 1).
async fn stop_keys(req: &mut Requester, local_id: &str) -> Option<&'static str> {
    if let Err(e) = req.disable_finished_keys().await {
        eprintln!("warning: model keys: {}", error_text(&e));
    }
    match req.task_tree_keys_disabled(local_id) {
        Ok(true) => None,
        // The cancel could not be read back from the store: nothing is
        // known of the keys.
        Err(_) => Some("this device's store could not be read"),
        Ok(false) => Some(match KEYS.get() {
            Some((_, Err(_))) => "the address for OpenRouter was refused (BATONLY_OPENROUTER_URL)",
            _ if !req.can_mint() => "no usable OpenRouter management key is stored",
            _ => "OpenRouter did not answer, or refused the call",
        }),
    }
}

/// Said when a task's model key stays live after a cancel.
fn keys_live_text(why: &str) -> String {
    format!(
        "the task's model key could not be switched off: {why}; run `batonly task sync` with the relay and OpenRouter reachable to try again"
    )
}

/// Act on a task (`f`), then report B's answer to it. `wait`:
/// `--no-wait`, and how long to follow the task afterwards (`answer`
/// follows it to the agent's next question or the end, #39 gate).
/// `cancel`: the action is a cancel, so the task's model keys are switched
/// off right after it is queued, and `--no-wait` exits 2 if one stays live.
#[allow(clippy::too_many_lines)] // one action: each exit settles its own way
async fn act<F>(
    dir: &Path,
    results_dir: Option<&Path>,
    task: &str,
    wait: (bool, Option<Duration>),
    cancel: bool,
    json: bool,
    f: F,
) -> u8
where
    F: FnOnce(&mut Requester, &str) -> Result<(), batonly_client::requester::RequesterError>,
{
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let t = match req.find_task(task) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    let Some(peer) = t
        .agent_key
        .split('/')
        .next()
        .and_then(|p| p.parse::<DeviceId>().ok())
    else {
        return fail("the task's peer is unknown");
    };
    let mut c = match connect(&req, &peer).await {
        Ok(c) => c,
        Err(e) if cancel && batonly_client::requester::a_pays_mode(t.mode) => {
            return fail(&format!(
                "{e}; nothing was queued, so this task's model keys stay live until an action on it reaches the relay"
            ));
        }
        Err(e) => return fail(&e),
    };
    // Pick up anything newer first (the task may have moved on).
    if let Err(e) = drain(&mut req, &mut c, Duration::from_millis(500)).await {
        return fail(&e);
    }
    if let Err(e) = f(&mut req, &t.local_id) {
        return fail(&e.to_string());
    }
    let flushed = req.flush(&mut c).await;
    // A cancel switches the task's model keys off now, whatever B answers
    // (audit M2-04): also on `--no-wait`, when B does not answer in time
    // and when the flush failed (the cancel is stored and its mark is set).
    let keys_live = if cancel {
        stop_keys(&mut req, &t.local_id).await
    } else {
        None
    };
    if let Err(e) = flushed {
        return fail(&e.to_string());
    }
    let (no_wait, follow_for) = wait;
    if !no_wait && let Some(why) = keys_live {
        eprintln!("warning: {}", keys_live_text(why));
    }
    if no_wait {
        c.close().await;
        if json && let Ok(Some(v)) = req.store().task(&t.local_id) {
            print_json(&v);
        }
        if let Some(why) = keys_live {
            return fail(&keys_live_text(why));
        }
        return exit::DONE;
    }
    // An answer: follow the task (with the relay pings and reconnects of
    // `follow`) until the agent asks again or the task ends.
    if let Some(d) = follow_for {
        // The timeline with A's answer in it.
        let answered = req
            .store()
            .task(&t.local_id)
            .ok()
            .flatten()
            .map_or(t.timeline.len() + 1, |v| v.timeline.len());
        let r = follow_from(&mut req, &mut c, &t.local_id, d, json, Some(answered)).await;
        // On a new attempt B resubmitted (#250), its question is new.
        if let Ok(v) = &r
            && v.local_id == t.local_id
            && v.state == Some(TaskState::InputRequired)
            && !agent_spoke_since(v, answered)
        {
            // Still on the question just answered: B hasn't taken the
            // answer yet. It stays queued; don't invite a second answer.
            c.close().await;
            if json {
                print_json(v);
            } else {
                eprintln!(
                    "{}: your answer is queued; {} hasn't taken it yet. Follow with `batonly task watch {}`",
                    short(&t.local_id),
                    peer_words(&t.peer_name),
                    short(&t.local_id)
                );
            }
            return exit::NOT_DONE;
        }
        return end(&mut req, c, r, results_dir, json).await;
    }
    // Wait for B's answer to this request, then report.
    let before = req.store().task(&t.local_id).ok().flatten();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let now = req.store().task(&t.local_id).ok().flatten();
        if now.as_ref().map(|v| v.version) != before.as_ref().map(|v| v.version)
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        if let Err(e) = drain(&mut req, &mut c, Duration::from_secs(1)).await {
            return fail(&e);
        }
    }
    match req.store().task(&t.local_id) {
        Ok(Some(mut v)) => {
            if !json {
                eprintln!("{}", line(&v));
            }
            if v.state.is_some_and(TaskState::is_terminal) {
                let (c, staging, later) = settle(&mut req, c, &mut v, results_dir).await;
                c.close().await;
                settle_keys(&req, &v, json).await;
                finish(&mut v, results_dir, json, staging.as_deref(), !later);
            } else {
                c.close().await;
                if json {
                    print_json(&v);
                }
            }
            exit_for(&v)
        }
        _ => exit::NOT_DONE,
    }
}

async fn sync(dir: &Path, json: bool) -> u8 {
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let Some(url) = req.any_relay() else {
        return fail("no paired devices; pair first with `batonly pair join`");
    };
    let mut c = match req.connect(&url).await {
        Ok(c) => c,
        Err(e) => return fail(&format!("could not connect: {e}")),
    };
    if let Err(e) = req.reconcile() {
        return fail(&e.to_string());
    }
    if let Err(e) = drain(&mut req, &mut c, Duration::from_secs(2)).await {
        return fail(&e);
    }
    // Mode 2 keys: renewals, deletions and the sweeper, events or not;
    // what it queues (a key for B) goes out before closing.
    if let Err(e) = req.service_credentials_over(&mut c).await {
        eprintln!("warning: {}", error_text(&e));
    }
    if let Err(e) = req.flush(&mut c).await {
        eprintln!(
            "{}",
            not_sent_yet(&e, "the next `batonly task` run sends it")
        );
    }
    c.close().await;
    // What a re-issued grant changed: shown until a send to that device
    // or `batonly task dismiss-notice`.
    print_grant_notices(&req, None);
    let (peers, _) = batonly_relay_client::device_dir::DataDir::new(dir).load_peers();
    let mut out = Vec::new();
    for p in peers {
        let id = p.record.device_id;
        let grant = req.grant(&id).ok().flatten();
        let agents: Vec<String> = grant
            .as_ref()
            .map(|g| {
                g.agents
                    .iter()
                    .map(|a| a.agent_id.as_str().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        let status = match &grant {
            None => "no grant yet",
            Some(g) if g.status == GrantStatus::Revoked => "grant revoked",
            Some(g) if g.is_expired_at(batonly_core::types::Timestamp::now()) => "grant expired",
            Some(_) => "granted",
        };
        if !json {
            println!(
                "{}",
                sync_peer_line(p.record.name.as_deref(), &id, status, &agents)
            );
        }
        out.push(serde_json::json!({"peer": id, "name": p.record.name, "status": status, "agents": agents}));
    }
    if json {
        print_json(&out);
    }
    exit::DONE
}

fn list(dir: &Path, json: bool) -> u8 {
    let store = match batonly_client::requester::open_store(dir) {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    let tasks = match store.tasks() {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    if json {
        print_json(&tasks);
    } else if tasks.is_empty() {
        println!("No tasks.");
    } else {
        for t in &tasks {
            println!(
                "{}  {}  {}  {}",
                t.local_id,
                label(t),
                clean_name(&t.peer_name),
                clean(&t.title)
            );
        }
    }
    exit::DONE
}

/// The Mode 3 lines of `task status` (codes and numbers; a name from the
/// sandbox is cleaned like any text from the other side).
fn mode3_lines(m: &batonly_client::mode3::view::TaskMode3, id: &str) {
    if let Some(s) = &m.sandbox {
        for l in sandbox_lines(s, id) {
            println!("{l}");
        }
    }
    if m.turn_running {
        println!("Turn:    running");
    }
    if let Some(w) = &m.wake_offer {
        println!("{}", wake_line(id, w.auto));
    }
    if let Some(o) = &m.outputs {
        println!(
            "Outputs: {} saved, {} not saved{}",
            o.files.len(),
            o.failed.len(),
            if o.partial { " (partial)" } else { "" }
        );
    }
}

/// The line for an interrupted task whose sandbox is kept: what happened
/// and what to do.
fn wake_line(id: &str, auto: bool) -> String {
    let done = if auto {
        " (done by itself on wake)"
    } else {
        ""
    };
    format!(
        "Wake:    this task was interrupted. Keep this computer awake, check sharing is running on the other one, then run it again in the kept sandbox with `batonly task resubmit {id}`{done}"
    )
}

/// The sandbox lines of `task status`: its state, and for a task that
/// waits for a sandbox slot (or gave up waiting) why, and which tasks'
/// sandboxes hold the slots.
fn sandbox_lines(s: &batonly_client::mode3::view::SandboxView, id: &str) -> Vec<String> {
    let mut out = Vec::new();
    if s.state == "waiting_for_slot" {
        let until = s
            .slot_wait_until
            .as_deref()
            .map_or_else(String::new, |u| format!("; gives up at {u}"));
        out.push(format!(
            "Sandbox: waiting_for_slot (every sandbox slot on this computer is in use{until})"
        ));
        for h in &s.slot_holders {
            // Only a sandbox kept for a resubmission is taken by one; one
            // kept for inspection goes at its time (or when destroyed).
            let until = h
                .keep_until
                .as_deref()
                .map_or_else(String::new, |k| format!(" until {k}"));
            let how = match h.state.as_str() {
                "kept" => format!(
                    "kept{until}: resubmitting that task uses it; otherwise it is destroyed then"
                ),
                "kept_for_inspection" => {
                    format!("kept for inspection{until}; it is destroyed then")
                }
                _ => "in use".to_owned(),
            };
            out.push(format!("  slot held by task {} ({how})", h.local_id));
        }
        return out;
    }
    out.push(match (&s.keep_until, s.error_code.as_deref()) {
        (Some(k), _) => format!("Sandbox: {} (kept until {k})", s.state),
        (None, Some(code @ batonly_client::mode3::view::NO_SANDBOX_SLOT)) => format!(
            "Sandbox: {} ({code}: no sandbox slot on this computer came free in time; when one is free, run `batonly task resubmit {id}`)",
            s.state
        ),
        (None, Some(code)) => format!("Sandbox: {} ({code})", s.state),
        (None, None) if s.state == "preparing" => {
            "Sandbox: preparing (keep this computer awake until the task ends)".to_owned()
        }
        (None, None) => format!("Sandbox: {}", s.state),
    });
    out
}

fn status(dir: &Path, task: &str, json: bool) -> u8 {
    let store = match batonly_client::requester::open_store(dir) {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    let mut t = match batonly_client::requester::find_task(&store, task) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    // A Mode 3 task's sandbox, wake offer and outputs, from A's attempt
    // records (the view is derived on each read).
    t.mode3 = batonly_client::mode3::view::TaskMode3::of(&store, &t);
    if json {
        print_json(&t);
    } else {
        if let Some(m) = &t.mode3 {
            mode3_lines(m, short(&t.local_id));
        }
        println!("Task:    {}", t.local_id);
        if let Some(id) = &t.task_id {
            println!(
                "{} ID: {}",
                upper_first(&peer_words_of(&t.peer_name)),
                clean_name(id)
            );
        }
        println!(
            "Agent:   {} on {}",
            clean_name(&t.agent_name),
            clean_name(&t.peer_name)
        );
        println!("Status:  {}", line(&t));
        println!("Caps:    {}", caps_line(&t));
        for note in task_notes(&t) {
            println!("Note:    {note}");
        }
        if let Some(end) = running_until(&t) {
            match left_until(&end) {
                Some(left) => println!(
                    "Ends by: {end} ({left} left; {} connector stops it then)",
                    peer_words_of(&t.peer_name)
                ),
                None => println!(
                    "Ends by: {end} ({} connector stops it then)",
                    peer_words_of(&t.peer_name)
                ),
            }
        }
        for e in &t.timeline {
            println!("  {} {:?}: {}", e.at, e.speaker, clean(&e.text));
        }
        for a in &t.artifacts {
            if let Some(text) = &a.text {
                println!("--- {} ---\n{}", clean_name(&a.name), clean(text));
            }
        }
        for line in unavailable_lines(&t) {
            println!("Note:    {line}");
        }
        if let Some(h) = follow_up_hint(&t) {
            eprintln!("{h}");
        }
    }
    exit_for(&t)
}

/// The agent a send names (or the grant's only one) when B gives A free
/// tasks on it: its grant has a free-task allowance and no Mode 1.
fn free_agent_of(req: &Requester, peer: &DeviceId, agent: Option<&str>) -> Option<String> {
    let grant = req.grant(peer).ok().flatten()?;
    let a = match agent {
        Some(id) => grant.agent(id)?,
        None => match grant.agents.as_slice() {
            [one] => one,
            _ => return None,
        },
    };
    (a.starter_policy().is_some() && !a.modes.contains(&batonly_core::types::Mode::BHosts))
        .then(|| a.agent_id.as_str().to_owned())
}

/// What is said before a free task goes: which one it is, who pays, or
/// that none is left (the requester then refuses it, nothing is sent), or
/// that the count can't be read. A hint from the latest card; B decides.
fn free_task_line(
    req: &Requester,
    peer: &DeviceId,
    agent: &str,
    peer_name: Option<&str>,
) -> String {
    let who = peer_name
        .and_then(batonly_client::cards::clean_device_name)
        .unwrap_or_else(|| peer.to_string());
    match req.starter_allowance(peer, agent) {
        Ok(Some(st)) if st.remaining() > 0 => format!(
            "Free task {} of {}: {} pays for it, up to ${}. Nothing of yours is spent and no model key is used.",
            st.used.saturating_add(1).min(st.of),
            st.of,
            clean(&who),
            clean(&st.spend_usd)
        ),
        Ok(Some(st)) => format!(
            "You've used all {} of {}'s free tasks on this agent, so this one won't be sent. To pay for it yourself, send it with --mode 2 and your own --spend.",
            st.of,
            clean(&who)
        ),
        _ => format!(
            "Can't tell how many of {}'s free tasks are left (no current card from them yet); `batonly task sync` fetches it. This one is sent only if the card shows one left.",
            clean(&who)
        ),
    }
}

/// `task send-again`: "Send again, you pay" for the free task `task`: a new
/// task in the same conversation with this device's key and the caps the
/// user gave. The user's own command is the only way here.
async fn send_again(
    dir: &Path,
    results_dir: Option<&Path>,
    task: &str,
    caps: Caps,
    wait: (bool, u64),
    json: bool,
) -> u8 {
    let (no_wait, timeout) = wait;
    let mut req = match open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let old = match req.find_task(task) {
        Ok(t) => t,
        Err(e) => return fail(&e.to_string()),
    };
    let Some(peer) = settle::peer_of(&old) else {
        return fail("the task's peer is unknown");
    };
    let mut c = match connect(&req, &peer).await {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    if let Err(e) = drain(&mut req, &mut c, Duration::from_millis(1500)).await {
        return fail(&e);
    }
    if let Err(e) = req.service_credentials_over(&mut c).await {
        eprintln!("warning: {}", error_text(&e));
    }
    if !json && let Some(spend) = &caps.spend_usd {
        eprintln!(
            "Sending task {} again as a new task that you pay for: your model key, up to {}.",
            short(&old.local_id),
            dollars(spend)
        );
    }
    let view = match req.send_again_you_pay(&old.local_id, caps).await {
        Ok(v) => v,
        Err(e) => {
            c.close().await;
            return fail(&with_key_hints(e.to_string()));
        }
    };
    if let Err(e) = req.flush(&mut c).await {
        eprintln!(
            "{}",
            not_sent_yet(
                &e,
                &format!(
                    "it stays queued: run `batonly task watch {}`",
                    view.local_id
                )
            )
        );
        return exit::NOT_DONE;
    }
    if !json {
        eprintln!("Sent task {}", view.local_id);
    }
    if no_wait {
        if json {
            print_json(&view);
        }
        c.close().await;
        return exit::DONE;
    }
    let r = follow(
        &mut req,
        &mut c,
        &view.local_id,
        Duration::from_secs(timeout),
        json,
    )
    .await;
    end(&mut req, c, r, results_dir, json).await
}

/// Where to put a model key, or what to lower, for a refusal that says so.
fn with_key_hints(mut msg: String) -> String {
    if msg.contains("model key provider") {
        msg.push_str(
            "; put it in <data dir>/openrouter-mgmt (chmod 600) or pass --openrouter-mgmt-key-file",
        );
    }
    if msg.contains("your own ceiling") {
        msg.push_str("; see `batonly task key-limits`");
    }
    msg
}

/// The words of "use my key automatically": what turning it on means.
const AUTO_PAY_COPY: [&str; 5] = [
    "When this is on, you pay with your key, up to the cap above, in two cases: a free task that B refuses because none are left is sent once more as a task you pay for (that includes a refusal you see after turning it on, even for a task you sent earlier); and a new free send is sent as a task you pay for when B's latest card shows no free task left, even though B refused nothing.",
    "B reports that count. A B that reports none left makes each new send a paid one, up to the cap above and the 24-hour total.",
    "It never applies when B's free tasks are paused, or after a task hit its spend cap, and a refused task is resent at most once.",
    "It acts only while the desktop app or `batonly task host` is running (including a host `send` with \"payer\":\"them\", which is then not free of cost): `batonly task send` and `batonly task watch` never pay by themselves.",
    "To turn it off: `batonly task auto-pay --off`. To pay for one task yourself instead: `batonly task send-again <task> --spend <USD>`.",
];

/// The setting as JSON, for `task auto-pay` and the host's `auto_pay`.
pub(crate) fn auto_pay_json(
    provider: &str,
    now: Option<&batonly_client::requester::AutoPay>,
) -> serde_json::Value {
    match now {
        Some(a) => serde_json::json!({
            "provider": provider,
            "enabled": true,
            "spend_usd": a.spend.as_str(),
            "daily_usd": a.daily.as_ref().map(batonly_core::types::Usd::as_str),
            "since_ms": a.since_ms,
        }),
        None => serde_json::json!({"provider": provider, "enabled": false}),
    }
}

/// `task auto-pay`: show or set A's "use my key automatically" for one
/// provider. Off by default; on only by `--spend`. No network.
fn auto_pay(
    dir: &Path,
    provider: &str,
    spend: Option<&str>,
    daily: Option<&str>,
    off: bool,
    json: bool,
) -> u8 {
    use batonly_core::grant::Mode2Provider;
    let provider_id = match provider {
        "openrouter" => Mode2Provider::OpenRouter,
        other => {
            return fail(&format!(
                "no such model provider: {} (only openrouter)",
                clean_line(other)
            ));
        }
    };
    let req = match Requester::open(dir) {
        Ok(r) => r,
        Err(e) => return fail(&e.to_string()),
    };
    if off || spend.is_some() {
        let (Ok(spend), Ok(daily)) = (parse_spend(spend), parse_spend(daily)) else {
            return fail("--spend and --daily must be dollar amounts like 0.50");
        };
        if let Err(e) = req.set_auto_pay(provider_id, spend.as_ref(), daily.as_ref()) {
            return fail(&e.to_string());
        }
    }
    let now = match req.auto_pay(provider_id) {
        Ok(a) => a,
        Err(e) => return fail(&e.to_string()),
    };
    if json {
        print_json(&auto_pay_json(provider, now.as_ref()));
        return exit::DONE;
    }
    match &now {
        None => println!(
            "Use my key automatically ({}): off. Nothing is paid for you when free tasks run out; you decide each time with `batonly task send-again <task> --spend <USD>`.",
            clean(provider)
        ),
        Some(a) => {
            let total = a.daily.as_ref().map_or_else(
                || "three times that in any 24 hours".to_owned(),
                |d| format!("{} in any 24 hours", dollars(d)),
            );
            println!(
                "Use my key automatically ({}): on. Up to {} per task, {total}.",
                clean(provider),
                dollars(&a.spend)
            );
            for line in AUTO_PAY_COPY {
                println!("{line}");
            }
        }
    }
    exit::DONE
}

/// What `t` says beyond its status line, in plain words: which free task
/// it is, that this device paid instead of a free one, why a refused free
/// task was not sent again for the user, and what to do next. Only A's own
/// records and B's reason.
/// One line per result file of `t` that can no longer be downloaded
/// (`Artifact::unavailable`, recorded on the task when settling found it
/// gone, #958), in the words settling gave when it found it.
fn unavailable_lines(t: &TaskView) -> Vec<String> {
    t.artifacts
        .iter()
        .filter(|a| a.unavailable && a.local_path.is_none())
        .map(|a| settle::no_longer_available(&clean_name(&a.name)))
        .collect()
}

fn task_notes(t: &TaskView) -> Vec<String> {
    // B names itself: one line, at most the pairing's name length.
    let who = batonly_client::cards::clean_device_name(&t.peer_name).unwrap_or_else(|| "B".into());
    let id = short(&t.local_id);
    let mut notes = Vec::new();
    if let Some(s) = &t.starter {
        notes.push(format!(
            "Free task {} of {}: {who} paid for it.",
            s.used, s.of
        ));
    }
    match &t.paid_instead {
        Some(p) if p.auto => notes.push(format!(
            "You paid: {who}'s free tasks were used up, so your key paid for this one (\"use my key automatically\" was on)."
        )),
        Some(p) => notes.push(match &p.of_task {
            Some(old) => format!(
                "You sent task {} again at your own cost: your key, your cap.",
                short(old)
            ),
            None => "You paid for this one yourself: your key, your cap.".to_owned(),
        }),
        None => {}
    }
    if t.paid_instead.is_none() {
        match t.reason.as_deref() {
            Some("starter_used_up") => {
                notes.push(format!(
                    "You've used all of {who}'s free tasks on this agent. To send this one again and pay for it yourself: batonly task send-again {id} --spend <USD> (`batonly task auto-pay`, off by default, would pay for later ones in the app)."
                ));
                match t.auto_pay_note.as_deref() {
                    Some("daily_limit") => notes.push(
                        "Automatic payment did not send it again: its total for the last 24 hours would have been passed. Your own command above still works.".to_owned(),
                    ),
                    Some("not_sent") => notes.push(
                        "Automatic payment tried to send it again and it was not sent (the model key provider or a limit refused). Your own command above still works.".to_owned(),
                    ),
                    _ => {}
                }
            }
            Some("starter_unavailable") => notes.push(format!(
                "{who}'s free tasks are paused for now. Try later, or send it with your own key: --mode 2 and your own --spend. Automatic payment never applies to this."
            )),
            _ => {}
        }
    }
    notes
}

/// The warning when `flush` left something queued, then what happens to
/// it: the error can carry the relay's words ([`error_text`]).
fn not_sent_yet(e: &impl std::fmt::Display, then: &str) -> String {
    format!("warning: not sent yet ({}); {then}", error_text(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interrupted_or_starting_sandbox_says_what_to_do() {
        let w = wake_line("l-1", false);
        assert!(w.contains("Keep this computer awake"), "{w}");
        assert!(w.ends_with("`batonly task resubmit l-1`"), "{w}");
        assert!(wake_line("l-1", true).ends_with("(done by itself on wake)"));
        let preparing = batonly_client::mode3::view::SandboxView {
            state: "preparing".to_owned(),
            keep_until: None,
            slot_holders: Vec::new(),
            slot_wait_until: None,
            error_code: None,
        };
        assert_eq!(
            sandbox_lines(&preparing, "l-gone"),
            ["Sandbox: preparing (keep this computer awake until the task ends)"]
        );
    }

    /// #761: `task status` says why a Mode 3 task waits for a sandbox and
    /// why it gave up.
    #[test]
    fn a_wait_for_a_sandbox_slot_is_said_with_its_holders() {
        use batonly_client::mode3::record::SlotHolder;
        use batonly_client::mode3::view::SandboxView;
        let view = |state: &str| SandboxView {
            state: state.to_owned(),
            keep_until: None,
            slot_holders: Vec::new(),
            slot_wait_until: None,
            error_code: None,
        };
        let mut s = view("waiting_for_slot");
        s.slot_wait_until = Some("2026-11-26T10:55:00Z".into());
        s.slot_holders = vec![
            SlotHolder {
                local_id: "l-kept".into(),
                state: "kept".into(),
                keep_until: Some("2026-11-26T11:00:00Z".into()),
            },
            SlotHolder {
                local_id: "l-look".into(),
                state: "kept_for_inspection".into(),
                keep_until: Some("2026-11-27T10:00:00Z".into()),
            },
            SlotHolder {
                local_id: "l-run".into(),
                state: "in_use".into(),
                keep_until: None,
            },
        ];
        assert_eq!(
            sandbox_lines(&s, "l-gone"),
            [
                "Sandbox: waiting_for_slot (every sandbox slot on this computer is in use; gives up at 2026-11-26T10:55:00Z)",
                "  slot held by task l-kept (kept until 2026-11-26T11:00:00Z: resubmitting that task uses it; otherwise it is destroyed then)",
                "  slot held by task l-look (kept for inspection until 2026-11-27T10:00:00Z; it is destroyed then)",
                "  slot held by task l-run (in use)",
            ]
        );
        let mut gone = view("gone");
        gone.error_code = Some("mode3_no_sandbox_slot".into());
        assert_eq!(
            sandbox_lines(&gone, "l-gone"),
            [
                "Sandbox: gone (mode3_no_sandbox_slot: no sandbox slot on this computer came free in time; when one is free, run `batonly task resubmit l-gone`)"
            ]
        );
        // As before for the other states.
        assert_eq!(
            sandbox_lines(&view("running"), "l-gone"),
            ["Sandbox: running"]
        );
        let mut kept = view("kept");
        kept.keep_until = Some("2026-11-26T11:00:00Z".into());
        assert_eq!(
            sandbox_lines(&kept, "l-gone"),
            ["Sandbox: kept (kept until 2026-11-26T11:00:00Z)"]
        );
    }

    #[test]
    fn the_management_key_goes_only_to_openrouter_or_this_computer() {
        for ok in [
            "https://openrouter.ai/api/v1",
            "https://openrouter.ai/api/v1/",
            "http://127.0.0.1:4100/api/v1",
            "https://[::1]:4100/api/v1",
        ] {
            assert!(pinned_openrouter_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://example.com/api/v1",
            "https://openrouter.ai.example.com/api/v1",
            "https://openrouter.ai@example.com/api/v1",
            "http://127.0.0.1@example.com/",
            "http://localhost:4100",
            "http://127.0.0.2:4100/api/v1",
            "http://localhost.example.com/",
            "http://example.com/127.0.0.1",
            "https://openrouter.ai/api/v2",
            "ftp://127.0.0.1/",
            "",
        ] {
            assert!(pinned_openrouter_url(bad).is_err(), "{bad}");
        }
    }

    /// #359: a release build takes OpenRouter's own base alone; the loopback
    /// stand-in is for debug builds.
    #[test]
    fn a_release_build_refuses_a_loopback_override() {
        for ok in [
            "https://openrouter.ai/api/v1",
            "https://openrouter.ai/api/v1/",
        ] {
            assert!(pinned_openrouter_url_in(ok, false).is_ok(), "{ok}");
        }
        for loopback in ["http://127.0.0.1:4100/api/v1", "https://[::1]:4100/api/v1"] {
            assert!(
                pinned_openrouter_url_in(loopback, false).is_err(),
                "{loopback}"
            );
            assert!(
                pinned_openrouter_url_in(loopback, true).is_ok(),
                "{loopback}"
            );
        }
    }

    #[test]
    fn a_relay_message_in_a_warning_stays_on_one_line_and_inert() {
        let e = RequesterError::Relay(ClientError::Relay {
            code: ErrorCode::RateLimited,
            message: "slow down\nerror: forged line\u{1b}]0;title\u{7}\u{1b}[2J".into(),
            retry_after_ms: None,
        });
        let line = not_sent_yet(&e, "the next `batonly task` run sends it");
        assert!(!line.contains('\n'), "{line}");
        assert!(!line.chars().any(char::is_control), "{line}");
        // The relay's message is escaped by the error, and the error's
        // text again as a whole: still one line, nothing a terminal acts on.
        assert!(
            line.starts_with(
                r#"warning: not sent yet ("relay: relay error relay.rate_limited: \"slow down\\nerror: forged line"#
            ),
            "{line}"
        );
        assert!(line.contains(r"\\u{1b}[2J"), "{line}");
        assert!(
            line.ends_with("; the next `batonly task` run sends it"),
            "{line}"
        );
    }

    #[test]
    fn a_picked_ask_skill_is_announced_with_the_desktop_wording() {
        assert_eq!(
            ask_skill_notice("General", "Sam's Mac"),
            "Using skill General: Sam's Mac approves each task with this skill before it starts."
        );
        assert_eq!(
            ask_plain_chat_notice("Sam's Mac"),
            "No skill chosen: Sam's Mac approves each plain question before it starts."
        );
        assert!(!ask_plain_chat_notice("y\u{7}").contains('\u{7}'));
        // Text from B's card cannot forge a line.
        assert!(!ask_skill_notice("x\u{1b}[2J", "y\u{7}").contains(['\u{1b}', '\u{7}']));
        let cards = vec![serde_json::json!({"skills": [
            {"id": "general", "name": "General"},
            {"id": "bare", "name": ""}
        ]})];
        assert_eq!(skill_name(&cards, "general").as_deref(), Some("General"));
        assert_eq!(skill_name(&cards, "bare"), None);
        assert_eq!(skill_name(&cards, "nope"), None);
    }

    fn relay(code: ErrorCode) -> ClientError {
        ClientError::Relay {
            code,
            message: String::new(),
            retry_after_ms: None,
        }
    }

    #[test]
    fn only_failures_that_may_clear_are_retried() {
        for c in [
            None,
            Some(1000),
            Some(1001),
            Some(1006),
            Some(close::INTERNAL),
            Some(1012),
        ] {
            assert!(transient(&ClientError::Closed(c)), "{c:?}");
        }
        for c in [4000, 4001, 4002, 4008, 4009] {
            assert!(!transient(&ClientError::Closed(Some(c))), "{c}");
        }
        assert!(transient(&relay(ErrorCode::Unavailable)));
        assert!(transient(&relay(ErrorCode::Internal)));
        assert!(transient(&relay(ErrorCode::RateLimited)));
        let limited = RequesterError::Relay(ClientError::Relay {
            code: ErrorCode::RateLimited,
            message: String::new(),
            retry_after_ms: Some(1500),
        });
        assert_eq!(retry_after(&limited), Some(Duration::from_millis(1500)));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let j = jittered(Duration::from_secs(4));
            assert!(
                j >= Duration::from_secs(2) && j < Duration::from_secs(4),
                "{j:?}"
            );
            seen.insert(j);
        }
        assert!(seen.len() > 10, "jitter varies: {seen:?}");
        for code in [
            ErrorCode::AuthFailed,
            ErrorCode::UnsupportedVersion,
            ErrorCode::ClockSkew,
        ] {
            assert!(!transient(&relay(code)), "{code:?}");
        }
        assert!(!transient(&ClientError::Protocol("x".into())));
        assert!(fatal_or(RequesterError::Relay(ClientError::Closed(Some(4009)))).is_err());
        assert!(fatal_or(RequesterError::Relay(ClientError::Closed(Some(1012)))).is_ok());
    }

    /// The requester ending a connection so that held deliveries come
    /// again is a reconnect, not the end of the command: `follow`
    /// reconnects, and `drain` (`task sync`) does a bounded number of
    /// times. Any other requester error still ends both.
    #[test]
    fn a_connection_ended_to_take_held_deliveries_again_is_a_reconnect() {
        let why = fatal_or(RequesterError::Redeliver).expect("a reconnect");
        assert!(why.contains("reads again"), "{why}");
        assert!(reconnect_for(&RequesterError::Redeliver, 0));
        assert!(reconnect_for(
            &RequesterError::Redeliver,
            DRAIN_RECONNECTS - 1
        ));
        assert!(!reconnect_for(&RequesterError::Redeliver, DRAIN_RECONNECTS));
        let other = || RequesterError::Invalid("a paired device's record reads again".into());
        assert!(fatal_or(other()).is_err());
        assert!(!reconnect_for(&other(), 0));
        assert!(!reconnect_for(
            &RequesterError::Relay(ClientError::Closed(Some(1012))),
            0
        ));
    }
}

#[cfg(test)]
mod resubmit_tests {
    use super::*;

    fn interrupted(may_continue: Option<bool>) -> TaskView {
        let mut t: TaskView = serde_json::from_value(serde_json::json!({
            "local_id": "01a1dc40-d50e-71d7-8eb5-b70a81ca9c5e", "task_id": "t", "context_id": "c",
            "agent_key": "p/a", "agent_name": "a", "peer_name": "Studio", "skill_id": null,
            "mode": 1, "caps": {}, "title": "x", "prompt": "x", "attachments": [],
            "delivery": "acked", "state": "TASK_STATE_FAILED", "reason": "interrupted",
            "waiting_on": null, "status_message": "Hermes was\nrestarting", "resubmittable": true,
            "artifacts": [], "usage": null, "timeline": [], "results_dir": null,
            "created_at": "2026-11-15T00:00:00Z", "updated_at": "2026-11-15T00:00:00Z",
            "version": 1, "status": "failed", "status_label": "Failed"
        }))
        .unwrap();
        t.runtime_may_continue = may_continue;
        t
    }

    /// AC-04: a reason B chose is printed without control characters, on one line.
    #[test]
    fn the_status_line_cleans_the_reason() {
        let mut t = interrupted(None);
        t.reason = Some("x\u{1b}]52;c;AAAA\u{7}\u{1b}[2J\nFake line".into());
        let l = line(&t);
        assert!(
            !l.contains('\u{1b}') && !l.contains('\u{7}') && !l.contains('\n'),
            "{l:?}"
        );
    }

    /// #284: the line after a task says whose key paid, and "so far"
    /// until B's final record.
    #[test]
    fn the_usage_line_says_who_paid_and_so_far() {
        let mut t = interrupted(None);
        assert_eq!(usage_line(&t), None);
        let record = |payer: &str, cost: &str, source: &str, is_final: bool| {
            serde_json::from_value(serde_json::json!({
                "seq": 2, "is_final": is_final, "wall_clock_s": 12, "turns": 3,
                "cost_usd": cost, "cost_source": source, "payer": payer,
            }))
            .unwrap()
        };
        t.usage = Some(record("provider", "0.40", "provider_reported", true));
        assert_eq!(
            usage_line(&t).as_deref(),
            Some("Usage: 3 turns, 12 s, $0.40, paid by the other computer")
        );
        t.usage = Some(record("provider", "0", "unknown", false));
        assert_eq!(
            usage_line(&t).as_deref(),
            Some("Usage: 3 turns, 12 s, cost unknown, paid by the other computer so far")
        );
        // No name for the device: the other computer.
        t.peer_name = "\u{200B}".into();
        assert_eq!(
            usage_line(&t).as_deref(),
            Some("Usage: 3 turns, 12 s, cost unknown, paid by the other computer so far")
        );
        // This device's own spend: a bare amount.
        t.mode = 2;
        t.usage = Some(record("requester", "0.0125", "computed", false));
        assert_eq!(
            usage_line(&t).as_deref(),
            Some("Usage: 3 turns, 12 s, $0.0125 so far")
        );
    }

    /// `task billing` says what limits the account's spending in the
    /// desktop's words: the balance with auto top-up off, a budget only as
    /// a further limit, and no budget as the usual case, not a fault.
    #[test]
    fn billing_says_what_the_firm_limit_is() {
        use batonly_client::credentials::management_key::{AutoTopup, KeyCheck, WorkspaceBudget};
        let check = |workspace_budget, balance: Option<&str>, auto_topup| KeyCheck {
            limit_usd: None,
            limit_remaining_usd: None,
            expires_at: None,
            kind_unknown: false,
            workspace_budget,
            balance_usd: balance.map(|b| b.parse().unwrap()),
            auto_topup,
        };
        let lead = "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop.";
        let charge = "The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off.";
        let link = "Open your OpenRouter settings: https://openrouter.ai/settings/credits";
        let set = WorkspaceBudget::Set {
            limit_usd: Some("2".parse().unwrap()),
            reset: Some("daily".into()),
        };
        assert_eq!(
            firm_limit_lines(&check(set, Some("20.5"), AutoTopup::Unknown)),
            [
                lead,
                "The firm limit is your OpenRouter balance, as long as auto top-up is off. Your budget there of $2.00 per day is a further limit.",
                "Balance now: $20.50.",
                link,
            ]
        );
        let unknown_reset = WorkspaceBudget::Set {
            limit_usd: Some("9.125".parse().unwrap()),
            reset: Some("constructor".into()),
        };
        assert_eq!(
            firm_limit_lines(&check(unknown_reset, None, AutoTopup::Off))[1],
            "The firm limit is your OpenRouter balance, as long as auto top-up is off. Your budget there of $9.125 is a further limit."
        );
        assert_eq!(
            firm_limit_lines(&check(WorkspaceBudget::None, None, AutoTopup::Unknown)),
            [
                lead,
                &format!("{charge} You can also set a budget in your OpenRouter workspace."),
                link
            ]
        );
        for budget in [WorkspaceBudget::NotAvailable, WorkspaceBudget::Unknown] {
            assert_eq!(
                firm_limit_lines(&check(budget, Some("5"), AutoTopup::Off)),
                [lead, charge, "Balance now: $5.00.", link]
            );
        }
        let on = firm_limit_lines(&check(WorkspaceBudget::None, Some("5"), AutoTopup::On));
        assert_eq!(
            on[2],
            "Auto top-up is on, so your balance isn't a limit until you turn it off."
        );
        // Never a fault, and never a budget as the firm limit.
        for l in on {
            assert!(!l.contains("error") && !l.contains("warning"), "{l}");
            assert!(!l.contains("budget is the firm limit"), "{l}");
        }
    }

    /// `key-limits` reaches no network: it says the keys are lowered or
    /// switched off later, not that they already are, and counts only the
    /// tasks that stop.
    #[test]
    fn key_limits_says_when_released_keys_are_switched_off() {
        assert_eq!(released_note(0, 0, 0), None);
        let note = released_note(2, 1, 1).unwrap();
        assert!(note.contains("3 live model key(s)"), "{note}");
        assert!(note.contains("1 get a lower limit"), "{note}");
        assert!(note.contains("2 are switched off"), "{note}");
        assert!(
            note.contains("Nothing has changed at OpenRouter yet"),
            "{note}"
        );
        assert!(note.contains("on the next connected run"), "{note}");
        assert!(note.contains("1 running task(s) will then stop"), "{note}");
        // Keys that are only lowered: said too, with no task stopping.
        let note = released_note(0, 2, 0).unwrap();
        assert!(note.contains("2 get a lower limit"), "{note}");
        assert!(note.contains("0 running task(s) will then stop"), "{note}");
        // A ceiling above the highest there is, is refused before anything
        // is stored.
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            key_limits(tmp.path(), Some("1000.01"), None, true),
            exit::USAGE
        );
        assert_eq!(key_limits(tmp.path(), Some("1000"), None, true), exit::DONE);
        let req = Requester::open(tmp.path()).unwrap();
        assert_eq!(req.key_ceiling().unwrap().spend_usd.as_str(), "1000");
    }

    fn demo_task() -> TaskView {
        use batonly_client::backend::AppBackend as _;
        batonly_client::mock::MockBackend::with_demo_tasks(None)
            .tasks()
            .unwrap()
            .remove(0)
    }

    /// #958: `task status` names a result file recorded as no longer
    /// available, in settling's words, and only while it has no copy.
    #[test]
    fn a_result_file_recorded_as_gone_is_named_in_the_status() {
        let mut t = demo_task();
        let file = |name: &str, local_path: Option<&str>, unavailable: bool| {
            batonly_client::model::Artifact {
                name: name.into(),
                media_type: "application/pdf".into(),
                text: None,
                local_path: local_path.map(str::to_owned),
                size: 10,
                renamed: false,
                unavailable,
            }
        };
        t.artifacts = vec![
            file("report.pdf", None, true),
            file("kept.pdf", Some("/results/kept.pdf"), true),
            file("later.pdf", None, false),
        ];
        assert_eq!(
            unavailable_lines(&t),
            [settle::no_longer_available("report.pdf")]
        );
        assert!(unavailable_lines(&t)[0].starts_with("report.pdf is no longer available: "));
    }

    /// The notes of a task: plain words, only A's own records and B's
    /// reason, one next step each, and never the internal words.
    #[test]
    fn task_notes_say_what_happened_in_plain_words() {
        use batonly_client::model::{PaidInstead, TaskStarter};
        let mut t = demo_task();
        t.peer_name = "Studio".into();
        t.starter = None;
        t.paid_instead = None;
        t.auto_pay_note = None;
        t.reason = None;
        assert_eq!(task_notes(&t).len(), 0);

        t.starter = Some(TaskStarter { used: 2, of: 3 });
        assert_eq!(task_notes(&t), ["Free task 2 of 3: Studio paid for it."]);

        // Used up: the way to pay is the user's own command; the opt-in is
        // named as off by default, never started.
        t.starter = None;
        t.reason = Some("starter_used_up".into());
        let n = task_notes(&t);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("used all of Studio's free tasks"), "{n:?}");
        assert!(
            n[0].contains(&format!(
                "batonly task send-again {} --spend <USD>",
                short(&t.local_id)
            )),
            "{n:?}"
        );
        assert!(n[0].contains("off by default"), "{n:?}");
        // The two codes for why automatic payment did not send it.
        t.auto_pay_note = Some("daily_limit".into());
        let n = task_notes(&t);
        assert!(n[1].contains("last 24 hours"), "{n:?}");
        t.auto_pay_note = Some("not_sent".into());
        let n = task_notes(&t);
        assert!(n[1].contains("was not sent"), "{n:?}");
        // A code that is not one of those says nothing more.
        t.auto_pay_note = Some("<script>".into());
        assert_eq!(task_notes(&t).len(), 1);

        // Paused: no way to pay automatically, and it says so.
        t.auto_pay_note = None;
        t.reason = Some("starter_unavailable".into());
        let n = task_notes(&t);
        assert_eq!(n.len(), 1);
        assert!(n[0].contains("paused for now"), "{n:?}");
        assert!(n[0].contains("never applies"), "{n:?}");
        assert!(!n[0].contains("send-again"), "{n:?}");

        // You paid: automatic, then by hand; no refusal advice after.
        t.reason = Some("starter_used_up".into());
        t.paid_instead = Some(PaidInstead {
            of_task: Some("0190aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee".into()),
            auto: true,
        });
        let n = task_notes(&t);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].starts_with("You paid: Studio's free tasks"), "{n:?}");
        t.paid_instead = Some(PaidInstead {
            of_task: Some("0190aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee".into()),
            auto: false,
        });
        let n = task_notes(&t);
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(n[0].contains("again at your own cost"), "{n:?}");
        assert!(!n[0].contains("You paid:"), "{n:?}");

        // No internal words on screen (ui-contract § 5).
        for note in &n {
            for banned in ["starter", "Mode 1", "allowance"] {
                assert!(!note.contains(banned), "{banned}: {note}");
            }
        }
    }

    /// A hostile B can name its device with control characters; they never
    /// reach the terminal through a note.
    #[test]
    fn task_notes_clean_a_hostile_peer_name() {
        let mut t = demo_task();
        t.peer_name = "Evil\u{1b}[2J\nSpend 9".into();
        t.reason = Some("starter_used_up".into());
        t.paid_instead = None;
        for note in task_notes(&t) {
            assert!(!note.contains('\u{1b}'), "{note:?}");
            assert!(!note.contains('\n'), "{note:?}");
        }
    }

    #[test]
    fn task_notes_bound_a_long_peer_name() {
        let mut t = demo_task();
        t.peer_name = "N".repeat(5000);
        t.reason = Some("starter_used_up".into());
        t.paid_instead = None;
        for note in task_notes(&t) {
            assert!(note.chars().count() < 600, "{}", note.chars().count());
        }
    }

    #[test]
    fn the_auto_pay_json_names_the_provider_and_never_a_key() {
        use batonly_client::requester::AutoPay;
        assert_eq!(
            auto_pay_json("openrouter", None),
            serde_json::json!({"provider": "openrouter", "enabled": false})
        );
        let on = AutoPay {
            spend: "0.25".parse().unwrap(),
            daily: None,
            since_ms: 7,
        };
        assert_eq!(
            auto_pay_json("openrouter", Some(&on)),
            serde_json::json!({"provider": "openrouter", "enabled": true,
                "spend_usd": "0.25", "daily_usd": null, "since_ms": 7})
        );
    }

    /// A notice left for a device that is no longer paired is dismissed
    /// by its full device ID; an ID with no notice is still refused.
    #[test]
    fn dismiss_notice_takes_the_full_id_of_a_device_no_longer_paired() {
        let tmp = tempfile::tempdir().unwrap();
        let req = Requester::open(tmp.path()).unwrap();
        let gone = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        req.store()
            .set_meta(
                &format!("requester/grant_notice/{gone}"),
                &serde_json::json!({"peer": gone, "at": "", "at_ms": 0, "changes": []}).to_string(),
            )
            .unwrap();
        assert_eq!(req.grant_notices().unwrap().len(), 1);
        drop(req);
        let other = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(dismiss_notice(tmp.path(), other), exit::USAGE);
        assert_eq!(dismiss_notice(tmp.path(), &gone[..8]), exit::USAGE);
        assert_eq!(dismiss_notice(tmp.path(), gone), exit::DONE);
        let req = Requester::open(tmp.path()).unwrap();
        assert_eq!(req.grant_notices().unwrap().len(), 0);
    }

    /// #230: the caps that hold, B's ceiling named, and when B stops a
    /// running task.
    #[test]
    fn status_shows_bs_caps_and_when_b_stops_the_task() {
        let mut t = interrupted(None);
        assert_eq!(caps_line(&t), "no caps");
        assert_eq!(running_until(&t), None);
        t.b_caps = Some(Caps {
            wall_clock_s: Some(14_400),
            ..Caps::default()
        });
        t.wall_clock_started_at = Some("2026-11-15T10:00:00Z".into());
        assert_eq!(
            caps_line(&t),
            "240 min (wall clock set by the other computer's connector)"
        );
        assert_eq!(running_until(&t), None, "it ended");
        t.state = Some(TaskState::Working);
        let end = running_until(&t).unwrap();
        assert_eq!(end, "2026-11-15T14:00:00Z");
        assert!(line(&t).contains("[the other computer stops it at 2026-11-15T14:00:00Z]"));
        assert_eq!(left_until(&end), None, "past");
        // A's own lower cap holds, and B set nothing.
        t.caps.wall_clock_s = Some(600);
        assert_eq!(caps_line(&t), "10 min");
    }

    /// #246: the ID the CLI prints resolves to its task, also for tasks
    /// created in the same millisecond (their first 13 characters match).
    #[test]
    fn printed_ids_resolve_through_find_task() {
        use batonly_client::requester::find_task;
        let store = batonly_client::store::Store::open_in_memory().unwrap();
        let now = batonly_core::types::Timestamp::now();
        let mut ids = Vec::new();
        for _ in 0..50 {
            let id = batonly_core::envelope::new_envelope_id(now)
                .unwrap()
                .as_str()
                .to_owned();
            let mut t = interrupted(None);
            t.local_id.clone_from(&id);
            t.task_id = Some(format!("b-{id}"));
            store.put_task(&t).unwrap();
            ids.push(id);
        }
        assert!(
            ids.iter().all(|i| i[..13] == ids[0][..13]),
            "one millisecond"
        );
        for id in &ids {
            let shown = short(id);
            assert!(shown.len() < id.len());
            assert_eq!(&find_task(&store, shown).unwrap().local_id, id);
            // As the status line and the hints print it.
            let t = find_task(&store, id).unwrap();
            assert!(line(&t).starts_with(&format!("{shown}: ")), "{}", line(&t));
            assert!(line(&t).contains(&format!("batonly task resubmit {shown}`")));
        }
    }

    /// A follow-up of a task in a mode A pays for carries A's own spend cap
    /// for it, never the earlier task's, nor its wall clock; without one
    /// it is refused. Mode 1 keeps the earlier task's caps.
    #[test]
    fn a_paid_follow_up_needs_as_own_spend_cap() {
        let mut old = interrupted(None);
        old.mode = 2;
        old.caps = Caps {
            spend_usd: Some("10".parse().unwrap()),
            wall_clock_s: Some(2_592_000),
            turns: Some(7),
        };
        let e = follow_up_request(&old, "more".into(), Caps::default(), false).unwrap_err();
        assert!(e.contains("--spend"), "{e}");
        let own = Caps {
            spend_usd: Some("0.50".parse().unwrap()),
            ..Caps::default()
        };
        let r = follow_up_request(&old, "more".into(), own, false).unwrap();
        assert_eq!(r.mode, Some(2));
        assert_eq!(r.caps.spend_usd, Some("0.50".parse().unwrap()));
        assert_eq!(r.caps.wall_clock_s, None, "A's own default applies");
        assert_eq!(r.caps.turns, Some(7));
        old.mode = 3;
        assert!(follow_up_request(&old, "more".into(), Caps::default(), false).is_err());
        // Mode 1: B pays; the earlier task's caps carry over.
        old.mode = 1;
        let r = follow_up_request(&old, "more".into(), Caps::default(), true).unwrap();
        assert_eq!(r.caps, old.caps);
        assert!(r.even_if_running);
    }

    /// #182: a completed reply ending with a question says how to answer.
    #[test]
    fn a_completed_question_suggests_a_follow_up() {
        let mut t = interrupted(None);
        t.artifacts = vec![batonly_client::model::Artifact {
            name: "reply".into(),
            media_type: "text/plain".into(),
            text: Some("Question 1: what is your name?".into()),
            local_path: None,
            size: 0,
            renamed: false,
            unavailable: false,
        }];
        assert_eq!(follow_up_hint(&t), None, "a failed task");
        t.state = Some(TaskState::Completed);
        let h = follow_up_hint(&t).unwrap();
        assert!(
            h.ends_with(
                "batonly task follow-up 01a1dc40-d50e-71d7-8eb5-b70a81ca9c5e \"<your answer>\""
            ),
            "{h}"
        );
        t.artifacts[0].text = Some("Your name is noted.".into());
        assert_eq!(follow_up_hint(&t), None);
    }

    #[test]
    fn a_sync_line_never_shows_the_name_the_other_device_announced() {
        let agents = ["research".to_owned()];
        for name in [Some("Sam's Mac"), Some(""), None] {
            assert_eq!(
                sync_peer_line(name, &"dev-1", "granted", &agents),
                "the other computer  dev-1  granted: research"
            );
        }
        assert_eq!(
            sync_peer_line(None, &"dev-2", "no grant yet", &[]),
            "the other computer  dev-2  no grant yet"
        );
    }

    #[test]
    fn a_task_bs_agent_may_still_finish_needs_the_flag() {
        let t = interrupted(Some(true));
        let e = still_running(&t, false).unwrap();
        assert!(
            e.starts_with("The other computer says") && e.contains("--even-if-running"),
            "{e}"
        );
        assert!(e.contains("(Hermes was restarting)"), "one line: {e}");
        assert!(still_running(&t, true).is_none());
        assert!(line(&t).contains("--even-if-running"));
        assert!(still_running(&interrupted(None), false).is_none());
        assert!(still_running(&interrupted(Some(false)), false).is_none());
        // Not resubmittable anyway: the usual refusal, not this one.
        let mut done = interrupted(Some(true));
        done.resubmitted = true;
        assert!(still_running(&done, false).is_none());
        let mut canceled = interrupted(Some(true));
        canceled.state = Some(TaskState::Canceled);
        assert!(still_running(&canceled, false).is_none());
        // A Mode 2 key that ran out: its turn can't finish, so no refusal.
        let mut expired = interrupted(Some(true));
        expired.reason = Some("key_expired".into());
        assert!(still_running(&expired, false).is_none());
        assert!(!line(&expired).contains("--even-if-running"));
    }
}

/// #250: a follow goes on with B's automatic resubmission of the task.
#[cfg(test)]
mod follow_tests {
    use super::*;
    use batonly_client::model::{Speaker, TimelineEntry};

    /// A's requester in `dir`, and B's grant to it with
    /// `restart.auto_resubmit_max` = `auto` (stored as a received grant is).
    fn requester(dir: &Path, auto: u64) -> (Requester, DeviceId) {
        let req = Requester::open(dir).unwrap();
        let peer = req.device_id();
        grant(&req, &peer, auto);
        (req, peer)
    }

    fn grant(req: &Requester, peer: &DeviceId, auto: u64) {
        let mut g: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/protocol/examples/grant.valid.json"
        ))
        .unwrap();
        g["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
        g["restart"]["auto_resubmit_max"] = serde_json::json!(auto);
        req.store()
            .set_meta(&format!("requester/grant/{peer}"), &g.to_string())
            .unwrap();
        assert_eq!(
            req.grant(peer).unwrap().unwrap().restart.auto_resubmit_max,
            auto
        );
    }

    /// #444: the line said before a send with no skill comes from the
    /// requester's resolved plain-chat policy: only `ask` says it.
    #[test]
    fn a_plain_send_says_b_approves_it_only_when_plain_chat_is_ask() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 0);
        let set = |plain: Option<&str>, default: &str| {
            let mut g: serde_json::Value = serde_json::from_str(include_str!(
                "../../../docs/protocol/examples/grant.valid.json"
            ))
            .unwrap();
            g["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
            g["agents"][0]["default_skill_policy"] = default.into();
            if let Some(p) = plain {
                g["agents"][0]["plain_chat"] = p.into();
            }
            req.store()
                .set_meta(&format!("requester/grant/{peer}"), &g.to_string())
                .unwrap();
        };
        let say = || plain_chat_notice(&req, &peer, Some("Sam's Mac"), Some("research"));
        set(Some("ask"), "never");
        assert_eq!(
            say().as_deref(),
            Some("No skill chosen: Sam's Mac approves each plain question before it starts.")
        );
        // No agent named and one agent shared: the same.
        assert!(plain_chat_notice(&req, &peer, None, None).is_some());
        // No `plain_chat`: `default_skill_policy`.
        set(None, "ask");
        assert!(say().is_some());
        set(Some("auto"), "ask");
        assert_eq!(say(), None);
        set(Some("never"), "ask");
        assert_eq!(say(), None);
        // An agent the grant does not share: nothing said.
        assert_eq!(plain_chat_notice(&req, &peer, None, Some("nobody")), None);
    }

    /// A task to `peer` in `state`; `resubmit_of`: the attempt it resubmits.
    fn task(peer: &DeviceId, id: &str, state: &str, resubmit_of: Option<&str>) -> TaskView {
        let now = batonly_core::types::Timestamp::now().to_string();
        let mut t: TaskView = serde_json::from_value(serde_json::json!({
            "local_id": id, "task_id": format!("b-{id}"), "context_id": "c",
            "agent_key": format!("{peer}/a"), "agent_name": "a", "peer_name": "B",
            "skill_id": null, "mode": 1, "caps": {}, "title": "x", "prompt": "x",
            "attachments": [], "delivery": "acked", "state": state, "reason": null,
            "waiting_on": null, "status_message": null, "resubmittable": null,
            "resubmit_of": resubmit_of, "artifacts": [], "usage": null, "timeline": [],
            "results_dir": null, "created_at": now, "updated_at": now,
            "version": 1, "status": "working", "status_label": "Working"
        }))
        .unwrap();
        t.touch();
        t
    }

    /// B ended `t` interrupted, resubmittable.
    fn interrupt(t: &mut TaskView) {
        t.state = Some(TaskState::Failed);
        t.reason = Some("interrupted".into());
        t.resubmittable = Some(true);
        t.touch();
    }

    /// [`look`] from `at`, and what it said.
    fn looked(req: &Requester, at: &mut Following) -> (TaskView, bool, Vec<String>) {
        let mut said = Vec::new();
        let (t, done) = look(req, at, &mut |s| said.push(s.to_owned())).unwrap();
        (t, done, said)
    }

    fn following(id: &str) -> Following {
        Following::new(id, None)
    }

    const OLD: &str = "01a1e4de-3c94-7000-8000-000000000001";
    const NEW: &str = "01a1e4de-cf9a-7000-8000-000000000002";

    /// (a) The interrupted end arrives first, in B's order: the `FAILED`,
    /// the `FAILED` again with `resubmitted_as` (A marks the old task
    /// resubmitted), then the new task. The follow waits through both,
    /// saying so once, moves on once the new attempt is there, and ends
    /// with it.
    #[test]
    fn the_new_attempt_arriving_after_the_interrupted_end_is_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 1);
        let mut old = task(&peer, OLD, "TASK_STATE_WORKING", None);
        interrupt(&mut old);
        req.store().put_task(&old).unwrap();
        let mut at = following(OLD);
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (OLD, false), "waits for B");
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("Interrupted"), "{said:?}");
        assert!(
            said[1].starts_with("Waiting for the other computer to resubmit it (up to 1"),
            "{said:?}"
        );
        // Nothing new: nothing said again.
        assert_eq!(looked(&req, &mut at).2, Vec::<String>::new());

        // B's `resubmitted_as`: marked, the new attempt not here yet.
        old.resubmitted = true;
        old.touch();
        req.store().put_task(&old).unwrap();
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (OLD, false), "still waits");
        assert_eq!(said.len(), 1, "the line, not the wait again: {said:?}");
        assert!(said[0].contains("[resubmitted]"), "{said:?}");

        // B's new task arrives.
        let mut new = task(&peer, NEW, "TASK_STATE_WORKING", Some(OLD));
        req.store().put_task(&new).unwrap();
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (NEW, false));
        assert_eq!(
            said[0],
            format!("Resubmitted as {}; following", short(NEW)),
            "{said:?}"
        );
        assert_eq!(at.local_id, NEW);

        new.state = Some(TaskState::Completed);
        new.touch();
        req.store().put_task(&new).unwrap();
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (NEW, true));
        assert!(
            !said.iter().any(|s| s.starts_with("Resubmitted")),
            "{said:?}"
        );
        assert_eq!(exit_for(&t), exit::DONE);
    }

    /// B leaves a task that had files to A: no wait for B's resubmission.
    #[test]
    fn a_task_with_files_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 1);
        let mut old = task(&peer, OLD, "TASK_STATE_WORKING", None);
        interrupt(&mut old);
        old.attachments.push(batonly_client::model::Attachment {
            path: "/x/a.txt".into(),
            name: "a.txt".into(),
            size: 3,
            sha256: None,
        });
        req.store().put_task(&old).unwrap();
        let (t, done, said) = looked(&req, &mut following(OLD));
        assert_eq!((t.local_id.as_str(), done), (OLD, true));
        assert!(!said.iter().any(|s| s.starts_with("Waiting")), "{said:?}");
    }

    /// A corrupt `resubmit_of` cycle is followed round once, not forever.
    #[test]
    fn a_resubmission_cycle_ends_the_follow() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 0);
        let mut old = task(&peer, OLD, "TASK_STATE_WORKING", Some(NEW));
        interrupt(&mut old);
        req.store().put_task(&old).unwrap();
        let mut new = task(&peer, NEW, "TASK_STATE_WORKING", Some(OLD));
        interrupt(&mut new);
        req.store().put_task(&new).unwrap();
        let mut at = following(OLD);
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (NEW, true));
        let hops = said.iter().filter(|s| s.starts_with("Resubmitted")).count();
        assert_eq!(hops, 1, "{said:?}");
        assert_eq!(looked(&req, &mut at).2, Vec::<String>::new());
    }

    /// (b) The new attempt is already there when the follow sees the end
    /// (and `task watch` on the old ID): straight onto it, along a chain.
    #[test]
    fn a_new_attempt_already_there_is_followed_along_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 2);
        let mut old = task(&peer, OLD, "TASK_STATE_WORKING", None);
        interrupt(&mut old);
        old.resubmitted = true;
        req.store().put_task(&old).unwrap();
        let mut new = task(&peer, NEW, "TASK_STATE_WORKING", Some(OLD));
        interrupt(&mut new);
        new.resubmitted = true;
        req.store().put_task(&new).unwrap();
        let third = "01a1e4df-0000-7000-8000-000000000003";
        req.store()
            .put_task(&task(&peer, third, "TASK_STATE_COMPLETED", Some(NEW)))
            .unwrap();
        let mut at = following(OLD);
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (third, true));
        let hops: Vec<_> = said
            .iter()
            .filter(|s| s.starts_with("Resubmitted as"))
            .collect();
        assert_eq!(hops.len(), 2, "{said:?}");
        assert!(hops[1].contains(short(third)));
        assert_eq!(exit_for(&t), exit::DONE);
    }

    /// (c) No resubmission (auto-resubmit 0): it ends as before, with the
    /// interrupted attempt.
    #[test]
    fn without_auto_resubmit_an_interrupted_task_ends_the_follow() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 0);
        let mut old = task(&peer, OLD, "TASK_STATE_WORKING", None);
        interrupt(&mut old);
        req.store().put_task(&old).unwrap();
        let (t, done, said) = looked(&req, &mut following(OLD));
        assert_eq!((t.local_id.as_str(), done), (OLD, true));
        assert_eq!(said.len(), 1);
        assert!(
            said[0].contains("[resubmit with `batonly task resubmit"),
            "{said:?}"
        );
        assert_eq!(exit_for(&t), exit::NOT_DONE);
        // Nor, under auto-resubmit, once its wait is over.
        grant(&req, &peer, 1);
        old.updated_at = "2020-01-01T00:00:00Z".into();
        old.touch();
        req.store().put_task(&old).unwrap();
        assert!(looked(&req, &mut following(OLD)).1);
    }

    /// (d) The new attempt asks a question: the follow stops there, even
    /// after an answer to the old attempt (`task answer`): the question is
    /// the new attempt's own.
    #[test]
    fn a_new_attempt_that_needs_an_answer_ends_the_follow_there() {
        let dir = tempfile::tempdir().unwrap();
        let (req, peer) = requester(dir.path(), 1);
        let mut old = task(&peer, OLD, "TASK_STATE_WORKING", None);
        interrupt(&mut old);
        old.resubmitted = true;
        req.store().put_task(&old).unwrap();
        let mut new = task(&peer, NEW, "TASK_STATE_INPUT_REQUIRED", Some(OLD));
        new.timeline.push(TimelineEntry {
            at: new.created_at.clone(),
            speaker: Speaker::Agent,
            text: "Which file?".into(),
        });
        new.status_message = Some("Which file?".into());
        req.store().put_task(&new).unwrap();
        let mut at = following(OLD);
        at.answered = Some(old.timeline.len() + 5);
        let (t, done, said) = looked(&req, &mut at);
        assert_eq!((t.local_id.as_str(), done), (NEW, true));
        assert!(
            said.iter().any(|s| s.starts_with("Resubmitted as")),
            "{said:?}"
        );
        assert!(said.last().unwrap().contains("Which file?"), "{said:?}");
        assert_eq!(exit_for(&t), exit::NEEDS_ANSWER);
    }
}
