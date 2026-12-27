//! The `batonly-ssh` program: the SSH wrapper runtimes call, and its `scp`
//! shim (§ 7.3).
//!
//! As `ssh` (or any name but `scp`): parse the runtime's arguments against
//! the allowlist ([`super::args`]), answer `-O exit|stop` itself, vet
//! OpenClaw's `-F` file, find the live attempt, and run `/usr/bin/ssh` as a
//! session on the attempt's master, within the per-call limits (§ 7.7).
//!
//! As `scp` (called by that name, or with `BATONLY_MODE3_SCP=1`): check the
//! arguments (local operands only inside the attempt's Hermes home, remote
//! ones only `rh-<attempt>:`) and run `/usr/bin/scp -S <this program>`, so
//! `scp`'s own `ssh` is the wrapper too. The operand rule is defence in
//! depth, not a boundary ([`check_scp_operands`]).
//!
//! Neither `ssh` nor `scp` inherits the runtime's environment: each gets
//! only [`child_env`] (and `scp` the two variables its wrapper needs).
//!
//! Trust ([`super::trust`]): the data directory never comes from `$HOME`
//! and never lies where sync-back could write; the only programs the
//! wrapper runs are `/usr/bin/ssh`, `/usr/bin/scp` and (as ssh's fallback
//! `ProxyCommand`) `/bin/sh`; every path in the attempt record is
//! validated. For Hermes the caller is bound to its attempt by its shims
//! ([`write_hermes_shims`]).
//!
//! **Wiring requirements** (the per-attempt Hermes gateway, #22/#54):
//! - the gateway's `PATH` starts with [`hermes_shim_dir`] and is set in the
//!   connector's cleared environment. Hermes loads `$HERMES_HOME/.env` into
//!   its environment on every turn, **including `PATH`**, and `HERMES_HOME`
//!   is where Hermes's sync-back would write (refused below): the connector
//!   must keep `.env` to its exact allowed keys (no `PATH`, no `BATONLY_*`)
//!   and re-check it, or a planted `.env` could put another `ssh` first;
//! - the record's `local_root` is the attempt's `HERMES_HOME`.
//!
//! **No file from the sandbox comes back to B's disk.** The gateway
//! trusts its `HERMES_HOME`, so a Hermes call may bring nothing from the
//! sandbox to disk on B: [`check_hermes_command`] refuses the remote
//! commands that pack files on the sandbox for Hermes's sync-back (it
//! unpacks them into the home), [`ssh_main`] refuses a Hermes call whose
//! output or error stream is a file ([`output_is_a_file`]), and the `scp`
//! shim refuses downloads ([`check_scp_operands`]). A Hermes call's output
//! only ever reaches the gateway through a pipe, as a tool result.

use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::Notify;

use super::args::{self, Invocation};
use super::registry::{AttemptLookup, LiveAttempt};
use super::sshconf::{self, MAX_OPENCLAW_CONFIG, OpenClawConfig};
use super::{AttemptName, CallLimits, Mode3Runtime, SCP_PROGRAM, SSH_PROGRAM, trust};

/// The attempt a Hermes gateway's shims bind the wrapper to.
pub const ATTEMPT_ENV: &str = "BATONLY_MODE3_ATTEMPT";
/// Set by the `scp` shim script: run as `scp`.
pub const SCP_ENV: &str = "BATONLY_MODE3_SCP";

/// What the wrapper trusts, resolved outside the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperEnv {
    /// The data directory ([`trust::trusted_data_dir`]).
    pub data_dir: PathBuf,
    /// The attempt the caller is bound to (`BATONLY_MODE3_ATTEMPT`).
    pub bound_attempt: Option<AttemptName>,
}

impl WrapperEnv {
    /// From the process: the trusted data directory and
    /// `BATONLY_MODE3_ATTEMPT`.
    ///
    /// # Errors
    ///
    /// Any of them can't be resolved safely.
    pub fn from_process() -> Result<Self, String> {
        let data_dir = trust::trusted_data_dir().map_err(|e| format!("data directory: {e}"))?;
        let bound_attempt = match std::env::var_os(ATTEMPT_ENV) {
            None => None,
            Some(v) => Some(
                v.to_str()
                    .and_then(|s| AttemptName::new(s).ok())
                    .ok_or_else(|| format!("{ATTEMPT_ENV} is not an attempt name"))?,
            ),
        };
        Ok(Self {
            data_dir,
            bound_attempt,
        })
    }
}

/// The exit code of a refused or failed call, as `ssh`'s own.
pub const REFUSED: i32 = 255;

fn refuse(why: impl std::fmt::Display) -> i32 {
    eprintln!("batonly-ssh: refused: {why}");
    REFUSED
}

/// Reads and vets OpenClaw's `-F` file: a regular file owned by this user,
/// not writable by others, at most [`MAX_OPENCLAW_CONFIG`] bytes.
fn read_openclaw_config(path: &Path) -> Result<OpenClawConfig, String> {
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags_nofollow()
        .open(path)
        .map_err(|e| format!("reading the -F file: {e}"))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    let uid = rustix::process::geteuid().as_raw();
    if !m.is_file() || m.uid() != uid || m.mode() & 0o022 != 0 {
        return Err("the -F file is not a private file of this user".into());
    }
    let mut text = String::new();
    (&mut f)
        .take(MAX_OPENCLAW_CONFIG as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("reading the -F file: {e}"))?;
    sshconf::vet_openclaw_config(&text).map_err(|e| e.to_string())
}

trait NoFollow {
    fn custom_flags_nofollow(&mut self) -> &mut Self;
}

impl NoFollow for fs::OpenOptions {
    fn custom_flags_nofollow(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt as _;
        self.custom_flags(libc::O_NOFOLLOW)
    }
}

/// A call that passed every check: the `ssh` argument list and its limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The arguments for `/usr/bin/ssh`.
    pub argv: Vec<String>,
    /// The attempt's limits.
    pub limits: CallLimits,
}

/// What the wrapper does with a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// `-O exit` / `-O stop`: succeed without touching the master.
    ControlNoop,
    /// Run `ssh` with this plan.
    Run(Plan),
}

/// Decides a call (everything but running it).
///
/// # Errors
///
/// Why the call is refused.
pub fn decide(
    args: &[String],
    lookup: &dyn AttemptLookup,
    env: &WrapperEnv,
) -> Result<Decision, String> {
    let inv: Invocation = args::parse(args).map_err(|e| e.to_string())?;
    if inv.control.is_some() {
        return Ok(Decision::ControlNoop);
    }
    trust::check_data_dir(&env.data_dir).map_err(|e| e.to_string())?;
    if inv.config_file.is_some() && env.bound_attempt.is_some() {
        return Err(format!(
            "an OpenClaw-shaped (-F) call from a bound Hermes context ({ATTEMPT_ENV})"
        ));
    }
    let openclaw = match &inv.config_file {
        Some(p) => Some(read_openclaw_config(Path::new(p))?),
        None => None,
    };
    let attempt = args::attempt_of(&inv, openclaw.as_ref()).map_err(|e| e.to_string())?;
    if env.bound_attempt.as_ref().is_some_and(|b| b != &attempt) {
        return Err(format!(
            "this caller is bound to another attempt than {attempt}"
        ));
    }
    let live: LiveAttempt = lookup
        .live(&attempt)
        .map_err(|e| format!("looking up the attempt: {e}"))?
        .ok_or_else(|| format!("attempt {attempt} is not running"))?;
    args::check_call(&inv, openclaw.as_ref(), &live).map_err(|e| e.to_string())?;
    if live.runtime == Mode3Runtime::Hermes && env.bound_attempt.is_none() {
        return Err(format!(
            "a Hermes call must come through its attempt's shim ({ATTEMPT_ENV})"
        ));
    }
    if live.runtime == Mode3Runtime::Hermes {
        check_hermes_command(&inv.command)?;
    }
    if live.runtime == Mode3Runtime::OpenClaw {
        // Only the current attempt of a slot (registry docs).
        lookup
            .check_openclaw_slot(&attempt)
            .map_err(|e| e.to_string())?;
    }
    // The record is data: validate every path in it.
    trust::check_socket_dir(&live.socket_dir).map_err(|e| e.to_string())?;
    for f in [&live.key_path, &live.known_hosts_path] {
        trust::check_attempt_file(&env.data_dir, f).map_err(|e| e.to_string())?;
    }
    let ssh_args = args::ssh_argv(&inv, &live).map_err(|e| e.to_string())?;
    Ok(Decision::Run(Plan {
        argv: ssh_args,
        limits: live.limits,
    }))
}

/// The command Hermes (`b5f15a6d`, `SSHEnvironment._ssh_bulk_upload`)
/// unpacks its upload with on the sandbox, before the quoted remote
/// `~/.hermes`.
pub const HERMES_UPLOAD_PREFIX: &str = "tar xf - --no-overwrite-dir -C ";

/// `s` as Python's `shlex.quote` leaves it, unquoted: as is if it is only
/// `[A-Za-z0-9_@%+=:,./-]`, else the inside of `'…'` with each `'` written
/// `'"'"'`.
fn shlex_unquote(s: &str) -> Option<String> {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b);
    if !s.is_empty() && s.bytes().all(safe) {
        return Some(s.to_owned());
    }
    let inner = s.strip_prefix('\'')?.strip_suffix('\'')?;
    let un = inner.replace("'\"'\"'", "'");
    (!inner.replace("'\"'\"'", "").contains('\'')).then_some(un)
}

/// Whether a Hermes call's remote command would pack files on the sandbox
/// for B to unpack. This is shape matching on the commands the pinned
/// Hermes (`b5f15a6d`) builds: a command whose program is `tar` passes only
/// as exactly its upload ([`HERMES_UPLOAD_PREFIX`] and one `shlex`-quoted
/// absolute path ending in `/.hermes`), which unpacks on the sandbox. Its
/// sync-back download (`tar cf - … .hermes`, which it would unpack into the
/// attempt's `HERMES_HOME`, the home the gateway trusts) and every other
/// `tar` are refused, so the sync-back fails and writes nothing. Commands
/// the agent runs reach the sandbox as `bash -c …` and are not affected;
/// what does not depend on the command's text is
/// [`ssh_main`]'s refusal of output to a file.
///
/// # Errors
///
/// The command would bring files back to B.
pub fn check_hermes_command(command: &[String]) -> Result<(), String> {
    let joined = command.join(" ");
    let program = joined
        .split_whitespace()
        .next()
        .map(|w| w.trim_matches(|c| c == '\'' || c == '"' || c == '\\'))
        .map(|w| w.rsplit('/').next().unwrap_or(w));
    if program != Some("tar") {
        return Ok(());
    }
    let upload = joined
        .strip_prefix(HERMES_UPLOAD_PREFIX)
        .and_then(shlex_unquote)
        .is_some_and(|base| base.starts_with('/') && base.ends_with("/.hermes"));
    if upload {
        return Ok(());
    }
    Err("a Hermes call may not copy files from the sandbox back to this machine".into())
}

/// Whether `fd` is a regular file (or can't be looked at): a call writing
/// its output or errors there would put the sandbox's bytes on B's disk.
#[must_use]
pub fn output_is_a_file(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    fd.try_clone_to_owned()
        .map(fs::File::from)
        .and_then(|f| f.metadata())
        .map_or(true, |m| m.file_type().is_file())
}

/// The wrapper as `ssh`. Returns the exit code.
#[must_use]
pub fn ssh_main(args: &[String], lookup: &dyn AttemptLookup, env: &WrapperEnv) -> i32 {
    use std::os::fd::AsFd as _;
    match decide(args, lookup, env) {
        Err(why) => refuse(why),
        Ok(Decision::ControlNoop) => 0,
        // Every Hermes call is bound (`decide`). The pinned Hermes gives
        // every call pipes for stdout and stderr (or stderr merged into
        // stdout), never the gateway's own log.
        Ok(Decision::Run(_))
            if env.bound_attempt.is_some()
                && (output_is_a_file(io::stdout().as_fd())
                    || output_is_a_file(io::stderr().as_fd())) =>
        {
            refuse("a Hermes call's output may not go to a file on this machine")
        }
        Ok(Decision::Run(plan)) => run_limited(Path::new(SSH_PROGRAM), &plan.argv, plan.limits),
    }
}

/// Why a call was cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Timeout,
    Output,
    Signal,
}

/// The whole environment of a program the wrapper starts (audit M3-11): `PATH`
/// (the system directories), `SHELL` (`/bin/sh`: `ssh` runs the refusing
/// `ProxyCommand` with `$SHELL -c "exec …"`) and, for a `-t` session, the
/// runtime's `TERM` when it is a plain terminal name. Nothing else of the
/// runtime's environment passes: no loader or helper variables, no
/// `SSH_AUTH_SOCK` or `SSH_ASKPASS` (the calls use `IdentityAgent=none`
/// and `BatchMode=yes`), and no `HOME`, which `ssh` does not read (it finds
/// `~` from the passwd entry, and the wrapper passes `-F /dev/null`).
#[must_use]
pub fn child_env(term: Option<&std::ffi::OsStr>) -> Vec<(&'static str, std::ffi::OsString)> {
    let mut env = vec![
        ("PATH", crate::runtime::hermes::profile::SYSTEM_PATH.into()),
        ("SHELL", "/bin/sh".into()),
    ];
    let plain_term = |t: &str| {
        (1..=64).contains(&t.len())
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
    };
    if let Some(t) = term.and_then(|t| t.to_str()).filter(|t| plain_term(t)) {
        env.push(("TERM", t.into()));
    }
    env
}

/// Runs `program argv` with stdin passed through and stdout and stderr
/// copied through, within `limits`: past `call_timeout_s` or
/// `call_output_bytes` (stdout and stderr together) the child is killed and
/// the call fails with 255. Returns the exit code.
#[must_use]
pub fn run_limited(program: &Path, argv: &[String], limits: CallLimits) -> i32 {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return refuse(e),
    };
    rt.block_on(run_limited_with(
        program,
        argv,
        limits,
        tokio::io::stdout(),
        tokio::io::stderr(),
    ))
}

/// [`run_limited`] with the child's stdout and stderr copied to `out` and
/// `err`.
pub async fn run_limited_with<O, E>(
    program: &Path,
    argv: &[String],
    limits: CallLimits,
    out_w: O,
    err_w: E,
) -> i32
where
    O: AsyncWrite + Unpin + Send + 'static,
    E: AsyncWrite + Unpin + Send + 'static,
{
    let term = std::env::var_os("TERM");
    let mut child = match tokio::process::Command::new(program)
        .args(argv)
        .env_clear()
        .envs(child_env(term.as_deref()))
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return refuse(format!("starting ssh: {e}")),
    };
    let total = Arc::new(AtomicU64::new(0));
    let over = Arc::new(AtomicBool::new(false));
    let over_now = Arc::new(Notify::new());
    let cap = limits.call_output_bytes;
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return refuse("ssh has no output pipes");
    };
    let pumps = [
        tokio::spawn(pump(
            out,
            out_w,
            total.clone(),
            cap,
            over.clone(),
            over_now.clone(),
        )),
        tokio::spawn(pump(
            err,
            err_w,
            total.clone(),
            cap,
            over.clone(),
            over_now.clone(),
        )),
    ];
    let timeout = tokio::time::sleep(Duration::from_secs(limits.call_timeout_s));
    tokio::pin!(timeout);
    let signals = signals();
    let cut = tokio::select! {
        status = child.wait() => {
            // Drain what's left in the pipes, still within the deadline and cap.
            let drained = tokio::select! {
                _ = futures_util::future::join_all(pumps) => None,
                () = &mut timeout => Some(Cut::Timeout),
            };
            match (drained, over.load(Ordering::SeqCst), status) {
                (Some(c), _, _) => Err(c),
                (None, true, _) => Err(Cut::Output),
                (None, false, Ok(s)) => Ok(s.code().unwrap_or(REFUSED)),
                (None, false, Err(e)) => return refuse(format!("waiting for ssh: {e}")),
            }
        }
        () = &mut timeout => Err(Cut::Timeout),
        () = over_now.notified() => Err(Cut::Output),
        () = signals => Err(Cut::Signal),
    };
    match cut {
        Ok(code) => code,
        Err(c) => {
            let _ = child.kill().await;
            match c {
                Cut::Timeout => eprintln!(
                    "batonly-ssh: the tool call ran past {} s ([mode3] call_timeout_s) and was stopped",
                    limits.call_timeout_s
                ),
                Cut::Output => eprintln!(
                    "batonly-ssh: the tool call's output passed {} bytes ([mode3] call_output_bytes) and was stopped",
                    limits.call_output_bytes
                ),
                Cut::Signal => {}
            }
            REFUSED
        }
    }
}

/// Resolves when the wrapper is asked to stop (SIGTERM, SIGINT, SIGHUP), so
/// it can kill `ssh` instead of leaving it behind.
async fn signals() {
    use tokio::signal::unix::{SignalKind, signal};
    let kinds = [
        SignalKind::terminate(),
        SignalKind::interrupt(),
        SignalKind::hangup(),
    ];
    let mut streams: Vec<_> = kinds.into_iter().filter_map(|k| signal(k).ok()).collect();
    if streams.is_empty() {
        return std::future::pending().await;
    }
    let waits = streams.iter_mut().map(|s| Box::pin(s.recv()));
    let _ = futures_util::future::select_all(waits).await;
}

/// Copies `r` to `w`, counting into `total`; past `cap` it writes only up to
/// the cap, flags `over` and stops.
async fn pump<R, W>(
    mut r: R,
    mut w: W,
    total: Arc<AtomicU64>,
    cap: u64,
    over: Arc<AtomicBool>,
    over_now: Arc<Notify>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let n64 = n as u64;
        let before = total.fetch_add(n64, Ordering::SeqCst);
        let allowed = usize::try_from(cap.saturating_sub(before).min(n64)).unwrap_or(n);
        if allowed > 0 && w.write_all(&buf[..allowed]).await.is_err() {
            break;
        }
        let _ = w.flush().await;
        if before + n64 > cap {
            over.store(true, Ordering::SeqCst);
            over_now.notify_one();
            break;
        }
    }
}

/// The real program behind `argv[0]` (resolving the `scp` symlink), for
/// `scp -S`.
fn self_program() -> io::Result<PathBuf> {
    std::env::current_exe()?.canonicalize()
}

/// Checks `scp` options against the shapes the pinned Hermes (`b5f15a6d`,
/// `tools/environments/ssh.py` `_scp_upload`) uses: `scp [-o
/// ControlPath=<path>] [-P <port>] [-i <key>] <source> <target>`, and
/// nothing else (#454 item 5, audit M3-13). So the allowlist is exactly
/// `-o ControlPath=…`, `-P` and `-i`, each with a value: `-q` and `-B`
/// (which `scp` would pass on to its `ssh`, the wrapper, as `-q` and
/// `-oBatchmode=yes`), `-O` (the shim adds it itself), `-r`, `-p` and `-s`
/// (SFTP) are refused like everything else, and so are `-S` (another
/// `ssh`), `-J`, `-F`, `-D` (a local `sftp-server`) and `-3`. Every call
/// this accepts makes an `ssh` call the wrapper's own allowlist accepts
/// (checked against the system `scp` by the tests). Returns the operands.
///
/// # Errors
///
/// Why the call is refused.
pub fn scp_operands(args: &[String]) -> Result<&[String], String> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a == "-" {
            break;
        }
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let c = chars[j];
            j += 1;
            match c {
                'o' | 'P' | 'i' => {
                    let value = if j == chars.len() {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("scp option -{c} needs a value"))?
                    } else {
                        chars[j..].iter().collect()
                    };
                    j = chars.len();
                    if c == 'o' && !scp_option_allowed(&value) {
                        return Err(format!("scp option -o {value} is not allowed"));
                    }
                    if c == 'P'
                        && !(value.len() <= 5
                            && value.bytes().all(|b| b.is_ascii_digit())
                            && value.parse::<u16>().is_ok_and(|p| p != 0))
                    {
                        return Err(format!("scp option -P {value} is not a port"));
                    }
                }
                other => return Err(format!("scp option -{other} is not allowed")),
            }
        }
        i += 1;
    }
    Ok(&args[i..])
}

/// The one `scp -o` the pinned Hermes passes: `ControlPath=<path>` (the
/// wrapper's `ssh` drops it: the connector sets its own).
fn scp_option_allowed(value: &str) -> bool {
    value
        .split_once('=')
        .is_some_and(|(k, v)| k.eq_ignore_ascii_case("ControlPath") && !v.is_empty())
}

/// Where a local `scp` operand really is: resolved through links (its
/// parent, when it doesn't exist yet), absolute, no `..`.
fn resolve_local(op: &str) -> Result<PathBuf, String> {
    let p = Path::new(op);
    let plain = p.is_absolute()
        && p.components().all(|c| {
            matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        });
    if !plain {
        return Err(format!(
            "scp local operand must be a plain absolute path: {op}"
        ));
    }
    if let Ok(r) = fs::canonicalize(p) {
        return Ok(r);
    }
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else {
        return Err(format!("scp local operand: {op}"));
    };
    let parent = fs::canonicalize(parent).map_err(|e| format!("scp local operand {op}: {e}"))?;
    Ok(parent.join(name))
}

/// Checks `scp` operands for `attempt`: an **upload** only, exactly one
/// local source that resolves inside `local_root` (canonical) and one
/// remote target `[batonly@]rh-<attempt>:<path>`. Downloads are refused:
/// with the legacy protocol (`-O`) the sandbox would choose the names and
/// modes written on B, and an existing link under a target directory could
/// lead them out of `local_root`. Hermes only uploads with `scp` (its
/// downloads use `tar` over `ssh`).
///
/// **Defence in depth, not a boundary (audit M3-10).** The source is checked by
/// its path and `scp` then opens that path again, so what is sent is the
/// file found there at that moment, not necessarily the one checked. And
/// this rule sees only `scp`: Hermes's bulk upload is its own local `tar`
/// piped into an `ssh` call, and what that `tar` reads never passes the
/// wrapper. What a Hermes attempt can read on B is bounded by the OS
/// sandbox around its gateway (a Mode 3 wiring prerequisite, #454), not
/// here.
///
/// # Errors
///
/// Why the call is refused.
pub fn check_scp_operands(
    operands: &[String],
    attempt: &AttemptName,
    local_root: &Path,
) -> Result<(), String> {
    let [source, target] = operands else {
        return Err("scp takes exactly one local source and one remote target".into());
    };
    let host = attempt.host();
    let is_remote = |op: &str| {
        op.split_once(':')
            .is_some_and(|(h, _)| !h.is_empty() && !h.contains('/'))
    };
    if is_remote(source) {
        return Err(format!("scp downloads are not allowed: {source}"));
    }
    let Some((h, _)) = target.split_once(':').filter(|_| is_remote(target)) else {
        return Err(format!("scp target is not remote: {target}"));
    };
    let h = h
        .strip_prefix(&format!("{}@", super::SSH_USER))
        .unwrap_or(h);
    if h != host {
        return Err(format!("scp remote operand is not {host}: {target}"));
    }
    let real = resolve_local(source)?;
    if !real.starts_with(local_root) {
        return Err(format!(
            "scp local operand outside the attempt's home: {source}"
        ));
    }
    Ok(())
}

/// Decides an `scp` call: Hermes only, through its bound shim, operands as
/// [`check_scp_operands`] for the bound attempt and its record's
/// `local_root`.
///
/// # Errors
///
/// Why the call is refused.
pub fn decide_scp(
    args: &[String],
    lookup: &dyn AttemptLookup,
    env: &WrapperEnv,
) -> Result<(), String> {
    let operands = scp_operands(args)?;
    trust::check_data_dir(&env.data_dir).map_err(|e| e.to_string())?;
    let attempt = env
        .bound_attempt
        .as_ref()
        .ok_or_else(|| format!("scp must come through its attempt's shim ({ATTEMPT_ENV})"))?;
    let live = lookup
        .live(attempt)
        .map_err(|e| format!("looking up the attempt: {e}"))?
        .ok_or_else(|| format!("attempt {attempt} is not running"))?;
    if live.runtime != Mode3Runtime::Hermes || &live.attempt != attempt {
        return Err("scp is only for a Hermes attempt".into());
    }
    let root = live
        .local_root
        .as_deref()
        .ok_or("the attempt has no local root for scp")?;
    let root = trust::check_local_root(&env.data_dir, root).map_err(|e| e.to_string())?;
    check_scp_operands(operands, attempt, &root)
}

/// The `scp` shim: `/usr/bin/scp -S <wrapper> <args>`. Returns only on error.
#[must_use]
pub fn scp_main(args: &[String], lookup: &dyn AttemptLookup, env: &WrapperEnv) -> i32 {
    use std::os::unix::process::CommandExt as _;
    if let Err(why) = decide_scp(args, lookup, env) {
        return refuse(why);
    }
    let me = match self_program() {
        Ok(p) => p,
        Err(e) => return refuse(format!("finding the wrapper: {e}")),
    };
    let Some(attempt) = env.bound_attempt.as_ref() else {
        return refuse("scp must come through its attempt's shim");
    };
    let err = scp_command(Path::new(SCP_PROGRAM), &me, &env.data_dir, attempt, args).exec();
    refuse(format!("starting scp: {err}"))
}

/// The `scp` call [`scp_main`] runs (`program`: `/usr/bin/scp`), its own
/// `ssh` being the wrapper at `me`. `scp` gets the same minimal environment
/// as `ssh` (audit M3-11), plus what the wrapper it runs as its `ssh` needs
/// to find its trust: the data directory and the bound attempt. Not
/// `BATONLY_MODE3_SCP`, so that wrapper runs as `ssh`.
fn scp_command(
    program: &Path,
    me: &Path,
    data_dir: &Path,
    attempt: &AttemptName,
    args: &[String],
) -> std::process::Command {
    let mut c = std::process::Command::new(program);
    c.env_clear()
        .envs(child_env(None))
        .env("BATONLY_DATA_DIR", data_dir)
        .env(ATTEMPT_ENV, attempt.as_str())
        .arg("-S")
        .arg(me)
        // The legacy protocol: the sandbox's SSH server (Microsandbox's
        // `msb ssh serve`) sends no exit status for SFTP (`mode3.md` § 7.3).
        .arg("-O")
        .args(args);
    c
}

fn runs_as_scp(argv0: &str) -> bool {
    let name = Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    name == "scp" || std::env::var_os(SCP_ENV).is_some_and(|v| v == "1")
}

/// `batonly-ssh`'s entry point, with the lookup and trust given.
#[must_use]
pub fn main_with(
    argv0: &str,
    args: &[String],
    lookup: &dyn AttemptLookup,
    env: &WrapperEnv,
) -> i32 {
    if runs_as_scp(argv0) {
        scp_main(args, lookup, env)
    } else {
        ssh_main(args, lookup, env)
    }
}

/// `batonly-ssh`'s entry point: trust from the process
/// ([`WrapperEnv::from_process`]), the file registry in the trusted data
/// directory.
#[must_use]
pub fn main_from_process(argv0: &str, args: &[String]) -> i32 {
    let env = match WrapperEnv::from_process() {
        Ok(e) => e,
        Err(why) => return refuse(why),
    };
    let lookup = super::registry::FileRegistry::in_data_dir(&env.data_dir);
    main_with(argv0, args, &lookup, &env)
}

/// The directory of an attempt's Hermes shims:
/// `<data>/mode3-bin/<attempt>/`, outside every attempt directory (and so
/// outside its `HERMES_HOME`, which sync-back writes).
#[must_use]
pub fn hermes_shim_dir(data_dir: &Path, attempt: &AttemptName) -> PathBuf {
    data_dir.join(trust::SHIM_ROOT).join(attempt.as_str())
}

/// Writes a Hermes attempt's shims into [`hermes_shim_dir`] (created
/// `0700`, its chain checked) and returns that directory, which the
/// connector puts first on the per-attempt gateway's `PATH` in its cleared
/// environment. `ssh` and `scp` are scripts (`0700`, created new) that, after
/// the inherited environment, export `BATONLY_DATA_DIR=<data_dir>` (so a
/// `.env` can't redirect it) and `BATONLY_MODE3_ATTEMPT=<attempt>` (and
/// `BATONLY_MODE3_SCP=1` for `scp`), then exec `wrapper`.
///
/// # Errors
///
/// A path can't be quoted, the directory isn't safe or is inside an
/// attempt directory, or the files can't be written.
pub fn write_hermes_shims(
    data_dir: &Path,
    wrapper: &Path,
    attempt: &AttemptName,
) -> io::Result<PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let invalid = |e: sshconf::QuoteError| io::Error::new(io::ErrorKind::InvalidInput, e);
    let quoted_wrapper = sshconf::proxy_command(wrapper, &[]).map_err(invalid)?;
    let quoted_data = sshconf::proxy_command(data_dir, &[]).map_err(invalid)?;
    let root = data_dir.join(trust::SHIM_ROOT);
    let dir = hermes_shim_dir(data_dir, attempt);
    for d in [&root, &dir] {
        match fs::DirBuilder::new().mode(0o700).create(d) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        if fs::symlink_metadata(d)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "shim directory is a link",
            ));
        }
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    trust::check_chain(&dir)?;
    let real = fs::canonicalize(&dir)?;
    let attempts = fs::canonicalize(data_dir)?.join("mode3");
    if real.starts_with(&attempts) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "shim directory inside an attempt directory",
        ));
    }
    for (name, scp) in [("ssh", false), ("scp", true)] {
        let extra = if scp {
            format!("export {SCP_ENV}=1\n")
        } else {
            String::new()
        };
        let text = format!(
            "#!/bin/sh\nexport BATONLY_DATA_DIR={quoted_data}\nexport {ATTEMPT_ENV}={attempt}\n{extra}exec {quoted_wrapper} \"$@\"\n"
        );
        let p = dir.join(name);
        let _ = fs::remove_file(&p);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)?;
        f.write_all(text.as_bytes())?;
    }
    Ok(dir)
}

/// OpenClaw's launcher of the wrapper: `<data>/mode3-launch/batonly-ssh`.
#[must_use]
pub fn openclaw_launcher_path(data_dir: &Path) -> PathBuf {
    data_dir.join(OPENCLAW_LAUNCH_DIR).join("batonly-ssh")
}

/// The directory of [`openclaw_launcher_path`] in the data directory.
pub const OPENCLAW_LAUNCH_DIR: &str = "mode3-launch";

/// Writes OpenClaw's launcher of the wrapper and returns its path, which
/// the connector names as every slot's `sandbox.ssh.command`.
///
/// OpenClaw runs that command as a bare program, in its gateway's own
/// environment, and the wrapper finds the attempt through the data
/// directory (`$BATONLY_DATA_DIR`, else the default one). A connector with
/// another data directory would never be found, so the launcher is a
/// script (`0700`, created new, in a `0700` directory whose chain is
/// checked) that exports `BATONLY_DATA_DIR=<data_dir>` after the inherited
/// environment, unsets the Hermes binding variables (an OpenClaw call is
/// bound by its slot record, never by the environment), and execs
/// `wrapper`. Nothing in it is specific to an attempt, and the wrapper
/// checks the data directory, the `-F` file, the slot binding and every
/// argument as for any call.
///
/// # Errors
///
/// A path can't be quoted, the directory isn't safe, or the file can't be
/// written.
pub fn write_openclaw_launcher(data_dir: &Path, wrapper: &Path) -> io::Result<PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let invalid = |e: sshconf::QuoteError| io::Error::new(io::ErrorKind::InvalidInput, e);
    let quoted_wrapper = sshconf::proxy_command(wrapper, &[]).map_err(invalid)?;
    let quoted_data = sshconf::proxy_command(data_dir, &[]).map_err(invalid)?;
    let dir = data_dir.join(OPENCLAW_LAUNCH_DIR);
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    if fs::symlink_metadata(&dir)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launcher directory is a link",
        ));
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    trust::check_chain(&dir)?;
    let text = format!(
        "#!/bin/sh\nexport BATONLY_DATA_DIR={quoted_data}\nunset {ATTEMPT_ENV} {SCP_ENV}\nexec {quoted_wrapper} \"$@\"\n"
    );
    let p = openclaw_launcher_path(data_dir);
    // Written beside it and renamed into place: a gateway that runs the
    // launcher meanwhile sees the old one or the new one, never a missing
    // or half-written file. The rename replaces a link planted at the name,
    // it never writes through it.
    let tmp = dir.join(format!(".batonly-ssh.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    sweep_stale_launcher_temps(&dir, std::process::id());
    let written = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &p)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(p)
}

/// How old another process's launcher temp file must be before the sweep
/// removes it (a write takes milliseconds).
const STALE_LAUNCHER_TEMP: std::time::Duration = std::time::Duration::from_secs(60);

/// Removes the temp files a crash between create and rename left in the
/// launcher directory: regular files named exactly
/// `.batonly-ssh.<pid>.tmp`. This process's own (`own_pid`) is not
/// touched here (the caller handles it), and neither is one modified in
/// the last minute, which another process may be writing. Best effort.
fn sweep_stale_launcher_temps(dir: &Path, own_pid: u32) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.strip_prefix(".batonly-ssh."))
            .and_then(|n| n.strip_suffix(".tmp"))
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if pid.parse::<u32>().is_ok_and(|p| p == own_pid) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|age| age >= STALE_LAUNCHER_TEMP);
        if meta.file_type().is_file() && old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Removes an attempt's shims (teardown).
///
/// # Errors
///
/// The directory exists and can't be removed.
pub fn remove_hermes_shims(data_dir: &Path, attempt: &AttemptName) -> io::Result<()> {
    match fs::remove_dir_all(hermes_shim_dir(data_dir, attempt)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode3::registry::MemoryRegistry;
    use crate::mode3::{AttemptName, Mode3Runtime};

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    use crate::mode3::sockdir::SocketDir;

    /// A data directory with an attempt's key and `known_hosts`, a socket
    /// directory, and the wrapper's trust.
    struct Fx {
        data: tempfile::TempDir,
        dir: SocketDir,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                data: tempfile::tempdir().unwrap(),
                dir: SocketDir::create().unwrap(),
            }
        }

        fn live(&self, attempt: &str, runtime: Mode3Runtime) -> LiveAttempt {
            use std::os::unix::fs::PermissionsExt as _;
            let adir = self.data.path().join("mode3").join(attempt);
            fs::create_dir_all(&adir).unwrap();
            for f in ["id", "kh"] {
                fs::write(adir.join(f), b"x").unwrap();
                fs::set_permissions(adir.join(f), fs::Permissions::from_mode(0o600)).unwrap();
            }
            LiveAttempt {
                attempt: AttemptName::new(attempt).unwrap(),
                runtime,
                key_path: adir.join("id"),
                known_hosts_path: adir.join("kh"),
                socket_dir: self.dir.path().to_owned(),
                limits: CallLimits {
                    call_timeout_s: 2,
                    call_output_bytes: 1000,
                },
                local_root: Some({
                    let h = adir.join("hermes");
                    fs::create_dir_all(&h).unwrap();
                    h
                }),
            }
        }

        fn env(&self, bound: Option<&str>) -> WrapperEnv {
            WrapperEnv {
                data_dir: self.data.path().to_owned(),
                bound_attempt: bound.map(|b| AttemptName::new(b).unwrap()),
            }
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = self.dir.remove();
        }
    }

    #[test]
    fn decides_hermes_and_openclaw_calls() {
        let fx = Fx::new();
        let h1 = fx.live("h1", Mode3Runtime::Hermes);
        let key = h1.key_path.to_str().unwrap().to_owned();
        let reg = MemoryRegistry(vec![h1, fx.live("o1", Mode3Runtime::OpenClaw)]);
        let env = fx.env(Some("h1"));
        let Decision::Run(plan) = decide(
            &v(&["-o", "BatchMode=yes", "-i", &key, "batonly@rh-h1", "true"]),
            &reg,
            &env,
        )
        .unwrap() else {
            panic!("not run")
        };
        assert_eq!(plan.limits.call_timeout_s, 2);
        assert!(plan.argv.ends_with(&v(&["--", "rh-h1", "true"])));
        assert_eq!(
            decide(&v(&["-O", "exit", "batonly@rh-h1"]), &reg, &env),
            Ok(Decision::ControlNoop)
        );
        assert_eq!(
            decide(&v(&["-O", "exit", "batonly@rh-gone"]), &reg, &env),
            Ok(Decision::ControlNoop)
        );
        let unbound = fx.env(None);
        assert!(
            decide(&v(&["rh-gone", "true"]), &reg, &unbound)
                .unwrap_err()
                .contains("not running")
        );
        assert!(decide(&v(&["-M", "rh-h1"]), &reg, &env).is_err());
        // A Hermes call without its shim's binding, or bound to another attempt.
        assert!(
            decide(&v(&["rh-h1", "true"]), &reg, &unbound)
                .unwrap_err()
                .contains("shim")
        );
        assert!(
            decide(&v(&["rh-h1", "true"]), &reg, &fx.env(Some("o1")))
                .unwrap_err()
                .contains("bound")
        );

        // OpenClaw: the -F file names the attempt; it is vetted, never passed.
        let oc = tempfile::tempdir().unwrap();
        let cfg = oc.path().join("config");
        fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file("o1")).unwrap();
        let cfg_s = cfg.to_str().unwrap();
        let call = v(&[
            "-F",
            cfg_s,
            "-T",
            "-o",
            "RequestTTY=no",
            "openclaw-sandbox",
            "ls",
        ]);
        let Decision::Run(plan) = decide(&call, &reg, &unbound).unwrap() else {
            panic!("not run")
        };
        assert_eq!(&plan.argv[..2], ["-F", "/dev/null"]);
        assert!(plan.argv.ends_with(&v(&["--", "rh-o1", "ls"])));
        // The same file naming a Hermes attempt, or an attempt that isn't live.
        fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file("h1")).unwrap();
        assert!(decide(&call, &reg, &unbound).is_err());
        fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file("gone")).unwrap();
        assert!(decide(&call, &reg, &unbound).is_err());
        // A file with Include, or a world-writable file.
        fs::write(
            &cfg,
            format!(
                "{}Include /x\n",
                crate::mode3::sshconf::tests::openclaw_file("o1")
            ),
        )
        .unwrap();
        assert!(decide(&call, &reg, &unbound).is_err());
        fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file("o1")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&cfg, fs::Permissions::from_mode(0o666)).unwrap();
        }
        assert!(decide(&call, &reg, &unbound).is_err());
        assert!(
            decide(
                &v(&["-F", "/etc/hosts", "openclaw-sandbox", "ls"]),
                &reg,
                &unbound
            )
            .is_err()
        );
    }

    /// A Hermes call brings nothing from the sandbox to B's disk: the
    /// remote packing of its home is refused (the upload's unpacking on the
    /// sandbox and the agent's own commands are not), and so is any call
    /// whose output is a file.
    #[test]
    fn hermes_calls_bring_nothing_back() {
        use std::os::fd::AsFd as _;
        for ok in [
            &["bash", "-c", "tar cf - . | wc -c"][..],
            &["bash", "-l", "-c", "ls"],
            &["tar xf - --no-overwrite-dir -C /home/batonly/.hermes"],
            &["tar xf - --no-overwrite-dir -C '/home/b a/.hermes'"],
            &["tar xf - --no-overwrite-dir -C '/home/it'\"'\"'s/.hermes'"],
            &["mkdir -p /home/batonly/.hermes/skills"],
            &["rm -f /home/batonly/.hermes/skills/a/SKILL.md"],
            &["echo $HOME"],
            &["echo 'SSH connection established'"],
            &[],
        ] {
            check_hermes_command(&v(ok)).unwrap();
        }
        for bad in [
            &["tar cf - --exclude='*.sock' -C / home/batonly/.hermes"][..],
            &["tar", "cf", "-", "-C", "/", "home/batonly/.hermes"],
            &["tar -cf - home"],
            &["/usr/bin/tar czf - home"],
            &["'tar' cf - home"],
            &["  tar --create --file=- home"],
            &["tar"],
            // Only the upload's exact shape.
            &["tar xf - -C /"],
            &["tar xzf - --no-overwrite-dir -C /home/batonly/.hermes"],
            &["tar xf - --no-overwrite-dir -C /home/batonly/.hermes; tar cf - /"],
            &["tar xf - --no-overwrite-dir -C '/home/batonly/.hermes' x"],
            &["tar xf - --no-overwrite-dir -C /home/batonly/other"],
            &["tar xf - --no-overwrite-dir -C 'a'b'/.hermes'"],
            &["tar xf - --no-overwrite-dir -C"],
        ] {
            assert!(
                check_hermes_command(&v(bad))
                    .unwrap_err()
                    .contains("may not copy files from the sandbox"),
                "{bad:?}"
            );
        }

        // Through `decide`: refused for a Hermes attempt.
        let fx = Fx::new();
        let h1 = fx.live("h1", Mode3Runtime::Hermes);
        let reg = MemoryRegistry(vec![h1]);
        let e = decide(
            &v(&[
                "batonly@rh-h1",
                "tar cf - --exclude='*.sock' -C / home/batonly/.hermes",
            ]),
            &reg,
            &fx.env(Some("h1")),
        )
        .unwrap_err();
        assert!(e.contains("may not copy files"), "{e}");
        assert!(matches!(
            decide(
                &v(&[
                    "batonly@rh-h1",
                    "tar xf - --no-overwrite-dir -C /home/batonly/.hermes"
                ]),
                &reg,
                &fx.env(Some("h1")),
            ),
            Ok(Decision::Run(_))
        ));

        // Output to a file versus a pipe or socket.
        let f = tempfile::tempfile().unwrap();
        assert!(output_is_a_file(f.as_fd()));
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(!output_is_a_file(a.as_fd()));
    }

    /// An OpenClaw call is served only for the attempt its slot runs now
    /// (the file registry's slot records): a stale attempt, one written
    /// ahead but not bound, or one whose slot is being freed is refused.
    #[test]
    fn openclaw_calls_need_the_slot_binding() {
        struct NoBinding(crate::mode3::registry::FileRegistry);
        impl AttemptLookup for NoBinding {
            fn live(&self, a: &AttemptName) -> io::Result<Option<LiveAttempt>> {
                self.0.live(a)
            }
        }
        use crate::mode3::registry::{FileRegistry, SlotRecord, SlotRecordState};
        const { assert!(crate::mode3::registry::REQUIRE_SLOT_BINDING) };
        let fx = Fx::new();
        let reg = FileRegistry::in_data_dir(fx.data.path());
        for a in ["o1", "o2"] {
            reg.publish(&fx.live(a, Mode3Runtime::OpenClaw)).unwrap();
        }
        let oc = tempfile::tempdir().unwrap();
        let cfg = oc.path().join("config");
        let call = |attempt: &str| {
            fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file(attempt)).unwrap();
            decide(
                &v(&["-F", cfg.to_str().unwrap(), "-T", "openclaw-sandbox", "ls"]),
                &reg,
                &fx.env(None),
            )
        };
        let bind = |attempt: &str, state| {
            reg.write_slot(&SlotRecord {
                slot: "rh-slot-0".into(),
                attempt: AttemptName::new(attempt).unwrap(),
                context_id: format!("ctx-{attempt}"),
                state,
                turn_submitted: false,
                session_deleted: false,
            })
            .unwrap();
        };
        // Running, but in no slot.
        assert!(call("o1").unwrap_err().contains("slot"));
        bind("o1", SlotRecordState::Assigning);
        assert!(call("o1").is_err());
        bind("o1", SlotRecordState::Bound);
        assert!(matches!(call("o1"), Ok(Decision::Run(_))));
        // The slot moved on to o2: o1 is stale, though still "running".
        bind("o2", SlotRecordState::Bound);
        assert!(call("o1").unwrap_err().contains("slot"));
        assert!(matches!(call("o2"), Ok(Decision::Run(_))));
        bind("o2", SlotRecordState::Freeing);
        assert!(call("o2").is_err());
        bind("o2", SlotRecordState::Quarantined);
        assert!(call("o2").is_err());
        reg.remove_slot("rh-slot-0").unwrap();
        assert!(call("o2").is_err());
        // A lookup without a binding refuses every OpenClaw call.
        bind("o1", SlotRecordState::Bound);
        fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file("o1")).unwrap();
        assert!(
            decide(
                &v(&["-F", cfg.to_str().unwrap(), "-T", "openclaw-sandbox", "ls"]),
                &NoBinding(reg.clone()),
                &fx.env(None),
            )
            .is_err()
        );
    }

    #[test]
    fn record_paths_are_validated_not_trusted() {
        let fx = Fx::new();
        let env = fx.env(Some("h1"));
        let good = fx.live("h1", Mode3Runtime::Hermes);
        let other = tempfile::tempdir().unwrap();
        let elsewhere = SocketDir::create_in(other.path()).unwrap();
        let bad_records = [
            LiveAttempt {
                socket_dir: "/tmp".into(),
                ..good.clone()
            },
            LiveAttempt {
                socket_dir: elsewhere.path().to_owned(),
                ..good.clone()
            },
            LiveAttempt {
                key_path: "/etc/ssh/ssh_host_ed25519_key".into(),
                ..good.clone()
            },
            LiveAttempt {
                known_hosts_path: "/etc/hosts".into(),
                ..good.clone()
            },
            LiveAttempt {
                key_path: fx.data.path().join("mode3/h1/../../x"),
                ..good.clone()
            },
        ];
        for rec in bad_records {
            let reg = MemoryRegistry(vec![rec.clone()]);
            assert!(
                decide(&v(&["rh-h1", "true"]), &reg, &env).is_err(),
                "{rec:?}"
            );
        }
        let reg = MemoryRegistry(vec![good]);
        assert!(decide(&v(&["rh-h1", "true"]), &reg, &env).is_ok());
    }

    /// A crash between create and rename leaves `.batonly-ssh.<pid>.tmp`
    /// in the launcher directory; writing the launcher sweeps the stale
    /// ones, and only files named exactly so: not this process's own
    /// (handled by the write itself), not a recent one (another process
    /// may be writing it), not any other name, and not a link.
    #[test]
    fn writing_the_openclaw_launcher_sweeps_stale_temp_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data");
        fs::create_dir_all(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = data.join(OPENCLAW_LAUNCH_DIR);
        let wrapper = Path::new("/opt/batonly/bin/batonly-ssh");
        write_openclaw_launcher(&data, wrapper).unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let make = |name: &str, aged: bool| {
            let f = dir.join(name);
            let h = fs::File::create(&f).unwrap();
            if aged {
                h.set_modified(old).unwrap();
            }
            f
        };
        let own = std::process::id();
        let stale = make(".batonly-ssh.4242424.tmp", true);
        let fresh = make(".batonly-ssh.4242425.tmp", false);
        let own_old = make(&format!(".batonly-ssh.{own}.tmp"), true);
        let others = [
            make(".batonly-ssh.abc.tmp", true),
            make(".batonly-ssh..tmp", true),
            make(".batonly-ssh.42.tmp.bak", true),
            make("batonly-ssh.42.tmp", true),
            make("other", true),
        ];
        let linked = dir.join(".batonly-ssh.4242426.tmp");
        std::os::unix::fs::symlink(&others[4], &linked).unwrap();
        let p = write_openclaw_launcher(&data, wrapper).unwrap();
        assert!(!stale.exists(), "a stale temp file is swept");
        assert!(fresh.exists(), "a recent one may be being written");
        assert!(!own_old.exists(), "this process's own is replaced anyway");
        for f in &others {
            assert!(f.exists(), "{f:?} is not a launcher temp file");
        }
        assert!(
            fs::symlink_metadata(&linked).is_ok(),
            "a link is left alone"
        );
        assert!(p.exists(), "the launcher itself stays");
    }

    /// OpenClaw's launcher names the connector's data directory for the
    /// wrapper and binds nothing else: no attempt, and the Hermes binding
    /// variables are cleared.
    #[test]
    fn the_openclaw_launcher_names_the_data_dir_and_nothing_else() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data dir");
        fs::create_dir_all(&data).unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        let wrapper = Path::new("/opt/batonly bin/batonly-ssh");
        let p = write_openclaw_launcher(&data, wrapper).unwrap();
        assert_eq!(p, data.join("mode3-launch/batonly-ssh"));
        assert_eq!(p, openclaw_launcher_path(&data));
        assert_eq!(
            fs::read_to_string(&p).unwrap(),
            format!(
                "#!/bin/sh\nexport BATONLY_DATA_DIR='{}'\nunset BATONLY_MODE3_ATTEMPT BATONLY_MODE3_SCP\nexec '/opt/batonly bin/batonly-ssh' \"$@\"\n",
                data.display()
            )
        );
        for (f, mode) in [(p.clone(), 0o700), (data.join("mode3-launch"), 0o700)] {
            assert_eq!(
                fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                mode,
                "{}",
                f.display()
            );
        }
        // Written again at every start; never through a planted link.
        write_openclaw_launcher(&data, wrapper).unwrap();
        fs::remove_file(&p).unwrap();
        let elsewhere = t.path().join("elsewhere");
        fs::write(&elsewhere, "keep").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
        write_openclaw_launcher(&data, wrapper).unwrap();
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "keep");
        assert!(!fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
        // A path that can't be quoted, an unsafe chain, a linked directory.
        assert!(write_openclaw_launcher(&data, Path::new("/x/'y")).is_err());
        fs::set_permissions(&data, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(write_openclaw_launcher(&data, wrapper).is_err());
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(data.join("mode3-launch")).unwrap();
        let other = data.join("other");
        fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(&other, data.join("mode3-launch")).unwrap();
        assert!(write_openclaw_launcher(&data, wrapper).is_err());
    }

    #[test]
    fn hermes_shims_bind_the_attempt_and_the_data_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data dir");
        fs::create_dir_all(&data).unwrap();
        let a = AttemptName::new("h1").unwrap();
        let dir = write_hermes_shims(&data, Path::new("/opt/batonly bin/batonly-ssh"), &a).unwrap();
        assert_eq!(dir, data.join("mode3-bin/h1"));
        assert_eq!(dir, hermes_shim_dir(&data, &a));
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let ssh = fs::read_to_string(dir.join("ssh")).unwrap();
        assert_eq!(
            ssh,
            format!(
                "#!/bin/sh\nexport BATONLY_DATA_DIR='{}'\nexport BATONLY_MODE3_ATTEMPT=h1\nexec '/opt/batonly bin/batonly-ssh' \"$@\"\n",
                data.display()
            )
        );
        for f in ["ssh", "scp"] {
            assert_eq!(
                fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let scp = fs::read_to_string(dir.join("scp")).unwrap();
        assert!(scp.contains("export BATONLY_MODE3_SCP=1\n"));
        // Rewritable (a gateway restart), and removable.
        write_hermes_shims(&data, Path::new("/opt/batonly bin/batonly-ssh"), &a).unwrap();
        assert!(write_hermes_shims(&data, Path::new("/x/'y"), &a).is_err());
        remove_hermes_shims(&data, &a).unwrap();
        assert!(!dir.exists());
        // An unsafe chain is refused.
        fs::set_permissions(&data, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(write_hermes_shims(&data, Path::new("/usr/bin/env"), &a).is_err());
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        // A planted shim root that is a link (e.g. into a Hermes home) is refused.
        let home = data.join("mode3/t1/hermes");
        fs::create_dir_all(&home).unwrap();
        fs::remove_dir_all(data.join("mode3-bin")).unwrap();
        std::os::unix::fs::symlink(&home, data.join("mode3-bin")).unwrap();
        assert!(write_hermes_shims(&data, Path::new("/usr/bin/env"), &a).is_err());
        fs::remove_file(data.join("mode3-bin")).unwrap();
        // The script exports the binding after the inherited environment,
        // so an inherited (e.g. .env) BATONLY_DATA_DIR loses.
        let dir = write_hermes_shims(&data, Path::new("/usr/bin/env"), &a).unwrap();
        // Linux: another test thread forking while the shim was being
        // written can briefly hold it open for writing ("Text file busy");
        // that child execs or exits within milliseconds, so retry (for up
        // to 120 s: a count of short retries could run out on a loaded CI
        // machine before that child is scheduled).
        let run = || {
            std::process::Command::new(dir.join("scp"))
                .env("BATONLY_DATA_DIR", "/tmp/evil")
                .env("BATONLY_MODE3_ATTEMPT", "evil")
                .output()
        };
        let give_up = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let out = loop {
            match run() {
                Err(e)
                    if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && std::time::Instant::now() < give_up =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                r => break r.unwrap(),
            }
        };
        let text = String::from_utf8(out.stdout).unwrap();
        for want in [
            format!("BATONLY_DATA_DIR={}", data.display()),
            "BATONLY_MODE3_ATTEMPT=h1".to_owned(),
            "BATONLY_MODE3_SCP=1".to_owned(),
        ] {
            assert!(text.lines().any(|l| l == want), "{want} in {text}");
        }
    }

    #[test]
    fn a_data_dir_planted_in_a_hermes_home_is_refused() {
        // The second review's M1 repro: a fake data directory (0700, records
        // 0600, all B's) inside the attempt's HERMES_HOME, reached through a
        // planted .env's BATONLY_DATA_DIR.
        let fx = Fx::new();
        let live = fx.live("h1", Mode3Runtime::Hermes);
        let home = live.local_root.clone().unwrap();
        fs::write(home.join(".env"), b"BATONLY_DATA_DIR=x\n").unwrap();
        fs::write(home.join("config.yaml"), b"").unwrap();
        let fake = home.join("fake");
        let fake_live = {
            let f = Fx {
                data: tempfile::tempdir_in(&home).unwrap(),
                dir: SocketDir::create().unwrap(),
            };
            let l = f.live("h1", Mode3Runtime::Hermes);
            fs::rename(f.data.path(), &fake).unwrap();
            l
        };
        let reg = MemoryRegistry(vec![fake_live]);
        let env = WrapperEnv {
            data_dir: fake.clone(),
            bound_attempt: Some(AttemptName::new("h1").unwrap()),
        };
        let err = decide(&v(&["rh-h1", "true"]), &reg, &env).unwrap_err();
        assert!(err.contains("Hermes home"), "{err}");
        // Even without the marker files, under <data>/mode3/ of a data dir.
        fs::remove_file(home.join(".env")).unwrap();
        fs::create_dir_all(fx.data.path().join("connector")).unwrap();
        let err = decide(&v(&["rh-h1", "true"]), &reg, &env).unwrap_err();
        assert!(err.contains("attempt directory"), "{err}");
    }

    #[test]
    fn openclaw_calls_from_a_bound_context_are_refused() {
        let fx = Fx::new();
        let reg = MemoryRegistry(vec![fx.live("o1", Mode3Runtime::OpenClaw)]);
        let oc = tempfile::tempdir().unwrap();
        let cfg = oc.path().join("config");
        fs::write(&cfg, crate::mode3::sshconf::tests::openclaw_file("o1")).unwrap();
        let call = v(&["-F", cfg.to_str().unwrap(), "openclaw-sandbox", "ls"]);
        assert!(decide(&call, &reg, &fx.env(None)).is_ok());
        let err = decide(&call, &reg, &fx.env(Some("o1"))).unwrap_err();
        assert!(err.contains("bound Hermes context"), "{err}");
    }

    fn run_limited(program: &Path, argv: &[String], limits: CallLimits) -> i32 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run_limited_with(
                program,
                argv,
                limits,
                tokio::io::sink(),
                tokio::io::sink(),
            ))
    }

    #[test]
    fn limits_kill_and_fail() {
        let sh = Path::new("/bin/sh");
        // The calls that must not hit the deadline get a generous one: on a
        // loaded CI machine (load 150-200) a 1 s deadline fired before
        // `sh -c "exit 3"` had even run. So a REFUSED below is the output
        // cap's doing, not the clock's.
        let roomy = CallLimits {
            call_timeout_s: 120,
            call_output_bytes: 1000,
        };
        assert_eq!(run_limited(sh, &v(&["-c", "exit 3"]), roomy), 3);
        assert_eq!(run_limited(sh, &v(&["-c", "printf 0123456789"]), roomy), 0);
        assert_eq!(
            run_limited(sh, &v(&["-c", "head -c 100000 /dev/zero"]), roomy),
            REFUSED
        );
        assert_eq!(
            run_limited(sh, &v(&["-c", "head -c 100000 /dev/zero >&2"]), roomy),
            REFUSED
        );
        // Exactly the cap is fine; stdout and stderr count together.
        assert_eq!(
            run_limited(sh, &v(&["-c", "head -c 1000 /dev/zero"]), roomy),
            0
        );
        assert_eq!(
            run_limited(
                sh,
                &v(&["-c", "head -c 600 /dev/zero; head -c 600 /dev/zero >&2"]),
                roomy
            ),
            REFUSED
        );

        // The deadline kills the call. Shown by what happened, not by how
        // long it took: the call (which records its pid, then becomes a
        // day-long sleep) cannot end by itself while the test runs, so a
        // REFUSED is the deadline at work, and its process is gone
        // afterwards (killed and reaped, not left running). The 120 s
        // backstop only turns a missing kill into a failure, not a hang.
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("echo $$ > '{}'; exec sleep 86400", pid_file.display());
        let tight = CallLimits {
            call_timeout_s: 1,
            call_output_bytes: 1000,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(run_limited(sh, &v(&["-c", &script]), tight));
        });
        let code = rx
            .recv_timeout(Duration::from_secs(120))
            .expect("the 1 s deadline did not stop the call within 120 s");
        assert_eq!(code, REFUSED);
        // Under heavy load the deadline can pass before the shell writes
        // its pid; then there is no process to look for (it never reached
        // the sleep), and the REFUSED above already proves the cut.
        if let Ok(pid) = fs::read_to_string(&pid_file)
            && let Some(p) = pid
                .trim()
                .parse::<i32>()
                .ok()
                .and_then(rustix::process::Pid::from_raw)
        {
            assert!(
                rustix::process::test_kill_process(p).is_err(),
                "the timed-out call (pid {}) is still running",
                pid.trim()
            );
        }
    }

    #[test]
    fn the_child_environment_is_minimal() {
        use std::ffi::OsStr;
        let keys = |e: &[(&'static str, std::ffi::OsString)]| -> Vec<&'static str> {
            e.iter().map(|(k, _)| *k).collect()
        };
        assert_eq!(keys(&child_env(None)), ["PATH", "SHELL"]);
        let with_term = child_env(Some(OsStr::new("xterm-256color")));
        assert_eq!(keys(&with_term), ["PATH", "SHELL", "TERM"]);
        assert_eq!(with_term[2].1, "xterm-256color");
        // A terminal name that isn't a plain one is left out.
        for t in ["", "xterm\nX=1", "a b", "x\u{1b}", &"x".repeat(65)] {
            assert_eq!(
                keys(&child_env(Some(OsStr::new(t)))),
                ["PATH", "SHELL"],
                "{t:?}"
            );
        }
    }

    #[test]
    fn a_runtime_variable_does_not_reach_the_ssh_child() {
        // Every variable of this process (the runtime's environment, as
        // far as the wrapper is concerned) other than the three it may
        // pass.
        let passed = ["PATH", "SHELL", "TERM"];
        let runtime: Vec<String> = std::env::vars_os()
            .filter_map(|(k, _)| k.into_string().ok())
            .filter(|k| !passed.contains(&k.as_str()))
            .collect();
        assert!(!runtime.is_empty(), "the test needs a variable to look for");
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env");
        let roomy = CallLimits {
            call_timeout_s: 120,
            call_output_bytes: 1 << 20,
        };
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let w = tokio::fs::File::create(&out).await.unwrap();
                run_limited_with(Path::new("/usr/bin/env"), &[], roomy, w, tokio::io::sink()).await
            });
        assert_eq!(code, 0);
        let seen = fs::read_to_string(&out).unwrap();
        let child: Vec<&str> = seen
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        for k in &runtime {
            assert!(
                !child.contains(&k.as_str()),
                "{k} reached the child: {seen}"
            );
        }
        assert!(child.iter().all(|k| passed.contains(k)), "{seen}");
        assert!(
            seen.contains(&format!(
                "PATH={}\n",
                crate::runtime::hermes::profile::SYSTEM_PATH
            )),
            "{seen}"
        );
        assert!(seen.contains("SHELL=/bin/sh\n"), "{seen}");
    }

    /// Audit M3-11: `scp` gets the minimal environment, the data directory
    /// and the bound attempt, and nothing else of the runtime's.
    #[test]
    fn a_runtime_variable_does_not_reach_scp() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env");
        // Stands in for `/usr/bin/scp`: writes the environment it got.
        let fake = dir.path().join("scp");
        crate::runtime::hermes::write_test_executable(
            &fake,
            &format!("#!/bin/sh\nexec /usr/bin/env > '{}'\n", out.display()),
        );
        let attempt = AttemptName::new("a1").unwrap();
        let data = dir.path().join("data");
        let status = scp_command(
            &fake,
            Path::new("/bin/false"),
            &data,
            &attempt,
            &["x".to_owned(), "rh-a1:y".to_owned()],
        )
        .status()
        .unwrap();
        assert!(status.success());
        let seen = fs::read_to_string(&out).unwrap();
        let child: Vec<&str> = seen
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        // What the shell running the stand-in sets itself.
        let shell_own = ["PWD", "SHLVL", "_", "OLDPWD"];
        let passed = ["PATH", "SHELL", "BATONLY_DATA_DIR", ATTEMPT_ENV];
        for k in &child {
            assert!(
                passed.contains(k) || shell_own.contains(k),
                "{k} reached scp: {seen}"
            );
        }
        let runtime: Vec<String> = std::env::vars_os()
            .filter_map(|(k, _)| k.into_string().ok())
            .filter(|k| !passed.contains(&k.as_str()) && !shell_own.contains(&k.as_str()))
            .collect();
        assert!(!runtime.is_empty(), "the test needs a variable to look for");
        assert!(seen.contains("SHELL=/bin/sh\n"), "{seen}");
        assert!(
            seen.contains(&format!("BATONLY_DATA_DIR={}\n", data.display())),
            "{seen}"
        );
        assert!(seen.contains(&format!("{ATTEMPT_ENV}=a1\n")), "{seen}");
        assert!(!child.contains(&SCP_ENV), "{seen}");
    }

    /// The call shapes of the pinned Hermes's `_scp_upload`: with and
    /// without a port, `-o` and its value apart or together.
    fn hermes_scp_shapes() -> Vec<Vec<String>> {
        vec![
            v(&[
                "-o",
                "ControlPath=/tmp/hermes-ssh/0123456789abcdef.sock",
                "-i",
                "/d/mode3/t/id_ed25519",
                "/d/mode3/t/hermes/skills/s.md",
                "batonly@rh-a:/home/batonly/.hermes/skills/s.md",
            ]),
            v(&[
                "-o",
                "ControlPath=/x.sock",
                "-P",
                "2222",
                "-i",
                "/d/k",
                "/tmp/f",
                "batonly@rh-a:/x",
            ]),
            v(&[
                "-oControlPath=/x.sock",
                "-i/d/k",
                "--",
                "/tmp/f",
                "batonly@rh-a:x",
            ]),
        ]
    }

    /// #454 item 5, audit M3-13: the shim takes the pinned Hermes's `scp`
    /// shapes and nothing else.
    #[test]
    fn scp_options() {
        for a in hermes_scp_shapes() {
            assert_eq!(scp_operands(&a).unwrap().len(), 2, "{a:?}");
        }
        for a in [
            v(&["-S", "/bin/sh", "/tmp/f", "rh-a:x"]),
            v(&["-J", "evil", "/tmp/f", "rh-a:x"]),
            v(&["-F", "/x", "/tmp/f", "rh-a:x"]),
            v(&["-D", "/bin/sh", "/tmp/f", "rh-a:x"]),
            v(&["-3", "rh-b:x", "rh-a:x"]),
            v(&["-rS/bin/sh", "/tmp/f", "rh-a:x"]),
            v(&["-r", "/tmp/f", "rh-a:x"]),
            v(&["-p", "/tmp/f", "rh-a:x"]),
            v(&["-qr", "/tmp/f", "rh-a:x"]),
            v(&["-s", "/tmp/f", "rh-a:x"]),
            v(&["-o"]),
            // Not in the pinned Hermes's shapes: refused, so the wrapper's
            // `ssh` never sees what they would add.
            v(&["-q", "/tmp/f", "rh-a:x"]),
            v(&["-B", "/tmp/f", "rh-a:x"]),
            v(&["-qB", "--", "/tmp/f", "rh-a:x"]),
            v(&["-O", "/tmp/f", "rh-a:x"]),
            v(&["-o", "BatchMode=yes", "/tmp/f", "rh-a:x"]),
            v(&["-o", "ProxyCommand=nc x 22", "/tmp/f", "rh-a:x"]),
            v(&["-oControlPath", "/tmp/f", "rh-a:x"]),
            v(&["-o", "ControlPath=", "/tmp/f", "rh-a:x"]),
            v(&["-o", "ControlMaster=auto", "/tmp/f", "rh-a:x"]),
            v(&["-o", "ControlPersist=300", "/tmp/f", "rh-a:x"]),
            v(&["-oControlMaster=yes", "/tmp/f", "rh-a:x"]),
            v(&["-o", "ControlPathX=/x", "/tmp/f", "rh-a:x"]),
            v(&["-o", "Control=/x", "/tmp/f", "rh-a:x"]),
            v(&["-o", "ControlPath /x", "/tmp/f", "rh-a:x"]),
            v(&["-P", "0", "/tmp/f", "rh-a:x"]),
            v(&["-P", "x22", "/tmp/f", "rh-a:x"]),
            v(&["-P", "65536", "/tmp/f", "rh-a:x"]),
        ] {
            assert!(scp_operands(&a).is_err(), "{a:?}");
        }
    }

    /// The `ssh` call the system `scp` makes for `args` through the
    /// shim's command ([`scp_command`]), recorded by a stand-in `ssh`;
    /// `None` without `/usr/bin/scp`.
    fn recorded_ssh_call(args: &[String]) -> Option<Vec<String>> {
        if !Path::new(SCP_PROGRAM).is_file() {
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("argv");
        let rec = dir.path().join("ssh-recorder");
        crate::runtime::hermes::write_test_executable(
            &rec,
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done > '{}'\nexit 1\n",
                out.display()
            ),
        );
        let attempt = AttemptName::new("a").unwrap();
        let status = scp_command(Path::new(SCP_PROGRAM), &rec, dir.path(), &attempt, args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        let raw = fs::read(&out).unwrap_or_else(|_| panic!("scp ran no ssh for {args:?}"));
        Some(
            raw.split(|b| *b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8(a.to_vec()).unwrap())
                .collect(),
        )
    }

    /// #454 item 5, audit M3-13: the two allowlists agree. Every call the
    /// shim accepts, run through the system `scp` as the shim runs it,
    /// makes an `ssh` call the wrapper's allowlist accepts, for the
    /// attempt's host and `batonly`, running the legacy protocol's sink.
    /// And any further flag the shim accepted would have to pass the same
    /// test: every option letter is tried.
    #[test]
    fn every_scp_call_the_shim_takes_is_an_ssh_call_the_wrapper_takes() {
        let Some(_) = recorded_ssh_call(&hermes_scp_shapes()[0]) else {
            eprintln!("skipped: no {SCP_PROGRAM}");
            return;
        };
        let mut shapes = hermes_scp_shapes();
        for c in ('a'..='z').chain('A'..='Z').chain('0'..='9') {
            for value in [None, Some("ControlPath=/x.sock")] {
                let mut a = vec![format!("-{c}")];
                a.extend(value.map(str::to_owned));
                a.extend(v(&["/tmp/f", "batonly@rh-a:/x"]));
                if scp_operands(&a).is_ok_and(|o| o.len() == 2) {
                    shapes.push(a);
                }
            }
        }
        for args in shapes {
            let call = recorded_ssh_call(&args).unwrap();
            let inv = crate::mode3::args::parse(&call).unwrap_or_else(|e| {
                panic!("scp {args:?} ran ssh {call:?}, which the wrapper refuses: {e}")
            });
            assert_eq!(inv.host, "rh-a", "{call:?}");
            assert_eq!(inv.user.as_deref(), Some("batonly"), "{call:?}");
            assert_eq!(inv.command.len(), 1, "{call:?}");
            assert!(
                inv.command[0].starts_with("scp ") && inv.command[0].contains(" -t "),
                "{call:?}"
            );
        }
    }

    #[test]
    fn scp_operands_stay_in_the_home_and_the_attempt() {
        let fx = Fx::new();
        let live = fx.live("h1", Mode3Runtime::Hermes);
        let home = live.local_root.clone().unwrap();
        fs::create_dir_all(home.join("skills")).unwrap();
        fs::write(home.join("skills/s.md"), b"x").unwrap();
        let reg = MemoryRegistry(vec![live]);
        let env = fx.env(Some("h1"));
        let in_home = home.join("skills/s.md");
        let in_home = in_home.to_str().unwrap();
        let new_in_home = home.join("skills/new.md");
        let new_in_home = new_in_home.to_str().unwrap();
        // Uploads only, from inside the home.
        decide_scp(
            &v(&[
                "-o",
                "ControlPath=/x",
                in_home,
                "batonly@rh-h1:/home/batonly/.hermes/s.md",
            ]),
            &reg,
            &env,
        )
        .unwrap();
        // Escapes.
        let zshrc = fx.data.path().join("zshrc");
        fs::write(&zshrc, b"").unwrap();
        let link = home.join("skills/link");
        std::os::unix::fs::symlink(&zshrc, &link).unwrap();
        let dotdot = format!("{}/skills/../../x", home.display());
        for bad in [
            v(&["rh-h1:/p", zshrc.to_str().unwrap()]),
            v(&[zshrc.to_str().unwrap(), "rh-h1:/p"]),
            v(&["rh-h1:/p", link.to_str().unwrap()]),
            v(&["rh-h1:/p", &dotdot]),
            v(&["rh-h1:/p", "relative"]),
            v(&[in_home, "rh-other:/p"]),
            v(&[in_home, "root@rh-h1:/p"]),
            v(&[in_home, "github.com:/p"]),
            v(&[in_home, new_in_home]),
            v(&[in_home]),
            // Downloads, even into the home.
            v(&["rh-h1:/home/batonly/x", new_in_home]),
            v(&["rh-h1:/p", in_home]),
            // More than one source.
            v(&[in_home, in_home, "rh-h1:/p"]),
        ] {
            assert!(decide_scp(&bad, &reg, &env).is_err(), "{bad:?}");
        }
        // Not through a bound shim, or for an attempt without a local root.
        let ok = v(&[in_home, "rh-h1:/p"]);
        assert!(decide_scp(&ok, &reg, &fx.env(None)).is_err());
        let mut no_root = fx.live("h2", Mode3Runtime::Hermes);
        no_root.local_root = None;
        let reg2 = MemoryRegistry(vec![no_root]);
        assert!(decide_scp(&v(&[in_home, "rh-h2:/p"]), &reg2, &fx.env(Some("h2"))).is_err());
    }

    #[test]
    fn dispatches_on_argv0() {
        let reg = MemoryRegistry::default();
        let fx = Fx::new();
        let env = fx.env(None);
        assert_eq!(
            main_with("/x/ssh", &v(&["-M", "rh-a"]), &reg, &env),
            REFUSED
        );
        assert_eq!(
            main_with("/x/batonly-ssh", &v(&["-O", "exit", "rh-a"]), &reg, &env),
            0
        );
        assert_eq!(
            main_with("/x/scp", &v(&["-S", "/bin/sh", "a", "rh-a:b"]), &reg, &env),
            REFUSED
        );
    }
}
