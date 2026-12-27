//! No runtime process outlives its contract run (#258).
//!
//! The gateways run in process groups of their own, so nothing reaches them
//! when the test binary dies. Three paths stop them:
//!
//! - **Drop** of [`super::Sandbox`] ([`reap_dir`]), after the suites' own
//!   `Drop` guards: a panic or a normal end.
//! - **`SIGTERM` or `SIGINT`** ([`install_signal_handler`]): the same for
//!   every live sandbox, then the binary exits (a second signal exits at
//!   once). `SIGHUP` is left alone (it may be ignored on purpose, `nohup`).
//! - **The next run's start** ([`sweep_orphans`]): what a `SIGKILL`ed or
//!   aborted run left.
//!
//! These run on shared machines (the owner's own OpenClaw and Hermes, CI
//! runners, other sessions' tests), so matching is narrow and a doubtful
//! process is left alone. Only this user's processes are considered, never
//! this process, never a shell (`sh`, `bash`, `zsh`, ... with a terminal)
//! or `tmux`/`screen`.
//!
//! - [`reap_dir`] takes a process whose working directory or an argument
//!   is inside the sandbox, unless it has a controlling terminal and is not
//!   a descendant of this process (a person's `less` or `vim` there). A
//!   taken process that leads its own group (not this process's) gets the
//!   signal to its group, as the gateways are started.
//! - [`sweep_orphans`] takes a process whose parent is pid 1 (or whose
//!   parent is such a process, and so on) and that itself matches: its working directory or an argument is inside a
//!   `$TMPDIR/batonly-contract-*` sandbox whose owner is gone (the pid in
//!   [`OWNER_FILE`] does not exist; with no readable owner file, a sandbox
//!   last changed more than [`UNOWNED_AFTER`] ago), or its command is
//!   exactly `/bin/sh $TMPDIR/.tmp<x>/hermes-stub gateway run`. With
//!   `BATONLY_CONTRACT_WORKDIR` set, also a sandbox in that directory (any
//!   entry), but only one with a readable owner file whose pid is gone.
//!   Only that pid is signalled, never its group. (In the Linux runner
//!   containers PID 1 is `docker run --init`'s init, so orphans there have
//!   parent 1 too; a host subreaper would hide them.)
//!
//! Each signal (`SIGTERM`, and `SIGKILL` after the grace) goes only to a pid
//! that still has the start time it was listed with; a group only while its
//! leader does.
#![cfg(unix)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant, SystemTime};

/// In each sandbox: the pid of the test process that made it.
pub const OWNER_FILE: &str = ".batonly-owner";

/// The prefix of a sandbox's directory name under the temp directory.
pub const SANDBOX_PREFIX: &str = "batonly-contract-";

/// A sandbox without a readable owner file (made by an older harness) is
/// taken as abandoned only once it has not changed for this long.
pub const UNOWNED_AFTER: Duration = Duration::from_hours(6);

/// A process of this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    /// `ps`'s `lstart`, in the C locale: with the pid, which process this
    /// is.
    pub start: String,
    pub args: String,
    pub cwd: Option<PathBuf>,
    /// Whether it has a controlling terminal.
    pub tty: bool,
}

impl Proc {
    /// A person's shell or terminal multiplexer: never matched.
    pub fn interactive(&self) -> bool {
        let first = self.args.split_whitespace().next().unwrap_or_default();
        let name = first.rsplit('/').next().unwrap_or_default();
        let name = name.trim_start_matches('-');
        let shell = [
            "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "login",
        ]
        .contains(&name);
        (shell && self.tty) || ["tmux", "screen"].iter().any(|m| name.starts_with(m))
    }
}

fn uid() -> String {
    let out = Command::new("/usr/bin/id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// This user's running processes (zombies left out), this process
/// excluded, with their working directories.
pub fn own_processes() -> Vec<Proc> {
    list(true)
}

fn ps(args: &[&str]) -> String {
    Command::new("/bin/ps")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn list(with_cwd: bool) -> Vec<Proc> {
    let me = std::process::id();
    let uid = uid();
    let out = ps(&[
        "-axww",
        "-o",
        "pid=,ppid=,pgid=,uid=,stat=,tty=,lstart=,args=",
    ]);
    let mut procs: Vec<Proc> = out
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let id: u32 = f.next()?.parse().ok()?;
            let parent = f.next()?.parse().ok()?;
            let group = f.next()?.parse().ok()?;
            let owner = f.next()?;
            let state = f.next()?;
            let tty = !matches!(f.next()?, "?" | "??" | "-");
            // `lstart` is five words: `Mon Nov 16 16:34:47 2026`.
            let started = f.by_ref().take(5).collect::<Vec<_>>().join(" ");
            let args = f.collect::<Vec<_>>().join(" ");
            (id != me && owner == uid && !state.starts_with('Z')).then_some(Proc {
                pid: id,
                ppid: parent,
                pgid: group,
                start: started,
                args,
                cwd: None,
                tty,
            })
        })
        .collect();
    if !with_cwd {
        return procs;
    }
    let cwds = cwds(&procs.iter().map(|p| p.pid).collect::<Vec<_>>());
    for p in &mut procs {
        p.cwd = cwds.get(&p.pid).cloned();
    }
    procs
}

/// The start time and process group of `pid` now, if it exists.
fn now_of(pid: u32) -> Option<(String, u32)> {
    let text = ps(&["-o", "lstart=,pgid=", "-p", &pid.to_string()]);
    let mut words: Vec<&str> = text.split_whitespace().collect();
    let group = words.pop()?.parse().ok()?;
    Some((words.join(" "), group))
}

/// The working directories of `pids` that can be read.
fn cwds(pids: &[u32]) -> HashMap<u32, PathBuf> {
    let mut out = HashMap::new();
    if Path::new("/proc/self/cwd").exists() {
        for &pid in pids {
            if let Ok(p) = std::fs::read_link(format!("/proc/{pid}/cwd")) {
                out.insert(pid, p);
            }
        }
        return out;
    }
    if pids.is_empty() {
        return out;
    }
    // macOS: one `lsof` for all of them (`-a`: cwd entries of these pids).
    let list = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let Ok(o) = Command::new("/usr/sbin/lsof")
        .args(["-a", "-d", "cwd", "-p", &list, "-Fpn"])
        .env("LC_ALL", "C")
        .stderr(Stdio::null())
        .output()
    else {
        return out;
    };
    let mut pid = None;
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().ok();
        } else if let (Some(n), Some(p)) = (line.strip_prefix('n'), pid) {
            out.insert(p, PathBuf::from(n));
        }
    }
    out
}

/// The forms `dir` may be seen in: as given and canonical (`/var` and
/// `/private/var` on macOS), each with a trailing `/`.
fn forms(dir: &Path) -> Vec<String> {
    let mut v = vec![dir.to_path_buf()];
    if let Ok(c) = std::fs::canonicalize(dir)
        && !v.contains(&c)
    {
        v.push(c);
    }
    v.into_iter()
        .map(|p| format!("{}/", p.to_string_lossy().trim_end_matches('/')))
        .collect()
}

/// Whether `p` works in, or names a path in, a directory with one of the
/// `forms` (each ending in `/`).
fn inside(p: &Proc, forms: &[String]) -> bool {
    let cwd = p
        .cwd
        .as_ref()
        .map(|c| format!("{}/", c.to_string_lossy().trim_end_matches('/')));
    forms.iter().any(|f| {
        cwd.as_deref().is_some_and(|c| c.starts_with(f.as_str()))
            || p.args
                .split_whitespace()
                .any(|a| a.starts_with(f.as_str()) || format!("{a}/") == *f)
    })
}

/// How [`terminate`] signals a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Its process group when it leads one (not this process's), else the
    /// pid.
    GroupIfLeader,
    /// The pid only.
    Pid,
}

/// Signal `p` with `sig` if it is still the process listed (same pid and
/// start time; for a group, its leader unchanged). Returns whether it was
/// signalled.
fn send(p: &Proc, sig: &str, scope: Scope, own_pgid: Option<u32>) -> bool {
    let Some((start, pgid)) = now_of(p.pid) else {
        return false;
    };
    if start != p.start {
        return false;
    }
    let group = scope == Scope::GroupIfLeader && pgid == p.pid;
    // Never 0, 1, a number `kill` reads as negative, this process or its
    // own group (as a group or its leader); nothing at all while its own
    // group is unknown.
    let Some(target) = batonly_connector::runtime::hermes::supervisor::kill_target_for(
        p.pid,
        group,
        own_pgid,
        std::process::id(),
    ) else {
        return false;
    };
    Command::new("/bin/kill")
        .args([sig, "--", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `SIGTERM` each process (see [`Scope`]), then `SIGKILL` each that still
/// runs after `grace`; each signal only to a process that is still the one
/// listed.
pub fn terminate(procs: &[Proc], grace: Duration, scope: Scope) {
    if procs.is_empty() {
        return;
    }
    let own_pgid = own_pgid();
    for p in procs {
        if send(p, "-TERM", scope, own_pgid) {
            eprintln!(
                "[contract] stopping pid {} (group {}): {}",
                p.pid, p.pgid, p.args
            );
        }
    }
    let still = |p: &Proc| now_of(p.pid).is_some_and(|(s, _)| s == p.start);
    let t0 = Instant::now();
    while t0.elapsed() < grace && procs.iter().any(still) {
        std::thread::sleep(Duration::from_millis(100));
    }
    for p in procs {
        // A gateway's group may outlive its leader's `SIGTERM` handler by a
        // moment; the leader unchanged is what makes the group still ours.
        if still(p) {
            send(p, "-KILL", scope, own_pgid);
        }
    }
}

fn own_pgid() -> Option<u32> {
    now_of(std::process::id()).map(|(_, g)| g)
}

/// Whether `p` descends from this process.
fn descendant(p: &Proc, all: &[Proc]) -> bool {
    let me = std::process::id();
    let parent: HashMap<u32, u32> = all.iter().map(|q| (q.pid, q.ppid)).collect();
    let mut at = p.ppid;
    for _ in 0..64 {
        if at == me {
            return true;
        }
        match parent.get(&at) {
            Some(&next) if next != at && at > 1 => at = next,
            _ => return false,
        }
    }
    false
}

/// What [`reap_dir`] takes in `root` (see the module docs).
pub fn in_dir(root: &Path) -> Vec<Proc> {
    let forms = forms(root);
    let all = own_processes();
    all.iter()
        .filter(|p| !p.interactive() && inside(p, &forms))
        .filter(|p| !p.tty || descendant(p, &all))
        .cloned()
        .collect()
}

/// Stop what still works in (or names a path in) the sandbox `root`.
pub fn reap_dir(root: &Path) {
    terminate(&in_dir(root), Duration::from_secs(10), Scope::GroupIfLeader);
}

/// Whether `pid` exists.
fn pid_alive(pid: u32) -> bool {
    // A pid the guard won't probe (0, 1, this process or its group's
    // leader) counts as alive: when in doubt, nothing is reaped.
    let Some(target) = batonly_connector::runtime::hermes::supervisor::kill_target(pid, false)
    else {
        return true;
    };
    Command::new("/bin/kill")
        .args(["-0", "--", &target])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Where sandboxes are made, for [`orphans_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// The temporary directory: sandboxes are its `batonly-contract-*`
    /// entries; one without a readable owner file counts once unchanged for
    /// [`UNOWNED_AFTER`]; the `hermes_supervisor` stubs are there too.
    Tmp,
    /// `BATONLY_CONTRACT_WORKDIR`: every entry is a sandbox
    /// (`<name>-<random>`), but only one with a readable owner file counts
    /// (the variable may name any directory).
    Workdir,
}

/// Whether the run that made `sandbox` is gone. With no readable owner
/// file (an older harness's sandbox, or one being made): in [`Base::Tmp`]
/// only once the directory has not changed for [`UNOWNED_AFTER`], in
/// [`Base::Workdir`] never.
fn owner_gone(sandbox: &Path, base: Base) -> bool {
    match std::fs::read_to_string(sandbox.join(OWNER_FILE))
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
    {
        Some(pid) => !pid_alive(pid),
        None if base == Base::Workdir => false,
        None => std::fs::metadata(sandbox)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > UNOWNED_AFTER),
    }
}

/// The orphans earlier runs left with sandboxes (or stubs) in `tmp`: see
/// the module docs. A process under such an orphan (a gateway's own child)
/// is taken too when it matches the same way.
pub fn orphans(tmp: &Path) -> Vec<Proc> {
    orphans_in(tmp, Base::Tmp)
}

/// [`orphans`] for sandboxes made in `dir`, of the kind `base`.
pub fn orphans_in(dir: &Path, base: Base) -> Vec<Proc> {
    let forms = forms(dir);
    let all = own_processes();
    let mut gone: HashMap<PathBuf, bool> = HashMap::new();
    let mut matches = |p: &Proc| {
        !p.interactive()
            && (sandbox_of(p, &forms, base).is_some_and(|s| {
                *gone
                    .entry(s.clone())
                    .or_insert_with(|| owner_gone(&s, base))
            }) || (base == Base::Tmp && is_hermes_stub(&p.args, &forms)))
    };
    let matching: HashMap<u32, &Proc> = all
        .iter()
        .filter(|p| matches(p))
        .map(|p| (p.pid, p))
        .collect();
    // Taken: a matching process whose chain of matching ancestors ends in
    // a matching orphan (parent pid 1).
    let rooted = |p: &Proc| {
        let mut at = p;
        for _ in 0..64 {
            if at.ppid == 1 {
                return true;
            }
            match matching.get(&at.ppid) {
                Some(up) => at = up,
                None => return false,
            }
        }
        false
    };
    matching
        .values()
        .filter(|p| rooted(p))
        .map(|p| (*p).clone())
        .collect()
}

/// The sandbox (`<tmp>/batonly-contract-*`, or any `<workdir>/<name>`) `p`
/// works in or names.
fn sandbox_of(p: &Proc, tmp_forms: &[String], base: Base) -> Option<PathBuf> {
    let cwd = p.cwd.as_ref().map(|c| c.to_string_lossy().into_owned());
    let candidates = cwd
        .into_iter()
        .chain(p.args.split_whitespace().map(str::to_owned));
    for c in candidates {
        for f in tmp_forms {
            if let Some(rest) = c.strip_prefix(f.as_str())
                && let Some(name) = rest.split('/').next()
                && match base {
                    Base::Tmp => {
                        name.len() > SANDBOX_PREFIX.len() && name.starts_with(SANDBOX_PREFIX)
                    }
                    Base::Workdir => !name.is_empty() && !name.starts_with('.'),
                }
            {
                return Some(PathBuf::from(format!("{f}{name}")));
            }
        }
    }
    None
}

/// Exactly `/bin/sh <tmp>/.tmp<x>/hermes-stub gateway run`.
fn is_hermes_stub(args: &str, tmp_forms: &[String]) -> bool {
    let a: Vec<&str> = args.split_whitespace().collect();
    let [sh, path, "gateway", "run"] = a.as_slice() else {
        return false;
    };
    if *sh != "/bin/sh" {
        return false;
    }
    tmp_forms.iter().any(|f| {
        path.strip_prefix(f.as_str())
            .and_then(|r| r.strip_suffix("/hermes-stub"))
            .is_some_and(|d| d.starts_with(".tmp") && !d.contains('/'))
    })
}

/// Whether `args` is exactly `/bin/sh <tmp>/.tmp<x>/hermes-stub gateway run`.
pub fn is_hermes_stub_in(args: &str, tmp: &Path) -> bool {
    is_hermes_stub(args, &forms(tmp))
}

/// [`orphans`] in `tmp`, stopped (each pid alone, never its group).
pub fn sweep(tmp: &Path) {
    sweep_in(tmp, Base::Tmp);
}

/// [`orphans_in`] `dir`, stopped (each pid alone, never its group).
pub fn sweep_in(dir: &Path, base: Base) {
    let left = orphans_in(dir, base);
    if !left.is_empty() {
        eprintln!(
            "[contract] {} process(es) an earlier run left behind",
            left.len()
        );
        terminate(&left, Duration::from_secs(10), Scope::Pid);
    }
}

/// [`sweep`] of the temporary directory, and of `BATONLY_CONTRACT_WORKDIR`
/// when it is set, once per process.
pub fn sweep_orphans() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        sweep(&std::env::temp_dir());
        if let Some(w) = std::env::var_os("BATONLY_CONTRACT_WORKDIR").filter(|w| !w.is_empty())
            && let Ok(w) = std::path::absolute(PathBuf::from(w))
            && w.is_dir()
        {
            sweep_in(&w, Base::Workdir);
        }
    });
}

/// The sandboxes alive in this process, for the signal handler.
static LIVE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub fn register(root: &Path) {
    LIVE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(root.to_path_buf());
}

pub fn unregister(root: &Path) {
    LIVE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|r| r != root);
}

/// On `SIGTERM` or `SIGINT` (a `pkill`, Ctrl-C, a cancelled CI job): stop
/// what runs in the live sandboxes, then exit as the signal would have; a
/// second signal meanwhile exits at once. `SIGHUP` keeps its disposition.
/// A thread with a runtime of its own, so the handler lives as long as the
/// process. Once per process.
pub fn install_signal_handler() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        use tokio::signal::unix::{SignalKind, signal};
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut term = signal(SignalKind::terminate()).unwrap();
                let mut int = signal(SignalKind::interrupt()).unwrap();
                let _ = ready_tx.send(());
                let code = tokio::select! {
                    _ = term.recv() => 143,
                    _ = int.recv() => 130,
                };
                eprintln!("[contract] signalled: stopping the runtimes before exiting");
                let reap = tokio::task::spawn_blocking(|| {
                    let roots = LIVE
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    for r in roots {
                        reap_dir(&r);
                    }
                });
                let code = tokio::select! {
                    _ = reap => code,
                    _ = term.recv() => 143,
                    _ = int.recv() => 130,
                };
                std::process::exit(code);
            });
        });
        let _ = ready_rx.recv_timeout(Duration::from_secs(5));
    });
}
