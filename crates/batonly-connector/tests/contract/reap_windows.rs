//! No runtime process outlives its contract run, on Windows (#258, #438).
//!
//! The Unix harness (`reap.rs`) signals process groups. Windows has neither
//! signals nor groups to signal, so the guarantees are kept differently:
//!
//! - **The test process ending, however it ends**
//!   ([`end_children_with_this_process`]): before the first sandbox is
//!   made, the test process puts itself in a job object with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`batonly-winjob`). Every process
//!   it starts afterwards, and theirs (the `hermes` launcher, its Python,
//!   `taskkill`), is in the job; the job allows no breakaway. The test
//!   process holds the job's only handle, so when it ends (a normal end, a
//!   panic, Ctrl+C, Ctrl+Break, a cancelled CI job's `TerminateProcess`),
//!   Windows ends everything left in the job. The connector starts the
//!   gateway with `CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW` and no job
//!   of its own, so its supervision (the control pipe, `taskkill /T /F` on
//!   the launcher's tree) works as it does outside a job. A harness that
//!   cannot join the job panics: the suite does not run without it.
//! - **Drop** of [`super::Sandbox`] ([`reap_dir`], then [`mark_done`]),
//!   after the suites' own guards: what the test process started (it is in
//!   the job; Windows says so, on the handle the process is ended through)
//!   and that still runs from, works in, or names a path in the sandbox is
//!   ended, so the directory can be removed while the test process goes on.
//!   Nothing outside the job is touched: not a person's shell, editor or
//!   log viewer open in a kept sandbox (each one left is logged). The
//!   sandbox then gets a [`DONE_FILE`].
//! - **Ctrl+C, Ctrl+Break, a cancelled job** ([`install_signal_handler`]):
//!   there is no signal to catch and nothing graceful to do (a gateway can
//!   only be asked to drain on its control pipe, which the supervisor
//!   does). These end the test process, and the job ends the rest, so the
//!   handler is deliberately nothing.
//! - **The next run's start** ([`sweep_orphans`]): what a run that died
//!   left, if it ran without the job (an older harness) or something got
//!   out of it. A sandbox is abandoned when it has no [`DONE_FILE`] and the
//!   pid in its [`OWNER_FILE`] is not a running process (with no readable
//!   owner file: a `%TEMP%\batonly-contract-*` sandbox last changed more
//!   than [`logic::UNOWNED_AFTER`] ago; never one in `BATONLY_CONTRACT_WORKDIR`).
//!   A sandbox whose run reached its end is never abandoned, and nothing
//!   in it is ever ended, so a kept one is its owner's to work in. An
//!   abandoned sandbox's orphans are ended: this user's processes whose
//!   image or working directory is in it (the gateway's image is in the
//!   install prefix; its working directory is the home in the sandbox),
//!   whose parent is gone, and what runs under them. Never the desktop, a
//!   terminal, or a process whose image is not known; never a shell that is
//!   an orphan itself, or what it runs (a shell a taken process runs goes
//!   with it). A kept sandbox in which nothing works any more then gets its
//!   [`DONE_FILE`]: it is swept once, not at every later run (but only when
//!   the listing could read where every process works; under a service
//!   account other services' working directories cannot be read, so it may
//!   never get one and is swept, and logged, at every run: safe, and the
//!   behaviour before the marker). Then the
//!   sweep removes each `%TEMP%` sandbox that has an owner file whose pid
//!   is not running and no [`KEEP_FILE`] ([`logic::removable`]): a dead
//!   run's, and one whose run reached its end but could not remove it then
//!   (a file was still open). Never while a listed process of any kind
//!   still works in it. And the removal starts by renaming the sandbox
//!   with a plain `MoveFileExW` ([`batonly_winjob::rename_plain`]; not
//!   `std::fs::rename`, which may go on to a rename with POSIX semantics),
//!   which Windows refuses while a process works in it or holds a file in
//!   it open: so a process the listing missed still keeps its sandbox
//!   whole. One in `BATONLY_CONTRACT_WORKDIR` stays (it is kept for CI
//!   logs).
//!
//! Any test that makes a [`super::Sandbox`] sweeps the real temporary
//! directory (and `BATONLY_CONTRACT_WORKDIR`) first, once per process. So
//! does an ordinary `cargo test` on Windows: `tests/contract_reap_windows.rs`
//! runs the harness in helper processes without any runtime install. That
//! is what the sweep is for, and it takes only what the rules above allow;
//! on a developer's machine it means a dead run's leftovers in `%TEMP%` go
//! at the next test run.
//!
//! A process is matched by paths, never by its name, and ended
//! (`TerminateProcess`) only through a handle on which it still has the
//! start time it was listed with.
//!
//! Limits, all towards leaving things alone:
//! - An owner pid that Windows gave to another process reads as a live
//!   owner, so that sandbox is left.
//! - Start times are whole seconds, and the listing gives `0` for a process
//!   it cannot open: an orphan whose parent's pid was reused within its own
//!   second, or by such a process, is missed
//!   ([`super::reap_logic::orphans`]).
//! - A process whose working directory, image and arguments are all outside
//!   the sandbox is not matched; the job still ends it with the test
//!   process.
//! - The temporary directory may be given by its short (`8.3`) name; a
//!   sandbox is then looked for under both that and its long form.

use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{Duration, Instant, SystemTime};

use batonly_winjob::Scope;

use super::reap_logic::{self as logic, SandboxFacts, parse_owner};
pub use super::reap_logic::{
    DONE_FILE, KEEP_FILE, OWNER_FILE, REMOVING_SUFFIX, SANDBOX_PREFIX, WinProc,
};

/// Put the test process in its kill-on-close job (see the module docs), once
/// per process. Call it before anything is started.
///
/// # Panics
///
/// When Windows refuses the job: nothing would end a gateway the test
/// process leaves behind.
pub fn end_children_with_this_process() {
    static SAID: Once = Once::new();
    if let Err(e) = batonly_winjob::end_children_with_this_process() {
        panic!(
            "[contract] the test process could not join a kill-on-close job object ({e}); \
             without it a killed run leaves its gateway running, so the suite does not start"
        );
    }
    SAID.call_once(|| {
        eprintln!(
            "[contract] pid {} is in a kill-on-close job: what it starts ends with it",
            std::process::id()
        );
    });
}

/// Every process, as `sysinfo` lists them (a safe process API), with image,
/// working directory, command line and whether it is this user's. `None`
/// when this process's own user cannot be read: nothing is then matched,
/// ended or removed.
pub fn processes() -> Option<Vec<WinProc>> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_user(UpdateKind::Always)
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );
    let Some(me) = sysinfo::get_current_pid()
        .ok()
        .and_then(|pid| sys.process(pid))
        .and_then(|p| p.user_id().cloned())
    else {
        eprintln!("[contract] could not read this process's user: no process is matched");
        return None;
    };
    // `sysinfo` gives an empty path when Windows refuses the name.
    let text = |p: &Path| Some(p.to_string_lossy().into_owned()).filter(|t| !t.is_empty());
    Some(
        sys.processes()
            .values()
            .map(|p| WinProc {
                pid: p.pid().as_u32(),
                parent: p.parent().map(sysinfo::Pid::as_u32),
                start: p.start_time(),
                exe: p.exe().and_then(text),
                cwd: p.cwd().and_then(text).map(long_where_short),
                args: p
                    .cmd()
                    .iter()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect(),
                same_user: p.user_id() == Some(&me),
            })
            .collect(),
    )
}

/// A working directory with a short `8.3` segment, in its long form where
/// it can be read, so that it is seen under [`forms`] of its sandbox. A
/// path given partly short and partly long (a short temporary directory,
/// `C:\Users\RUNNER~1\...`, with a long name below it) matches neither
/// form as given. As given when it has no `~` or cannot be read.
fn long_where_short(cwd: String) -> String {
    if !cwd.contains('~') {
        return cwd;
    }
    std::fs::canonicalize(&cwd).map_or(cwd, |c| super::plain(c).to_string_lossy().into_owned())
}

/// The forms `dir` may be seen in: as given and canonical (a short `8.3`
/// name and its long form), without the `\\?\` prefix.
pub fn forms(dir: &Path) -> Vec<String> {
    let mut v = vec![dir.to_string_lossy().into_owned()];
    if let Ok(c) = std::fs::canonicalize(dir) {
        let c = super::plain(c).to_string_lossy().into_owned();
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

/// End each process that still is the one listed (same pid and start time)
/// and is within `scope`, then wait up to `wait` for those to be gone.
pub fn terminate(procs: &[WinProc], scope: Scope, wait: Duration) {
    let mut ended = Vec::new();
    for p in procs {
        let what = p.exe.as_deref().unwrap_or("?");
        match batonly_winjob::terminate(p.pid, p.start, scope) {
            Ok(true) => {
                eprintln!("[contract] ended pid {} ({what})", p.pid);
                ended.push(p.pid);
            }
            // The pid is another process's now, or it is outside `scope`.
            Ok(false) => {}
            Err(e) => {
                if batonly_winjob::is_running(p.pid) {
                    eprintln!("[contract] could not end pid {} ({what}): {e}", p.pid);
                }
            }
        }
    }
    let t0 = Instant::now();
    while t0.elapsed() < wait && ended.iter().any(|pid| batonly_winjob::is_running(*pid)) {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The processes that run from, work in, or name a path in `root`: those
/// in the test process's job, and the others.
fn in_and_out_of_job(root: &Path) -> (Vec<WinProc>, Vec<WinProc>) {
    let Some(all) = processes() else {
        return (Vec::new(), Vec::new());
    };
    logic::in_dir(&all, &forms(root), std::process::id())
        .into_iter()
        .partition(|p| batonly_winjob::pid_in_job(p.pid, p.start).unwrap_or(false))
}

/// What [`reap_dir`] takes in `root`: the processes in the test process's
/// job that run from, work in, or name a path in it.
pub fn in_dir(root: &Path) -> Vec<WinProc> {
    in_and_out_of_job(root).0
}

/// End what the test process started and that still runs from, works in,
/// or names a path in the sandbox `root`. The job is checked again on the
/// handle each process is ended through. What matches by path but is not
/// in the job is left, and logged: this run did not start it.
pub fn reap_dir(root: &Path) {
    let (ours, others) = in_and_out_of_job(root);
    for p in &others {
        eprintln!(
            "[contract] left pid {} ({}): it works in the sandbox {} but this run did not start it",
            p.pid,
            p.exe.as_deref().unwrap_or("?"),
            root.display()
        );
    }
    terminate(&ours, Scope::ThisJob, Duration::from_secs(10));
}

/// Mark the sandbox `root` as done ([`DONE_FILE`]): its run reached its
/// end, or it died and a sweep has since found nothing left working there.
/// No later sweep ends anything in it.
pub fn mark_done(root: &Path) {
    if let Err(e) = std::fs::write(root.join(DONE_FILE), "") {
        eprintln!(
            "[contract] could not mark the sandbox {} as done: {e}",
            root.display()
        );
    }
}

/// Where sandboxes are made, for [`orphans_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// The temporary directory: sandboxes are its `batonly-contract-*`
    /// entries; one without a readable owner file counts once unchanged for
    /// [`logic::UNOWNED_AFTER`].
    Tmp,
    /// `BATONLY_CONTRACT_WORKDIR`: every entry is a sandbox
    /// (`<name>-<random>`), but only one with a readable owner file counts
    /// (the variable may name any directory).
    Workdir,
}

/// The pid in `sandbox`'s owner file.
fn owner(sandbox: &Path) -> Option<u32> {
    std::fs::read_to_string(sandbox.join(OWNER_FILE))
        .ok()
        .as_deref()
        .and_then(parse_owner)
}

/// What [`logic::abandoned`] and [`logic::removable`] judge `sandbox` by.
/// A marker that cannot be checked counts as there.
fn facts(sandbox: &Path) -> SandboxFacts {
    let owner = owner(sandbox);
    SandboxFacts {
        owner,
        owner_running: owner.is_some_and(batonly_winjob::is_running),
        done: sandbox.join(DONE_FILE).try_exists().unwrap_or(true),
        kept: sandbox.join(KEEP_FILE).try_exists().unwrap_or(true),
        unchanged_for: std::fs::metadata(sandbox)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok()),
    }
}

/// The real directories (never a link or a junction) in `dir` whose name
/// passes `named`.
fn real_dirs(dir: &Path, named: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| named(&e.file_name().to_string_lossy()))
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()))
        .map(|e| e.path())
        .collect()
}

/// The sandboxes in `dir`: real directories with a sandbox's name (in the
/// temporary directory `batonly-contract-*`, in a work directory any entry
/// that is not hidden).
fn sandboxes(dir: &Path, base: Base) -> Vec<PathBuf> {
    real_dirs(dir, |name| match base {
        Base::Tmp => {
            name.len() > SANDBOX_PREFIX.len()
                && name.starts_with(SANDBOX_PREFIX)
                && !name.ends_with(REMOVING_SUFFIX)
        }
        Base::Workdir => !name.starts_with('.'),
    })
}

/// The sandboxes in `dir` whose run died ([`logic::abandoned`]).
pub fn abandoned(dir: &Path, base: Base) -> Vec<PathBuf> {
    sandboxes(dir, base)
        .into_iter()
        .filter(|p| logic::abandoned(&facts(p), base == Base::Tmp))
        .collect()
}

/// The sandboxes in `dir` the sweep may remove once nothing works in them
/// ([`logic::removable`]): none in a work directory.
pub fn removable(dir: &Path, base: Base) -> Vec<PathBuf> {
    sandboxes(dir, base)
        .into_iter()
        .filter(|p| logic::removable(&facts(p), base == Base::Tmp))
        .collect()
}

/// The orphans dead runs left in the abandoned sandboxes of `dir`.
pub fn orphans_in(dir: &Path, base: Base) -> Vec<WinProc> {
    let roots: Vec<String> = abandoned(dir, base).iter().flat_map(|s| forms(s)).collect();
    if roots.is_empty() {
        return Vec::new();
    }
    processes().map_or_else(Vec::new, |all| {
        logic::orphans(&all, &roots, std::process::id())
    })
}

/// The temporary directory's abandoned sandboxes, swept.
pub fn sweep(tmp: &Path) {
    sweep_in(tmp, Base::Tmp);
}

/// Whether no listed process works in `dir`; logs those that do.
fn unused(dir: &Path, all: &[WinProc]) -> bool {
    let still = logic::in_dir(all, &forms(dir), std::process::id());
    if still.is_empty() {
        return true;
    }
    let pids: Vec<u32> = still.iter().map(|p| p.pid).collect();
    eprintln!(
        "[contract] left an earlier run's sandbox {}: processes still work in it ({pids:?})",
        dir.display()
    );
    false
}

/// Remove `dir` (a sandbox no run owns any more) unless a listed process
/// still works in it. It is renamed first (to its name with
/// [`REMOVING_SUFFIX`]) with a plain `MoveFileExW`, not `std::fs::rename`:
/// Windows refuses that while a process works in it or holds a file in it
/// open, and then it is left whole. A removal an earlier sweep began
/// (`begun`: `dir` already has that name) is not renamed again, only
/// deleted again, so its name never grows.
fn remove_unused(dir: &Path, all: &[WinProc], begun: bool) {
    if !unused(dir, all) {
        return;
    }
    let Some(name) = dir.file_name() else {
        return;
    };
    let to = if begun {
        dir.to_owned()
    } else {
        let mut to = name.to_os_string();
        to.push(REMOVING_SUFFIX);
        let to = dir.with_file_name(to);
        if let Err(e) = batonly_winjob::rename_plain(dir, &to) {
            eprintln!(
                "[contract] left an earlier run's sandbox {}: it is in use ({e})",
                dir.display()
            );
            return;
        }
        to
    };
    match std::fs::remove_dir_all(&to) {
        Ok(()) => eprintln!(
            "[contract] removed an earlier run's sandbox {}",
            dir.display()
        ),
        Err(e) => eprintln!(
            "[contract] could not remove an earlier run's sandbox {}: {e}",
            to.display()
        ),
    }
}

/// End the orphans of `dir`'s abandoned sandboxes (never anything in a
/// sandbox whose run reached its end). Then mark each abandoned kept
/// sandbox that nothing works in any more as done, so it is not swept
/// again, and remove each sandbox of the temporary directory that
/// [`removable`] names and that nothing works in (see the module docs). A
/// removal an earlier sweep began (a `*.removing` directory) is tried again
/// first.
pub fn sweep_in(dir: &Path, base: Base) {
    let me = std::process::id();
    let begun = if base == Base::Tmp {
        real_dirs(dir, |name| {
            name.starts_with(SANDBOX_PREFIX) && name.ends_with(REMOVING_SUFFIX)
        })
    } else {
        Vec::new()
    };
    let gone = abandoned(dir, base);
    let unowned = removable(dir, base);
    if begun.is_empty() && gone.is_empty() && unowned.is_empty() {
        return;
    }
    let Some(all) = processes() else {
        return;
    };
    for d in &begun {
        remove_unused(d, &all, true);
    }
    let roots: Vec<String> = gone.iter().flat_map(|s| forms(s)).collect();
    let left = logic::orphans(&all, &roots, me);
    if !left.is_empty() {
        eprintln!(
            "[contract] {} process(es) an earlier run left behind",
            left.len()
        );
        terminate(&left, Scope::Any, Duration::from_secs(10));
    }
    // A marker that cannot be checked counts as there.
    let kept: Vec<&PathBuf> = gone
        .iter()
        .filter(|s| s.join(KEEP_FILE).try_exists().unwrap_or(true))
        .collect();
    if kept.is_empty() && unowned.is_empty() {
        return;
    }
    // Listed again: what was ended is gone, what was not is seen.
    let Some(all) = processes() else {
        return;
    };
    // A dead run's kept sandbox is swept until nothing works in it, then
    // never again: from here on it is its owner's, as a finished run's is.
    // Not while the listing cannot see where some process works: that one
    // may be a leftover in it. Under a service account (`LocalSystem`, a CI
    // runner's service) other services' working directories can never be
    // read, so a dead run's kept sandbox may never be marked: it is swept,
    // and this line logged, at every run. That is safe (a sweep ends only
    // that sandbox's orphans, and there are none left), and it is how every
    // kept sandbox of a dead run was treated before the marker existed.
    let unseen = logic::unseen(&all, me);
    for sandbox in kept {
        if !unused(sandbox, &all) {
            continue;
        }
        if unseen.is_empty() {
            mark_done(sandbox);
        } else {
            let pids: Vec<u32> = unseen.iter().map(|p| p.pid).collect();
            eprintln!(
                "[contract] still sweeping an earlier run's kept sandbox {}: where {} process(es) work could not be read ({pids:?})",
                sandbox.display(),
                pids.len()
            );
        }
    }
    for sandbox in &unowned {
        remove_unused(sandbox, &all, false);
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

/// Nothing on Windows: no handler walks the live sandboxes (see
/// [`install_signal_handler`]).
pub fn register(_root: &Path) {}

/// Nothing on Windows (see [`register`]).
pub fn unregister(_root: &Path) {}

/// Deliberately nothing. Windows sends no `SIGTERM` or `SIGINT`: Ctrl+C and
/// Ctrl+Break end the test process (its default handler; the gateway has a
/// console group of its own and does not see them), and a cancelled CI job
/// ends it with `TerminateProcess`, which no handler sees. In each case the
/// kill-on-close job ([`end_children_with_this_process`]) ends what the
/// test process started, which is all a handler could do: Windows has no
/// graceful stop to send first.
pub fn install_signal_handler() {}
