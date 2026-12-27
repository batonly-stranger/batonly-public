//! The decisions of the Windows process cleanup ([`super::reap`] on
//! Windows, `reap_windows.rs`), with no OS call in them, so they compile
//! and are tested on every platform (`tests/contract_reap_windows.rs`).
//!
//! Paths are compared as Windows compares them: without the `\\?\` prefix,
//! `/` as `\`, case ignored, and only at a component boundary
//! (`C:\t\box-1` is not under `C:\t\box`).

use std::collections::HashMap;
use std::time::Duration;

/// In each sandbox: the pid of the test process that made it.
pub const OWNER_FILE: &str = ".batonly-owner";

/// In a sandbox that is kept after its run (`BATONLY_CONTRACT_KEEP`,
/// `BATONLY_CONTRACT_WORKDIR`): the sweep never removes it.
pub const KEEP_FILE: &str = ".batonly-keep";

/// In a sandbox whose run reached its end (the [`super::Sandbox`] was
/// dropped): the sweep never ends what works in it. Only a run that died
/// leaves a sandbox without it.
pub const DONE_FILE: &str = ".batonly-done";

/// The prefix of a sandbox's directory name under the temp directory.
pub const SANDBOX_PREFIX: &str = "batonly-contract-";

/// The end of the name of a sandbox the sweep is removing: it renames the
/// sandbox first, which Windows refuses while anything works in it.
pub const REMOVING_SUFFIX: &str = ".removing";

/// A sandbox without a readable owner file (made by an older harness) is
/// taken as abandoned only once it has not changed for this long.
pub const UNOWNED_AFTER: Duration = Duration::from_hours(6);

/// A process, as the OS lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinProc {
    pub pid: u32,
    pub parent: Option<u32>,
    /// Its start, in whole seconds since the Unix epoch: with the pid,
    /// which process this is. `0` for a process the listing could not open.
    pub start: u64,
    /// The full path of its image.
    pub exe: Option<String>,
    pub cwd: Option<String>,
    /// Its command line, the program first.
    pub args: Vec<String>,
    /// Whether it runs as the test process's user.
    pub same_user: bool,
}

/// `p` as paths are compared here: no `\\?\` prefix, `/` as `\`, lower
/// case, no trailing `\`.
pub fn fold(p: &str) -> String {
    let p = p.replace('/', "\\");
    let p = match p.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => p.strip_prefix(r"\\?\").unwrap_or(&p).to_owned(),
    };
    p.trim_end_matches('\\').to_lowercase()
}

/// Whether `path` is `root` or inside it (both as given; [`fold`]ed here).
/// Never for an empty root.
pub fn under(root: &str, path: &str) -> bool {
    let (root, path) = (fold(root), fold(path));
    !root.is_empty()
        && path
            .strip_prefix(&root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// The pid an owner file holds.
pub fn parse_owner(text: &str) -> Option<u32> {
    text.trim().parse().ok().filter(|pid| *pid != 0)
}

/// What is known of a sandbox, for [`abandoned`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxFacts {
    /// The pid in its owner file, if that reads.
    pub owner: Option<u32>,
    /// Whether that pid is a running process.
    pub owner_running: bool,
    /// Whether it has (or may have: the check failed) a [`DONE_FILE`].
    pub done: bool,
    /// Whether it has (or may have: the check failed) a [`KEEP_FILE`].
    pub kept: bool,
    /// How long ago it last changed, if that reads.
    pub unchanged_for: Option<Duration>,
}

/// Whether the run that made a sandbox died and left it. Never one whose
/// run reached its end ([`DONE_FILE`]): a kept sandbox is the owner's to
/// work in afterwards. Otherwise: its owner pid is not running; with no
/// readable owner file, in the temporary directory (`in_tmp`) only once
/// unchanged for [`UNOWNED_AFTER`], in a work directory never.
pub fn abandoned(f: &SandboxFacts, in_tmp: bool) -> bool {
    if f.done {
        return false;
    }
    match f.owner {
        Some(_) => !f.owner_running,
        None => in_tmp && f.unchanged_for.is_some_and(|age| age > UNOWNED_AFTER),
    }
}

/// Whether the sweep may remove a sandbox, once no listed process works in
/// it: only in the temporary directory (`in_tmp`; a work directory's are
/// kept for CI logs), never a kept one, and only one with an owner file
/// whose pid is not running. So a dead run's sandbox, and one whose run
/// reached its end ([`DONE_FILE`]) but could not remove it then; never one
/// whose run still goes on (it removes its own), and never one without an
/// owner file (nothing says whose it is).
///
/// This is about the directory only. What may be ended in it is
/// [`abandoned`]'s to say, and that is never anything in a sandbox whose
/// run reached its end.
pub fn removable(f: &SandboxFacts, in_tmp: bool) -> bool {
    in_tmp && !f.kept && f.owner.is_some() && !f.owner_running
}

/// The image's file name, lower case, without `.exe` (`python`). Empty
/// when the image is not known: the listing gives no path, or an empty one
/// (`sysinfo` does when Windows refuses the name).
fn image_name(p: &WinProc) -> String {
    let folded = fold(p.exe.as_deref().unwrap_or_default());
    let name = folded.rsplit('\\').next().unwrap_or_default();
    name.strip_suffix(".exe").unwrap_or(name).to_owned()
}

/// A process the sweep never takes, wherever it runs: one whose image is
/// not known, the desktop, or a terminal host.
pub fn never_taken(p: &WinProc) -> bool {
    const HOSTS: [&str; 7] = [
        "explorer",
        "conhost",
        "openconsole",
        "windowsterminal",
        "mintty",
        "tmux",
        "screen",
    ];
    let name = image_name(p);
    name.is_empty() || HOSTS.contains(&name.as_str())
}

/// A shell that may be a person's: every shell, however it was started
/// (`pwsh -NoLogo`, an editor's `bash --init-file ...`), except `cmd.exe`
/// running one command (`cmd /c ...`, as a `.cmd` launcher runs, and not
/// `/k`). The sweep spares one that is an orphan itself (a person's window
/// outlives what started it), with all it runs; one that a taken process
/// runs is that process's, and is taken with it.
pub fn shell(p: &WinProc) -> bool {
    const SHELLS: [&str; 9] = [
        "powershell",
        "pwsh",
        "bash",
        "sh",
        "zsh",
        "fish",
        "nu",
        "wsl",
        "git-bash",
    ];
    let name = image_name(p);
    if SHELLS.contains(&name.as_str()) {
        return true;
    }
    if name != "cmd" {
        return false;
    }
    let has = |flag: &str| p.args.iter().skip(1).any(|a| a.eq_ignore_ascii_case(flag));
    !has("/c") || has("/k")
}

/// A process the sweep does not take as an orphan of its own:
/// [`never_taken`], or a [`shell`].
pub fn interactive(p: &WinProc) -> bool {
    never_taken(p) || shell(p)
}

/// The known, non-empty paths of `p`: its image and its working directory,
/// and with `args` its arguments too.
fn paths(p: &WinProc, args: bool) -> impl Iterator<Item = &String> {
    p.exe
        .iter()
        .chain(p.cwd.iter())
        .chain(p.args.iter().skip(1).filter(move |_| args))
        .filter(|path| !path.is_empty())
}

/// Whether `p` runs from or works in one of `roots`: its image or its
/// working directory is under one.
pub fn runs_in(p: &WinProc, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|r| paths(p, false).any(|path| under(r, path)))
}

/// Whether `p` runs from, works in, or names a path in one of `roots`:
/// [`runs_in`], or an argument is under one.
pub fn works_in(p: &WinProc, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|r| paths(p, true).any(|path| under(r, path)))
}

/// Every listed process, other than `me`, that [`works_in`] `roots`:
/// whoever runs it and whatever it is. Two uses, neither ends a process on
/// this alone: the end of a sandbox takes those of them that are in the
/// test process's job (the OS says which), and the sweep removes a sandbox
/// only when this is empty.
pub fn in_dir(all: &[WinProc], roots: &[String], me: u32) -> Vec<WinProc> {
    all.iter()
        .filter(|p| p.pid != me && works_in(p, roots))
        .cloned()
        .collect()
}

/// The processes of this user, other than `me`, whose working directory
/// the listing could not read, but that the sweep could take (not
/// [`interactive`]): any of them may be a leftover working in a sandbox
/// without [`in_dir`] showing it, so the sweep does not mark a kept
/// sandbox done while there are any.
pub fn unseen(all: &[WinProc], me: u32) -> Vec<WinProc> {
    all.iter()
        .filter(|p| p.pid != me && p.same_user && p.cwd.is_none() && !interactive(p))
        .cloned()
        .collect()
}

/// What the sweep takes in abandoned sandboxes (`roots`): this user's
/// processes, other than `me`, that [`runs_in`] one (an argument naming a
/// path there is not enough: an editor or a viewer does that), are not
/// [`never_taken`], and are orphans or run under a taken one. An orphan
/// that is a [`shell`] is not taken, nor is anything it runs; a shell that
/// a taken process runs is taken with it.
///
/// Windows keeps a process's parent pid after the parent ends, and may give
/// that pid to a new process. So a process is an orphan when it has no
/// parent, its parent is not listed, or the listed process with that pid
/// started after it (the pid was reused). A process whose parent is taken is
/// taken too. One with a live parent that is not taken is left alone:
/// something else runs it.
///
/// Start times are whole seconds, and `0` for a process the listing could
/// not open. Both err towards leaving a process alone: a reused parent pid
/// whose new process started in the orphan's own second, or cannot be
/// opened, reads as a live parent, and that orphan is missed. (The sweep
/// then finds it still working in the sandbox and does not remove the
/// sandbox around it.)
pub fn orphans(all: &[WinProc], roots: &[String], me: u32) -> Vec<WinProc> {
    let by_pid: HashMap<u32, &WinProc> = all.iter().map(|p| (p.pid, p)).collect();
    let matching: HashMap<u32, &WinProc> = all
        .iter()
        .filter(|p| p.pid != me && p.same_user && !never_taken(p) && runs_in(p, roots))
        .map(|p| (p.pid, p))
        .collect();
    // Up the chain of matching processes to the orphan it hangs from: taken
    // unless that orphan is a shell.
    let rooted = |p: &WinProc| {
        let mut at = p;
        for _ in 0..64 {
            let Some(parent) = at.parent.and_then(|pp| by_pid.get(&pp)) else {
                return !shell(at);
            };
            // A start of 0 is "not known": never the proof of a reused pid.
            if parent.pid == at.pid || (at.start != 0 && parent.start > at.start) {
                return !shell(at);
            }
            match matching.get(&parent.pid) {
                Some(up) => at = up,
                None => return false,
            }
        }
        false
    };
    let mut out: Vec<WinProc> = matching
        .values()
        .filter(|p| rooted(p))
        .map(|p| (*p).clone())
        .collect();
    out.sort_by_key(|p| p.pid);
    out
}
