//! The Windows process cleanup of the contract harness (#438): its
//! decisions (`tests/contract/reap_logic.rs`, no OS call in them), tested
//! on every platform, and on Windows the sweep and the sandbox's end
//! against real processes (`tests/contract/reap_windows.rs`). That the
//! job object ends a killed process's children is `batonly-winjob`'s own
//! test.
//!
//! On Windows these tests run the harness itself (a [`contract::Sandbox`]
//! in helper processes), with no runtime install. So an ordinary
//! `cargo test` there does what every contract run does first: it sweeps
//! the real temporary directory for what dead runs left
//! (`%TEMP%\batonly-contract-*`), by the harness's own rules.
#![cfg(any(unix, windows))]
// The shared harness module (`contract`) is written for these.
#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

mod contract;

use std::time::Duration;

use contract::reap_logic::{
    self as logic, SandboxFacts, WinProc, fold, interactive, parse_owner, under,
};

const ME: u32 = 4000;
const BOX: &str = r"C:\Users\ci\AppData\Local\Temp\batonly-contract-hermes-Ab12";

fn proc(pid: u32, parent: Option<u32>, start: u64) -> WinProc {
    WinProc {
        pid,
        parent,
        start,
        exe: Some(r"C:\tools\thing.exe".into()),
        cwd: Some(r"C:\Windows\System32".into()),
        args: vec!["thing.exe".into()],
        same_user: true,
    }
}

fn with_cwd(mut p: WinProc, cwd: &str) -> WinProc {
    p.cwd = Some(cwd.into());
    p
}

fn with_exe(mut p: WinProc, exe: &str, args: &[&str]) -> WinProc {
    p.exe = Some(exe.into());
    p.args = args.iter().map(|a| (*a).to_owned()).collect();
    p
}

fn pids(v: &[WinProc]) -> Vec<u32> {
    let mut v: Vec<u32> = v.iter().map(|p| p.pid).collect();
    v.sort_unstable();
    v
}

#[test]
fn the_names_match_the_unix_harness() {
    #[cfg(unix)]
    {
        assert_eq!(logic::OWNER_FILE, contract::reap::OWNER_FILE);
        assert_eq!(logic::SANDBOX_PREFIX, contract::reap::SANDBOX_PREFIX);
        assert_eq!(logic::UNOWNED_AFTER, contract::reap::UNOWNED_AFTER);
    }
    let markers = [logic::OWNER_FILE, logic::KEEP_FILE, logic::DONE_FILE];
    for (i, m) in markers.iter().enumerate() {
        assert!(m.starts_with('.'), "{m}");
        assert!(!markers[..i].contains(m), "{m}");
    }
}

#[test]
fn paths_are_compared_as_windows_compares_them() {
    assert_eq!(fold(r"\\?\C:\Temp\Box\"), r"c:\temp\box");
    assert_eq!(fold("C:/Temp/Box"), r"c:\temp\box");
    assert_eq!(fold(r"\\?\UNC\Server\Share\Box"), r"\\server\share\box");
    assert_eq!(fold(r"C:\"), "c:");

    assert!(under(BOX, BOX));
    assert!(under(BOX, &format!(r"{BOX}\")));
    assert!(under(
        BOX,
        &format!(r"{BOX}\connector\batonly-shared\hermes\research")
    ));
    // Case, separators and the verbatim prefix do not matter.
    assert!(under(BOX, &format!(r"\\?\{}\home", BOX.to_uppercase())));
    assert!(under(&BOX.replace('\\', "/"), &format!(r"{BOX}\tmp")));
    // Only at a component boundary.
    assert!(!under(BOX, &format!("{BOX}9")));
    assert!(!under(BOX, &format!(r"{BOX}-other\home")));
    assert!(!under(BOX, r"C:\Users\ci\AppData\Local\Temp"));
    assert!(!under(
        BOX,
        r"D:\Users\ci\AppData\Local\Temp\batonly-contract-hermes-Ab12"
    ));
    // Never an empty root, and an empty path is nowhere.
    assert!(!under("", BOX));
    assert!(!under(r"\", BOX));
    assert!(!under(BOX, ""));
}

#[test]
fn the_owner_file_holds_one_pid() {
    assert_eq!(parse_owner("1234"), Some(1234));
    assert_eq!(parse_owner(" 1234\r\n"), Some(1234));
    for bad in ["", "0", "-1", "12 34", "1234 keep", "pid", "99999999999"] {
        assert_eq!(parse_owner(bad), None, "{bad:?}");
    }
}

#[test]
fn only_a_run_that_died_leaves_an_abandoned_sandbox() {
    let hours = |h| Some(Duration::from_hours(h));
    let f = |owner, owner_running, done, unchanged_for| SandboxFacts {
        owner,
        owner_running,
        done,
        kept: false,
        unchanged_for,
    };
    for in_tmp in [true, false] {
        // Its run still goes on.
        assert!(!logic::abandoned(
            &f(Some(7), true, false, hours(9)),
            in_tmp
        ));
        // Its run died.
        assert!(logic::abandoned(
            &f(Some(7), false, false, hours(0)),
            in_tmp
        ));
        // Its run reached its end (a kept sandbox): never, whatever else.
        assert!(!logic::abandoned(
            &f(Some(7), false, true, hours(9)),
            in_tmp
        ));
        assert!(!logic::abandoned(&f(None, false, true, hours(9)), in_tmp));
    }
    // No owner file. The temporary directory: only once unchanged for six
    // hours (and only if that can be read).
    assert!(!logic::abandoned(&f(None, false, false, hours(5)), true));
    assert!(!logic::abandoned(&f(None, false, false, hours(6)), true));
    assert!(logic::abandoned(&f(None, false, false, hours(7)), true));
    assert!(!logic::abandoned(&f(None, false, false, None), true));
    // A work directory: never (any directory there may be someone's).
    assert!(!logic::abandoned(&f(None, false, false, hours(7)), false));
    assert!(!logic::abandoned(&f(None, false, false, None), false));
}

#[test]
fn only_an_unkept_sandbox_of_the_temporary_directory_whose_owner_is_gone_is_removed() {
    let f = |owner, owner_running, done, kept| SandboxFacts {
        owner,
        owner_running,
        done,
        kept,
        unchanged_for: Some(Duration::from_hours(9)),
    };
    // A dead run's.
    let died = f(Some(7), false, false, false);
    assert!(logic::removable(&died, true));
    // One whose run reached its end but could not remove it then: removed
    // too, though nothing in it is ever ended (it is not abandoned).
    let finished = f(Some(7), false, true, false);
    assert!(logic::removable(&finished, true));
    assert!(!logic::abandoned(&finished, true));
    for done in [false, true] {
        // Never a kept one, one whose run still goes on (it removes its
        // own), or one without an owner file, however old.
        assert!(!logic::removable(&f(Some(7), false, done, true), true));
        assert!(!logic::removable(&f(Some(7), true, done, false), true));
        assert!(!logic::removable(&f(None, false, done, false), true));
        // Never anything in a work directory.
        for kept in [false, true] {
            assert!(!logic::removable(&f(Some(7), false, done, kept), false));
            assert!(!logic::removable(&f(None, false, done, kept), false));
        }
    }
    // An old sandbox without an owner file is swept for orphans, not removed.
    let unowned = f(None, false, false, false);
    assert!(logic::abandoned(&unowned, true) && !logic::removable(&unowned, true));
}

#[test]
fn a_process_is_matched_by_paths_never_by_name() {
    let roots = vec![BOX.to_owned()];
    // The gateway: its image is in the install prefix, its working
    // directory is the home in the sandbox.
    let gateway = with_cwd(
        with_exe(
            proc(10, Some(9), 100),
            r"C:\ci\hermes\venv\Scripts\python.exe",
            &["python.exe", "-m", "hermes", "gateway", "run"],
        ),
        &format!(r"{BOX}\connector\batonly-shared\hermes\research"),
    );
    assert!(logic::runs_in(&gateway, &roots) && logic::works_in(&gateway, &roots));
    // An image inside the sandbox.
    let stub = with_exe(
        proc(11, Some(9), 100),
        &format!(r"{BOX}\bin\stub.exe"),
        &["stub.exe"],
    );
    assert!(logic::runs_in(&stub, &roots) && logic::works_in(&stub, &roots));
    // Only an argument inside the sandbox (a viewer, an editor): it works
    // in it, it does not run in it. The program's own name never counts.
    let named = with_exe(
        proc(12, Some(9), 100),
        r"C:\tools\tail.exe",
        &["tail.exe", "-f", &format!(r"{BOX}\logs\gateway.log")],
    );
    assert!(logic::works_in(&named, &roots) && !logic::runs_in(&named, &roots));
    let own_name = with_exe(
        proc(16, Some(9), 100),
        r"C:\tools\thing.exe",
        &[&format!(r"{BOX}\thing.exe")],
    );
    assert!(!logic::works_in(&own_name, &roots));
    // The same names elsewhere: not matched.
    let other = with_cwd(
        with_exe(
            proc(13, Some(9), 100),
            r"C:\ci\hermes\venv\Scripts\python.exe",
            &["python.exe", "-m", "hermes", "gateway", "run"],
        ),
        r"C:\Users\ci\AppData\Local\hermes",
    );
    assert!(!logic::works_in(&other, &roots));
    let sibling = with_cwd(proc(14, Some(9), 100), &format!("{BOX}-2"));
    assert!(!logic::works_in(&sibling, &roots));
    // A process with nothing readable, or empty paths, is never matched.
    let opaque = WinProc {
        exe: None,
        cwd: None,
        args: Vec::new(),
        ..proc(15, Some(9), 100)
    };
    assert!(!logic::works_in(&opaque, &roots));
    let empty = WinProc {
        exe: Some(String::new()),
        cwd: Some(String::new()),
        args: vec![String::new(), String::new()],
        ..proc(17, Some(9), 100)
    };
    assert!(!logic::works_in(&empty, &roots));
    assert!(!logic::works_in(&gateway, &[]));
}

#[test]
fn shells_terminals_the_desktop_and_the_unknown_are_spared() {
    let p = |exe: &str, args: &[&str]| with_exe(proc(20, Some(1), 100), exe, args);
    for spared in [
        p(r"C:\Windows\System32\cmd.exe", &["cmd.exe"]),
        p(
            r"C:\Windows\System32\cmd.exe",
            &["cmd.exe", "/K", "vcvars.bat"],
        ),
        p(
            r"C:\Windows\System32\cmd.exe",
            &["cmd.exe", "/c", "x.cmd", "/k"],
        ),
        p(r"C:\Windows\System32\cmd.exe", &["cmd.exe", "/d"]),
        // However a shell was started.
        p(
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            &["pwsh.exe", "-NoLogo"],
        ),
        p(
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            &["pwsh.exe", "-File", "run.ps1"],
        ),
        p(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            &["powershell.exe", "-NoExit", "-Command", "cd x"],
        ),
        p(
            r"C:\Program Files\Git\usr\bin\bash.exe",
            &["bash.exe", "--init-file", r"c:\x\shellIntegration-bash.sh"],
        ),
        p(
            r"C:\Program Files\Git\usr\bin\bash.exe",
            &["bash.exe", "run.sh"],
        ),
        p(r"C:\Program Files\Git\usr\bin\BASH.EXE", &["bash"]),
        p(r"C:\Windows\explorer.exe", &["explorer.exe", BOX]),
        p(r"C:\Windows\System32\conhost.exe", &["conhost.exe", "0x4"]),
        p(
            r"C:\Program Files\WindowsApps\x\WindowsTerminal.exe",
            &["WindowsTerminal.exe", "-d", BOX],
        ),
        // The image is not known: `sysinfo` gives nothing, or an empty path.
        WinProc {
            exe: None,
            ..p("", &["python.exe", "-m", "hermes"])
        },
        p("", &["hermes.exe", "gateway", "run"]),
    ] {
        assert!(interactive(&spared), "{:?} {:?}", spared.exe, spared.args);
    }
    for taken in [
        // A `.cmd` launcher, as Rust and Python start one.
        p(
            r"C:\Windows\System32\cmd.exe",
            &["cmd.exe", "/d", "/s", "/C", "hermes.cmd gateway run"],
        ),
        p(r"C:\ci\hermes\venv\Scripts\python.exe", &["python.exe"]),
        p(
            r"C:\ci\hermes\bin\hermes.exe",
            &["hermes.exe", "gateway", "run"],
        ),
        p(r"C:\ci\hermes\bin\hermes", &["hermes", "gateway", "run"]),
    ] {
        assert!(!interactive(&taken), "{:?} {:?}", taken.exe, taken.args);
    }
}

#[test]
fn everything_that_works_in_a_sandbox_is_listed_whoever_runs_it() {
    let roots = vec![BOX.to_owned()];
    let home = format!(r"{BOX}\home");
    let all = vec![
        with_cwd(proc(ME, Some(1), 50), BOX),
        with_cwd(proc(30, Some(ME), 60), &home),
        // Another user's, a person's shell, a viewer: listed too (the end
        // of a sandbox then asks the OS which are in its job, and the sweep
        // removes no sandbox while any is there).
        WinProc {
            same_user: false,
            ..with_cwd(proc(31, Some(1), 60), &home)
        },
        with_cwd(
            with_exe(
                proc(32, Some(1), 60),
                r"C:\Windows\System32\cmd.exe",
                &["cmd.exe"],
            ),
            &home,
        ),
        with_exe(
            proc(34, Some(1), 60),
            r"C:\Windows\notepad.exe",
            &["notepad.exe", &format!(r"{BOX}\logs\gateway.log")],
        ),
        with_cwd(proc(33, Some(ME), 60), r"C:\elsewhere"),
    ];
    assert_eq!(pids(&logic::in_dir(&all, &roots, ME)), [30, 31, 32, 34]);
    assert_eq!(pids(&logic::in_dir(&all, &[], ME)), Vec::<u32>::new());
}

/// #438: a kept sandbox is not marked done while some process of this
/// user the sweep could take has a working directory the listing could not
/// read: it may be a leftover in the sandbox. Another user's process, a
/// shell, the desktop, an unknown image and this process do not count.
#[test]
fn a_process_whose_working_directory_is_unread_keeps_the_sweep_going() {
    let unread = |p: WinProc| WinProc { cwd: None, ..p };
    let all = vec![
        with_cwd(proc(30, Some(1), 60), r"C:\elsewhere"),
        unread(proc(ME, Some(1), 50)),
        WinProc {
            same_user: false,
            ..unread(proc(31, Some(1), 60))
        },
        unread(with_exe(
            proc(32, Some(1), 60),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            &["pwsh.exe"],
        )),
        WinProc {
            exe: None,
            ..unread(proc(33, Some(1), 60))
        },
    ];
    assert!(logic::unseen(&all, ME).is_empty());
    let mut all = all;
    all.push(unread(with_exe(
        proc(34, Some(1), 60),
        r"C:\hermes\venv\Scripts\python.exe",
        &["python.exe"],
    )));
    assert_eq!(pids(&logic::unseen(&all, ME)), [34]);
}

#[test]
fn the_sweep_takes_orphans_and_what_runs_under_them() {
    let roots = vec![BOX.to_owned()];
    let home = format!(r"{BOX}\home");
    let cmd = r"C:\Windows\System32\cmd.exe";
    let all = vec![
        with_cwd(proc(ME, Some(1), 500), &home),
        // The launcher: its parent (pid 900, the dead run) is not listed.
        with_cwd(proc(40, Some(900), 100), &home),
        // Its Python, started in the same second, and a grandchild.
        with_cwd(proc(41, Some(40), 100), &home),
        with_cwd(proc(42, Some(41), 101), &home),
        // No parent at all.
        with_cwd(proc(43, None, 100), &home),
        // Its parent's pid now belongs to a process that started later.
        with_cwd(proc(44, Some(45), 100), &home),
        proc(45, Some(1), 300),
        // An orphaned `.cmd` launcher and what it runs.
        with_cwd(
            with_exe(
                proc(46, Some(900), 100),
                cmd,
                &["cmd.exe", "/c", "hermes.cmd"],
            ),
            &home,
        ),
        with_cwd(proc(47, Some(46), 100), &home),
        // Shells that a taken process runs are its own: taken, with what
        // they run. A terminal host under one is still left.
        with_cwd(
            with_exe(
                proc(48, Some(41), 101),
                r"C:\Program Files\Git\usr\bin\bash.exe",
                &["bash.exe", "--login", "-i"],
            ),
            &home,
        ),
        with_cwd(proc(49, Some(48), 102), &home),
        with_cwd(with_exe(proc(53, Some(40), 101), cmd, &["cmd.exe"]), &home),
        with_cwd(
            with_exe(
                proc(54, Some(40), 101),
                r"C:\Windows\System32\conhost.exe",
                &["conhost.exe", "0x4"],
            ),
            &home,
        ),
        // A live parent that does not work in the sandbox runs this one:
        // left alone, with its child.
        proc(50, Some(1), 90),
        with_cwd(proc(51, Some(50), 100), &home),
        with_cwd(proc(52, Some(51), 100), &home),
        // An orphan that works elsewhere, and one in another sandbox.
        with_cwd(proc(60, Some(901), 100), r"C:\elsewhere"),
        with_cwd(proc(61, Some(901), 100), &format!("{BOX}-live")),
        // Orphans in the sandbox that may be a person's: a shell (and what
        // it runs), one whose image is not known, another user's, and a
        // viewer that only names a file there.
        with_cwd(
            with_exe(
                proc(62, Some(901), 100),
                r"C:\Program Files\PowerShell\7\pwsh.exe",
                &["pwsh.exe", "-NoLogo"],
            ),
            &home,
        ),
        with_cwd(proc(63, Some(62), 100), &home),
        with_cwd(with_exe(proc(64, Some(901), 100), "", &["x.exe"]), &home),
        with_cwd(proc(67, Some(64), 100), &home),
        WinProc {
            same_user: false,
            ..with_cwd(proc(65, Some(901), 100), &home)
        },
        with_exe(
            proc(66, Some(901), 100),
            r"C:\tools\tail.exe",
            &["tail.exe", "-f", &format!(r"{BOX}\logs\gateway.log")],
        ),
        // Start times that prove nothing: a parent pid reused within the
        // same second, a parent the listing could not open (0), and a
        // process whose own start is not known.
        with_cwd(proc(70, Some(71), 100), &home),
        proc(71, Some(1), 100),
        with_cwd(proc(72, Some(73), 100), &home),
        proc(73, Some(1), 0),
        with_cwd(proc(74, Some(75), 0), &home),
        proc(75, Some(1), 300),
    ];
    assert_eq!(
        pids(&logic::orphans(&all, &roots, ME)),
        [40, 41, 42, 43, 44, 46, 47, 48, 49, 53]
    );
    // What is missed still works in the sandbox, so the sandbox stays.
    let still = pids(&logic::in_dir(&all, &roots, ME));
    for missed in [51, 52, 54, 62, 63, 64, 65, 66, 67, 70, 72, 74] {
        assert!(still.contains(&missed), "{missed}");
    }
    // This process is never taken, even as an orphan in the sandbox.
    let mine = vec![with_cwd(proc(ME, Some(900), 100), &home)];
    assert_eq!(pids(&logic::orphans(&mine, &roots, ME)), Vec::<u32>::new());
    // No abandoned sandbox: nothing.
    assert_eq!(pids(&logic::orphans(&all, &[], ME)), Vec::<u32>::new());
    // A parent chain that loops ends.
    let looped = vec![
        with_cwd(proc(80, Some(81), 100), &home),
        with_cwd(proc(81, Some(80), 100), &home),
    ];
    assert_eq!(
        pids(&logic::orphans(&looped, &roots, ME)),
        Vec::<u32>::new()
    );
}

/// Against real processes. These run only on Windows.
///
/// The test process itself never joins a job here: each run of the harness
/// is a process of its own (this binary, started again with a `HELPER_*`
/// variable), so the tests can tell what a run started (in its job) from
/// what they started themselves (outside it).
#[cfg(windows)]
mod live {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant, SystemTime};

    use batonly_winjob::Held;

    use super::contract::reap::{self, Base};
    use super::contract::reap_logic::fold;
    use super::contract::{Sandbox, plain};

    /// [`reap::sweep_in`], again (every second, for up to 30 s) until
    /// `done` holds, as later runs' sweeps would. One sweep is not always
    /// enough: it leaves a kept sandbox unmarked, or a sandbox in place,
    /// while some process's working directory cannot be read or a process
    /// still works in it, and a process the sweep has just ended can be
    /// listed either way while it exits. The callers still assert each
    /// condition after it.
    fn sweep_until(dir: &Path, base: Base, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            reap::sweep_in(dir, base);
            if done() || Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Whether `sandbox` is marked done.
    fn marked(sandbox: &Path) -> bool {
        sandbox.join(reap::DONE_FILE).is_file()
    }

    /// Set (to a directory) only in a process [`leave_a_child_in`] starts.
    const HELPER_LEAVE: &str = "BATONLY_CONTRACT_REAP_TEST_LEAVE";
    /// Set (to a directory for its report) only in a process
    /// [`start_a_run`] starts.
    const HELPER_RUN: &str = "BATONLY_CONTRACT_REAP_TEST_RUN";
    /// With [`HELPER_RUN`]: the run never reaches its end (it is killed).
    const HELPER_DIES: &str = "BATONLY_CONTRACT_REAP_TEST_DIES";
    const PID_FILE: &str = "child.pid";
    const INFO_FILE: &str = "info";
    const GO_FILE: &str = "go";
    const WORKDIR: &str = "BATONLY_CONTRACT_WORKDIR";
    const KEEP: &str = "BATONLY_CONTRACT_KEEP";

    fn system32(name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join(name)
    }

    /// A process that runs for two minutes unless ended.
    fn sleeper() -> Command {
        let mut c = Command::new(system32("ping.exe"));
        c.args(["-n", "120", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    fn eventually(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        let t0 = Instant::now();
        while !done() {
            assert!(t0.elapsed() < limit, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Write `text` to `file` so that a reader sees all of it or no file.
    fn write_whole(file: &Path, text: &str) {
        let partial = file.with_extension("partial");
        std::fs::write(&partial, text).unwrap();
        std::fs::rename(&partial, file).unwrap();
    }

    /// A temporary directory and its plain canonical path (as a sandbox's
    /// root is written).
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let p = plain(std::fs::canonicalize(t.path()).unwrap());
        (t, p)
    }

    fn sorted(mut v: Vec<PathBuf>) -> Vec<PathBuf> {
        v.sort();
        v
    }

    /// This test binary again, running only the helper `name`.
    fn helper(name: &str) -> Command {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", &format!("live::{name}"), "--nocapture"])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        c
    }

    /// Not a test of its own: with [`HELPER_LEAVE`] set, this process starts
    /// a child working in that directory, writes the child's pid there and
    /// exits, which leaves the child without a parent.
    #[test]
    #[allow(clippy::zombie_processes)] // the point: the child is left without a parent
    fn helper_leave() {
        let Some(dir) = std::env::var_os(HELPER_LEAVE) else {
            return;
        };
        let dir = PathBuf::from(dir);
        let child = sleeper().current_dir(&dir).spawn().unwrap();
        write_whole(&dir.join(PID_FILE), &child.id().to_string());
    }

    /// A process whose parent has exited. Both are held open: the
    /// process, so its pid stays its own; and the parent that exited, so
    /// its pid (the parent pid Windows goes on reporting) is not given to a
    /// new process, which would read as a live parent.
    struct Orphan {
        held: Held,
        _parent: Child,
    }

    impl std::ops::Deref for Orphan {
        type Target = Held;
        fn deref(&self) -> &Held {
            &self.held
        }
    }

    /// A process working in `dir` whose parent has exited.
    fn leave_a_child_in(dir: &Path) -> Orphan {
        let mut parent = helper("helper_leave")
            .env(HELPER_LEAVE, dir)
            .spawn()
            .unwrap();
        let done = parent.wait().unwrap();
        assert!(done.success(), "the helper failed: {done:?}");
        let pid: u32 = std::fs::read_to_string(dir.join(PID_FILE))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        std::fs::remove_file(dir.join(PID_FILE)).unwrap();
        let held = Held::open(pid).unwrap();
        assert!(held.is_running(), "pid {pid} is not running");
        Orphan {
            held,
            _parent: parent,
        }
    }

    /// End a process this test left running (it is in no job of ours).
    fn end(p: &Held) {
        let _ = Command::new(system32("taskkill.exe"))
            .args(["/F", "/PID", &p.pid().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        eventually("the process ended", Duration::from_secs(30), || {
            !p.is_running()
        });
    }

    /// A process that has ended. While the value lives its pid is not
    /// given to another process, so it reads as "not running".
    struct Ended(Child);

    impl Ended {
        fn id(&self) -> u32 {
            self.0.id()
        }
    }

    fn an_ended_process() -> Ended {
        let mut c = Command::new(system32("cmd.exe"))
            .args(["/d", "/c", "exit", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.wait().unwrap();
        assert!(!batonly_winjob::is_running(c.id()));
        Ended(c)
    }

    /// A sandbox directory `name` in `base`, owned by `owner`.
    fn sandbox(base: &Path, name: &str, owner: u32) -> PathBuf {
        let dir = base.join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join(reap::OWNER_FILE), owner.to_string()).unwrap();
        dir
    }

    /// Whether the process listing can read where every other process works.
    /// On a runner where some other process's working directory is out of
    /// reach (a GitHub-hosted image, a service account) the sweep does not
    /// mark a dead run's kept sandbox done, by design (see `sweep`). A test
    /// reads it once, before it waits for a marker, and uses that one value
    /// for the wait and the checks after it: a stable property of the
    /// runner, never a mid-test flip between the two.
    fn every_process_readable() -> bool {
        reap::processes().is_some_and(|all| {
            super::contract::reap_logic::unseen(&all, std::process::id()).is_empty()
        })
    }

    fn pids(v: &[reap::WinProc]) -> Vec<u32> {
        v.iter().map(|p| p.pid).collect()
    }

    #[test]
    fn the_sweep_takes_what_a_dead_run_left_and_nothing_else() {
        let (_t, base) = scratch();
        let gone = an_ended_process();
        // A run that died; one that died in a kept sandbox; one that died
        // where something else still works; one that reached its end (a
        // kept sandbox); one that reached its end but could not remove its
        // sandbox; one that still goes on.
        let died = sandbox(&base, "batonly-contract-test-died", gone.id());
        let kept = sandbox(&base, "batonly-contract-test-kept", gone.id());
        std::fs::write(kept.join(reap::KEEP_FILE), "").unwrap();
        let busy = sandbox(&base, "batonly-contract-test-busy", gone.id());
        let done = sandbox(&base, "batonly-contract-test-done", gone.id());
        std::fs::write(done.join(reap::KEEP_FILE), "").unwrap();
        std::fs::write(done.join(reap::DONE_FILE), "").unwrap();
        let kept_busy = sandbox(&base, "batonly-contract-test-kept-busy", gone.id());
        std::fs::write(kept_busy.join(reap::KEEP_FILE), "").unwrap();
        let finished = sandbox(&base, "batonly-contract-test-finished", gone.id());
        std::fs::write(finished.join(reap::DONE_FILE), "").unwrap();
        let live = sandbox(&base, "batonly-contract-test-live", std::process::id());
        let in_died = leave_a_child_in(&died);
        let in_kept = leave_a_child_in(&kept);
        let in_busy = leave_a_child_in(&busy);
        let in_kept_busy = leave_a_child_in(&kept_busy);
        let in_done = leave_a_child_in(&done);
        let in_finished = leave_a_child_in(&finished);
        let in_live = leave_a_child_in(&live);
        // Not an orphan: this process runs it.
        let mut run_by_us = sleeper().current_dir(&busy).spawn().unwrap();
        let mut in_kept_by_us = sleeper().current_dir(&kept_busy).spawn().unwrap();

        assert_eq!(
            sorted(reap::abandoned(&base, Base::Tmp)),
            sorted(vec![
                died.clone(),
                kept.clone(),
                busy.clone(),
                kept_busy.clone()
            ])
        );
        let found = pids(&reap::orphans_in(&base, Base::Tmp));
        for taken in [&in_died, &in_kept, &in_busy, &in_kept_busy] {
            assert!(
                found.contains(&taken.pid()),
                "{} not in {found:?}",
                taken.pid()
            );
        }
        for left in [
            in_done.pid(),
            in_finished.pid(),
            in_live.pid(),
            run_by_us.id(),
            in_kept_by_us.id(),
        ] {
            assert!(!found.contains(&left), "{left} in {found:?}");
        }
        // To remove, once nothing works there: the dead runs' and the
        // finished run's, never a kept one or a live run's.
        assert_eq!(
            sorted(reap::removable(&base, Base::Tmp)),
            sorted(vec![died.clone(), busy.clone(), finished.clone()])
        );
        assert_eq!(reap::removable(&base, Base::Workdir), Vec::<PathBuf>::new());

        let readable = every_process_readable();
        sweep_until(&base, Base::Tmp, || {
            (marked(&kept) || !readable) && !died.exists()
        });
        assert!(!in_died.is_running() && !in_kept.is_running() && !in_busy.is_running());
        assert!(!in_kept_busy.is_running());
        assert!(
            in_kept_by_us.try_wait().unwrap().is_none(),
            "ended a process that is not an orphan"
        );
        // A dead run's kept sandbox is swept until nothing works in it,
        // then marked done: no later sweep takes it.
        if readable {
            assert!(
                kept.join(reap::DONE_FILE).is_file(),
                "a swept kept sandbox was not marked done"
            );
        } else {
            eprintln!(
                "[contract] some process's working directory is unreadable here: the done marker is not checked"
            );
        }
        assert!(
            !kept_busy.join(reap::DONE_FILE).exists(),
            "a kept sandbox was marked done while a process works in it"
        );
        assert!(
            in_done.is_running() && in_finished.is_running(),
            "ended a process in a finished run's sandbox"
        );
        assert!(
            in_live.is_running(),
            "ended a process of a run that goes on"
        );
        assert!(
            run_by_us.try_wait().unwrap().is_none(),
            "ended a process that is not an orphan"
        );
        assert!(!died.exists(), "the dead run's sandbox is still there");
        assert!(kept.is_dir(), "a kept sandbox was removed");
        assert!(
            busy.join(reap::OWNER_FILE).is_file(),
            "a sandbox was removed around a process working in it"
        );
        assert!(done.is_dir() && live.is_dir());
        assert!(
            finished.join(reap::DONE_FILE).is_file(),
            "a finished run's sandbox was removed around a process working in it"
        );

        // Once nothing works there, the next sweep removes them: the dead
        // run's, and the finished run's that was left behind. A work
        // directory's sweep removes neither.
        run_by_us.kill().unwrap();
        run_by_us.wait().unwrap();
        in_kept_by_us.kill().unwrap();
        in_kept_by_us.wait().unwrap();
        end(&in_finished);
        reap::sweep_in(&base, Base::Workdir);
        assert!(busy.is_dir() && finished.is_dir());
        sweep_until(&base, Base::Tmp, || {
            (marked(&kept_busy) || !readable) && !busy.exists() && !finished.exists()
        });
        assert!(!busy.exists(), "the dead run's sandbox is still there");
        assert!(
            !finished.exists(),
            "the finished run's sandbox is still there"
        );
        assert!(kept.is_dir() && kept_busy.is_dir() && done.is_dir() && live.is_dir());
        assert!(in_done.is_running() && in_live.is_running());
        if readable {
            assert!(kept_busy.join(reap::DONE_FILE).is_file());
            // Nothing is left to sweep.
            assert_eq!(reap::abandoned(&base, Base::Tmp), Vec::<PathBuf>::new());
        } else {
            eprintln!(
                "[contract] some process's working directory is unreadable here: the done marker is not checked"
            );
        }
        assert_eq!(reap::removable(&base, Base::Tmp), Vec::<PathBuf>::new());

        // The end of a sandbox takes only what is in the run's job: these
        // are not (this process has none).
        assert!(!batonly_winjob::this_process_in_job().unwrap());
        assert_eq!(pids(&reap::in_dir(&live)), Vec::<u32>::new());
        reap::reap_dir(&live);
        assert!(in_live.is_running());
        end(&in_live);
        end(&in_done);
    }

    #[test]
    fn a_dead_runs_sandbox_with_a_file_held_open_is_left_whole() {
        let (_t, base) = scratch();
        let gone = an_ended_process();
        let shared = sandbox(&base, "batonly-contract-test-open-shared", gone.id());
        let unshared = sandbox(&base, "batonly-contract-test-open-unshared", gone.id());
        let log = |d: &Path| d.join("logs").join("gateway.log");
        for d in [&shared, &unshared] {
            std::fs::create_dir(d.join("logs")).unwrap();
            std::fs::write(log(d), "x").unwrap();
        }
        // This process holds a file open in each, and works in neither: no
        // listing shows it there. One as Rust opens a file (others may
        // read, write and delete it), one as a C runtime does (Python's
        // log file: read and write only).
        let open = |d: &Path, share: u32| {
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(share)
                .open(log(d))
                .unwrap()
        };
        let held = (open(&shared, 0x7), open(&unshared, 0x3));
        assert_eq!(
            sorted(reap::removable(&base, Base::Tmp)),
            sorted(vec![shared.clone(), unshared.clone()])
        );
        reap::sweep_in(&base, Base::Tmp);
        for d in [&shared, &unshared] {
            assert!(
                d.join(reap::OWNER_FILE).is_file() && log(d).is_file(),
                "{} was removed or emptied around an open file",
                d.display()
            );
        }
        let names: Vec<String> = std::fs::read_dir(&base)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.iter().any(|n| n.ends_with(reap::REMOVING_SUFFIX)),
            "{names:?}"
        );
        // Closed: the next sweep removes both.
        drop(held);
        reap::sweep_in(&base, Base::Tmp);
        assert!(!shared.exists() && !unshared.exists());
    }

    #[test]
    fn a_sandbox_without_an_owner_counts_only_in_the_temporary_directory_once_old() {
        let (_t, base) = scratch();
        let old = base.join("batonly-contract-test-old");
        let new = base.join("batonly-contract-test-new");
        std::fs::create_dir(&old).unwrap();
        std::fs::create_dir(&new).unwrap();
        // `old` last changed seven hours ago. (A directory is opened with
        // FILE_WRITE_ATTRIBUTES and FILE_FLAG_BACKUP_SEMANTICS.)
        let dir = std::fs::OpenOptions::new()
            .access_mode(0x0100)
            .custom_flags(0x0200_0000)
            .open(&old)
            .unwrap();
        dir.set_modified(SystemTime::now() - Duration::from_hours(7))
            .unwrap();
        drop(dir);
        assert_eq!(
            reap::abandoned(&base, Base::Tmp),
            std::slice::from_ref(&old)
        );
        // In a work directory an entry without an owner file is never a
        // sandbox to sweep, however old.
        assert_eq!(reap::abandoned(&base, Base::Workdir), Vec::<PathBuf>::new());
        // It is swept for orphans, never removed (nothing says whose it is).
        reap::sweep_in(&base, Base::Tmp);
        assert!(old.is_dir() && new.is_dir());
    }

    #[test]
    fn a_junction_is_never_taken_for_a_sandbox() {
        let (_t, base) = scratch();
        let gone = an_ended_process();
        let target = sandbox(&base, "elsewhere", gone.id());
        let link = base.join("batonly-contract-test-junction");
        let made = Command::new(system32("cmd.exe"))
            .raw_arg(format!(
                r#"/d /c mklink /J "{}" "{}""#,
                link.display(),
                target.display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(made.success(), "mklink /J failed: {made:?}");
        assert!(link.join(reap::OWNER_FILE).is_file(), "not a junction");
        // By name it is a dead run's sandbox; it is a junction, so it is not.
        assert_eq!(reap::abandoned(&base, Base::Tmp), Vec::<PathBuf>::new());
        // In a work directory the real directory counts, the junction not.
        assert_eq!(
            reap::abandoned(&base, Base::Workdir),
            std::slice::from_ref(&target)
        );
        reap::sweep_in(&base, Base::Tmp);
        assert!(link.join(reap::OWNER_FILE).is_file());
        assert!(target.join(reap::OWNER_FILE).is_file());
        // The junction itself, not what it points to.
        std::fs::remove_dir(&link).unwrap();
        assert!(target.is_dir());
    }

    /// The short (`8.3`) form of `dir`, as `cmd` gives it.
    fn short_form(dir: &Path) -> PathBuf {
        let out = Command::new(system32("cmd.exe"))
            .raw_arg(format!(
                r#"/d /c for %I in ("{}") do @echo %~sI"#,
                dir.display()
            ))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
    }

    #[test]
    fn a_base_given_by_its_short_name_is_swept_too() {
        use std::io::Write as _;

        let (_t, base) = scratch();
        let long = base.join("a long directory name");
        std::fs::create_dir(&long).unwrap();
        let short = short_form(&long);
        if !short.is_dir() || fold(&short.to_string_lossy()) == fold(&long.to_string_lossy()) {
            // Short names are off on this volume: nothing to check here.
            eprintln!(
                "[contract] no short name for {} (got {}): not checked",
                long.display(),
                short.display()
            );
            return;
        }
        let gone = an_ended_process();
        let died = sandbox(&long, "batonly-contract-test-died", gone.id());
        // Its working directory is set in the long form below the base; it
        // may be seen partly short (a short temporary directory above it,
        // as on a hosted runner), which the listing reads in its long form.
        let in_died = leave_a_child_in(&died);
        // The child and its parent, which has exited, as one listing gives
        // them: a parent still listed makes the child no orphan.
        // `None`: the listing itself failed, which says nothing about the child.
        let listed = || {
            let all = reap::processes()?;
            let parent = all
                .iter()
                .find(|p| p.pid == in_died.pid())
                .and_then(|p| p.parent);
            Some(
                all.into_iter()
                    .filter(|p| p.pid == in_died.pid() || Some(p.pid) == parent)
                    .collect::<Vec<_>>(),
            )
        };
        // Asked until it is there: this listing follows the parent's exit
        // at once, unlike the other tests', and a later sweep is what takes
        // a process one listing missed.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut missed = false;
        let found = loop {
            let before = listed();
            let found = pids(&reap::orphans_in(&short, Base::Tmp));
            if found.contains(&in_died.pid()) || Instant::now() >= deadline {
                break found;
            }
            if !missed {
                missed = true;
                // Not `eprintln!`: this is wanted from a passing run too.
                let _ = writeln!(
                    std::io::stderr(),
                    "[contract] short-name base: first listing missed pid {}: {before:?}",
                    in_died.pid()
                );
            }
            // Waited out for that one reason only: any other miss fails at
            // once, not hidden by a later listing that finds it (#1211 S-2).
            let Some(before) = before else {
                panic!(
                    "the process listing failed, so nothing is known about why pid {} was missed",
                    in_died.pid()
                );
            };
            assert!(
                before.iter().any(|p| p.pid != in_died.pid()),
                "pid {} was missed although no parent of it is listed: {before:?}",
                in_died.pid()
            );
            std::thread::sleep(Duration::from_millis(250));
        };
        // On failure: the paths the sandbox was looked for under, and the
        // child and its parent as the listing gives them.
        assert!(
            found.contains(&in_died.pid()),
            "{found:?} (short {}, long {})\nlooked under {:?}\nlisted {:?}",
            short.display(),
            long.display(),
            reap::abandoned(&short, Base::Tmp)
                .iter()
                .flat_map(|s| reap::forms(s))
                .collect::<Vec<_>>(),
            listed()
        );
        sweep_until(&short, Base::Tmp, || !died.exists());
        assert!(!in_died.is_running());
        assert!(!died.exists());
    }

    /// Not a test of its own: with [`HELPER_RUN`] set, this process is one
    /// run of the harness. It makes a [`Sandbox`], checks what that wrote,
    /// starts a child working in it and reports the sandbox and the child
    /// ([`INFO_FILE`]). Then, with [`HELPER_DIES`], it waits to be killed;
    /// otherwise it waits for [`GO_FILE`], drops the sandbox and checks
    /// what that left.
    #[test]
    #[allow(clippy::zombie_processes)] // a run that dies leaves its child to the job
    fn helper_run() {
        let Some(out) = std::env::var_os(HELPER_RUN) else {
            return;
        };
        let out = PathBuf::from(out);
        let kept = [WORKDIR, KEEP]
            .iter()
            .any(|k| std::env::var_os(k).is_some());
        let sb = Sandbox::new("wiring");
        let root = sb.root().to_path_buf();
        assert!(batonly_winjob::this_process_in_job().unwrap());
        let owner = std::fs::read_to_string(root.join(reap::OWNER_FILE)).unwrap();
        assert_eq!(owner.trim(), std::process::id().to_string());
        assert_eq!(root.join(reap::KEEP_FILE).is_file(), kept);
        assert!(!root.join(reap::DONE_FILE).exists());
        let mut child = sleeper().current_dir(sb.home()).spawn().unwrap();
        assert!(batonly_winjob::in_job(&child).unwrap());
        write_whole(
            &out.join(INFO_FILE),
            &format!("{}\n{}", root.display(), child.id()),
        );
        if std::env::var_os(HELPER_DIES).is_some() {
            std::thread::sleep(Duration::from_secs(300));
            return;
        }
        eventually("the test said go", Duration::from_secs(120), || {
            out.join(GO_FILE).is_file()
        });
        drop(sb);
        // The drop ended it (`child` is open, so the pid is still its own).
        assert!(
            child.try_wait().unwrap().is_some(),
            "the drop left the child"
        );
        if kept {
            assert!(root.join(reap::DONE_FILE).is_file());
        } else {
            assert!(!root.exists(), "the sandbox was not removed");
        }
    }

    /// A run of the harness in a process of its own (see [`helper_run`]):
    /// its sandbox in `workdir`, or in the temporary directory and not
    /// kept. Returns the process, its sandbox and the child it started.
    fn start_a_run(out: &Path, workdir: Option<&Path>, dies: bool) -> (Child, PathBuf, Held) {
        std::fs::create_dir(out).unwrap();
        let mut c = helper("helper_run");
        c.env(HELPER_RUN, out).env_remove(KEEP).env_remove(WORKDIR);
        if let Some(w) = workdir {
            c.env(WORKDIR, w);
        }
        if dies {
            c.env(HELPER_DIES, "1");
        }
        let run = c.spawn().unwrap();
        let info = out.join(INFO_FILE);
        eventually(
            "the run reported its sandbox",
            Duration::from_secs(120),
            || info.is_file(),
        );
        let text = std::fs::read_to_string(&info).unwrap();
        let (root, pid) = text.split_once('\n').unwrap();
        let child = Held::open(pid.trim().parse().unwrap()).unwrap();
        assert!(child.is_running());
        (run, PathBuf::from(root), child)
    }

    fn owner_of(root: &Path) -> String {
        std::fs::read_to_string(root.join(reap::OWNER_FILE))
            .unwrap()
            .trim()
            .to_owned()
    }

    #[test]
    fn a_run_marks_its_sandbox_and_ends_only_what_it_started() {
        assert!(!batonly_winjob::this_process_in_job().unwrap());
        let (_t, base) = scratch();
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();

        // A run that reaches its end, in a kept sandbox.
        let (mut run, root, started) = start_a_run(&base.join("out-1"), Some(&work), false);
        assert!(root.starts_with(&work), "{}", root.display());
        // Someone else's process working in the sandbox: not in the run's job.
        let mut outsider = sleeper().current_dir(root.join("home")).spawn().unwrap();
        std::fs::write(base.join("out-1").join(GO_FILE), "").unwrap();
        let ended = run.wait().unwrap();
        assert!(ended.success(), "the run's own checks failed: {ended:?}");
        assert!(!started.is_running(), "the run left what it started");
        assert!(
            outsider.try_wait().unwrap().is_none(),
            "the run ended a process it did not start"
        );
        assert_eq!(owner_of(&root), run.id().to_string());
        assert!(root.join(reap::KEEP_FILE).is_file() && root.join(reap::DONE_FILE).is_file());
        // Its owner is gone, but it reached its end: no sweep takes it, or
        // what works in it.
        assert_eq!(reap::abandoned(&work, Base::Workdir), Vec::<PathBuf>::new());
        reap::sweep_in(&work, Base::Workdir);
        assert!(outsider.try_wait().unwrap().is_none());
        outsider.kill().unwrap();
        outsider.wait().unwrap();

        // A run that is killed, as a cancelled CI job kills it.
        let (mut run, died, started) = start_a_run(&base.join("out-2"), Some(&work), true);
        run.kill().unwrap();
        run.wait().unwrap();
        eventually(
            "the job ended what the killed run started",
            Duration::from_secs(30),
            || !started.is_running(),
        );
        assert_eq!(owner_of(&died), run.id().to_string());
        assert!(died.join(reap::KEEP_FILE).is_file() && !died.join(reap::DONE_FILE).exists());
        assert_eq!(
            reap::abandoned(&work, Base::Workdir),
            std::slice::from_ref(&died)
        );
        // A work directory's sandboxes stay (they are kept for CI logs).
        // Nothing works in the dead run's any more, so it is swept this
        // once and marked done.
        let readable = every_process_readable();
        sweep_until(&work, Base::Workdir, || marked(&died) || !readable);
        assert!(died.is_dir() && root.is_dir());
        if readable {
            assert!(died.join(reap::DONE_FILE).is_file());
            assert_eq!(reap::abandoned(&work, Base::Workdir), Vec::<PathBuf>::new());
        } else {
            eprintln!(
                "[contract] some process's working directory is unreadable here: the done marker is not checked"
            );
        }

        // A run in the temporary directory, not kept: its sandbox goes
        // with it.
        let (mut run, temp, started) = start_a_run(&base.join("out-3"), None, false);
        let name = temp.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(reap::SANDBOX_PREFIX), "{name}");
        std::fs::write(base.join("out-3").join(GO_FILE), "").unwrap();
        let ended = run.wait().unwrap();
        assert!(ended.success(), "the run's own checks failed: {ended:?}");
        assert!(!started.is_running());
        assert!(!temp.exists());
    }
}
