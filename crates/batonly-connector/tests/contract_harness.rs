//! The contract harness's own cleanup (#258), without any runtime install:
//! a dropped [`contract::Sandbox`] stops what runs in it, and the start-up
//! sweep matches only what an earlier, dead run left behind, signalling
//! each matching pid alone and only while it is still the process listed.
#![cfg(unix)]
// The shared harness, as the suites build it.
#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

mod contract;

use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use contract::reap::{self, Proc, Scope};

/// The processes a test started, stopped when it ends however it ends:
/// each pid only while it still has the start time it was seen with.
#[derive(Default)]
struct Started(Vec<Proc>);

impl Started {
    /// Record `pid` (it must be running).
    fn add(&mut self, pid: u32) -> u32 {
        let p = find(pid).unwrap_or_else(|| panic!("pid {pid} is not running"));
        self.0.push(p);
        pid
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        reap::terminate(&self.0, Duration::ZERO, Scope::Pid);
    }
}

fn find(pid: u32) -> Option<Proc> {
    reap::own_processes().into_iter().find(|p| p.pid == pid)
}

fn running(pid: u32) -> bool {
    find(pid).is_some()
}

fn gone_within(pid: u32, d: Duration) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < d {
        if !running(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !running(pid)
}

/// Runs `cmd` (in working directory `dir`) in the background from a shell
/// that exits at once, so it is orphaned. Returns its pid, recorded in
/// `started`.
fn orphan(started: &mut Started, dir: &Path, cmd: &str, group: Option<u32>) -> u32 {
    let mut c = Command::new("/bin/sh");
    c.args([
        "-c",
        &format!(r#"cd "$1" || exit 1; {cmd} </dev/null >/dev/null 2>&1 & echo $!"#),
        "sh",
    ])
    .arg(dir);
    if let Some(g) = group {
        c.process_group(g.try_into().unwrap());
    }
    let out = c.output().unwrap();
    let pid = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
    started.add(pid)
}

/// `/bin/sleep 300` started by this process (not orphaned), in `dir`.
fn child(started: &mut Started, dir: &Path, group: u32) -> u32 {
    let c = Command::new("/bin/sleep")
        .arg("300")
        .current_dir(dir)
        .stdin(Stdio::null())
        .process_group(group.try_into().unwrap())
        .spawn()
        .unwrap();
    // Reaped by a thread when it ends, so it never lingers as a zombie.
    let pid = c.id();
    std::thread::spawn(move || {
        let mut c = c;
        let _ = c.wait();
    });
    started.add(pid)
}

/// Waits until each of `pids` has pid 1 for its parent; `false` if they are
/// adopted by something else (a Linux subreaper).
fn reparented(pids: &[u32]) -> bool {
    let t0 = Instant::now();
    loop {
        let procs = reap::own_processes();
        let ok = pids
            .iter()
            .all(|p| procs.iter().any(|q| q.pid == *p && q.ppid == 1));
        if ok || t0.elapsed() > Duration::from_secs(5) {
            return ok;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_dropped_sandbox_stops_what_runs_in_it() {
    let mut started = Started::default();
    let sb = contract::Sandbox::new("harness");
    let cwd = sb.root().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    // A gateway in its own process group, as the suites start them...
    let gateway = child(&mut started, &cwd, 0);
    // ...and one that left its parent (a runtime that respawned itself).
    let escaped = orphan(&mut started, &cwd, "/bin/sleep 300", None);
    // Outside the sandbox: left alone.
    let outside = tempfile::tempdir().unwrap();
    let bystander = orphan(&mut started, outside.path(), "/bin/sleep 300", None);
    // With a terminal (a run from one), the escaped process may be a
    // person's (`less` in the sandbox), so it is left alone too.
    let escaped_tty = find(escaped).unwrap().tty;
    drop(sb);
    assert!(gone_within(gateway, Duration::from_secs(5)), "gateway");
    if escaped_tty {
        assert!(running(escaped), "a process with a terminal was taken");
    } else {
        assert!(gone_within(escaped, Duration::from_secs(5)), "escaped");
    }
    assert!(
        running(bystander),
        "a process outside the sandbox was stopped"
    );
}

#[test]
fn the_sweep_takes_only_orphans_of_dead_runs() {
    let mut started = Started::default();
    // A private stand-in for $TMPDIR: no other run's sweep looks in it
    // (its own name is `.tmp…`, not a sandbox's).
    let root = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(root.path())
        .map(|p| (root, p))
        .unwrap();
    let (_root_guard, tmp) = root;
    let sandbox = |name: &str, owner: Option<u32>| {
        let d = tmp.join(format!("batonly-contract-{name}"));
        std::fs::create_dir_all(&d).unwrap();
        if let Some(pid) = owner {
            std::fs::write(d.join(reap::OWNER_FILE), pid.to_string()).unwrap();
        }
        d
    };
    let dead_pid = {
        let mut c = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = c.id();
        c.wait().unwrap();
        pid
    };
    let dead = sandbox("dead", Some(dead_pid));
    let live = sandbox("live", Some(std::process::id()));
    let unowned = sandbox("unowned", None);
    let unowned_old = sandbox("unowned-old", None);
    let not_sandbox = tmp.join("batonly-contractx");
    std::fs::create_dir_all(&not_sandbox).unwrap();
    // A stub of the `hermes_supervisor` tests' shape.
    let stub_dir = tmp.join(".tmpStub01");
    std::fs::create_dir_all(&stub_dir).unwrap();
    let stub = stub_dir.join("hermes-stub");
    std::fs::write(&stub, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let sleep = "/bin/sleep 300";
    let in_dead = orphan(&mut started, &dead, sleep, None);
    let in_live = orphan(&mut started, &live, sleep, None);
    let in_unowned = orphan(&mut started, &unowned, sleep, None);
    let in_unowned_old = orphan(&mut started, &unowned_old, sleep, None);
    let in_other = orphan(&mut started, &not_sandbox, sleep, None);
    let a_stub = orphan(
        &mut started,
        &tmp,
        &format!("{} gateway run", stub.display()),
        None,
    );
    // A group led by a process that does not match, with an orphaned
    // member that does: only the member is taken, never its group.
    let leader = child(&mut started, &tmp, 0);
    let member = orphan(&mut started, &dead, sleep, Some(leader));
    // In a dead run's sandbox but under a live parent (this process): not
    // an orphan.
    let parented = child(&mut started, &dead, 0);
    // An orphan's own child (a gateway's), matching too: taken with it.
    let (parent_orphan, its_child) = if Path::new("/usr/bin/perl").exists() {
        let f = orphan(
            &mut started,
            &dead,
            r#"/usr/bin/perl -e 'fork or exec "/bin/sleep", "300"; wait'"#,
            None,
        );
        let t0 = Instant::now();
        let kid = loop {
            if let Some(k) = reap::own_processes().into_iter().find(|p| p.ppid == f) {
                break k.pid;
            }
            assert!(t0.elapsed() < Duration::from_secs(5), "perl did not fork");
            std::thread::sleep(Duration::from_millis(50));
        };
        (Some(f), Some(started.add(kid)))
    } else {
        (None, None)
    };
    // Last: what is made inside a directory changes its time.
    let old = Command::new("/usr/bin/touch")
        .args(["-t", "202601010000"])
        .arg(&unowned_old)
        .status()
        .unwrap();
    assert!(old.success());

    let mut orphans = vec![
        in_dead,
        in_live,
        in_unowned,
        in_unowned_old,
        in_other,
        a_stub,
        member,
    ];
    orphans.extend(parent_orphan);
    if !reparented(&orphans) {
        eprintln!("orphans are not reparented to pid 1 here; skipping");
        return;
    }
    let found: Vec<u32> = reap::orphans(&tmp).iter().map(|p| p.pid).collect();
    let mut taken = vec![
        (in_dead, "a dead run's orphan"),
        (
            in_unowned_old,
            "an unowned sandbox's orphan, long unchanged",
        ),
        (a_stub, "an orphaned hermes-stub"),
        (member, "the matching member"),
    ];
    if let (Some(f), Some(k)) = (parent_orphan, its_child) {
        taken.extend([(f, "a forking orphan"), (k, "the orphan's own child")]);
    }
    for &(pid, what) in &taken {
        assert!(found.contains(&pid), "not taken: {what}: {found:?}");
    }
    for (pid, what) in [
        (in_live, "a live run's process"),
        (in_unowned, "an unowned, recent sandbox's process"),
        (in_other, "a process outside any sandbox"),
        (leader, "the group leader that does not match"),
        (parented, "a process with a live parent"),
    ] {
        assert!(!found.contains(&pid), "taken: {what}");
    }
    reap::sweep(&tmp);
    for &(pid, what) in &taken {
        assert!(gone_within(pid, Duration::from_secs(5)), "survived: {what}");
    }
    for pid in [in_live, in_unowned, in_other, leader, parented] {
        assert!(running(pid), "{pid} was stopped");
    }
}

/// `BATONLY_CONTRACT_WORKDIR` (the CI jobs' `/tmp/batonly-contract/work`):
/// any entry is a sandbox, but only one with an owner file that names a
/// gone process counts; without one, even an old sandbox is left alone.
#[test]
fn the_workdir_sweep_needs_an_owner_file() {
    use reap::Base;
    let mut started = Started::default();
    let root = tempfile::tempdir().unwrap();
    let work = std::fs::canonicalize(root.path()).unwrap();
    let dead_pid = {
        let mut c = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = c.id();
        c.wait().unwrap();
        pid
    };
    let mk = |name: &str, owner: Option<u32>| {
        let d = work.join(name);
        std::fs::create_dir_all(&d).unwrap();
        if let Some(pid) = owner {
            std::fs::write(d.join(reap::OWNER_FILE), pid.to_string()).unwrap();
        }
        d
    };
    let dead = mk("hermes-AbC123", Some(dead_pid));
    let live = mk("openclaw-DeF456", Some(std::process::id()));
    let unowned = mk("hermes-GhI789", None);
    let sleep = "/bin/sleep 300";
    let in_dead = orphan(&mut started, &dead, sleep, None);
    let in_live = orphan(&mut started, &live, sleep, None);
    let in_unowned = orphan(&mut started, &unowned, sleep, None);
    let old = Command::new("/usr/bin/touch")
        .args(["-t", "202601010000"])
        .arg(&unowned)
        .status()
        .unwrap();
    assert!(old.success());
    if !reparented(&[in_dead, in_live, in_unowned]) {
        eprintln!("orphans are not reparented to pid 1 here; skipping");
        return;
    }
    let found: Vec<u32> = reap::orphans_in(&work, Base::Workdir)
        .iter()
        .map(|p| p.pid)
        .collect();
    assert!(found.contains(&in_dead), "a dead run's orphan: {found:?}");
    assert!(!found.contains(&in_live), "a live run's process was taken");
    assert!(
        !found.contains(&in_unowned),
        "an unowned sandbox's process was taken"
    );
    // The same directory seen as $TMPDIR has no `batonly-contract-*`
    // sandboxes: nothing.
    assert!(reap::orphans(&work).is_empty());
    reap::sweep_in(&work, Base::Workdir);
    assert!(gone_within(in_dead, Duration::from_secs(5)));
    assert!(running(in_live) && running(in_unowned));
}

/// A pid listed with one start time and found with another (it was reused
/// meanwhile) is not signalled; a group leader's pid alone leaves the
/// group's other members.
#[test]
fn a_signal_goes_only_to_the_process_listed() {
    let mut started = Started::default();
    let dir = tempfile::tempdir().unwrap();
    let leader = child(&mut started, dir.path(), 0);
    let member = child(&mut started, dir.path(), leader);
    let mut reused = find(leader).unwrap();
    reused.start = "Thu Jan  1 00:00:00 1970".into();
    reap::terminate(&[reused], Duration::ZERO, Scope::GroupIfLeader);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        running(leader) && running(member),
        "a reused pid was signalled"
    );
    reap::terminate(&[find(leader).unwrap()], Duration::ZERO, Scope::Pid);
    assert!(gone_within(leader, Duration::from_secs(5)));
    assert!(running(member), "the pid's group was signalled");
}

#[test]
fn only_the_exact_hermes_stub_command_is_a_stub() {
    let tmp = std::env::temp_dir();
    let t = tmp.to_string_lossy();
    let t = t.trim_end_matches('/');
    let yes = format!("/bin/sh {t}/.tmpAbC123/hermes-stub gateway run");
    assert!(reap::is_hermes_stub_in(&yes, &tmp), "{yes}");
    for no in [
        format!("/bin/sh {t}/.tmpAbC123/hermes-stub gateway run --x"),
        format!("/bin/sh {t}/.tmpAbC123/hermes gateway run"),
        format!("/bin/sh {t}/elsewhere/hermes-stub gateway run"),
        format!("/bin/sh {t}/.tmpA/b/hermes-stub gateway run"),
        format!("/bin/bash {t}/.tmpAbC123/hermes-stub gateway run"),
        "/bin/sh /opt/.tmpAbC123/hermes-stub gateway run".to_owned(),
        "/usr/local/bin/hermes gateway run".to_owned(),
    ] {
        assert!(!reap::is_hermes_stub_in(&no, &tmp), "{no}");
    }
}

#[test]
fn a_persons_shell_is_never_taken_for_a_runtime() {
    let p = |args: &str, tty: bool| Proc {
        pid: 2,
        ppid: 1,
        pgid: 2,
        start: String::new(),
        args: args.into(),
        cwd: None,
        tty,
    };
    assert!(p("-zsh", true).interactive());
    assert!(p("/bin/bash --login", true).interactive());
    assert!(p("tmux new -s x", false).interactive());
    assert!(!p("/opt/node/bin/node openclaw.mjs gateway run", true).interactive());
    assert!(!p("/x/venv/bin/python /x/bin/hermes gateway run", false).interactive());
    // A script run by `sh` without a terminal, as a runtime's launcher is.
    assert!(!p("/bin/sh /x/bin/openclaw gateway run", false).interactive());
}

/// The guard refuses paths under `~/.hermes` and `~/.openclaw` also where a
/// symlinked one points, and still allows a sandbox beside them (#155).
#[test]
fn the_guard_follows_a_symlinked_owner_dir() {
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let home = base.join("home");
    let elsewhere = base.join("elsewhere-hermes");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, home.join(".hermes")).unwrap();
    let refused =
        |p: &Path| std::panic::catch_unwind(|| contract::refuse_owner_paths_in(&home, p)).is_err();
    assert!(refused(&elsewhere.join("config.yaml")), "the link's target");
    assert!(
        refused(&home.join(".hermes/config.yaml")),
        "the link as named"
    );
    assert!(
        refused(&home.join(".openclaw/x")),
        "a missing owner dir as named"
    );
    assert!(refused(&home), "the home itself");
    assert!(
        !refused(&base.join("sandbox/home")),
        "a sandbox beside them"
    );
}

/// #438: the folders Hermes would use for a Windows account by itself, from
/// the account's variables, and the fallbacks without them.
#[test]
fn the_accounts_hermes_folders_on_windows() {
    use std::ffi::OsString;
    use std::path::PathBuf;
    let vars = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(*v))
        }
    };
    let all = contract::account::windows_hermes_folders(vars(&[
        ("USERPROFILE", "/u/b"),
        ("LOCALAPPDATA", "/u/b/AppData/Local"),
        ("APPDATA", "/u/b/AppData/Roaming"),
    ]));
    assert_eq!(
        all,
        [
            "/u/b/AppData/Local/hermes",
            "/u/b/AppData/Roaming/hermes",
            "/u/b/.hermes",
            "/u/b/.local/state/hermes",
            "/u/b/AppData/Local/Nous Research",
        ]
        .map(PathBuf::from)
    );
    assert_eq!(
        contract::account::windows_hermes_prefixed(vars(&[
            ("USERPROFILE", "/u/b"),
            ("LOCALAPPDATA", "/u/b/AppData/Local"),
        ])),
        vec![
            (PathBuf::from("/u/b/AppData/Local"), "hermes"),
            (PathBuf::from("/u/b/AppData/Local/Packages"), "nousresearch"),
        ]
    );
    assert_eq!(
        contract::account::windows_hermes_prefixed(vars(&[("USERPROFILE", "/svc")])),
        vec![
            (PathBuf::from("/svc/AppData/Local"), "hermes"),
            (PathBuf::from("/svc/AppData/Local/Packages"), "nousresearch"),
        ]
    );
    assert!(contract::account::windows_hermes_prefixed(vars(&[])).is_empty());
    // A service account's application data is not under its profile name.
    let service = contract::account::windows_hermes_folders(vars(&[
        ("USERPROFILE", "/svc"),
        ("LOCALAPPDATA", "/elsewhere/Local"),
        ("APPDATA", ""),
    ]));
    assert_eq!(
        service,
        [
            "/elsewhere/Local/hermes",
            "/svc/AppData/Roaming/hermes",
            "/svc/.hermes",
            "/svc/.local/state/hermes",
            "/elsewhere/Local/Nous Research",
        ]
        .map(PathBuf::from)
    );
    assert!(contract::account::windows_hermes_folders(vars(&[])).is_empty());
}

/// #438: a file that appears, changes or goes in a watched folder is a
/// difference, a folder that appears is one too, and an untouched folder
/// (or one that never existed) is none. Links are listed, not followed.
#[test]
fn a_watched_folder_reports_what_changed() {
    use contract::account::Watch;
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let (there, absent, outside) = (base.join("hermes"), base.join("none"), base.join("out"));
    std::fs::create_dir_all(there.join("logs")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(there.join("SOUL.md"), "one").unwrap();
    std::fs::write(there.join("logs/agent.log"), "a").unwrap();
    std::fs::write(outside.join("secret"), "x").unwrap();
    std::os::unix::fs::symlink(&outside, there.join("link")).unwrap();
    // Directories last changed an hour ago, so a change now shows whatever
    // the file system's clock resolution.
    age(&there);
    age(&there.join("logs"));

    let w = Watch::of(vec![there.clone(), absent.clone()]);
    assert_eq!(w.present_before(), 1);
    assert!(w.changes().is_empty(), "{:?}", w.changes());
    // Outside the watched folders, and behind a link in one: not seen.
    std::fs::write(outside.join("more"), "y").unwrap();
    assert!(w.changes().is_empty(), "{:?}", w.changes());

    std::fs::write(there.join("logs/agent.log"), "a longer line").unwrap();
    std::fs::remove_file(there.join("SOUL.md")).unwrap();
    std::fs::create_dir_all(there.join("installs/k/bootstrap")).unwrap();
    std::fs::write(there.join("installs/k/bootstrap/default.json"), "{}").unwrap();
    std::fs::create_dir_all(&absent).unwrap();
    let show = |p: &Path| p.display().to_string();
    let mut want = vec![
        // A directory's own time changes with what was added or removed
        // in it; writing to a file in it changes only the file.
        format!("changed: {}", show(&there)),
        format!("removed: {}", show(&there.join("SOUL.md"))),
        format!("appeared: {}", show(&there.join("installs"))),
        format!("appeared: {}", show(&there.join("installs/k"))),
        format!("appeared: {}", show(&there.join("installs/k/bootstrap"))),
        format!(
            "appeared: {}",
            show(&there.join("installs/k/bootstrap/default.json"))
        ),
        format!("changed: {}", show(&there.join("logs/agent.log"))),
        format!("appeared: {}", show(&absent)),
    ];
    let key = |s: &String| s.split_once(": ").unwrap().1.to_owned();
    want.sort_by_key(key);
    let got = w.changes();
    assert_eq!(got, want);
}

/// #438: a file that appeared and went again before the end (Hermes's
/// gateway lock files are removed when released) still shows: as its
/// directory's change.
#[test]
fn a_file_that_came_and_went_shows_as_its_folders_change() {
    use contract::account::Watch;
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let state = base.join("state/hermes");
    std::fs::create_dir_all(state.join("gateway-locks")).unwrap();
    age(&state);
    age(&state.join("gateway-locks"));
    let w = Watch::of(vec![state.clone()]);
    assert!(w.changes().is_empty(), "{:?}", w.changes());
    let lock = state.join("gateway-locks/a2a.lock");
    std::fs::write(&lock, "1").unwrap();
    std::fs::remove_file(&lock).unwrap();
    assert_eq!(
        w.changes(),
        vec![format!(
            "changed: {}",
            state.join("gateway-locks").display()
        )]
    );
}

/// #438: entries named with a watched prefix are found again at every
/// listing (a suffixed Hermes home that appears is seen), in any case;
/// other entries of that folder are not watched.
#[test]
fn prefixed_entries_are_watched_as_they_appear() {
    use contract::account::Watch;
    let root = tempfile::tempdir().unwrap();
    let local = std::fs::canonicalize(root.path()).unwrap();
    std::fs::create_dir_all(local.join("hermes")).unwrap();
    std::fs::create_dir_all(local.join("other")).unwrap();
    age(&local.join("hermes"));
    let w = Watch::with_prefixed(Vec::new(), vec![(local.clone(), "hermes")]);
    assert!(w.changes().is_empty(), "{:?}", w.changes());
    std::fs::write(local.join("other/x"), "1").unwrap();
    std::fs::create_dir_all(local.join("Hermes-magic/logs")).unwrap();
    assert_eq!(
        w.changes(),
        vec![
            format!("appeared: {}", local.join("Hermes-magic").display()),
            format!("appeared: {}", local.join("Hermes-magic/logs").display()),
        ]
    );
}

/// Set `dir`'s modification time an hour back.
fn age(dir: &Path) {
    let t = std::time::SystemTime::now() - Duration::from_secs(3600);
    std::fs::File::open(dir).unwrap().set_modified(t).unwrap();
}
